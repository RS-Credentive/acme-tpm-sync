package gov.dot.faa.ang.idms.acmetpm;

import module java.base;

import org.jspecify.annotations.NonNull;
import org.shredzone.acme4j.*;
import org.shredzone.acme4j.exception.AcmeException;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import gov.dot.faa.ang.idms.acmetpm.acmeproviders.IdmsAcmeProvider;
import gov.dot.faa.ang.idms.acmetpm.configuration.ApplicationPropertyRepository;
import gov.dot.faa.ang.idms.acmetpm.configuration.ApplicationPropertyRepository.ApplicationProperties;
import gov.dot.faa.ang.idms.acmetpm.configuration.DomainTrackerRepository;
import gov.dot.faa.ang.idms.acmetpm.configuration.DomainTrackerRepository.DomainTracker;
import gov.dot.faa.ang.idms.acmetpm.crypto.CertificateUtility;
import gov.dot.faa.ang.idms.acmetpm.crypto.TpmProvider;
import gov.dot.faa.ang.idms.acmetpm.webserver.WebServerBridge;
import gov.dot.faa.ang.idms.acmetpm.webserver.configs.ConfigRecord;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;
import gov.dot.faa.ang.idms.acmetpm.acmeoperations.*;

/**
 * Wraps calls to the EJBCA ACME API, leveraging TPM Backed private keys and
 * updating the web server configuration. This class exposes top level methods
 * that glue all the application and third-party APIs
 *
 * @author robert.sherwood@credentive.com
 */
public class AcmeTpm {
    // Application Properties
    private static ApplicationProperties applicationProperties;
    private static ApplicationPropertyRepository applicationPropertyRepository;

    // Managed Domain Trackers
    public static DomainTrackerRepository domainTrackerRepository;
    private List<DomainTracker> managedDomainTrackers;

    // Other Application objects
    private static PlatformHelper.OS os;
    private WebServerBridge serverBridge;
    private TpmProvider tpmProvider;
    private CertificateUtility certUtility;

    // Acme4J objects
    private Session acmeSession;
    private Account acmeUserAccount;
    private List<Order> orderList;
    

    private static final Logger logger = LoggerFactory.getLogger(AcmeTpm.class);

    /**
     * Constructor for AcmeTPM. 
     * 
     * @throws AcmeTpmException
     */
    public AcmeTpm() throws AcmeTpmException {
        // Get the platorm (windows or linux)
        os = PlatformHelper.getOS();

        // Initialize the property repository and load the properties
        logger.debug("Getting Properties");
        applicationPropertyRepository = new ApplicationPropertyRepository(os);
        applicationProperties = applicationPropertyRepository.load();

        // Initialize the managed Domain Lists and fetch from local configuration store
        logger.debug("Loading managed domain list.");
        domainTrackerRepository = new DomainTrackerRepository();
        managedDomainTrackers = domainTrackerRepository.getAllTrackers();

        // Get the appropriate Web Server Bridge based on the platform
        serverBridge = WebServerBridge.getBridge(os);

        // Load the TPM Keystore
        // TODO: If the tokenpassword is missing, prompt the user, or generate and store
        // a random one.
        logger.debug("loading Keystore");
        tpmProvider = new TpmProvider(applicationProperties.keystore(), os);

        logger.debug("Getting customized IdmsAcmeProvider with tpm SSLContext");
        // Get our customized provider
        var idmsAcmeProvider = new IdmsAcmeProvider(tpmProvider.getSSLContext());

        logger.debug("Creating the acmeSession");
        // Create the session
        acmeSession = new Session(applicationProperties.acme().serverUri(), idmsAcmeProvider);

    }

    /**
     * Gets information about the application properties - used by the TUI to print account information
     * @return
     */
    public String getPrettyPropertyInfo() {
        return applicationPropertyRepository.getPrettyString();
    }

    /**
     * Removes all application Property information saved by the application. 
     * Properties that have already been loaded in memory will persist.
     * Note that default and OS properties built into application will be reloaded the application is restarted.
     */
    public void purgeApplicationProperties() throws AcmeTpmException {
        applicationPropertyRepository.purge();
    }

    /**
     * Removes all managed domain information saved by the application. 
     * Note that key material is not removed by this method.
     */
    public void purgeManagedDomains() throws AcmeTpmException {
        domainTrackerRepository.purge();        
    }

    /**
     * Removes all key material saved by the application. 
     */
    public void purgeKeys() throws AcmeTpmException {
        for (var tracker: domainTrackerRepository.getAllTrackers()) {
            tpmProvider.deleteAlias(tracker.keyAlias());
        }

        tpmProvider.deleteAccountKey();
    }

    /**
     * Gets information about the application properties - used by the TUI to print account information
     * @return
     */
    public String getPrettyDomainInfo() {
        return domainTrackerRepository.getPrettyString();
    }

    /**
     * Gets information about the ACME Account - used by the TUI to print account information.
     * @return
     */
    public HashMap<String,Optional<String>> getAccountInfo() {
        HashMap<String,Optional<String>> statusMap = new HashMap<>();
        
        applicationProperties.acme().accountURL().ifPresentOrElse(
            accountUrl  ->  statusMap.put("Account URL", Optional.of(accountUrl.toString())), 
            ()          ->  statusMap.put("Account URL", Optional.empty())
        );

        applicationProperties.acme().accountEmail().ifPresentOrElse(
            accountEmail    -> statusMap.put("Account Email", Optional.of(accountEmail)),
            ()              -> statusMap.put("Account Email", Optional.empty())
        );

        try {
            if (tpmProvider.hasAccountKeyPair()) {
                statusMap.put("Account Key", Optional.of(tpmProvider.getAccountKeyPair().getPublic().getAlgorithm()));
            } else {
                statusMap.put("Account Key", Optional.empty());
            }
        } catch (AcmeTpmException e) {
            statusMap.put("Account Key", Optional.of("Error trying to retrieve"));
        }

        return statusMap;
    }


    /**
     * Create an account. It will check for an signs that we have an account, and will throw an error if an account already exists.
     * Otherwise, it will create an account, and update the application properties with the new account URL.
     * @param email
     * @param eabKid
     * @param eabKey
     * @throws AcmeTpmException
     */
    public void createAcmeAccount(@NonNull String email, @NonNull String eabKid, @NonNull String eabKey) throws AcmeTpmException {
        // Check for existing account URL
        if (applicationProperties.acme().accountURL().isPresent()) {
            throw new AcmeTpmException("createAcmeAccount() called, but account already exists: " + applicationProperties.acme().accountURL().get().toString());
        }

        // Next, check for an account KeyPair and try to get the Account URL
        if (tpmProvider.getAccountKeyPair() instanceof KeyPair accountKeyPair) {
            try {
                // get the account with the keypair
                acmeUserAccount = AccountOperations.getUserAccountWithKeys(accountKeyPair, acmeSession);

                // get the URL for the account
                var accountUrl = Objects.requireNonNull(acmeUserAccount.getLocation());

                // save updated Application Properties with the account URL
                applicationPropertyRepository.save(applicationProperties.withNewAcmeAccountUrl(accountUrl));

                // We were asked to create an account, but we didn't so we throw an exception. There should be an override flag perhaps?
                throw new AcmeTpmException("createAcmeAccount() called, but account already exists with URL " + accountUrl);

            // rethrow any AcmeTpmExceptions we caught
            } catch (AcmeTpmException e) {
                throw e;
            }
        }

        // We've confirmed that we don't have an account, so we will create one.
        acmeUserAccount = AccountOperations.requestAcmeAccount(email, eabKid, eabKey, tpmProvider, acmeSession);

        // Update the application properties and save them.
        applicationPropertyRepository.save(
            applicationProperties.withNewAcmeAccountUrl(
                Objects.requireNonNull(acmeUserAccount.getLocation())
            )
        );
    }

    /**
     * Quick function to check for a user key - used by TUI to check before calling initialize()
     * @return true if user key exists, false if it doesn't or we couldn't set up the tpmProvider
     */
    public boolean accountKeyExists() {
        try {
            return tpmProvider.hasAccountKeyPair();
        } catch (AcmeTpmException e) {
            // Return false if there's a problem trying to check the Tpm Provider.
            return false;
        }
    }
    /**
     * Second part of initializer for AcmeTpm. Requires that the User key and cert
     * are present
     * 
     * @throws AcmeTpmException
     */
    public void initialize() throws AcmeTpmException {
        if (acmeUserAccount == null) { // Check to see if this has already been set (could be, if createAcmeAccount was called)
            logger.debug("Getting the Acme UserAccount");
            acmeUserAccount = AccountOperations.getUserAccount(applicationProperties.acme(), tpmProvider, acmeSession);
        }

        applicationProperties.acme().accountURL().ifPresentOrElse(
            // run if Present 
            accountURL -> {
                // if the AccountURL is present but different than the one in the properties, save the new one.
                if (!accountURL.equals(acmeUserAccount.getLocation())) {
                    applicationProperties = applicationProperties.withNewAcmeAccountUrl(
                        Objects.requireNonNull(acmeUserAccount.getLocation())
                    );
                }
            },
            // If it's not present at all, save a value.
            () -> {
                applicationProperties = applicationProperties.withNewAcmeAccountUrl(
                    Objects.requireNonNull(acmeUserAccount.getLocation())
                );
            }
        );

        // Save the application properties in case we updated it just now
        applicationPropertyRepository.save(applicationProperties);

        // Initialize the latest order list
        logger.debug("Getting current order list for account");
        orderList = OrderOperations.getOrders(acmeUserAccount);
    }

    // TODO: Add function on startup to ensure that the all the elements are still valid (keys, exist - bindings in place, etc.)

    /**
     * Checks to make sure all required parameters are not null.
     * Called by functions that should only be used after AcmeTPM 
     * initialization before anything else is done.
     *
    */
    private void postInitializeCheck() {
        Objects.requireNonNull(os);
        Objects.requireNonNull(tpmProvider);
        Objects.requireNonNull(certUtility);
        Objects.requireNonNull(serverBridge);
        Objects.requireNonNull(acmeSession);
        Objects.requireNonNull(applicationProperties);
        Objects.requireNonNull(acmeUserAccount);
        Objects.requireNonNull(orderList);
    }

    /**
     * Discover and enumerate local web configurations that are potentially manageable
     * @throws AcmeTpmException
     */
    public List<? extends ConfigRecord> getWebServerConfigRecords() throws AcmeTpmException {
        postInitializeCheck();
        return serverBridge.getConfigRecords();   
    }
    
    private void verifyManagedDomains() {
        for (var tracker: managedDomainTrackers) {
            // Do some stuff - make sure that the keys are there and the domains are correct and the orders are either open or expired.
        }
    }

    private void processCurrentOrders() {
        for (var order: orderList) {
            order.getAuthorizations();
        }
    }

    private void requestCertificateForOrder(Order order) {
        for(var id: order.getIdentifiers()) {
            // Get IPs and Domains

            // Request a certificate with those names

            // Certificate CN should be the IP or Domain if there is only one, otherwise TBD (for now, first domain.)
        }
    }

    /**
     * Retrieve and Install a certificate from a finalized order.
     * 
     * @param order
     * @throws AcmeTpmException
     */
    private ArrayList<String> getAndInstallCertificate(Order order) throws AcmeTpmException {
        logger.debug("Entering getAndInstallCertificate for order {}", order.hashCode());

        var statusStrings = new ArrayList<String>();

        // // get the domain for the certificate
        // try {
        //     // Find the domain associated with the order

        //     String domain = findDomainForOrder(order);
        //     statusStrings.add("Fulfilling order for " + domain);
        //     logger.debug("Fulfilling order for {}", domain);

        //     // get the certificate from the order
        //     java.security.cert.X509Certificate certificate = order.getCertificate().getCertificate();
        //     statusStrings.add("Got certificate for " + certificate.getSubjectX500Principal().getName());

        //     // Update the keystore with the new certificate
        //     tpmProvider.updateCertificate(domain, certificate);
        //     statusStrings.add("Updated keystore alias " + domain + " with Certificate");

        //     // Get the KeyInformat for the keystore alias to update the web server
        //     // configuration
        //     var keyInfo = tpmProvider.getKeyInformation(domain);

        //     // // update the config for vHost
        //     // // TODO - this is apache specific - generalize it.
        //     // if (apacheConfig.hostnameExists(domain)) {
        //     // apacheConfig.updateConfigForHostname(
        //     // domain,
        //     // keyInfo.publicCertificateInformation(),
        //     // keyInfo.privateKeyInformation().orElseThrow(() -> new
        //     // AcmeTpmException("Private key information not provided"))
        //     // );
        //     // }

        // } catch (IllegalStateException | AcmeTpmException e) {
        //     throw new AcmeTpmException(
        //             "Unable to retrieve and install certificate for " + order.toString() + ":" + e.getMessage());
        // }

        return statusStrings;
    }

    /**
     * Updates the certificate associated with a domain
     * 
     * @param domain - the domain to be updated
     * @param cert   - the certificate provided by the ACME sever
     * @throws AcmeTpmException
     */
    public void updateDomainCert(String domain, Certificate cert) throws AcmeTpmException {
        // tpmProvider.updateCertificate(domain, cert.getCertificate());
    }

    /**
     * returns a list of managed domains, which may be an empty list.
     * 
     * @return a list
     */
    public ArrayList<String> listManagedDomains() throws AcmeTpmException {
        ArrayList<String> domainList = new ArrayList<>();
        
        for (var managedDomainTracker : managedDomainTrackers) {
            domainList.addAll(managedDomainTracker.addresses());
        }

        return domainList;
    }

    /**
     * Takes a list of domains, finds all servers that host that domain and orders certificates for them
     * @param domainList
     * @throws AcmeTpmException
     */
    public void orderCertsforDomains(List<String> domainList) throws AcmeTpmException {
        // Identify all servers hosting the domains passed in
        Set<String> serverSet = new HashSet<>();
        for (var domain: domainList){
            serverSet.addAll(domainTrackerRepository.getServersForDomain(domain));
        }
        
        var serverTrackers = domainTrackerRepository.getAllTrackers().stream()
            .filter(tracker -> serverSet.contains(tracker.serverId()))
            .toList();

        // Place an order for each server for all related domains
        orderCertsforServers(serverTrackers);
    }

    /**
     * Adds a new domain to the managed domain list, generating and storing a key
     * pair. Note that if the domain already exists, nothing changes and the keys 
     * are not modified.
     * It initiates an order for a new certificate from the ACME server.
     * 
     * @param domain
     * @throws AcmeTpmException
     */
    public void addManagedDomain(String domain) throws AcmeTpmException {
        // First, see if the domain is already managed. If so, log a message and exit
        if (this.listManagedDomains().contains(domain)) {
            throw new AcmeTpmException(domain + " already found in list of managed domains.");
        }

        // We've got multiple sites - figure out which one(s) the user want's to set up.
        // First, see if this domain is named in any of the existing server records w/ SSL enabled.
        var serversWithMatchingDomain = this.serverBridge.getConfigRecords().stream()
            .filter(configRecord -> configRecord.getConfiguredDomains().contains(domain))
            .filter(configRecord -> configRecord.sslEnabled())
            .toList();

        // If we couldn't find any servers with the domain, throw an exception.
        if (serversWithMatchingDomain.size() == 0) {
            throw new AcmeTpmException("None of the servers are configured to serve the domain " + domain + " over SSL. Update the configuration and try again.");
        }

        // We have a list of sites that are configured with the domain. Add the domain to the corresponding
        // DomainTracker for the server.
        for (var server : serversWithMatchingDomain) {
            addManagedDomainToServer(domain, server.getIdentifier());
        }

        // We've updated the managed domain records, now we need to submit an order for all of the servers where the 
        // domain has been added.

        // First - get the relevent trackers after all the updates have been made
        var updatedTrackers = domainTrackerRepository.getTrackersWithDomain(domain);

        orderCertsforServers(updatedTrackers);

    }

    /**
     * Add a managed domain to a particular site
     * @param domain
     * @param siteID
     */
    private void addManagedDomainToServer(String domain, String siteID) throws AcmeTpmException {
        var managedDomainRecord = domainTrackerRepository.getOrCreateTrackerforSite(siteID);

        var siteDomains = managedDomainRecord.addresses();
        siteDomains.add(domain);

        domainTrackerRepository.addOrUpdateTracker(
            new DomainTracker(
                managedDomainRecord.serverId(), 
                managedDomainRecord.keyAlias(),
                siteDomains, 
                managedDomainRecord.order()
            )
        );
    }

    /**
     * Removes a domain from the managed domain list. If the domain does not exist,
     * just return.
     * 
     * @param domain
     * @throws AcmeTpmException
     */
    public void deleteDomain(String domain) throws AcmeTpmException {
        // TODO: implement
    }

    /**
     * Order Certificates for a list of managed servers.
     * @param domainTrackerList
     * @throws AcmeTpmException
     */
    public void orderCertsforServers(List<DomainTracker> domainTrackerList) throws AcmeTpmException {
        for (var tracker: domainTrackerList) {
            // Create a key for the server if we can't find it
            if (!tpmProvider.hasAlias(tracker.serverId())) {
                tpmProvider.addAlias(tracker.serverId(), applicationProperties.crypto());
            }

            // get the list of identifiers associated with the server
            var serverIdentifiers = tracker.addresses();

            ArrayList<Identifier> identiferList = new ArrayList<>();

            for (var identifer: serverIdentifiers) { 
                //Distinguish between IP Addresses and DNS Names
                try {
                    // Try to Convert to InetAddress or throw exception (see below)
                    var ipIdentifier = InetAddress.ofLiteral(identifer);

                    // If we didn't throw and exception, add the IP to the list
                    identiferList.add(Identifier.ip(ipIdentifier));

                } catch (IllegalArgumentException e) {  
                    // If the string doesn't parse to an IP address, assume it's a DNS name.
                    identiferList.add(Identifier.dns(identifer));
                }
            }

            // Create an order for the identifiers associated with the server
            try {
                
                // Try to submit it with "create()"
                var order = acmeUserAccount.newOrder().identifiers(identiferList).create();
            
                // Update the record in the server with the new order information
                domainTrackerRepository.addOrUpdateTracker(
                    new DomainTracker(
                        tracker.serverId(),
                        tracker.keyAlias(),
                        tracker.addresses(),
                        Optional.of(order)
                    )
                );
            } catch (AcmeException e) {
                throw new AcmeTpmException("Unable to create order for " + tracker.serverId() + ": " + e.getMessage());
            }
        }
    }

    /**
     * Get information about a managed domain
     * @param domain
     * @throws AcmeTpmException
     */
    public HashMap<String,LocalDate> getDomainInfo(String domain) throws AcmeTpmException {
        if (!listManagedDomains().contains(domain)) {
            throw new AcmeTpmException(domain + " is not a managed domain");
        }

        HashMap<String,LocalDate> serverExpirationMap = new HashMap<>();

        // Get the list of servers that the domain is associated with (could be multiple servers offering different ports)
        var serverList = domainTrackerRepository.getServersForDomain(domain);

        for (var server: serverList) {
            // Add the server and associated expiration date to the hashmap
            serverExpirationMap.put(
                server,
                tpmProvider.aliasCertExpiration(server));
        }

        return serverExpirationMap;
    }

    /**
     * print a list of certificates that will expire before the date provided
     * 
     * @param expirationDate - the expiration date to compare the domain
     *                       certificates against. If not provided, a date will be
*                             calculated based on the expiration time.
     * @return a list of domains that will expire before the date provided, which
     *         may be empty
     */
    public HashMap<LocalDate,DomainTracker> getExpiringDomains(LocalDate expirationDate) throws AcmeTpmException {
        // if expiration date is not set, set it to the default configured in properties
        try {
            if (expirationDate == null) {
                int renewalLimit = applicationProperties.acme().renewalWindowDays();
                expirationDate = LocalDate.from(Instant.now().plus(Duration.ofDays(renewalLimit)));
            }
        } catch (NumberFormatException e) {
            throw new AcmeTpmException("Error setting the renewal limit from properties: " + e.getMessage());
        }

        HashMap<LocalDate, DomainTracker> expiringDomains = new HashMap<>();

        for (var tracker: domainTrackerRepository.getAllTrackers()) {
            var trackerExpirationDate = tpmProvider.aliasCertExpiration(tracker.keyAlias());
            if (trackerExpirationDate.isBefore(expirationDate)) {
                expiringDomains.put(trackerExpirationDate, tracker);
            }        
        }

        return expiringDomains;
    }
}
