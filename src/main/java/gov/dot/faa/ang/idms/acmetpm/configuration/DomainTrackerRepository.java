package gov.dot.faa.ang.idms.acmetpm.configuration;

import module java.base;

import org.shredzone.acme4j.Order;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.PlatformHelper;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

public class DomainTrackerRepository {
    private JsonMapper JSON_MAPPER = JsonMapper.builder().build();
    private final String REPO_FILE_NAME = "trackedDomains.json";
    private Path domainTrackerFile;
    private ArrayList<DomainTracker> trackers; 

    /**
     * 
     * DomainTracker represents a website with a domain managed with AcmeTPM. They are saved
     * to a configuration file and loaded on program startup. 
     * @param serverId
     * @param keyAlias
     * @param addresses
     * @param order
     */
    public record DomainTracker(
        String serverId,            // Identifier for the entity where configurations are managed (Apache vHost/IIS Server)
        String keyAlias,                // Location of the PrivateKey Pair associated with the server
        ArrayList<String> addresses,// List of domains or IP addresses associated with the server
        Optional<Order> order       // The ACME order for the certificate associated with this server
    ) {

        /**
         * Simplified constructor for new records. keyAlias = serverID, no tracked domains and empty Order
         * @param serverID
         */
        public DomainTracker(String serverID) {
            this(
                serverID,
                serverID,
                new ArrayList<String>(),
                Optional.empty()
            );
        }
    }

    public DomainTrackerRepository() throws AcmeTpmException {
        // Get the default location for the trackedDomain file, which is the user's home directory under .acmetpm/trackedDomins.json
        domainTrackerFile = PlatformHelper.getUserFilePath(REPO_FILE_NAME);
        Objects.requireNonNull(domainTrackerFile, "Tracked Domains path cannot be null");

        // There could be directory with that name, so exit right away if that is the case.
        if (Files.exists(domainTrackerFile) && !Files.isRegularFile(domainTrackerFile )) {
            throw new AcmeTpmException("User properties path exists but is not a regular file: " + domainTrackerFile.toString());
        }

        // If the file doesn't exist, create it
        if (!Files.exists(domainTrackerFile)) {
            try {
                Files.createFile(domainTrackerFile);
            } catch (IOException e) {
                throw new AcmeTpmException("Unable to create DomainTrackerRepository file at " + domainTrackerFile.toString());
            }
        }

        try (var trackedDomainReader = Files.newBufferedReader(domainTrackerFile)) {
            var trackedDomainJsonArray = JSON_MAPPER.readTree(trackedDomainReader).asArray();
            for (var trackedDomainJson: trackedDomainJsonArray) {
                trackers.add(JSON_MAPPER.treeToValue(trackedDomainJson, DomainTracker.class));       
            }
        } catch (IOException | JacksonException e) {
            throw new AcmeTpmException("Unable to load tracked Domain list from " + domainTrackerFile  + ": " + e.getMessage());
        }
    }

    public String getPrettyString() {
        return JSON_MAPPER.valueToTree(trackers).toPrettyString();
    }

    public List<DomainTracker> getAllTrackers() {
        return trackers;
    }

    private void save() throws AcmeTpmException {
        // NOT sure if thread-safety is a concern given how much we leverage Streams in this codebase.
        try (var trackedDomainWriter = Files.newBufferedWriter(domainTrackerFile, StandardOpenOption.WRITE)) {
            JSON_MAPPER.writeValue(trackedDomainWriter, trackers);
        } catch (IOException e) {
            throw new AcmeTpmException("Unable to save DomainTrackerRepository file to " + domainTrackerFile.toString());
        }
    }

    /**
     * Deletes the file where the trackers are stored between AcmeTpm invocations. 
     * Doesn't touch the tracker data currently in memory.
     * @throws AcmeTpmException
     */
    public void purge() throws AcmeTpmException  {
        try {
            Files.delete(domainTrackerFile);
        } catch (IOException e) {
            throw new AcmeTpmException("Unable to delete the Domain Tracker Repository file at " + domainTrackerFile);
        }
    }

    /**
     * List all domains (identifiers) managed by AcmeTPM
     * @return
     */
    public List<String> getAllManagedDomains() {
        return trackers.stream()
            .flatMap(domainTracker -> domainTracker.addresses().stream())
            .distinct()
            .toList();
    }

    /**
     * Gets the list of servers that are managing a given domain.
     * @param domain
     * @return
     */
    public List<String> getServersForDomain(String domain) {
        return trackers.stream()
            .filter(tracker -> tracker.addresses().contains(domain))
            .map(tracker -> tracker.serverId)
            .toList();
    }

    /**
     * This method returns a domain tracker for the site / vServer identified by the string passed in
     * It will create one if it doesn't exist.
     * @return
     */
    public DomainTracker getOrCreateTrackerforSite(String siteIdentifier) throws AcmeTpmException {
        DomainTracker siteTracker = null;

        for (var tracker: trackers) {
            if (tracker.serverId().equals(siteIdentifier)) {
                siteTracker = tracker;
            }
        }

        // If we found the tracker, return it. Otherwise create a new one.
        if (siteTracker != null) {
            return siteTracker;
        } else {
            var newTracker = new DomainTracker(
                siteIdentifier,
                siteIdentifier,
                new ArrayList<String>(),
                Optional.empty()
            );
            
            // Add the new tracker to the list
            trackers.add(newTracker);

            // Save the updated trackers to disk
            save();

            // return the new tracker.
            return  newTracker;
        }
    }

    public List<DomainTracker> getTrackersWithDomain(String domain) {
        return trackers.stream()
            .filter(domainTracker -> domainTracker.addresses().contains(domain))
            .toList();
    }

    /**
     * Add a new tracker or update the tracker if it exists. 
     * We trust the caller to handle the contents of the tracker correctly.
     * @param newOrUpdatedTracker
     */
    public void addOrUpdateTracker(DomainTracker newOrUpdatedTracker) throws AcmeTpmException {
        trackers.stream()
            // Find the existing tracker for the server
            .filter(domainTracker -> domainTracker.serverId().equals(newOrUpdatedTracker.serverId()))
            .findFirst()
            .ifPresentOrElse(
                // If we find it, replace the element in the ArrayList
                domainTracker -> trackers.set(trackers.indexOf(domainTracker), newOrUpdatedTracker), 
                // Otherwise, add the new element
                () -> trackers.add(newOrUpdatedTracker)
            );

        // save the updated trackers to disk
        save();
    }
}
