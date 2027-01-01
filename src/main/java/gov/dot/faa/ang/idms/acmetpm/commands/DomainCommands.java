package gov.dot.faa.ang.idms.acmetpm.commands;

import module java.base;

import org.slf4j.LoggerFactory;
import org.slf4j.Logger;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.Main;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

@Command(name="domain", description="Perform an operation on a managed domain." )
public class DomainCommands implements PostInit {
    Logger logger = LoggerFactory.getLogger(DomainCommands.class);
    private Main parent;

    @Parameters(description="Space separted list of domains to operate on.")
    private List<String> domains;

    @Command(name="discover", description="Discover the domains associated with the web server on the system.")
    public Integer discoverDomains() {
        try {
            var localConfigs = parent.acmeTpm.getWebServerConfigRecords();
            for (var config: localConfigs) {
                Objects.requireNonNull(config); // Closing a warning on the next line - why would this be null?
                config.getConfiguredDomains().stream()
                    .distinct()
                    .forEach(parent.out::println);
            }
            return Main.SUCCESS;
        } catch (AcmeTpmException e) {
            parent.logAndPrint("Unable to read local web site configuration: " + e);
            return Main.FAIL;
        }
        
    }

    @Command(name="add", description="Add one or more new domains to the managed domain list, and obtain a certificate")
    public Integer addDomains() {        
        // User can enter multiple domains at the command line - iterate through all of them.
        for (var domain: domains) {
            // Check to make sure the domain entered on the command line isn't already on the list
            try {
                parent.acmeTpm.addManagedDomain(domain);
                parent.out.println("Successfully added domain " + domain + " to managed domain list.");
            } catch (AcmeTpmException e) {
                parent.out.println("Could not add " + domain + " to managed list:\n" + e.getMessage());
            }
        }
        return Main.SUCCESS;
    }

    @Command(name="update", description="Request an updated certificate for a managed domain, if allowed")
    public Integer updateDomains() {
        try {
            parent.acmeTpm.orderCertsforDomains(domains);
            return Main.SUCCESS;
        } catch (AcmeTpmException e) {
            parent.out.println("Error trying to update the certificate for the domain: " + e.getMessage());
            return Main.FAIL;
        }
    }
    
    @Command(name="remove", description="Remove a domain from the managed domain list, optionally revoking the certificate.")
    public Integer removeDomain() {
        return Main.SUCCESS;
    }

    @Command(name="list", description="List all managed domains")
    public Integer listDomains() {
        try {
            var managedDomainList = parent.acmeTpm.listManagedDomains();
            parent.out.println("Managed Domains:");
            managedDomainList.forEach(parent.out::println);
            return Main.SUCCESS;
        } catch (Exception e) {
            parent.out.println("Unable to get list of managed domains: " + e.getMessage());
            return Main.FAIL;
        }
    }

    @Command(name="info", description="Provide information about a managed domain, or \"--all\"")
    public Integer domainInfo(
        @Option(names={"--all"}, description="request information about all registered domains.")
        boolean listAllDomains
    ) {
        // Define the date format for printing
        DateTimeFormatter dateFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd");

        try {
            // If the '--all' flag was set, look at all the domains, otherwise look at the domains that were passed in.
            List<String> domainsToQuery = (listAllDomains) ? parent.acmeTpm.listManagedDomains() : domains;

            // print the header table
            parent.out.println("Domain\t|ServerID\t|Cert Expiration Date");

            // iterate through the domains, get the server and cert expiration date, and print them to stdOut
            for (var domain: domainsToQuery) {
                parent.acmeTpm.getDomainInfo(domain).entrySet().stream()
                    .forEach(entry -> 
                        parent.out.println(domain + "\t|" + entry.getKey() + "\t|" + entry.getValue().format(dateFormatter))
                    );
                
            }
        } catch (AcmeTpmException e) {
            parent.out.println("Unable to get domain information: " + e.getMessage());
            return Main.FAIL;
        }


        return Main.SUCCESS;
    }


}
