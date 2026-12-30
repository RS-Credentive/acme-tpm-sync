package gov.dot.faa.ang.idms.acmetpm.commands;

import module java.base;

import org.slf4j.LoggerFactory;
import org.slf4j.Logger;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.Main;
import gov.dot.faa.ang.idms.acmetpm.configuration.DomainTracker;
import gov.dot.faa.ang.idms.acmetpm.configuration.DomainTrackerRepository;
import picocli.CommandLine.Command;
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
            var localConfigs = parent.acmeTpm.enumerateLocalConfigs();
            for (var config: localConfigs) {
                config.getConfiguredDomains().stream()
                    .distinct()
                    .forEach(parent.out::println);
            }
            return Main.SUCCESS;
        } catch (AcmeTpmException e) {
            parent.out.println("Unable to read local web site configuration: " + e);
            return Main.FAIL;
        }
        
    }

    @Command(name="add", description="Add a new domain to the managed domain list, and obtain a certificate")
    public Integer addDomain() throws AcmeTpmException {
        // Grab all known tracked domains from the repository file
        var domainTrackerRepo = new DomainTrackerRepository();

        // Parse the list to produce a list of the unique domains under management.
        // We'll use it below to make sure we're not trying to add a domain that's already managed.
        var managedDomainList = domainTrackerRepo.getAllTrackers().stream()
            .flatMap(domainTracker -> domainTracker.addresses().stream())
            .distinct()
            .toList();
        
        // Multiple domains can be entered - iterate through them
        for (var domain: domains) {
            // Check to make sure the domain entered on the command line isn't already on the list
            if (managedDomainList.contains(domain)) {
                parent.out.println("Domain " + domain + " already present in managed domain list. Skipping.");
            } else {
                // Look through the web server configurations to see if the domain name is associated with a site / virtual server
                var localConfigs = parent.acmeTpm.enumerateLocalConfigs();
                for (var config: localConfigs) {
                    if (config.getConfiguredDomains().contains(domain)) {
                        parent.out.println("Found domain " + domain + " managed by server " + config.getIdentifier());

                        var domainTracker = domainTrackerRepo.getTrackerforSite(config.getIdentifier());
                        
                        // Add new domain to the domain tracker record for the site.
                        ArrayList<String> newList = new ArrayList<>(domainTracker.addresses());
                        newList.add(domain);
                        var newDomainTracker = new DomainTracker(
                            domainTracker.serverId(),
                            domainTracker.keyAlias(), 
                            newList, 
                            domainTracker.order()
                        );
                    }

                }
            }
        }
        return Main.SUCCESS;
    }

    @Command(name="update", description="Request an updated certificate for a managed domain, if allowed")
    public Integer updateDomain() {
        return Main.SUCCESS;
    }
    
    @Command(name="remove", description="Remove a domain from the managed domain list, optionally revoking the certificate.")
    public Integer removeDomain() {
        return Main.SUCCESS;
    }

    @Command(name="list", description="List all managed domains")
    public Integer listDomains() {
        return Main.SUCCESS;
    }

    @Command(name="info", description="Provide information about a managed domain, or (-all)")
    public Integer domainInfo() {
        return Main.SUCCESS;
    }


}
