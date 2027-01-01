package gov.dot.faa.ang.idms.acmetpm.commands;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.Main;
import picocli.CommandLine.Command;

import picocli.CommandLine.Option;

@Command(name="manage", description="Utilities for management of the AcmeTPM tool itself.")
public class ManageCommands implements PostInit {
    Logger logger = LoggerFactory.getLogger(ManageCommands.class);
    private Main parent;

    @Command(name="dump", description="Dump information about the state of the tool.")
    private Integer infoDump() {
        parent.out.println("Application Properties");
        parent.out.print(parent.acmeTpm.getPrettyPropertyInfo());

        parent.out.println("ACME Account Information");
        var accountInfo = parent.acmeTpm.getAccountInfo();
        for (var key: accountInfo.keySet()) {
            accountInfo.get(key).ifPresentOrElse(
                value   -> parent.out.println(key + " : " + value), 
                ()      -> parent.out.println(key + " not present")
            );
        }

        parent.out.println("Managed Domain Information");
        parent.out.print(parent.acmeTpm.getPrettyDomainInfo());

        return Main.SUCCESS;
    }

    @Command(name="reset", description="Remove all data managed by the tool, leaving certificates and keys intact")
    private Integer reset() {
        try {
            parent.acmeTpm.purgeApplicationProperties();
            parent.acmeTpm.purgeManagedDomains();
            return Main.SUCCESS;
        } catch (AcmeTpmException e) {
            parent.out.println("Failed to purge configuration files: " + e.getMessage());
            return Main.FAIL;
        }
    }

    @Command(name="purge", description="Remove all data managed by the tool, and delete all keys and other information")
    private Integer purge(@Option(names={"-f", "--force"}) boolean forcePurge) {
        try {
            parent.acmeTpm.purgeApplicationProperties();
            parent.acmeTpm.purgeManagedDomains();
            parent.acmeTpm.purgeKeys();
            return Main.SUCCESS;
        } catch (AcmeTpmException e) {
            parent.out.println("Failed to purge configuration files: " + e.getMessage());
            return Main.FAIL;
        }
    }

}
