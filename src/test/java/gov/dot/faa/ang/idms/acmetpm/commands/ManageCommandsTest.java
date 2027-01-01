package gov.dot.faa.ang.idms.acmetpm.commands;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.Main;
import picocli.CommandLine;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

public class ManageCommandsTest {
    private static CommandLine commandLine;

    @BeforeAll
    static void setupCmd() {
        commandLine = new CommandLine(new Main());
    }

    @Test
    void testInfoDump() throws AcmeTpmException {
        int exitCode = commandLine.execute("manage", "dump");
    }
}
