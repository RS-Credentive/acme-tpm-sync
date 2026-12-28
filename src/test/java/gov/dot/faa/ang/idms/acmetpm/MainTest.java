package gov.dot.faa.ang.idms.acmetpm;

import module java.base;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import picocli.CommandLine;
import picocli.CommandLine.ParseResult;
import gov.dot.faa.ang.idms.acmetpm.commands.*;

public class MainTest {
    private static Main main;
    private static CommandLine commandLine;
    private static String testUserEmail = "test.user@faa.gov";

    @BeforeAll
    static void setupCmd() {
        main = new Main();
        commandLine = new CommandLine(main);
    }

    @Test
    void commandParsing() {
        ParseResult acmeTpmParseResult = commandLine.parseArgs( "account", "register", "--email", testUserEmail, "--eab-key-id", "XXX", "--eab-key", "YYY");
        
        assertEquals(acmeTpmParseResult.commandSpec().name(), "acmetpm");
        assertEquals(Main.class, acmeTpmParseResult.commandSpec().userObject().getClass());
        
        assertTrue(acmeTpmParseResult.hasSubcommand());
        var accountParseResult = acmeTpmParseResult.subcommand();

        assertEquals(accountParseResult.commandSpec().name(), "account");
        assertInstanceOf(AccountCommands.class, accountParseResult.commandSpec().userObject());
        
        assertTrue(accountParseResult.hasSubcommand());
        var registerParseResult = accountParseResult.subcommand();
        
        var registerMethod = assertInstanceOf(java.lang.reflect.Method.class, registerParseResult.commandSpec().userObject());
        assertEquals("registerAcmeAccount", registerMethod.getName());
    }
}
