package gov.dot.faa.ang.idms.acmetpm;

import module java.base;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import gov.dot.faa.ang.idms.acmetpm.commands.AccountCommands;
import gov.dot.faa.ang.idms.acmetpm.commands.DomainCommands;
import gov.dot.faa.ang.idms.acmetpm.commands.ManageCommands;
import gov.dot.faa.ang.idms.acmetpm.commands.PostInit;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.HelpCommand;
import picocli.CommandLine.Option;
import picocli.CommandLine.ParseResult;
import picocli.CommandLine.ScopeType;

@Command(name = "acmetpm", 
        mixinStandardHelpOptions = true, 
        version = "acmetpm 0.1", 
        description = "Enables management of TPM backed SSL Server keys with ACME",
        subcommands = {
            HelpCommand.class,
            DomainCommands.class,
            ManageCommands.class,
            AccountCommands.class,
        }
)
public class Main implements Callable<Integer> {
    @Option(names = {"--debug"}, description = {"Set Log level to DEBUG"}, scope = ScopeType.INHERIT)
    public boolean debug = false;

    // Error codes for return functions.
    public static final Integer FAIL = 1;
    public static final Integer SUCCESS = 0;

    // Some objects to keep at the parent command level - subcommands reference them
    public AcmeTpm acmeTpm;
    public PrintWriter out;
    public PrintWriter err;
    public Logger logger;

    /**
     * This function sets up useful infrastructure for the subcommands including:
     * - Setting up logging and optionally debug logging.
     * - Creating some objects that can be reused by sub-commands.
     * - Running additional AcmeTpm initialization for sub-commands that need it.
     * @param pr - ParseResult passed in by the command getting called (could be parent or sub-command)
     * @return - result of calling whatever command was called.
     */
    private static int globalExecutionStrategy(ParseResult pr) {
        Main root = pr.commandSpec().root().commandLine().getCommand();
        root.out = pr.commandSpec().commandLine().getOut();
        root.err = pr.commandSpec().commandLine().getErr();

        // Configure the logger first, so we can log what we need to.
        System.setProperty("org.slf4j.simpleLogger.showDateTime", "true");
        System.setProperty("org.slf4j.simpleLogger.dateTimeFormat", "yyyy-MM-dd'T'HH:mm:ss.SSS");

        if (root.debug) {
            System.setProperty("org.slf4j.simpleLogger.defaultLogLevel", "debug");
        }

        // Initialize a common logger for the all commands.
        root.logger = LoggerFactory.getLogger(root.getClass());

        // Now call the initializer for AcmeTpm
        try {
            root.acmeTpm = new AcmeTpm();
        } catch (AcmeTpmException e) {
                root.err.println("Error while trying to create AcmeTpm object: " + e.getMessage());
                return Main.FAIL;
        }

        // Check to see which actual command is being executed.
        var leafCommand = pr.asCommandLineList().getLast().getCommand();

        // If it implements the PostInit interface, initialize its acmeTpm.
        if (leafCommand instanceof PostInit) {
            try {
                root.acmeTpm.initialize();
            } catch (AcmeTpmException e) {
                root.err.println("Error while trying to initialize AcmeTpm object: " + e.getMessage());
                return Main.FAIL;
            }
        }

        return new CommandLine.RunLast().execute(pr);
    }

    /**
     * Helper function to log (INFO) and print a message to the console.
     * This command could be run interactively or headless, so we do both.
     * @param message
     */
    public void logAndPrint(String message) {
        this.out.println(message);
        logger.info(message);
    }

    /**
     * otherwise calls processCommand() to do something
     * 
     * @return
     */
    @Override
    public Integer call() throws AcmeTpmException {
        // TODO: We should probably print help information here instead of just failing
        return FAIL;
    }

    /**
     * main
     * 
     * @param args
     */
    public static void main(String[] args) {
        Integer exitCode = new CommandLine(Main.class)
            .setExecutionStrategy(Main::globalExecutionStrategy)
            .execute(args);

        System.exit(exitCode);
    }

}
