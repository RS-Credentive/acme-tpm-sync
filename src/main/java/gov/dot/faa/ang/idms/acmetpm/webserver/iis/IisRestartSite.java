package gov.dot.faa.ang.idms.acmetpm.webserver.iis;

import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.ADDRESS;

import module java.base;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.PlatformHelper;

public class IisRestartSite {
    private static final Logger logger = LoggerFactory.getLogger(IisRestartSite.class);
    private static final int ERROR_BUFFER_SIZE = 1024;
    private static final int SITE_NAME_SIZE = 256;

    public static int restart(String siteName) throws AcmeTpmException {
        if(!PlatformHelper.getOS().equals(PlatformHelper.OS.Windows)) {
            throw new UnsupportedOperationException("This function can only be called on Windows.");
        }

        Path tmpDllPath;
        try {
            tmpDllPath = PlatformHelper.loadPlatformLibrary();
        } catch (IOException e) {
            throw new AcmeTpmException("Failed to load native dll: " + e.getMessage());
        }

        logger.info("Reading IIS configuration using native library at {}", tmpDllPath);

        try (var arena = Arena.ofConfined()) {
            var lib = SymbolLookup.libraryLookup(tmpDllPath, arena);

            var restartIisFunction = Linker.nativeLinker().downcallHandle(
                lib.findOrThrow("restart_iis_site"),
                FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT)
            );

            MemorySegment siteNameBuffer = arena.allocate(SITE_NAME_SIZE);
            MemorySegment errorBuffer = arena.allocate(ERROR_BUFFER_SIZE);

            int returnCode = (int) restartIisFunction.invoke(siteNameBuffer, SITE_NAME_SIZE, errorBuffer, ERROR_BUFFER_SIZE);

            if (returnCode != 0) {
                String errorDetails = errorBuffer.getString(0, StandardCharsets.UTF_8);
                throw new IllegalStateException("Failed to restart IIS Site: " + errorDetails);
            }

            logger.info("Successfully restarted ISS Site " + siteName);

            return returnCode;            
        } catch (Throwable e) {
            logger.error("Error while restarting IIS site", e);
            throw new RuntimeException("Failed to Restart Site", e);
        }
    }
}
