package gov.dot.faa.ang.idms.acmetpm.webserver.apache;

import module java.base;

import com.stackify.apache.ApacheConfigParser;
import com.stackify.apache.ConfigNode;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;

public class ApacheConfigManager {
    private static ApacheConfigParser PARSER = new ApacheConfigParser();
    public ArrayList<FileConfig> fileConfigs = new ArrayList<>();

    /**
     * Represents an Apache configuration file and its associated configuration
     * nodes.
     * 
     * @param filePath    The path to the Apache configuration file the directives
     *                    were read from.
     * @param parentPath  The path to the parent configuration file, if any. This is
     *                    for files that are included via Include or IncludeOptional
     *                    directives. If the file is a top-level configuration file,
     *                    this will be empty.
     * @param configNodes The list of configuration nodes parsed from the Apache
     *                    configuration file.
     */
    public record FileConfig(
            Path filePath,
            List<ConfigNode> configNodes,
            List<FileConfig> includedConfigs) {}


    private record FileMap(
        Path file,
        ConfigNode node,
        String originalLine
    ) {}

    /**
     * Construct the ApacheConfigStackify object by reading the Apache configuration
     * file at the specified path and all included configuration files.
     * 
     * @param topLevelApacheConfigPath
     * @throws AcmeTpmException
     */
    public ApacheConfigManager(Path topLevelApacheConfigPath) throws AcmeTpmException {
        fileConfigs.addAll(getApacheConfig(topLevelApacheConfigPath));
    }

    /**
     * Entrypoint for reading the complete configuration. It accepts the top level
     * Apache configuration file path and returns a list of FileConfig objects
     * representing the configuration files and their associated configuration
     * nodes.
     * 
     * @param topLevelApacheConfigPath
     * @return List of FileConfig objects representing the configuration files and
     *         their associated configuration nodes.
     * @throws AcmeTpmException
     */
    private List<FileConfig> getApacheConfig(Path topLevelApacheConfigPath) throws AcmeTpmException {
        List<FileConfig> apacheConfigs = new ArrayList<>();
        var baseConfig = readFile(topLevelApacheConfigPath);
        var topLevelConfig = new FileConfig(topLevelApacheConfigPath, baseConfig, new ArrayList<>());
        apacheConfigs.add(topLevelConfig);
        topLevelConfig.includedConfigs().addAll(getIncludedConfigNodes(topLevelConfig));
        return apacheConfigs;
    }

    /**
     * Recursively reads included configuration files specified by Include or
     * IncludeOptional directives in the Apache configuration files. It returns a
     * list of FileConfig objects representing the included configuration files and
     * their associated configuration nodes.
     * 
     * TODO: We don't protect against circular includes, which could lead to
     * infinite recursion. We should add a mechanism to track already processed
     * files and avoid reprocessing them.
     * 
     * @param parentConfig    The file configuration from which to search for
     *                        Include or IncludeOptional directives.
     * @return List of FileConfig objects representing the included configuration
     *         files and their associated configuration nodes. this will be included
     *         in a top level list inside the parentConfig object.
     * @throws AcmeTpmException
     */
    private List<FileConfig> getIncludedConfigNodes(FileConfig parentConfig) throws AcmeTpmException {
        List<FileConfig> includedConfigs = new ArrayList<>();
        for (ConfigNode configNode : parentConfig.configNodes()) {
            if (configNode.getName().equals("Include") || configNode.getName().equals("IncludeOptional")) {
                String includedFilePathStr = configNode.getContent();
                for (var includedFilePath : getFilesReferencedyByIncludeDirective(parentConfig.filePath().getParent(), includedFilePathStr)) {
                    var includedFileConfig = new FileConfig(includedFilePath, readFile(includedFilePath), new ArrayList<>());
                    // Recursively get included configs from the included file
                    includedConfigs.addAll(getIncludedConfigNodes(includedFileConfig));
                    includedConfigs.add(includedFileConfig);
                }
            }
        }
        return includedConfigs;
    }

    /**
     * Reads the Apache configuration file at the specified path and returns a list
     * of ConfigNode objects representing the configuration directives in the file.
     * 
     * @param apacheConfigFile The path to the Apache configuration file to read.
     * @return List of ConfigNode objects representing the configuration directives
     *         in the file.
     * @throws AcmeTpmException
     */
    private List<ConfigNode> readFile(Path apacheConfigFile) throws AcmeTpmException {
        try (InputStream configInputStream = Files.newInputStream(apacheConfigFile)) {
            var apacheConfig = PARSER.parse(configInputStream);
            return apacheConfig.getChildren();
        } catch (IOException e) {
            throw new AcmeTpmException("Failed to read Apache configuration file: " + apacheConfigFile, e);
        }
    }

    /**
     * Accepts a pattern defined for Include or IncludeOptional directives in the
     * Apache configuration file
     * and returns a list of all files that match the pattern.
     * 
     * @param basePath       The base path to resolve relative include patterns
     *                       against. This is typically the directory of the Apache
     *                       configuration file that contains the Include directive.
     * @param includePattern A file path or glob pattern defined in the Include or
     *                       IncludeOptional directive in the Apache configuration
     *                       file.
     * @return a list of Paths to the included files that match the pattern
     * @throws AcmeTpmException
     */
    private List<Path> getFilesReferencedyByIncludeDirective(Path basePath, String includePattern)
            throws AcmeTpmException {
        List<Path> includedFiles = new ArrayList<>();

        var fullPath = (Path.of(includePattern).isAbsolute()) ? Path.of(includePattern)
                : basePath.resolve(includePattern).normalize();
        try {
            var matcher = FileSystems.getDefault().getPathMatcher("glob:" + fullPath.toString());
            Files.walk(basePath)
                    .filter(Files::isRegularFile)
                    .filter(matcher::matches)
                    .forEach(includedFiles::add);

            return includedFiles;
        } catch (IOException e) {
            throw new AcmeTpmException(
                    "Failed to read included Apache configuration files for pattern: " + includePattern, e);
        }
    }

}
