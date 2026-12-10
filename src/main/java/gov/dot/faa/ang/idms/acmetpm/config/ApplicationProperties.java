package gov.dot.faa.ang.idms.acmetpm.config;

import module java.base;

import org.jspecify.annotations.NullMarked;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpm;
import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.config.ApplicationProperties.KeyStoreProperties.PkcsKeyStoreProperties;
import tools.jackson.core.JacksonException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.dataformat.toml.TomlMapper;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@NullMarked
public record ApplicationProperties(
        Path applicationBaseDir,
        CryptoProperties crypto,
        KeyStoreProperties keystore,
        AcmeProperties acme) {

    public record CryptoProperties(
            String keypairAlgorithm,
            String certSigAlgorithm,
            Optional<String> ecParameterSpec,
            Optional<Integer> rsaKeySize) {}

    public record KeyStoreProperties(
            String acmeAccountKeyAlias,
            String trustStoreFile,
            String trustStorePassword,
            PlatformKeyStoreProperties platformKeyStore
        ) {

            public sealed interface PlatformKeyStoreProperties
                    permits CapiKeyStoreProperties, PkcsKeyStoreProperties {
            }

            public record CapiKeyStoreProperties(
                // No usefule properties yet.
            ) implements PlatformKeyStoreProperties {}

            public record PkcsKeyStoreProperties(
                    String tokenLabel,
                    String tokenPassword,
                    String tokenLibraryPath,
                    String jcaConfigFile
            ) implements PlatformKeyStoreProperties {}
    }

    public record AcmeProperties(
            URL serverUrl,
            Integer renewalWindowDays,
            Optional<URL> accountURL,
            Optional<String> accountEmail) {}

    private static JsonNode basePropertiesJson;
    private static final TomlMapper TOML_MAPPER = TomlMapper.builder().build();

    public ApplicationProperties(AcmeTpm.OS os) throws AcmeTpmException {
        this(buildBaseProperties(os));
    }

    private static ApplicationProperties buildBaseProperties(AcmeTpm.OS os) throws AcmeTpmException {
        if (TOML_MAPPER.readerForUpdating(readBaseProperties()).readValue(readPlatformProperties(os)) instanceof JsonNode baseProps
            && !baseProps.isNull())
        {
            basePropertiesJson = baseProps;
            return TOML_MAPPER.treeToValue(baseProps, ApplicationProperties.class);
        }  else {
            throw new AcmeTpmException("Unable to initialize base properties.");
        }      
    }

    private static JsonNode readBaseProperties() throws AcmeTpmException {
        try (var defaultPropertyStream = ApplicationProperties.class.getResourceAsStream("/acmetpm.toml")) {
            if (defaultPropertyStream == null) {
                throw new AcmeTpmException("Missing properties resource: " + defaultPropertyStream);
            }

            if (TOML_MAPPER.readTree(defaultPropertyStream) instanceof JsonNode defaultJsonNode 
                && !defaultJsonNode.isNull()) 
            {
                return defaultJsonNode;
            } else {
                throw new AcmeTpmException("Corrupt acmeTpm.toml read as Null JsonNode or other issue.");
            }
        } catch (IOException | JacksonException e) {
            throw new AcmeTpmException("Unable to build default properties from toml: " + e.getMessage());
        }
    }

    private static JsonNode readPlatformProperties(AcmeTpm.OS os) throws AcmeTpmException {
        String osFileName = switch (os) {
            case Windows -> "/propsWindows.toml";
            case Linux -> "/propsLinux.toml";
        };

        try (var osFileReader = ApplicationProperties.class.getResourceAsStream(osFileName)) {
            if (osFileReader == null) {
                throw new AcmeTpmException("Missing platform properties resource: " + osFileName);
            }

            if (TOML_MAPPER.readTree(osFileReader) instanceof JsonNode osJsonNode 
                && !osJsonNode.isNull()) 
            {
                return osJsonNode;
            } else {
                throw new AcmeTpmException("Corrupt "+ osFileName + " read as Null JsonNode or other issue.");
            }
        } catch (IOException | JacksonException e) {
            throw new AcmeTpmException(
                    "Unable to build platform properties from " + osFileName + ": " + e.getMessage());
        }
    }

    public static ApplicationProperties withUserProperties(AcmeTpm.OS os) throws AcmeTpmException {

    }

    public ApplicationProperties withNewAcmeAccountUrl(URL accountUrl) throws AcmeTpmException {
        var newAcmeProps = new AcmeProperties(
                this.acme().serverUrl(),
                this.acme.renewalWindowDays(),
                Optional.of(accountUrl),
                this.acme().accountEmail());

        return this.withUpdatedAcmeProperties(newAcmeProps);
    }

    public ApplicationProperties withNewAccountEmail(String userEmail) throws AcmeTpmException {
        var newAcmeProps = new AcmeProperties(
                this.acme().serverUrl(),
                this.acme().renewalWindowDays(),
                this.acme().accountURL(),
                Optional.of(userEmail));

        return this.withUpdatedAcmeProperties(newAcmeProps);
    }

    private ApplicationProperties withUpdatedAcmeProperties(AcmeProperties acme) {
        return new ApplicationProperties(
                this.applicationBaseDir(),
                this.crypto(),
                this.keystore(),
                acme);
    }

    /**
     * Saves an updated version of the Application Properties -
     * differential props are store in the configuration directory
     * 
     * @throws AcmeTpmException
     */
    public void save() throws AcmeTpmException {

        throw new AcmeTpmException("Unimplemented method.");
    }
}