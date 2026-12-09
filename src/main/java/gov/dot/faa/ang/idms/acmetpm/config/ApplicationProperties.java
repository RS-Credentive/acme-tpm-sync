package gov.dot.faa.ang.idms.acmetpm.config;

import module java.base;

import org.jspecify.annotations.NullMarked;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpm;
import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import tools.jackson.core.JacksonException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.dataformat.toml.TomlMapper;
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
        Optional<CapiKeyStoreProperties> capi,
        Optional<PkcsKeyStoreProperties> pkcs) {

        public record CapiKeyStoreProperties() {
                // No properties to speak of yet.
        }

        public record PkcsKeyStoreProperties(
                        String tokenLabel,
                        String tokenPassword,
                        String tokenLibraryPath,
                        String jcaConfigFile) {
        }
    }

    public record AcmeProperties(
                    URL serverUrl,
                    Integer renewalWindowDays,
                    Optional<URL> accountURL,
                    Optional<String> accountEmail) {
    }

        private static ApplicationProperties defaultProperties;

        public ApplicationProperties(AcmeTpm.OS os) {
            defaultProperties = loadDefaultProperties().withPlatformProperties(os);
        }
    
        private static ApplicationProperties loadDefaultProperties() throws AcmeTpmException {
            try(var defaultPropertyStream = ApplicationProperties.class.getResourceAsStream("/acmetpm.toml")) {
                TomlMapper propMapper = TomlMapper.builder().build();
                return propMapper.readValue(defaultPropertyStream, ApplicationProperties.class);
            } catch (IOException | JacksonException e) {
                throw new AcmeTpmException("Unable to build default properties from toml: " + e.getMessage());
            }
        }

        private ApplicationProperties withPlatformProperties(AcmeTpm.OS os) throws AcmeTpmException {
            String osFileName = switch (os) {
                case Windows -> "propsWindows.toml";
                case Linux -> "propsLinux.toml";
            };

            Map<String,Object> platformDict;
            var platformTomlMap = TomlMapper.builder().build();
            try (var osFileReader = ApplicationProperties.class.getResourceAsStream(osFileName)) {
                platformDict = platformTomlMap.readValue(
                    osFileReader,
                    new TypeReference<Map<String,Object>>(){});
            } catch (IOException e ) {
                throw new AcmeTpmException("Unable to build platform properties from " + osFileName + ": " + e.getMessage());
            }
            
            // Get base PAth for platform
            // On windows, we use an environment variable "%ProgramData%"
            // On linux we use a normal path, "/etc"
            var platformBasePath = Path.of("/");
            if (platformDict.get("configDirectory") instanceof String s) {
                platformBasePath = System.getenv(s).equals(null) ? // Does the environment variable not exist?
                        platformBasePath.resolve(s) : // if not, use the path as a string
                        platformBasePath.resolve(System.getenv(s)); // if so, use the value of the environment variable.
            }
            platformBasePath.resolve(this.applicationBaseDir);

            // Get Keystore data if it exists
            var pkcsKeystoreOptional = Optional
                    .ofNullable(platformDict.getOrDefault("keystore", null))
                    .ifPresent(
                        keystore -> platformTomlMap.rea(
                            keystore, KeyStoreProperties.class));



        }

        public static ApplicationProperties loadUserProperties() throws AcmeTpmException {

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
         * @throws AcmeTpmException
         */
        public void save() throws AcmeTpmException {

            throw new AcmeTpmException("Unimplemented method.");
        }
}