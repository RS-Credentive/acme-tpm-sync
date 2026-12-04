package gov.dot.faa.ang.idms.acmetpm;

import module java.base;

import gov.dot.faa.ang.idms.acmetpm.ApplicationProperties.KeyStoreProperties.CapiKeyStoreProperties;
import gov.dot.faa.ang.idms.acmetpm.ApplicationProperties.KeyStoreProperties.PkcsKeyStoreProperties;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.jspecify.annotations.NullMarked;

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
                    Optional<URL> accountURL,
                    Optional<String> accountEmail) {
    }
    

        public static ApplicationProperties cheeseIt() throws AcmeTpmException {
            try {
                Path applicationBaseDir = Path.of("");
                if (System.getProperty("os.name").startsWith("Windows")) {
                    applicationBaseDir = Path.of(System.getenv().get("ProgramData"), "AcmeTpm");
                } else if (System.getProperty("os.name").startsWith("Linux")) {
                    applicationBaseDir = Path.of("etc", "AcmeTpm");
                } else {
                    throw new AcmeTpmException("Unsupported operating system: " + System.getProperty("os.name"));
                }

                var crypto = new CryptoProperties(
                    "EC", 
                    "SHA256withECDSA",
                    Optional.of("secp256r1"),
                    Optional.empty()
                );

                var pkcs = new PkcsKeyStoreProperties(
                    "acme-tpm",
                    "acme-tpm",
                    "/usr/lib64/pkcs11/libtpm2_pkcs11.so",
                    "acmetpm.conf"
                );

                var capi = new CapiKeyStoreProperties();

                var keystore = new KeyStoreProperties(
                    "userKeyPair", 
                    "idmsTrustStore.p12",
                    "trustme",
                    Optional.of(capi),
                    Optional.of(pkcs)
                );

                var acme = new AcmeProperties(
                    new URI("https://acme.npe-idms.faa.gov/ejbca/acme").toURL(), 
                    Optional.empty(), 
                    Optional.empty()
                );

                return new ApplicationProperties(
                    applicationBaseDir,
                    crypto,
                    keystore,
                    acme
                );
            } catch (Exception e) {
                throw new AcmeTpmException("Cheesed too hard", e);
            }
        }

        public ApplicationProperties updateAcmeAccountUrl(URL accountUrl) throws AcmeTpmException {
            var newAcmeProps = new AcmeProperties(
                this.acme().serverUrl(), 
                Optional.of(accountUrl),
                this.acme().accountEmail());

            return this.withUpdatedAcmeProperties(newAcmeProps);
        }

        public ApplicationProperties updateUserEmail(String userEmail) throws AcmeTpmException {
            var newAcmeProps = new AcmeProperties(
                this.acme().serverUrl(), 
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
        // None of this works yet, so we're cheesing it to deliver faster
        /**
         * public ApplicationProperties() throws AcmeTpmException {
         * var defaultProps = loadDefaultProperties();
         * var defaultOsProps = loadOSSpecificProperties(defaultProps);
         * this(
         * defaultOsProps.applicationBaseDir,
         * defaultOsProps.crypto,
         * defaultOsProps.keystore,
         * defaultOsProps.acme);
         * }
         * 
         * private static ApplicationProperties loadDefaultProperties() throws
         * AcmeTpmException {
         * Toml tomlProps = new Toml();
         * // Load the default properties file for application level properties
         * try (InputStream coreProperties =
         * ApplicationProperties.class.getResourceAsStream("/acmetpm.toml")) {
         * tomlProps.read(coreProperties);
         * } catch (IOException e) {
         * throw new AcmeTpmException("Error loading acmetpm.properties", e);
         * }
         * 
         * // Populate variables from the expected contents
         * 
         * // Create Path from configuration string.
         * // Note this is incomplete - will be prefixed with the OS specific parent in
         * // loadOSSpecificProperties()
         * var applicationBaseDir = Path.of(tomlProps.getString("applicationBaseDir"));
         * 
         * // turn the server URL property into a proper URL
         * URL acmeServerUrlProperty;
         * try {
         * acmeServerUrlProperty =
         * URI.create(tomlProps.getString("acme.serverurl")).toURL();
         * } catch (MalformedURLException e) {
         * throw new AcmeTpmException(
         * "Invalid acme.serverurl in properties: "
         * + tomlProps.getString("acme.serverurl"),
         * e);
         * }
         * 
         * // If crypto.rsaKeySize is a property, convert it to an Integer
         * Long rsaKeySize;
         * if (tomlProps.contains("rsaKeySize")) {
         * rsaKeySize = (tomlProps.getLong("rsaKeySize"));
         * }
         * 
         * // Populate the initial CryptoProperties object
         * var cryptoProps = new CryptoProperties(
         * propHash.get("crypto.keypairAlgorithm"),
         * propHash.get("crypto.certSigAlgorithm"),
         * Optional.ofNullable(propHash.get("crypto.ecParameterSpec")),
         * Optional.ofNullable(rsaKeySize)
         * );
         * 
         * return new ApplicationProperties(
         * applicationBaseDir,
         * cryptoProps,
         * new KeyStoreProperties(null, null, null, null, null),
         * new AcmeProperties(acmeServerUrlProperty, null, null)
         * );
         * }
         * 
         * private static ApplicationProperties
         * loadOSSpecificProperties(ApplicationProperties defaultProps)
         * throws AcmeTpmException {
         * // Load the OS specific properties file for OS level properties eg:
         * // "linux.properties"
         * String osPropertyResourceFile = "/" +
         * System.getProperty("os.name").toLowerCase() + ".properties";
         * 
         * // Figure out the base directory path for application specific settings
         * // On windows its under the %ProgramData% (system variable), on linux its
         * under
         * // "/etc"
         * var osConfigPath = System.getenv().getOrDefault("ProgramData", "/etc");
         * 
         * var osSpecificAcmeProperties = new AcmeProperties(null, null, null);
         * 
         * return defaultProps;
         * }
         * 
         * public ApplicationProperties updateFromFile(Path propFile) throws
         * AcmeTpmException {
         * try (InputStream input = Files.newInputStream(propFile)) {
         * Properties props = new Properties();
         * props.load(input);
         * 
         * var baseDirectoryPath =
         * Path.of(replaceIfPresent(props.getProperty("acmetpm.baseDirectory"),
         * this.applicationBaseDir.toString()));
         * 
         * return new ApplicationProperties(
         * baseDirectoryPath,
         * replaceIfPresent(URI.create(props.getProperty("acme.serverurl")).toURL(),
         * this.acmeServerUrl),
         * new CryptoProperties(
         * replaceIfPresent(props.getProperty("crypto.keypairAlgorithm"),
         * this.crypto.keypairAlgorithm),
         * replaceIfPresent(props.getProperty("crypto.certSigAlgorithm"),
         * this.crypto.certSigAlgorithm),
         * replaceIfPresent(
         * Optional.ofNullable(props.getProperty(
         * "crypto.ecParameterSpec")),
         * this.crypto.ecParameterSpec),
         * replaceIfPresent(
         * Optional.ofNullable(props.getProperty(
         * "crypto.rsaKeySize"))
         * .map(Integer::parseInt),
         * this.crypto.rsaKeySize)),
         * new KeyStoreProperties(
         * replaceIfPresent(props.getProperty("token.userAlias"),
         * this.keystore.acmeAccountKeyAlias),
         * replaceIfPresent(props.getProperty("token.truststore"),
         * this.keystore.trustStoreFile),
         * replaceIfPresent(props.getProperty("token.truststorePassword"),
         * this.keystore.trustStorePassword),
         * replaceIfPresent(
         * Optional.ofNullable(props.getProperty(
         * "token.keyStorePassword")),
         * this.keystore.keyStorePassword),
         * replaceIfPresent(
         * Optional.ofNullable(props.getProperty(
         * "token.jcaConfigFile")),
         * this.keystore.jcaConfigFile)),
         * new AcmeProperties(
         * replaceIfPresent(
         * Optional.ofNullable(props
         * .getProperty("acme.accountURL"))
         * .map(urlStr -> {
         * try {
         * return URI.create(
         * urlStr)
         * .toURL();
         * } catch (MalformedURLException e) {
         * throw new RuntimeException(
         * "Invalid URL: " + urlStr,
         * e);
         * }
         * }),
         * this.acme.accountURL),
         * replaceIfPresent(
         * Optional.ofNullable(props
         * .getProperty("acme.userEmail")),
         * this.acme.accountEmail)));
         * } catch (IOException e) {
         * throw new AcmeTpmException("Error loading properties from file: " + propFile,
         * e);
         * }
         * }
         * 
         * private static CryptoProperties buildCryptoProperties(Toml cryptoToml) {
         * 
         * }
         * 
         * public ApplicationProperties withUpdatedCryptoProperties(CryptoProperties
         * newCryptoProperties) {
         * return new ApplicationProperties(
         * this.applicationBaseDir,
         * this.acmeServerUrl,
         * newCryptoProperties,
         * this.keystore,
         * this.acme);
         * }
         * 
         * public ApplicationProperties withUpdatedTokenProperties(KeyStoreProperties
         * newTokenProperties) {
         * return new ApplicationProperties(
         * this.applicationBaseDir,
         * this.acmeServerUrl,
         * this.crypto,
         * newTokenProperties,
         * this.acme);
         * }
         * 
         * public ApplicationProperties withUpdatedAcmeUserProperties(AcmeProperties
         * newAcmeUserProperties) {
         * return new ApplicationProperties(
         * this.applicationBaseDir,
         * this.acmeServerUrl,
         * this.crypto,
         * this.keystore,
         * newAcmeUserProperties);
         * }
         * 
         * private static <T> T replaceIfPresent(T possibleNewValue, T currentValue) {
         * return possibleNewValue == null ? currentValue : possibleNewValue;
         * }
         * 
         * private static <T> Optional<T> replaceIfPresent(Optional<T> possibleNewValue,
         * Optional<T> currentValue) {
         * return possibleNewValue.isEmpty() ? currentValue : possibleNewValue;
         * }
         **/
}