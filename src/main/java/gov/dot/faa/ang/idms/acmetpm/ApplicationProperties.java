*   
`                                                           `````````````````````````````````````````````````````````````````````````````````   package gov.dot.faa.ang.idms.acmetpm;

import module java.base;

public record ApplicationProperties(
    Path applicationBaseDir,
    URL acmeServerUrl,
    CryptoProperties crypto,
    TokenProperties token,
    AcmeProperties acme
) {
    public record CryptoProperties(   
        String keypairAlgorithm,
        String certSigAlgorithm,
        Optional<String> ecParameterSpec,
        Optional<Integer> rsaKeySize
    ) {}

    public record TokenProperties(
        String userAlias,
        String truststore,
        String truststorePassword,
        Optional<String> keyStorePassword,
        Optional<String> jcaConfigFile
    ) {}

    public record AcmeProperties(
        Optional<URL> accountURL,
        Optional<String> userEmail
    ) {}

    public static ApplicationProperties loadDefault() {
        Properties props = new Properties();
        try (InputStream input = ApplicationProperties.class.getResourceAsStream("/acmetpm.properties")) {
            props.load(input);
        } catch (IOException e) {
            throw new RuntimeException("Error loading acmetpm.properties", e);
        }

        String osPropertyResourceFile = "/" + System.getProperty("os.name").toLowerCase() + ".properties";

        try(InputStream input = ApplicationProperties.class.getResourceAsStream(osPropertyResourceFile)) {
            props.load(input);
        } catch (IOException e) {
            throw new RuntimeException("Error loading " + osPropertyResourceFile, e);
        }

        var baseDirectoryPath = Path.of(
            Optional.ofNullable(System.getenv("ProgramData")).orElse("/"),
            props.getProperty("acmetpm.baseDirectory")
        );

        URL acmeServerUrlProperty;
        try {
            acmeServerUrlProperty = URI.create(props.getProperty("acme.serverurl")).toURL();
        } catch (MalformedURLException e) {
            throw new RuntimeException("Invalid acme.serverurl in properties file: " + props.getProperty("acme.serverurl"), e);
        }

        return new ApplicationProperties(
            baseDirectoryPath,
            acmeServerUrlProperty,
            new CryptoProperties(
                props.getProperty("crypto.keypairAlgorithm"),
                props.getProperty("crypto.certSigAlgorithm"),
                Optional.ofNullable(props.getProperty("crypto.ecParameterSpec")),
                Optional.ofNullable(props.getProperty("crypto.rsaKeySize")).map(Integer::parseInt)
            ),
            new TokenProperties(
                props.getProperty("token.userAlias"),
                props.getProperty("token.truststore"),
                props.getProperty("token.truststorePassword"),
                Optional.ofNullable(props.getProperty("token.keyStorePassword")),
                Optional.ofNullable(props.getProperty("token.jcaConfigFile"))
            ),
            new AcmeProperties(
                Optional.ofNullable(props.getProperty("acme.accountURL")).map(urlStr -> {
                    try {
                        return URI.create(urlStr).toURL();
                    } catch (MalformedURLException e) {
                        throw new RuntimeException("Invalid URL: " + urlStr, e);
                    }
                }),
                Optional.ofNullable(props.getProperty("acme.userEmail"))
            )
        );
    }

    public ApplicationProperties updateFromFile(Path propFile) throws AcmeTpmException {
        try (InputStream input = Files.newInputStream(propFile)) {
            Properties props = new Properties();
            props.load(input);

            var baseDirectoryPath = Path.of(replaceIfPresent(props.getProperty("acmetpm.baseDirectory"), this.applicationBaseDir.toString()));

            return new ApplicationProperties(
                baseDirectoryPath,
                replaceIfPresent(URI.create(props.getProperty("acme.serverurl")).toURL(), this.acmeServerUrl),
                new CryptoProperties(
                    replaceIfPresent(props.getProperty("crypto.keypairAlgorithm"), this.crypto.keypairAlgorithm),
                    replaceIfPresent(props.getProperty("crypto.certSigAlgorithm"), this.crypto.certSigAlgorithm),
                    replaceIfPresent(Optional.ofNullable(props.getProperty("crypto.ecParameterSpec")), this.crypto.ecParameterSpec),
                    replaceIfPresent(Optional.ofNullable(props.getProperty("crypto.rsaKeySize")).map(Integer::parseInt), this.crypto.rsaKeySize)
            ),
                new TokenProperties(
                    replaceIfPresent(props.getProperty("token.userAlias"), this.token.userAlias),
                    replaceIfPresent(props.getProperty("token.truststore"), this.token.truststore),
                    replaceIfPresent(props.getProperty("token.truststorePassword"), this.token.truststorePassword),
                    replaceIfPresent(Optional.ofNullable(props.getProperty("token.keyStorePassword")), this.token.keyStorePassword),
                    replaceIfPresent(Optional.ofNullable(props.getProperty("token.jcaConfigFile")), this.token.jcaConfigFile)
                ),
                new AcmeProperties(
                    replaceIfPresent(Optional.ofNullable(props.getProperty("acme.accountURL")).map(urlStr -> {
                        try {
                            return URI.create(urlStr).toURL();
                        } catch (MalformedURLException e) {
                            throw new RuntimeException("Invalid URL: " + urlStr, e);
                        }
                    }), this.acme.accountURL),
                    replaceIfPresent(Optional.ofNullable(props.getProperty("acme.userEmail")), this.acme.userEmail)
                )
            );
        } catch (IOException e) {
            throw new AcmeTpmException("Error loading properties from file: " + propFile, e);
        }
    }

    public ApplicationProperties setProperty(String key, String value) throws AcmeTpmException {
        Properties props = new Properties();
        props.setProperty(key, value);
        return updateFromFile(props);
    }

    private static <T> T replaceIfPresent(T possibleNewValue, T currentValue) {
        return possibleNewValue == null ? currentValue : possibleNewValue;
    }

    private static <T> Optional<T> replaceIfPresent(Optional<T> possibleNewValue, Optional<T> currentValue) {
        return possibleNewValue.isEmpty() ? currentValue : possibleNewValue;
    }

}
