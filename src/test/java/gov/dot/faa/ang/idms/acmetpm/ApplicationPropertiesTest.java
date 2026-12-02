package gov.dot.faa.ang.idms.acmetpm;

import module java.base;

import org.junit.jupiter.api.Test;

import org.junit.jupiter.api.Assertions;

public class ApplicationPropertiesTest {
    @Test
    void testLoadDefault() {
        var properties = Assertions.assertInstanceOf(ApplicationProperties.class, ApplicationProperties.loadDefault());

        Assertions.assertInstanceOf(Path.class, properties.applicationBaseDir());
        Assertions.assertInstanceOf(URL.class, properties.acmeServerUrl());

        var crypto = Assertions.assertInstanceOf(ApplicationProperties.CryptoProperties.class, properties.crypto());
        Assertions.assertInstanceOf(String.class, crypto.keypairAlgorithm());
        Assertions.assertInstanceOf(String.class, crypto.certSigAlgorithm());
        Assertions.assertInstanceOf(Optional.class, crypto.ecParameterSpec());
        crypto.ecParameterSpec().ifPresent(value -> Assertions.assertInstanceOf(String.class, value));
        // The default property file specifies EC, so rsaKeySize should be empty.
        Assertions.assertInstanceOf(Optional.class, crypto.rsaKeySize());
        Assertions.assertTrue(crypto.rsaKeySize().isEmpty());
        
        // TODO: Need to fix these so that we're testing both windows and linux since the properties are different.
        var token = Assertions.assertInstanceOf(ApplicationProperties.TokenProperties.class, properties.token());
        Assertions.assertInstanceOf(String.class, token.userAlias());
        Assertions.assertInstanceOf(String.class, token.truststore());
        Assertions.assertInstanceOf(String.class, token.truststorePassword());
        Assertions.assertInstanceOf(Optional.class, token.keyStorePassword());
        token.keyStorePassword().ifPresent(value -> Assertions.assertInstanceOf(String.class, value));
        Assertions.assertInstanceOf(Optional.class, token.jcaConfigFile());
        token.jcaConfigFile().ifPresent(value -> Assertions.assertInstanceOf(String.class, value));

        var acme = Assertions.assertInstanceOf(ApplicationProperties.AcmeProperties.class, properties.acme());
        Assertions.assertInstanceOf(Optional.class, acme.accountURL());
        acme.accountURL().ifPresent(value -> Assertions.assertInstanceOf(URL.class, value));
        Assertions.assertInstanceOf(Optional.class, acme.userEmail());
        acme.userEmail().ifPresent(value -> Assertions.assertInstanceOf(String.class, value));
    }

    @Test
    void testUpdateFromFile() {

    }
}
