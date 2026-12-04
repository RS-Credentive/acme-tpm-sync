package gov.dot.faa.ang.idms.acmetpm;

import module java.base;

import com.moandjiezana.toml.Toml;

import gov.dot.faa.ang.idms.acmetpm.ApplicationProperties.KeyStoreProperties;
import gov.dot.faa.ang.idms.acmetpm.ApplicationProperties.KeyStoreProperties.CapiKeyStoreProperties;
import gov.dot.faa.ang.idms.acmetpm.ApplicationProperties.KeyStoreProperties.PkcsKeyStoreProperties;

import org.junit.jupiter.api.Test;

import org.junit.jupiter.api.Assertions;

public class ApplicationPropertiesTest {
    @Test 
    void testTomlParse() {
        var testToml = Assertions.assertInstanceOf(Toml.class, new Toml());
    }

    @Test
    void testLoadDefault() {
        var properties = Assertions.assertInstanceOf(ApplicationProperties.class, new ApplicationProperties());

        Assertions.assertInstanceOf(Path.class, properties.applicationBaseDir());

        var crypto = Assertions.assertInstanceOf(ApplicationProperties.CryptoProperties.class, properties.crypto());
        Assertions.assertInstanceOf(String.class, crypto.keypairAlgorithm());
        Assertions.assertInstanceOf(String.class, crypto.certSigAlgorithm());
        Assertions.assertInstanceOf(Optional.class, crypto.ecParameterSpec());
        crypto.ecParameterSpec().ifPresent(value -> Assertions.assertInstanceOf(String.class, value));
        // The default property file specifies EC, so rsaKeySize should be empty.
        Assertions.assertInstanceOf(Optional.class, crypto.rsaKeySize());
        Assertions.assertTrue(crypto.rsaKeySize().isEmpty());
        
        // TODO: Need to fix these so that we're testing both windows and linux since the properties are different.
        var keyStore = Assertions.assertInstanceOf(ApplicationProperties.KeyStoreProperties.class, properties.keystore());
        Assertions.assertInstanceOf(String.class, keyStore.acmeAccountKeyAlias());
        Assertions.assertInstanceOf(String.class, keyStore.trustStoreFile());
        Assertions.assertInstanceOf(String.class, keyStore.trustStorePassword());
        Assertions.assertInstanceOf(Optional.class, keyStore.pkcs());
        
        keyStore.pkcs().ifPresent(value -> Assertions.assertInstanceOf(PkcsKeyStoreProperties.class, value));

        Assertions.assertInstanceOf(Optional.class, keyStore.capi());
        keyStore.capi().ifPresent(value -> Assertions.assertInstanceOf(CapiKeyStoreProperties.class, value));

        var acme = Assertions.assertInstanceOf(ApplicationProperties.AcmeProperties.class, properties.acme());
        Assertions.assertInstanceOf(Optional.class, acme.accountURL());
        acme.accountURL().ifPresent(value -> Assertions.assertInstanceOf(URL.class, value));
        Assertions.assertInstanceOf(Optional.class, acme.accountEmail());
        acme.accountEmail().ifPresent(value -> Assertions.assertInstanceOf(String.class, value));
    }

    @Test
    void testUpdateFromFile() {

    }
}
