package gov.dot.faa.ang.idms.acmetpm.crypto.keystore;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.configuration.ApplicationProperties.KeyStoreProperties.PkcsKeyStoreProperties;

public class PkcsTpmKeyStoreTest {
    PkcsTpmKeyStore pkcsTpmKeystore;

    @BeforeAll
    void setupToken() {
        // TODO: START HERE
        PkcsTpmKeyStore.class.getResourceAsStream("pkcs11.conf");
        try {
            pkcsTpmKeystore = new PkcsTpmKeyStore(
                new PkcsKeyStoreProperties(
                    "Test-Label", 
                    "Token-Password", 
                    "/usr/lib/x86_64-linux-gnu/pkcs11/libtpm2_pkcs11.so", 
                    null
                )
            );
        } catch (AcmeTpmException e) {
            // TODO Auto-generated catch block
            e.printStackTrace();
        }
    }

    @Test
    void testAddAlias() {

    }

    @Test
    void testGetJavaKeyStore() {

    }

    @Test
    void testGetKeyInformation() {

    }

    @Test
    void testInitialize() {

    }
}
