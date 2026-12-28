package gov.dot.faa.ang.idms.acmetpm.crypto.keystore;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

public class PkcsTpmKeyStoreTest {
    PkcsTpmKeystore pkcsTpmKeystore;

    @BeforeAll
    void setupToken() {
        PkcsTpmKeyStore.class.getResourceAsStream("pkcs11.conf");
        pkcsTpmKeystore = new PkcsTpmKeyStore(
            new PkcsKeyStoreProperties(
                "Test-Label", 
                "Token-Password", 
                "/usr/lib/x86_64-linux-gnu/pkcs11/libtpm2_pkcs11.so", 
                null
            )
        );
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
