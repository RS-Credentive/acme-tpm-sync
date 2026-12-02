package gov.dot.faa.ang.idms.acmetpm.crypto;

import module java.base;

// Manually import because java.base has X509Certificate classes in multiple locations *eye roll*
import java.security.cert.X509Certificate;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.crypto.bridge.*;

public class TpmProvider {
    private static TpmKeyStore tpmKeyStore;

    public record KeyInformation(
            String publicCertificateInformation,
            Optional<String> privateKeyInformation // Needed for apache, but not for IIS
    // Update. apache may be able to take key and cert together
    // see https://httpd.apache.org/docs/current/mod/mod_ssl.html#sslcertificatefile
    ) {
    }

    public TpmProvider(String tokenPassword, Optional<String> jcaConfigFile) throws AcmeTpmException {
        if (System.getProperty("os.name").startsWith("Windows")) {
            // On windows, we ignore the password and the jcaConfigFile, since the CAPI keystore is used and the user must be logged in to access it.
            tpmKeyStore = new CapiTpmKeyStore();
        } else if (System.getProperty("os.name").startsWith("Linux")) {
            tpmKeyStore = new PkcsTpmKeyStore(
                tokenPassword, 
                jcaConfigFile.orElseThrow(
                    () -> new AcmeTpmException("jcaConfigFile is required on Linux.")));
        } else {
            throw new AcmeTpmException("Unsupported operating system: " + System.getProperty("os.name"));
        }
    }

    public ArrayList<String> getAliases() throws AcmeTpmException {
        var aliases = new ArrayList<String>();
        try {
            tpmKeyStore.getJavaKeyStore().aliases().asIterator().forEachRemaining(aliases::add);
        } catch (KeyStoreException e) {
            throw new AcmeTpmException(e.getMessage());
        }
        aliases.remove("userKeyPair"); // remove the userKeyPair, since we're interested in managed domain keys
        return aliases;
    }

    private KeyStore.PrivateKeyEntry getKeyStoreEntry(String alias) throws AcmeTpmException {
        try {
            if (!tpmKeyStore.getJavaKeyStore().containsAlias(alias)) {
                throw new AcmeTpmException("Alias '" + alias + "' does not exist in the TPM keystore.");
            }
            if (tpmKeyStore.getJavaKeyStore().getEntry(alias, null) instanceof KeyStore.PrivateKeyEntry privateKeyEntry) {
                return privateKeyEntry;
            } else {
                throw new AcmeTpmException("Alias '" + alias + "' does not contain a private key.");
            }
        } catch (NoSuchAlgorithmException | UnrecoverableEntryException | KeyStoreException e) {
            throw new AcmeTpmException(e.getMessage());
        }
    }

    public Date aliasCertExpiration(String alias) throws AcmeTpmException {
        var entry = getKeyStoreEntry(alias);
        if (entry.getCertificate() instanceof X509Certificate x509Cert) {
            return x509Cert.getNotAfter();
        } else {
            throw new AcmeTpmException("Alias '" + alias + "' does not contain an X509 certificate.");
        }
    }

    public void addAlias(String alias) throws AcmeTpmException {
        try {
            tpmKeyStore.addAlias(alias);
        } catch (Throwable e) {
            throw new AcmeTpmException("Failed to add alias '" + alias + "': " + e.getMessage());
        }
    }

    public void deleteAlias(String alias) throws AcmeTpmException {
        try {
            if (!tpmKeyStore.getJavaKeyStore().containsAlias(alias)) {
                throw new AcmeTpmException("Alias '" + alias + "' does not exist in the TPM keystore.");
            }
            tpmKeyStore.getJavaKeyStore().deleteEntry(alias);
        } catch (KeyStoreException e) {
            throw new AcmeTpmException("Failed to delete alias '" + alias + "': " + e.getMessage());
        }
    }

    public KeyPair getKeyPair(String alias) throws AcmeTpmException {
        var entry = getKeyStoreEntry(alias);
        return new KeyPair(entry.getCertificate().getPublicKey(), entry.getPrivateKey());
    }

    public KeyPair getUserKeyPair() throws AcmeTpmException {
        return getKeyPair("userKeyPair");
    }

    public boolean hasAlias(String alias) throws AcmeTpmException {
        try {
            return tpmKeyStore.getJavaKeyStore().containsAlias(alias);
        } catch (KeyStoreException e) {
            throw new AcmeTpmException("Error checking alias existence: " + e.getMessage());
        }
    }

    public void updateCertificate(String alias, X509Certificate certificate) throws AcmeTpmException {
        try {
            if (!tpmKeyStore.getJavaKeyStore().containsAlias(alias)) {
                throw new IllegalArgumentException("Alias '" + alias + "' does not exist in the TPM keystore.");
            }
            tpmKeyStore.getJavaKeyStore().setEntry(alias, new KeyStore.TrustedCertificateEntry(certificate), null);
        } catch (KeyStoreException e) {
            throw new AcmeTpmException("Failed to update certificate for alias '" + alias + "': " + e.getMessage());
        }
    }


    public SSLContext getSSLContext() throws AcmeTpmException {
        try {
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(tpmKeyStore.getJavaKeyStore(), null);
            SSLContext sslContext = SSLContext.getInstance("TLSv1.3");
            // TODO - add trustmanager
            sslContext.init(kmf.getKeyManagers(), null, null);
            return sslContext;
        } catch (NoSuchAlgorithmException | KeyStoreException | UnrecoverableKeyException | KeyManagementException e) {
            throw new AcmeTpmException("Failed to create SSLContext: " + e.getMessage());
        }
    }

}
