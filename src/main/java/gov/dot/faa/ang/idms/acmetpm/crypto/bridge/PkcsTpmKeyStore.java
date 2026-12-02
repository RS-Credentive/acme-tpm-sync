package gov.dot.faa.ang.idms.acmetpm.crypto.bridge;

import module java.base;

import java.security.cert.Certificate;
import java.security.cert.CertificateException;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.CertificatePolicies;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNamesBuilder;
import org.bouncycastle.asn1.x509.PolicyInformation;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.PropLoader;
import gov.dot.faa.ang.idms.acmetpm.crypto.TpmProvider;


/** 
 * Class to encapsulate cryptographic functionality for a TPM-backed PKCS11 keystore for ACME
 * 
 * @author robert.sherwood@credentive.com
 * 
 */
public final class PkcsTpmKeyStore implements TpmKeyStore {
    private static final Logger logger = LoggerFactory.getLogger(PkcsTpmKeyStore.class);
    private static final String KEYPAIR_ALGORITHM = "EC";
    private static final String CERT_SIG_ALG = "SHA256withECDSA";
    private static final String EC_PARAM_SPEC = "secp256r1";
    

    private static Provider tpmProvider; // Used for key generation, storage and private key operations
    private KeyStore.PasswordProtection tokenPassword;
    private KeyStore tpmKeyStore;
    
    /**
     * This class encapsulates the behavior of the TPM backed PKCS11 token and
     * provides utility functions for key and certificate management.
     *
     * @param tokenPassword The user PIN or password to unlock the token.
     * @throws AcmeTpmException
     */
    public PkcsTpmKeyStore(String tokenPassword, String jcaConfigFilePath) throws AcmeTpmException {
        try {
            logger.debug("Called Pkcs11TpmProvider()");

            logger.debug("Loading BouncyCastle Provider");

            logger.debug("Loading TPM PKCS11 Provider");
            logger.debug("Loading SunPKCS11 configuration from {}", jcaConfigFilePath);
            tpmProvider = Security.getProvider("SunPKCS11").configure("/" + jcaConfigFilePath);
            Security.addProvider(tpmProvider);

            logger.debug("Loading Keystore from TPM backed token.");
            this.tpmKeyStore = KeyStore.getInstance("PKCS11-TpmAccelerator", tpmProvider);
            this.tokenPassword = new KeyStore.PasswordProtection(tokenPassword.toCharArray());
            this.tpmKeyStore.load(null, this.tokenPassword.getPassword());
        } catch (KeyStoreException | NoSuchAlgorithmException | CertificateException | IOException ex) {
            throw new AcmeTpmException(ex.getMessage());
        }
    }



    /**
     * Generates and stores a key pair for an alias. If the keypair already exists, return silently.
     * 
     * @param alias the dns name for the host
     * @return The keypair for that alias if it exists in the keystore
     * @throws AcmeTpmException if the attempt to retrieve or create the keypair fails
     */
    @Override
    public void addAlias(String alias) throws AcmeTpmException {
        logger.debug("Calling getaliasKeyPair for {}", alias);
        try {
            if (this.tpmKeyStore.containsAlias(alias)) {
                logger.debug("Keypair for {} already exists.", alias);
            } else { // If it doesn't exist, create and return it.
                logger.debug("No keypair in keystore for {}, creating it.", alias);
                KeyPair keyPair = newKeyPair();
                logger.debug("KeyPair successfully created, storing in token...");
                storeKeyPair(alias, keyPair);
                logger.debug("Keypair successfully stored, returning.");
            }
        } catch (Exception e) {
            throw new AcmeTpmException(e.getMessage());
        }
    }

    @Override
    public void initialize() throws AcmeTpmException {
        // No additional initialization needed for PKCS11 token
    }

    @Override
    public KeyStore getJavaKeyStore() throws AcmeTpmException {
        return tpmKeyStore;
    }


    /**
     * Returns the pkcs11 paths for a private key and certificate pair stored in the TPM backed token
     * @param The alias name corresponding the the keypair alias
     * @return a Hashmap containing the private and public pkcs11 paths for the private and public keys.
     */
    public HashMap<String, String> getPkcs11Paths(String alias) throws AcmeTpmException {
        // Initialize the PKCS11 utility
        var pkcs11Util = new Pkcs11PathUtil(alias);

        // Get the pkcs11 paths
        return pkcs11Util.getPaths();
    }


    /**
     * private class to create a keypair in the virtual token
     * @return a KeyPair
     * @throws AcmeTpmException
     */
    private KeyPair newKeyPair() throws AcmeTpmException {
        KeyPairGenerator kpGen;
        try {
            logger.debug("Attempting to create new {}  keys with parameters {}", KEYPAIR_ALGORITHM, EC_PARAM_SPEC);
            kpGen = KeyPairGenerator.getInstance(KEYPAIR_ALGORITHM, tpmProvider);
            kpGen.initialize(new ECGenParameterSpec(EC_PARAM_SPEC), new SecureRandom());
            logger.debug("Keypair successfully created, returning");
            return kpGen.generateKeyPair();
        } catch (NoSuchAlgorithmException | InvalidAlgorithmParameterException ex) {
            throw new AcmeTpmException(ex.getMessage());
        }

    }

    /**
     * Stores a keypair in the TPM backed token. Generates a self-signed certificate which shouldn't be used for real.
     * @param alias the desired alias for the keypair this should be either the USER_ALIAS, or the alias name identifying the web server or certificates.
     * @param keyPair the keypair to store
     * @throws AcmeTpmException if the storage of the keypair fails.
     */
    private void storeKeyPair(String alias, KeyPair keyPair) throws AcmeTpmException {
        try {
            if (this.tpmKeyStore.containsAlias(alias)) {
                logger.error("Called storeKeyPair for {} which already exists in the keyStore. This should not happen", alias);
                throw new AcmeTpmException("KeyPair with alias " + alias + " already exists");
            } else {
                logger.debug("Generating self-signed certificate for {}", alias);
                X500Name distinguishedName = new X500NameBuilder(BCStyle.INSTANCE).addRDN(BCStyle.CN, "Self").build();
                X509CertificateHolder certHolder = new X509v3CertificateBuilder(
                        distinguishedName, // Issuer NAme
                        new BigInteger("1"), // Serial Number
                        Date.from(Instant.now()), // notBefore - now
                        Date.from(Instant.now().plus(Duration.ofDays(365))), // notAfter - 1 year
                        distinguishedName, // Subject Name
                        SubjectPublicKeyInfo.getInstance(keyPair.getPublic().getEncoded()) // Public Key
                ).build(new JcaContentSignerBuilder(CERT_SIG_ALG).build(keyPair.getPrivate()));

                X509Certificate cert = new JcaX509CertificateConverter().getCertificate(certHolder);
                logger.debug("Certificate created, storing under alias {}", alias);
                this.tpmKeyStore.setKeyEntry(alias, keyPair.getPrivate(), this.tokenPassword.getPassword(), new X509Certificate[]{cert});
            }
        } catch (KeyStoreException | AcmeTpmException | CertificateException | OperatorCreationException e) {
            throw new AcmeTpmException(e.getMessage());
        }
    }

    /**
     * gets the Trust store containing the Issuing CA Certificates. Used by getSSLContext.
     * @return the Keystore representing the trust store containing the CA public key certificates
     * @throws AcmeTpmException if the keystore does not exist or cannot be loaded.
     */
    private KeyStore getTrustStore(Path ejbcaTrustStore) throws AcmeTpmException {
        KeyStore keystore;
        try {
            char[] trustStorePassword = "trustme".toCharArray(); 
            keystore = KeyStore.getInstance("PKCS12");

            final File keystoreFile = ejbcaTrustStore.toFile();

            logger.debug("Loading keystore from file {}", keystoreFile);
            InputStream keystoreStream = new FileInputStream(keystoreFile);

            keystore.load(keystoreStream, trustStorePassword);
        } catch (KeyStoreException | IOException | NoSuchAlgorithmException | CertificateException e) {
            throw new AcmeTpmException(e.getMessage());
        }
        return keystore;
    }

}
