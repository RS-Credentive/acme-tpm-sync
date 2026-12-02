package gov.dot.faa.ang.idms.acmetpm.crypto;

import gov.dot.faa.ang.idms.acmetpm.PropLoader;

import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.security.KeyPair;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.ExtensionsGenerator;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.GeneralNamesBuilder;
import org.bouncycastle.asn1.x509.CertificatePolicies;
import org.bouncycastle.asn1.x509.PolicyInformation;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;

public class AccountCertificateRequestBuilder {
    private static final Logger logger = LoggerFactory.getLogger(AccountCertificateRequestBuilder.class);
    private static PropLoader props = new PropLoader();
    private static final String CERT_SIG_ALG = "SHA256withECDSA";
    private static final String MED_DEV_HW_OID = "1.3.27.16.1.1.0.8";
    private PKCS10CertificationRequest request;

    public AccountCertificateRequestBuilder(KeyPair userKeyPair) throws AcmeTpmException {
        String userEmail = props.getProp("user.email");
        var subjectName = getX500Name(userEmail);

        ExtensionsGenerator requestExtensions = new ExtensionsGenerator();
        requestExtensions.addExtension(getCertPoliciesExtension());
        // requestExtensions.addExtension(getSubjectAlternativeNamesExtension(userEmail));

        try {
            request = new JcaPKCS10CertificationRequestBuilder(
                subjectName, 
                userKeyPair.getPublic()
            )
            .addAttribute(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest,  requestExtensions.generate())
            .build(new JcaContentSignerBuilder(CERT_SIG_ALG).build(userKeyPair.getPrivate()));
        } catch (OperatorCreationException e) {
            throw new AcmeTpmException("Unable to build userCertRequest: " + e.getLocalizedMessage());
        }       
        
    }

    public PKCS10CertificationRequest getRequest() {
        return request;
    }

    private X500Name getX500Name(String userEmail) throws AcmeTpmException {
        var distinguishedNameBuilder = new X500NameBuilder(BCStyle.INSTANCE);

        distinguishedNameBuilder.addRDN(BCStyle.C, "US");
        distinguishedNameBuilder.addRDN(BCStyle.ST, "District of Columbia");
        distinguishedNameBuilder.addRDN(BCStyle.L, "Washington");
        distinguishedNameBuilder.addRDN(BCStyle.O, "Federal Aviation Administration");
        distinguishedNameBuilder.addRDN(BCStyle.CN, userEmail + "--" + getHostname());
        var distinguishedName = distinguishedNameBuilder.build();

        logger.debug("Built SubjectDN of {}", distinguishedName.toString());
        return distinguishedName;
    }

    private String getHostname() throws AcmeTpmException {
        try {
            return InetAddress.getLocalHost().getCanonicalHostName();
        } catch (UnknownHostException e) {
            throw new AcmeTpmException("Unable to determine hostname when trying to create the UserCertRequest: " + e.getLocalizedMessage());
        }
    }

    private Extensions getSubjectAlternativeNamesExtension(String userEmail) throws AcmeTpmException {
        try {
            var subjectAltName = new GeneralNames(new GeneralName(GeneralName.rfc822Name, userEmail));
            var sanExtensionGenerator = new ExtensionsGenerator();
            sanExtensionGenerator.addExtension(Extension.subjectAlternativeName, false, subjectAltName);
            return sanExtensionGenerator.generate();
        } catch (IOException e) {
            throw new AcmeTpmException("Unable to generate SAN for UserCertRequest: " + e.getLocalizedMessage());
        }
    }

    private Extensions getCertPoliciesExtension() throws AcmeTpmException {
        var idmsCertPolicies = new CertificatePolicies(
            new PolicyInformation(new ASN1ObjectIdentifier(MED_DEV_HW_OID))
        );

        var extGen = new ExtensionsGenerator();
        try {
            extGen.addExtension(Extension.certificatePolicies, false, idmsCertPolicies);
            return extGen.generate();
        } catch (IOException e) {
            throw new AcmeTpmException("Unable to generate certificate Policy Extension.");
        }
    }

    
    /**
     * Generates a PKCS10 Certificate request and returns it to the caller.
     * @param alias - the alias corresponding to the keypair for which the request will be generated.
     * @return Signed Certificate Request
     * @throws AcmeTpmException
     */
    private PKCS10CertificationRequest createCertRequest(String alias, String commonName, boolean includeBaseDN) throws AcmeTpmException {
        logger.debug("Attempting to build CSR for {}", alias);

        // Get the keys
        logger.debug("Getting the keys");
        KeyPair keyPair = getKeyPair(alias);

        if (alias.equals(props.getProp("token.userAlias"))) {
            logger.debug("Request for user Cert detected.");
            return new AccountCertificateRequestBuilder(keyPair).getRequest();
        }

        // If a null commonName is passed in, set the value to be the same as the alias.
        if (commonName == null) {
            logger.debug("No commonName passed in. Setting CN to alias, {}", alias);
            commonName = alias;
        }

        // Build the distinguished name 
        var distinguishedNameBuilder = new X500NameBuilder(BCStyle.INSTANCE);
        distinguishedNameBuilder.addRDN(BCStyle.CN, commonName);
        logger.debug("Built SubjectDN of {}", distinguishedNameBuilder.build().toString());

        // Build subjectAltName
        var subjectAlternativeName = new GeneralNamesBuilder().addName(new GeneralName(GeneralName.rfc822Name, alias)).build();
        logger.debug("Built SAN of {}", subjectAlternativeName.toString());

        // Add Cert Policy OID
        var medDevHwOID = "1.3.27.16.1.1.0.8";
        PolicyInformation policyInformation = new PolicyInformation(new ASN1ObjectIdentifier(medDevHwOID));
        CertificatePolicies certificatePolicies = new CertificatePolicies(policyInformation);

        try {
            PKCS10CertificationRequest request = new JcaPKCS10CertificationRequestBuilder(
                    distinguishedNameBuilder.build(),
                    keyPair.getPublic()
                )
                .addAttribute(Extension.subjectAlternativeName, subjectAlternativeName)
                .addAttribute(Extension.certificatePolicies, certificatePolicies)
                .build(new JcaContentSignerBuilder(CERT_SIG_ALG).build(keyPair.getPrivate()));
            return request;
        } catch (OperatorCreationException e) {
            throw new AcmeTpmException("Unable to create certificate request for " + alias + ": " + e.getMessage());
        }
    }


}
