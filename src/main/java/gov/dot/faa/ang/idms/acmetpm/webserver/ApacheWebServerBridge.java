package gov.dot.faa.ang.idms.acmetpm.webserver;

import gov.dot.faa.ang.idms.acmetpm.webserver.apache.ApacheChallengePublisher;
import gov.dot.faa.ang.idms.acmetpm.webserver.apache.ApacheConfigAugeas;

/**
 * ApacheWebServerBridge
 */
public final class ApacheWebServerBridge implements WebServerBridge {
    private ApacheConfigAugeas configReader = new ApacheConfigAugeas();
    private ApacheChallengePublisher challengePublisher = new ApacheChallengePublisher();

        // Record for keeping vHost identifier, a cert/key pair, and documentRoot
    public record ApacheVirtualHostConfig(
            String vHost,
            String sslCertificateConfigKey,
            String sslCertificateLocation,
            String sslPrivateKeyConfigKey,
            String sslPrivateKeyLocation,
            String documentRoot) {}
    
}
