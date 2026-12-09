package gov.dot.faa.ang.idms.acmetpm.webserver;

import gov.dot.faa.ang.idms.acmetpm.webserver.apache.ApacheChallengePublisher;
import gov.dot.faa.ang.idms.acmetpm.webserver.apache.ApacheConfigReader;

/**
 * ApacheWebServerBridge
 */
public final class ApacheWebServerBridge implements WebServerBridge {
    private ApacheConfigReader configReader = new ApacheConfigReader();
    private ApacheChallengePublisher challengePublisher = new ApacheChallengePublisher();

}
