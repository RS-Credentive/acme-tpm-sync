package gov.dot.faa.ang.idms.acmetpm.webserver;

import module java.base;

import com.stackify.apache.ConfigNode;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.webserver.apache.ApacheChallengePublisher;
import gov.dot.faa.ang.idms.acmetpm.webserver.apache.ApacheConfigManager;

/**
 * ApacheWebServerBridge
 */
public final class ApacheWebServerBridge implements WebServerBridge {
    private static ApacheConfigManager configStackify;
    private ApacheChallengePublisher challengePublisher = new ApacheChallengePublisher();

    public record VirtualHost(
        Path configFile,
        String vHostName,
        boolean sslEnabled,
        Optional<String> sslCertificateLocation,
        Optional<String> sslPrivateKeyLocation,
        String documentRoot) {}


    public static List<VirtualHost> getVhosts(ApacheConfigManager config) throws AcmeTpmException {
        ArrayList<VirtualHost> vHostList = new ArrayList<>();
        for (var fileConfig : configStackify.fileConfigs) {
            for (var configNode : fileConfig.configNodes()) {
                if (configNode.getName().equals("VirtualHost")) {
                    vHostList.add(getVHostConfig(fileConfig.filePath(), configNode));
                }
            }
        }

        return vHostList;

    }

    private static VirtualHost getVHostConfig(Path configFilePath, ConfigNode configNode) throws AcmeTpmException {
        if (!configNode.getName().equals("VirtualHost")) {
            throw new AcmeTpmException("Invalid ConfigNode type passed to getVHostConfig: " + configNode.getName());
        }

        var vHostName = configNode.getContent();
        var sslEnabled = false;
        Optional<String> sslCertLocation = Optional.empty();
        Optional<String> sslKeyLocation = Optional.empty();
        String docRoot = "";

        for (var node: configNode.getChildren()) {
            if (node.getName().equals("SSLEngine") && node.getContent().equals("On")) {
                sslEnabled = true;
            } else if (node.getName().equals("SSLCertificateFile")) {
                sslCertLocation = Optional.of(node.getContent());
            } else if (node.getName().equals("SSLCertificateKeyFile")) {
                sslKeyLocation = Optional.of(node.getContent());
            } else if (node.getName().equals("DocumentRoot")) {
                docRoot = node.getContent();
            }
        }

        return new VirtualHost(configFilePath, vHostName, sslEnabled, sslCertLocation, sslKeyLocation, docRoot);

    }

    
}
