package gov.dot.faa.ang.idms.acmetpm.webserver;

import module java.base;

import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * IisWebServerBridge
 */
public final class IisWebServerBridge implements WebServerBridge {
    public record IisConfig(
            String siteName,
            List<Binding> bindings
        ) {
        public record Binding(
                String protocol,
                String certificateStoreName,
                List<Application> applications
            ) {
            public record Application(
                    String path,
                    List<VirtualDirectory> virtualDirectories
                ) {
                public record VirtualDirectory(
                        String path,
                        String physicalPath) {
                }
            }
        }
    }

    public static List<IisConfig> getSiteConfig(String jsonConfig) {
        JsonMapper siteConfigMapper = JsonMapper.builder().build();

        var siteConfigList = siteConfigMapper.readValue(jsonConfig, new TypeReference<List<IisConfig>>() {});

        return siteConfigList;
    }
}
