package gov.dot.faa.ang.idms.acmetpm.webserver;

import module java.base;

import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * IisWebServerBridge
 */
public final class IisWebServerBridge implements WebServerBridge {
    public record SiteConfig(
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

    public static List<SiteConfig> getSiteConfig(String jsonConfig) {
        JsonMapper siteConfigMapper = JsonMapper.builder().build();

        var siteConfigList = siteConfigMapper.readValue(jsonConfig, new TypeReference<List<SiteConfig>>() {});

        return siteConfigList;
    }
}
