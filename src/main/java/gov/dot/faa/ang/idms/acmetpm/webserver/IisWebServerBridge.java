package gov.dot.faa.ang.idms.acmetpm.webserver;

import module java.base;

import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;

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
        var siteConfigListType = new TypeToken<List<SiteConfig>>() {
        }.getType();

        List<SiteConfig> siteConfigList = new Gson().fromJson(jsonConfig, siteConfigListType);

        return siteConfigList;
    }
}
