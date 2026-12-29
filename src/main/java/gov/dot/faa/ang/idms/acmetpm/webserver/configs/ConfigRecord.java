package gov.dot.faa.ang.idms.acmetpm.webserver.configs;

import module java.base;

public sealed interface ConfigRecord permits IISConfigRecord, ApacheConfigRecord {
    public boolean sslEnabled();
    public String getIdentifier();
    public List<String> getConfiguredDomains();

}
