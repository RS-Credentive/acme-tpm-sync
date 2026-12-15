package gov.dot.faa.ang.idms.acmetpm.webserver.apache;

import module java.base;

import com.stackify.apache.ApacheConfigParser;
import com.stackify.apache.ApacheConfig;

public class ApacheConfigStackify {
    public static ApacheConfig getApacheConfig() {
        var parser = new ApacheConfigParser();
        var apacheConfig = parser.parse();
        return apacheConfig;
    }

}
