package com.alinksec.bootstrap;

import com.alinksec.common.util.JsonUtils;
import com.alinksec.gateway.rest.JwtSecretHolder;
import com.alinksec.service.baseline.BaselineUpstreamProperties;
import com.alinksec.service.cert.CertService;
import com.alinksec.service.cluster.ClusterProperties;
import com.alinksec.service.cluster.ClusterRuntime;
import com.alinksec.service.config.AlinkSecProperties;
import com.alinksec.service.config.DatabaseDialect;
import com.alinksec.service.library.LibraryProperties;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.context.support.PropertySourcesPlaceholderConfigurer;
import org.springframework.core.env.Environment;

import java.util.Map;

/**
 * 集群配置迁移工具调用的权威指纹输出上下文：
 * 通过 {@code --alinksec.cluster.migration-action=print-fingerprint} 仅初始化配置属性、PKI/TLS 与 JWT 校验，
 * 计算并打印与生产节点完全一致的 {@code configurationSha256}，不连接 PostgreSQL/Redis/RabbitMQ、不触发业务表或调度器。
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty(name = "alinksec.cluster.migration-action", havingValue = "print-fingerprint")
@EnableConfigurationProperties
@Import({
        AlinkSecProperties.class,
        DatabaseDialect.class,
        ClusterProperties.class,
        LibraryProperties.class,
        BaselineUpstreamProperties.class,
        CertService.class,
        JwtSecretHolder.class
})
public class ClusterMigrationCommand {

    @Bean
    static PropertySourcesPlaceholderConfigurer propertySourcesPlaceholderConfigurer() {
        return new PropertySourcesPlaceholderConfigurer();
    }

    @Bean
    ClusterRuntime clusterMigrationRuntime(ClusterProperties properties, CertService certificates,
                                           AlinkSecProperties app, LibraryProperties libraries,
                                           BaselineUpstreamProperties upstream, Environment environment) {
        return new ClusterRuntime(properties, null, null, null, certificates, app, libraries,
                upstream, environment, null, null);
    }

    @Bean
    ApplicationRunner clusterMigrationFingerprintRunner(ApplicationContext context,
                                                        ClusterProperties clusterProperties,
                                                        ClusterRuntime clusterRuntime) {
        return args -> {
            System.out.println("CLUSTER_FINGERPRINT_JSON:" + JsonUtils.write(Map.of(
                    "deploymentId", clusterProperties.getDeploymentId(),
                    "configurationSha256", clusterRuntime.configurationSha256()
            )));
            int code = SpringApplication.exit(context, () -> 0);
            System.exit(code);
        };
    }
}
