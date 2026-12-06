package com.alinksec.bootstrap;

import com.alinksec.common.util.JsonUtils;
import com.alinksec.service.cluster.ClusterProperties;
import com.alinksec.service.cluster.ClusterRuntime;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ApplicationContext;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

import java.util.Map;

/**
 * 集群配置迁移工具调用的权威指纹输出入口：
 * 通过 {@code --alinksec.cluster.migration-action=print-fingerprint} 计算并打印与当前镜像/配置完全一致的
 * {@code configurationSha256}，不连接 Redis/RabbitMQ、不写入数据库节点租约。
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class ClusterMigrationCommand implements ApplicationRunner {

    private final ApplicationContext context;
    private final Environment environment;
    private final ClusterProperties clusterProperties;
    private final ClusterRuntime clusterRuntime;

    public ClusterMigrationCommand(ApplicationContext context, Environment environment,
                                   ClusterProperties clusterProperties, ClusterRuntime clusterRuntime) {
        this.context = context;
        this.environment = environment;
        this.clusterProperties = clusterProperties;
        this.clusterRuntime = clusterRuntime;
    }

    @Override
    public void run(ApplicationArguments args) {
        String action = environment.getProperty("alinksec.cluster.migration-action", "");
        if (!"print-fingerprint".equalsIgnoreCase(action)) {
            return;
        }
        System.out.println("CLUSTER_FINGERPRINT_JSON:" + JsonUtils.write(Map.of(
                "deploymentId", clusterProperties.getDeploymentId(),
                "configurationSha256", clusterRuntime.configurationSha256()
        )));
        int code = SpringApplication.exit(context, () -> 0);
        System.exit(code);
    }
}
