package com.alinksec.bootstrap;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.scheduling.annotation.EnableAsync;
import org.springframework.scheduling.annotation.EnableScheduling;

/**
 * ALinkSec 服务端入口（M1：gRPC 通道 + PG 落库）。
 * 扫描范围覆盖全部模块。
 */
@SpringBootApplication(scanBasePackages = "com.alinksec")
@EnableScheduling
@EnableAsync
public class BootstrapApplication {

    public static void main(String[] args) {
        if (isPrintFingerprint(args)) {
            new SpringApplicationBuilder(ClusterMigrationCommand.class)
                    .web(WebApplicationType.NONE)
                    .run(args);
            return;
        }
        SpringApplication.run(BootstrapApplication.class, args);
    }

    private static boolean isPrintFingerprint(String[] args) {
        if ("print-fingerprint".equalsIgnoreCase(System.getenv("ALINKSEC_CLUSTER_MIGRATION_ACTION"))) {
            return true;
        }
        if (args == null) {
            return false;
        }
        for (String arg : args) {
            if ("--alinksec.cluster.migration-action=print-fingerprint".equalsIgnoreCase(arg)) {
                return true;
            }
        }
        return false;
    }
}
