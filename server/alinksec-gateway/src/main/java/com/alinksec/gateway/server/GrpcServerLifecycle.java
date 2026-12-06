package com.alinksec.gateway.server;

import com.alinksec.gateway.rpc.AgentAuthInterceptor;
import com.alinksec.gateway.rpc.AgentChannelImpl;
import com.alinksec.gateway.rpc.EnrollServiceImpl;
import com.alinksec.service.cert.CertService;
import com.alinksec.service.config.AlinkSecProperties;
import io.grpc.Server;
import io.grpc.ServerInterceptors;
import io.grpc.netty.shaded.io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.shaded.io.grpc.netty.NettyServerBuilder;
import io.grpc.netty.shaded.io.netty.handler.ssl.ClientAuth;
import io.grpc.netty.shaded.io.netty.handler.ssl.SslContextBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.SmartLifecycle;
import org.springframework.stereotype.Component;

/**
 * gRPC 服务器（mTLS，设计文档 §6）：
 * - 服务端证书：CertService 首启生成（SAN 覆盖配置接入地址）；
 * - 客户端信任：平台 CA 签发的 Agent 证书；
 * - 生命周期跟随 Spring 容器。
 */
@Component
public class GrpcServerLifecycle implements SmartLifecycle {

    private static final Logger log = LoggerFactory.getLogger(GrpcServerLifecycle.class);

    private final AlinkSecProperties props;
    private final CertService certService;
    private final AgentAuthInterceptor authInterceptor;
    private final EnrollServiceImpl enrollService;
    private final AgentChannelImpl agentChannel;

    private Server server;
    private volatile boolean running;
    @Value("${alinksec.cluster.migration-action:}")
    private String migrationAction = "";

    public GrpcServerLifecycle(AlinkSecProperties props, CertService certService,
                                AgentAuthInterceptor authInterceptor,
                                EnrollServiceImpl enrollService, AgentChannelImpl agentChannel) {
        this.props = props;
        this.certService = certService;
        this.authInterceptor = authInterceptor;
        this.enrollService = enrollService;
        this.agentChannel = agentChannel;
    }

    @Override
    public void start() {
        if (migrationAction != null && !migrationAction.isBlank()) {
            log.info("跳过 gRPC 服务启动（集群配置迁移模式: {}）", migrationAction);
            return;
        }
        try {
            SslContextBuilder sslBuilder = SslContextBuilder.forServer(
                    certService.serverCertFile(), certService.serverKeyFile());
            // 客户端证书校验：平台 CA（含可选过渡 ca-prev.crt / ca-next.crt）签发 + 强制提供
            // Enroll 走一次性 token + nonce，RenewCert 与 Channel 均强校验客户端证书与序列号。
            sslBuilder.trustManager(certService.serverTrustCertificates()).clientAuth(ClientAuth.OPTIONAL);

            server = NettyServerBuilder.forPort(props.getServer().getPort())
                    .sslContext(GrpcSslContexts.configure(sslBuilder).build())
                    .addService(ServerInterceptors.intercept(enrollService, authInterceptor))
                    .addService(ServerInterceptors.intercept(agentChannel, authInterceptor))
                    .build()
                    .start();
            running = true;
            log.info("gRPC 服务已启动: port={} (mTLS)", props.getServer().getPort());
        } catch (Exception e) {
            throw new IllegalStateException("gRPC 服务器启动失败", e);
        }
    }

    @Override
    public void stop() {
        if (server != null) {
            server.shutdown();
            try {
                if (!server.awaitTermination(10, java.util.concurrent.TimeUnit.SECONDS)) {
                    server.shutdownNow();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                server.shutdownNow();
            }
            log.info("gRPC 服务已停止");
        }
        running = false;
    }

    @Override
    public boolean isRunning() {
        return running;
    }
}
