package com.alinksec.gateway.rpc;

import com.alinksec.proto.EnrollServiceGrpc;
import io.grpc.Context;
import io.grpc.Contexts;
import io.grpc.Metadata;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.Status;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import java.security.cert.X509Certificate;
import java.util.Locale;
import java.util.Optional;

/**
 * 从 mTLS 握手证书中提取 CN（= agent_id）与证书序列号放入 gRPC Context，
 * 供 AgentChannelImpl / EnrollServiceImpl 做身份与序列号强校验。无客户端证书的调用（未注册 Enroll）直接拒绝。
 */
@Component
@Order(10)
public class AgentAuthInterceptor implements ServerInterceptor {

    private static final Logger log = LoggerFactory.getLogger(AgentAuthInterceptor.class);

    public static final Context.Key<String> AGENT_ID_KEY = Context.key("alinksec-agent-id");
    public static final Context.Key<String> CERT_SERIAL_KEY = Context.key("alinksec-cert-serial");

    private record ClientCertIdentity(String agentId, String certSerial) {}

    @Override
    public <ReqT, RespT> ServerCall.Listener<ReqT> interceptCall(
            ServerCall<ReqT, RespT> call, Metadata headers, ServerCallHandler<ReqT, RespT> next) {
        // Enroll 用 token + nonce 认证，放行（RenewCert 必须走 mTLS 强校验）
        String fullMethod = call.getMethodDescriptor().getFullMethodName();
        if (EnrollServiceGrpc.getEnrollMethod().getFullMethodName().equals(fullMethod)) {
            return next.startCall(call, headers);
        }
        Optional<ClientCertIdentity> identity = clientCertIdentity(call);
        if (identity.isEmpty()) {
            call.close(Status.UNAUTHENTICATED.withDescription("缺少有效客户端证书"), new Metadata());
            return new ServerCall.Listener<>() {};
        }
        Context ctx = Context.current()
                .withValue(AGENT_ID_KEY, identity.get().agentId())
                .withValue(CERT_SERIAL_KEY, identity.get().certSerial());
        return Contexts.interceptCall(ctx, call, headers, next);
    }

    /** 当前请求的 agent_id（仅在 gRPC 服务端线程内有效） */
    public static String agentId() {
        return AGENT_ID_KEY.get();
    }

    /** 当前请求的客户端证书序列号（小写十六进制，仅在 gRPC 服务端线程内有效） */
    public static String certSerial() {
        return CERT_SERIAL_KEY.get();
    }

    /** 从 TLS 会话提取对端（客户端）证书 CN 与序列号并校验有效期 */
    private static Optional<ClientCertIdentity> clientCertIdentity(ServerCall<?, ?> call) {
        try {
            javax.net.ssl.SSLSession sslSession =
                    call.getAttributes().get(io.grpc.Grpc.TRANSPORT_ATTR_SSL_SESSION);
            if (sslSession == null) {
                return Optional.empty();
            }
            java.security.cert.Certificate[] certs = sslSession.getPeerCertificates();
            if (certs != null && certs.length > 0 && certs[0] instanceof X509Certificate x509) {
                x509.checkValidity();
                Optional<String> cn = extractCn(x509);
                if (cn.isEmpty()) {
                    return Optional.empty();
                }
                String serial = x509.getSerialNumber().toString(16).toLowerCase(Locale.ROOT);
                return Optional.of(new ClientCertIdentity(cn.get(), serial));
            }
        } catch (Exception e) {
            log.debug("证书提取或有效期校验失败: {}", e.getMessage());
        }
        return Optional.empty();
    }

    private static Optional<String> extractCn(X509Certificate cert) {
        String dn = cert.getSubjectX500Principal().getName();
        for (String part : dn.split(",")) {
            String[] kv = part.trim().split("=", 2);
            if (kv.length == 2 && "CN".equalsIgnoreCase(kv[0].trim())) {
                return Optional.of(kv[1].trim());
            }
        }
        return Optional.empty();
    }
}
