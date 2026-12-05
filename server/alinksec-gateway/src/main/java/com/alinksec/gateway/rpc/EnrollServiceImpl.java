package com.alinksec.gateway.rpc;

import com.alinksec.common.error.ApiException;
import com.alinksec.common.error.ErrorCode;
import com.alinksec.gateway.channel.ConnectionRegistry;
import com.alinksec.proto.EnrollRequest;
import com.alinksec.proto.EnrollResponse;
import com.alinksec.proto.EnrollServiceGrpc;
import com.alinksec.proto.RenewCertRequest;
import com.alinksec.proto.RenewCertResponse;
import com.alinksec.service.enroll.EnrollService;
import io.grpc.Status;
import io.grpc.stub.StreamObserver;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/**
 * 注册与在线换证入口：Enroll 走一次性 token + nonce，RenewCert 走 mTLS 证书强校验。
 */
@Service
public class EnrollServiceImpl extends EnrollServiceGrpc.EnrollServiceImplBase {

    private static final Logger log = LoggerFactory.getLogger(EnrollServiceImpl.class);

    private final EnrollService enrollService;

    public EnrollServiceImpl(EnrollService enrollService) {
        this.enrollService = enrollService;
    }

    @Autowired(required = false)
    public void setConnectionRegistry(ConnectionRegistry registry) {
        if (registry != null) {
            enrollService.setSessionEvictionHook(agentId -> registry.kick(agentId, "agent_identity_recovered"));
        }
    }

    @Override
    public void enroll(EnrollRequest request, StreamObserver<EnrollResponse> responseObserver) {
        try {
            EnrollResponse response = enrollService.enroll(request);
            responseObserver.onNext(response);
            responseObserver.onCompleted();
        } catch (ApiException e) {
            log.warn("注册拒绝: code={} msg={}", e.getErrorCode().code(), e.getMessage());
            responseObserver.onError(Status.INVALID_ARGUMENT
                    .withDescription(e.getErrorCode().code() + " " + e.getMessage())
                    .asRuntimeException());
        } catch (Exception e) {
            log.error("注册内部错误", e);
            responseObserver.onError(Status.INTERNAL
                    .withDescription(ErrorCode.INTERNAL_ERROR.code() + " " + ErrorCode.INTERNAL_ERROR.message())
                    .asRuntimeException());
        }
    }

    @Override
    public void renewCert(RenewCertRequest request, StreamObserver<RenewCertResponse> responseObserver) {
        try {
            RenewCertResponse response = enrollService.renewCert(
                    AgentAuthInterceptor.agentId(), AgentAuthInterceptor.certSerial(), request);
            responseObserver.onNext(response);
            responseObserver.onCompleted();
        } catch (ApiException e) {
            Status status = switch (e.getErrorCode()) {
                case CERT_AGENT_MISMATCH, CERT_REVOKED, AGENT_DISABLED, AGENT_NOT_FOUND -> Status.PERMISSION_DENIED;
                default -> Status.INVALID_ARGUMENT;
            };
            log.warn("在线换证拒绝: agent={} code={} msg={}",
                    AgentAuthInterceptor.agentId(), e.getErrorCode().code(), e.getMessage());
            responseObserver.onError(status
                    .withDescription(e.getErrorCode().code() + " " + e.getMessage())
                    .asRuntimeException());
        } catch (Exception e) {
            log.error("在线换证内部错误", e);
            responseObserver.onError(Status.INTERNAL
                    .withDescription(ErrorCode.INTERNAL_ERROR.code() + " " + ErrorCode.INTERNAL_ERROR.message())
                    .asRuntimeException());
        }
    }
}
