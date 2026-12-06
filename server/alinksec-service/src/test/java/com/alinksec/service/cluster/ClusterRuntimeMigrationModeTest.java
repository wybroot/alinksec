package com.alinksec.service.cluster;

import com.alinksec.service.baseline.BaselineUpstreamProperties;
import com.alinksec.service.cert.CertService;
import com.alinksec.service.config.AlinkSecProperties;
import com.alinksec.service.config.DatabaseDialect;
import com.alinksec.service.library.LibraryProperties;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.transaction.PlatformTransactionManager;

import javax.sql.DataSource;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;

class ClusterRuntimeMigrationModeTest {

    @TempDir
    Path temp;

    private Path setupSharedDir(String deploymentId) throws Exception {
        Path shared = temp.toRealPath().resolve("shared");
        for (String sub : List.of("certs", "web-tls", "libraries", "signature", "patch", "upgrade")) {
            Files.createDirectories(shared.resolve(sub));
        }
        writePrivate(shared.resolve(".cluster-deployment-id"), deploymentId + "\n");
        writePrivate(shared.resolve("certs/ca.crt"), "ca-cert");
        writePrivate(shared.resolve("certs/ca.key"), "ca-key");
        writePrivate(shared.resolve("certs/server.crt"), "server-cert");
        writePrivate(shared.resolve("certs/server.key"), "server-key");
        writePrivate(shared.resolve("web-tls/server.crt"), "server-cert");
        writePrivate(shared.resolve("web-tls/server.key"), "server-key");
        writePrivate(shared.resolve("jwt.secret"), "0123456789abcdef0123456789abcdef0123456789abcdef");
        return shared;
    }

    private static void writePrivate(Path path, String content) throws Exception {
        Files.writeString(path, content);
        if (Files.getFileStore(path).supportsFileAttributeView("posix")) {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
        }
    }

    private ClusterRuntime createRuntime(Path shared, String deploymentId, boolean enabled, String migrationAction) {
        MockEnvironment env = new MockEnvironment()
                .withProperty("alinksec.cluster.migration-action", migrationAction)
                .withProperty("spring.datasource.url", "jdbc:postgresql://pg-ha:5432/alinksec")
                .withProperty("spring.datasource.username", "alinksec_app");

        return new ClusterRuntime(
                createClusterProps(shared, deploymentId, enabled),
                mock(JdbcTemplate.class),
                mock(PlatformTransactionManager.class),
                mock(DataSource.class),
                mock(CertService.class),
                createAppProps(shared),
                createLibProps(shared),
                new BaselineUpstreamProperties(),
                env,
                mock(RedisLeases.class),
                mock(RabbitTransport.class)
        );
    }

    @Test
    void printFingerprintComputesDeterministicHashWithoutTouchingSqlOrRedis() throws Exception {
        String deploymentId = UUID.randomUUID().toString();
        Path shared = setupSharedDir(deploymentId);

        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        RedisLeases redis = mock(RedisLeases.class);
        RabbitTransport rabbit = mock(RabbitTransport.class);
        ClusterRuntime runtime = new ClusterRuntime(
                createClusterProps(shared, deploymentId, true),
                jdbc,
                mock(PlatformTransactionManager.class),
                mock(DataSource.class),
                mock(CertService.class),
                createAppProps(shared),
                createLibProps(shared),
                new BaselineUpstreamProperties(),
                new MockEnvironment()
                        .withProperty("alinksec.cluster.migration-action", "print-fingerprint")
                        .withProperty("spring.datasource.url", "jdbc:postgresql://pg-ha:5432/alinksec")
                        .withProperty("spring.datasource.username", "alinksec_app"),
                redis,
                rabbit
        );

        runtime.initialize();
        String baseHash = runtime.configurationSha256();
        assertTrue(baseHash.matches("[0-9a-f]{64}"), "expected 64-hex hash");
        assertFalse(runtime.ready());
        assertFalse(Files.exists(shared.resolve(".cluster-probes")));
        verifyNoInteractions(jdbc, redis, rabbit);

        Path prevJwt = shared.resolve("jwt.secret.previous");
        writePrivate(prevJwt, "previous-secret-0123456789abcdef0123456789abcdef");
        ClusterRuntime rotated = createRuntime(shared, deploymentId, true, "print-fingerprint");
        rotated.initialize();
        assertNotEquals(baseHash, rotated.configurationSha256());

        Files.delete(prevJwt);
        ClusterRuntime restored = createRuntime(shared, deploymentId, true, "print-fingerprint");
        restored.initialize();
        assertEquals(baseHash, restored.configurationSha256());
    }

    @Test
    void printFingerprintRejectsDisabledClusterAndMissingMarker() throws Exception {
        String deploymentId = UUID.randomUUID().toString();
        Path shared = setupSharedDir(deploymentId);

        ClusterRuntime disabled = createRuntime(shared, deploymentId, false, "print-fingerprint");
        ClusterUnavailable disabledErr = assertThrows(ClusterUnavailable.class, disabled::initialize);
        assertEquals("cluster_migration_requires_cluster_mode", disabledErr.getMessage());

        Files.delete(shared.resolve(".cluster-deployment-id"));
        ClusterRuntime missingMarker = createRuntime(shared, deploymentId, true, "print-fingerprint");
        ClusterUnavailable markerErr = assertThrows(ClusterUnavailable.class, missingMarker::initialize);
        assertEquals("cluster_shared_directory_not_initialized", markerErr.getMessage());
    }

    private ClusterProperties createClusterProps(Path shared, String deploymentId, boolean enabled) {
        AlinkSecProperties dbProps = new AlinkSecProperties();
        dbProps.getDatabase().setType("postgres");
        ClusterProperties props = new ClusterProperties(new DatabaseDialect(dbProps));
        props.setEnabled(enabled);
        props.setDeploymentId(deploymentId);
        props.setNodeId("node-a");
        props.setSharedDir(shared.toString());
        props.setRedisUri("redis://default:redis-secret-123456@127.0.0.1:6379/0");
        props.setRabbitUri("amqp://alinksec:rabbit-secret-123456@127.0.0.1:5672/%2F");
        return props;
    }

    private AlinkSecProperties createAppProps(Path shared) {
        AlinkSecProperties app = new AlinkSecProperties();
        app.getServer().setPublicHost("cluster.alinksec.test");
        app.getServer().setTlsSans(List.of("localhost", "cluster.alinksec.test"));
        app.getServer().setCertDir(shared.resolve("certs").toString());
        app.getServer().setWebTlsDir(shared.resolve("web-tls").toString());
        app.getSignature().setStorageDir(shared.resolve("signature").toString());
        app.getPatch().setStorageDir(shared.resolve("patch").toString());
        app.getUpgrade().setStorageDir(shared.resolve("upgrade").toString());
        return app;
    }

    private LibraryProperties createLibProps(Path shared) {
        LibraryProperties libs = new LibraryProperties();
        libs.setWorkDir(shared.resolve("libraries").toString());
        return libs;
    }
}
