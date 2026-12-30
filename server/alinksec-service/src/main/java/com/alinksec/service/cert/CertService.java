package com.alinksec.service.cert;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.util.io.pem.PemObject;
import org.springframework.stereotype.Service;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileWriter;
import java.io.IOException;
import java.io.StringReader;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Date;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import com.alinksec.service.config.AlinkSecProperties;

import jakarta.annotation.PostConstruct;

/**
 * 平台 PKI（设计文档 §6）：
 * - 首次启动生成平台自签 CA（EC P-256，10 年），落盘 certDir；
 * - 生成服务端证书（SAN 覆盖配置的接入地址）；
 * - Enroll 时为 Agent 签发客户端证书（CN=agent_id，10 年）。
 * 私钥以 PKCS#8 PEM 明文落盘（M1 单机私有部署；M2 可接入 KMS/加密盘）。
 */
@Service
public class CertService {

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private final AlinkSecProperties props;
    @org.springframework.beans.factory.annotation.Value("${alinksec.cluster.enabled:false}")
    private boolean clusterEnabled;
    @org.springframework.beans.factory.annotation.Value("${alinksec.cluster.shared-dir:}")
    private String clusterSharedDir;
    @org.springframework.beans.factory.annotation.Value("${alinksec.cluster.deployment-id:}")
    private String clusterDeploymentId;
    private X509Certificate caCert;
    private java.security.PrivateKey caPrivateKey;
    private X509Certificate serverCert;
    private List<X509Certificate> transitionCaCerts = List.of();

    public CertService(AlinkSecProperties props) {
        this.props = props;
    }

    @PostConstruct
    void init() throws Exception {
        String publicHost = props.getServer().getPublicHost();
        if (publicHost != null && !publicHost.isBlank()) {
            validatePublicHost(publicHost);
            if (props.getServer().getTlsSans().stream().noneMatch(publicHost::equalsIgnoreCase)) {
                throw new IllegalArgumentException("server TLS SANs do not include public host: " + publicHost);
            }
        }
        Path dir = Paths.get(props.getServer().getCertDir());
        if (clusterEnabled) {
            Path root=com.alinksec.service.cluster.ClusterFiles.root(clusterSharedDir,clusterDeploymentId);
            com.alinksec.service.cluster.ClusterFiles.directory(root,dir.toString());
            com.alinksec.service.cluster.ClusterFiles.directory(root,props.getServer().getWebTlsDir());
            for (String name : java.util.List.of("ca.crt", "ca.key", "server.crt", "server.key")) {
                if (!Files.isRegularFile(dir.resolve(name), java.nio.file.LinkOption.NOFOLLOW_LINKS))
                    throw new IllegalStateException("cluster_requires_initialized_shared_pki");
            }
        }
        Files.createDirectories(dir);
        if (Files.exists(dir.resolve("ca.crt"))) {
            loadCa(dir);
        } else {
            createCa(dir);
        }
        if (Files.exists(dir.resolve("server.crt"))) {
            loadServer(dir);
        } else {
            createServer(dir);
        }
        if (publicHost != null && !publicHost.isBlank() && !certificateContains(publicHost)) {
            throw new IllegalStateException("existing server certificate SAN does not include public host: "
                    + publicHost + "; restore the certificate with the documented TLS recovery procedure");
        }
        if(clusterEnabled) {
            Path web=Paths.get(props.getServer().getWebTlsDir());
            for(String name:java.util.List.of("server.crt","server.key")) {
                if(!Files.isRegularFile(web.resolve(name),java.nio.file.LinkOption.NOFOLLOW_LINKS)
                        || Files.mismatch(dir.resolve(name),web.resolve(name))!=-1)
                    throw new IllegalStateException("cluster_requires_initialized_shared_web_tls");
            }
        } else publishWebTls(dir);
        transitionCaCerts = loadTransitionCas(dir);
    }

    static void validatePublicHost(String host) {
        String normalized = host == null ? "" : host.toLowerCase(Locale.ROOT);
        if (host == null || host.isBlank() || !host.equals(host.trim())
                || normalized.equals("localhost") || normalized.equals("alinksec-server")
                || normalized.equals("192.168.1.100")) {
            throw new IllegalArgumentException("HOST_IP must be a configured Agent-reachable IPv4 or DNS name");
        }
        if (host.matches("[0-9.]+")) {
            String[] parts = host.split("\\.", -1);
            if (parts.length != 4) {
                throw new IllegalArgumentException("HOST_IP is not a valid IPv4 address: " + host);
            }
            for (String part : parts) {
                if (part.isEmpty() || part.length() > 3 || (part.length() > 1 && part.charAt(0) == '0')) {
                    throw new IllegalArgumentException("HOST_IP is not a valid IPv4 address: " + host);
                }
                int octet = Integer.parseInt(part);
                if (octet > 255) {
                    throw new IllegalArgumentException("HOST_IP is not a valid IPv4 address: " + host);
                }
            }
            int first = Integer.parseInt(parts[0]);
            if (first == 0 || first == 127 || first >= 224) {
                throw new IllegalArgumentException("HOST_IP must be Agent-reachable: " + host);
            }
        } else if (host.length() > 253 || !host.matches(
                "(?i)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*")) {
            throw new IllegalArgumentException("HOST_IP is not a valid IPv4 or DNS name: " + host);
        }
    }

    private boolean certificateContains(String host) throws java.security.cert.CertificateParsingException {
        var names = serverCert.getSubjectAlternativeNames();
        if (names == null) {
            return false;
        }
        return names.stream().anyMatch(name -> (Integer.valueOf(2).equals(name.get(0))
                || Integer.valueOf(7).equals(name.get(0)))
                && host.equalsIgnoreCase(String.valueOf(name.get(1))));
    }

    public X509Certificate caCert() { return caCert; }

    public List<X509Certificate> trustedCaCerts() {
        List<X509Certificate> list = new ArrayList<>();
        if (caCert != null) {
            list.add(caCert);
        }
        if (transitionCaCerts != null) {
            for (X509Certificate extra : transitionCaCerts) {
                if (extra != null && list.stream().noneMatch(existing -> java.util.Arrays.equals(
                        safeEncoded(existing), safeEncoded(extra)))) {
                    list.add(extra);
                }
            }
        }
        return List.copyOf(list);
    }

    public X509Certificate[] serverTrustCertificates() {
        return trustedCaCerts().toArray(X509Certificate[]::new);
    }

    public String trustedCaBundlePem() {
        StringBuilder out = new StringBuilder();
        try {
            for (X509Certificate cert : trustedCaCerts()) {
                out.append(toPem(cert));
            }
            return out.toString();
        } catch (IOException e) {
            throw new IllegalStateException("读取平台 CA 链失败", e);
        }
    }

    public Map<String, Object> caStatus() {
        Map<String, Object> status = new LinkedHashMap<>();
        if (caCert != null) {
            status.put("activeSerial", normalizeSerial(caCert.getSerialNumber()));
            status.put("activeSubject", caCert.getSubjectX500Principal().getName());
            status.put("activeNotBeforeMs", caCert.getNotBefore().getTime());
            status.put("activeNotAfterMs", caCert.getNotAfter().getTime());
            status.put("activeSha256", sha256Hex(safeEncoded(caCert)));
        }
        List<Map<String, Object>> transitions = new ArrayList<>();
        if (transitionCaCerts != null) {
            for (X509Certificate cert : transitionCaCerts) {
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("serial", normalizeSerial(cert.getSerialNumber()));
                item.put("subject", cert.getSubjectX500Principal().getName());
                item.put("notAfterMs", cert.getNotAfter().getTime());
                item.put("sha256", sha256Hex(safeEncoded(cert)));
                transitions.add(item);
            }
        }
        status.put("transitionCaCount", transitions.size());
        status.put("transitionCas", transitions);
        return status;
    }

    public File serverCertFile() { return Paths.get(props.getServer().getCertDir(), "server.crt").toFile(); }

    public File serverKeyFile() { return Paths.get(props.getServer().getCertDir(), "server.key").toFile(); }

    /**
     * 为 Agent 签发客户端证书（CN=agent_id），返回 [cert, key, serial, expiresAtMs]。
     */
    public IssuedCert issueClientCert(String agentId) throws Exception {
        KeyPair keyPair = newKeyPair();
        X509Certificate cert = signClientCertificate(agentId, keyPair.getPublic());
        return new IssuedCert(toPem(cert),
                toPem(new PemObject("PRIVATE KEY", keyPair.getPrivate().getEncoded())),
                normalizeSerial(cert.getSerialNumber()),
                cert.getNotAfter().getTime());
    }

    /**
     * 校验 Agent 上报的 PKCS#10 CSR（仅限 EC P-256 + 有效签名），由服务端强制重写 Subject CN=agentId 与 clientAuth EKU 签发证书。
     */
    public IssuedCert issueClientCertFromCsr(String agentId, byte[] csrPem) throws Exception {
        if (agentId == null || agentId.isBlank()) {
            throw new IllegalArgumentException("agent_id 不能为空");
        }
        if (csrPem == null || csrPem.length == 0 || csrPem.length > 16_384) {
            throw new IllegalArgumentException("CSR 大小无效");
        }
        PKCS10CertificationRequest csr;
        try (PEMParser parser = new PEMParser(new StringReader(new String(csrPem, StandardCharsets.UTF_8)))) {
            Object parsed = parser.readObject();
            if (!(parsed instanceof PKCS10CertificationRequest req) || parser.readObject() != null) {
                throw new IllegalArgumentException("无效 PKCS#10 CSR");
            }
            csr = req;
        }
        JcaPKCS10CertificationRequest jcaCsr = new JcaPKCS10CertificationRequest(csr).setProvider(BouncyCastleProvider.PROVIDER_NAME);
        PublicKey publicKey = jcaCsr.getPublicKey();
        if (!(publicKey instanceof ECPublicKey ecKey)
                || ecKey.getParams() == null
                || ecKey.getParams().getCurve().getField().getFieldSize() != 256) {
            throw new IllegalArgumentException("CSR 公钥必须为 EC P-256");
        }
        if (!csr.isSignatureValid(new JcaContentVerifierProviderBuilder()
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .build(publicKey))) {
            throw new IllegalArgumentException("CSR 签名验证失败");
        }
        X509Certificate cert = signClientCertificate(agentId, publicKey);
        return new IssuedCert(toPem(cert), null, normalizeSerial(cert.getSerialNumber()), cert.getNotAfter().getTime());
    }

    private X509Certificate signClientCertificate(String agentId, PublicKey publicKey) throws Exception {
        X500Name subject = new X500Name("CN=" + agentId + ", O=ALinkSec, OU=Agent");
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                caCert, newSerial(), notBefore(), notAfter(props.getServer().getAgentCertDays()), subject, publicKey);
        return signLeaf(builder, publicKey, KeyPurposeId.id_kp_clientAuth);
    }

    private X509Certificate signLeaf(JcaX509v3CertificateBuilder builder, PublicKey publicKey,
                                     KeyPurposeId purpose) throws Exception {
        var identifiers = new JcaX509ExtensionUtils();
        builder.addExtension(Extension.subjectKeyIdentifier, false, identifiers.createSubjectKeyIdentifier(publicKey));
        // Prefer the active CA's SKI, deriving the identifier from its public key for legacy CAs.
        builder.addExtension(Extension.authorityKeyIdentifier, false, identifiers.createAuthorityKeyIdentifier(caCert));
        builder.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(purpose));
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withECDSA").build(caPrivateKey);
        return new JcaX509CertificateConverter().getCertificate(builder.build(signer));
    }

    public record IssuedCert(String certPem, String keyPem, String serial, long expiresAtMs) {
        public IssuedCert(String certPem, String keyPem, String serial) {
            this(certPem, keyPem, serial, 0L);
        }
    }

    public static String normalizeSerial(BigInteger serial) {
        return serial == null ? "" : serial.toString(16).toLowerCase(Locale.ROOT);
    }

    public static String normalizeSerial(String serial) {
        return serial == null ? "" : serial.trim().toLowerCase(Locale.ROOT);
    }

    /* ==================== 内部 ==================== */

    private void createCa(Path dir) throws Exception {
        KeyPair keyPair = newKeyPair();
        X500Name subject = new X500Name("CN=ALinkSec Platform CA, O=ALinkSec");
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                subject, newSerial(), notBefore(), notAfter(3650), subject, keyPair.getPublic());
        builder.addExtension(Extension.subjectKeyIdentifier, false,
                new JcaX509ExtensionUtils().createSubjectKeyIdentifier(keyPair.getPublic()));
        builder.addExtension(Extension.basicConstraints, true,
                new org.bouncycastle.asn1.x509.BasicConstraints(true));
        builder.addExtension(Extension.keyUsage, true,
                new org.bouncycastle.asn1.x509.KeyUsage(
                        org.bouncycastle.asn1.x509.KeyUsage.keyCertSign | org.bouncycastle.asn1.x509.KeyUsage.cRLSign));
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withECDSA").build(keyPair.getPrivate());
        caCert = new JcaX509CertificateConverter().getCertificate(builder.build(signer));
        caPrivateKey = keyPair.getPrivate();
        writePem(dir.resolve("ca.crt"), caCert);
        writePem(dir.resolve("ca.key"), caPrivateKey);
    }

    private void createServer(Path dir) throws Exception {
        KeyPair keyPair = newKeyPair();
        X500Name subject = new X500Name("CN=alinksec-server, O=ALinkSec");
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                caCert, newSerial(), notBefore(), notAfter(3650), subject, keyPair.getPublic());
        org.bouncycastle.asn1.x509.GeneralNames names = buildSans();
        builder.addExtension(Extension.subjectAlternativeName, false, names);
        serverCert = signLeaf(builder, keyPair.getPublic(), KeyPurposeId.id_kp_serverAuth);
        writePem(dir.resolve("server.crt"), serverCert);
        writePem(dir.resolve("server.key"), keyPair.getPrivate());
    }

    private void loadCa(Path dir) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        try (FileInputStream in = new FileInputStream(dir.resolve("ca.crt").toFile())) {
            caCert = (X509Certificate) cf.generateCertificate(in);
        }
        try (PEMParser parser = new PEMParser(new StringReader(Files.readString(dir.resolve("ca.key"))))) {
            Object key = parser.readObject();
            JcaPEMKeyConverter converter = new JcaPEMKeyConverter();
            if (key instanceof PEMKeyPair pair) {
                var curve = SubjectPublicKeyInfo.getInstance(caCert.getPublicKey().getEncoded())
                        .getAlgorithm().getParameters();
                var info = new PrivateKeyInfo(
                        new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, curve),
                        pair.getPrivateKeyInfo().parsePrivateKey());
                caPrivateKey = converter.getPrivateKey(info);
            } else if (key instanceof PrivateKeyInfo info) {
                caPrivateKey = converter.getPrivateKey(info);
            } else {
                throw new IllegalStateException("unsupported CA private key format");
            }
        }
        // A mixed restore must fail before the CA signs any Agent certificate.
        byte[] challenge = new byte[32];
        new SecureRandom().nextBytes(challenge);
        try {
            var signature = java.security.Signature.getInstance("SHA256withECDSA");
            signature.initSign(caPrivateKey);
            signature.update(challenge);
            byte[] signed = signature.sign();
            signature.initVerify(caCert.getPublicKey());
            signature.update(challenge);
            if (!signature.verify(signed)) throw new java.security.SignatureException("CA key mismatch");
        } catch (java.security.GeneralSecurityException failure) {
            throw new IllegalStateException("CA certificate and private key do not match; restore matching PKI backup", failure);
        }
    }

    private void loadServer(Path dir) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        try (FileInputStream in = new FileInputStream(dir.resolve("server.crt").toFile())) {
            serverCert = (X509Certificate) cf.generateCertificate(in);
        }
        try {
            serverCert.verify(caCert.getPublicKey());
        } catch (java.security.GeneralSecurityException failure) {
            throw new IllegalStateException("Server certificate is not signed by configured CA; restore matching PKI backup", failure);
        }
    }

    /** Shares only the leaf certificate and its key with the HTTPS reverse proxy. */
    private void publishWebTls(Path certDir) throws IOException {
        Path webTlsDir = Paths.get(props.getServer().getWebTlsDir());
        Files.createDirectories(webTlsDir);
        copyAtomically(certDir.resolve("server.crt"), webTlsDir.resolve("server.crt"));
        copyAtomically(certDir.resolve("server.key"), webTlsDir.resolve("server.key"));
    }

    private static void copyAtomically(Path source, Path destination) throws IOException {
        Path temporary = Files.createTempFile(destination.getParent(),".tls-",".tmp");
        try {
            Files.copy(source, temporary, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            if(Files.getFileStore(temporary).supportsFileAttributeView("posix"))
                Files.setPosixFilePermissions(temporary,java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
            try {
                Files.move(temporary, destination, java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                        java.nio.file.StandardCopyOption.ATOMIC_MOVE);
            } catch (java.nio.file.AtomicMoveNotSupportedException ignored) {
                Files.move(temporary, destination, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            }
        } finally { Files.deleteIfExists(temporary); }
    }

    private org.bouncycastle.asn1.x509.GeneralNames buildSans() {
        var list = new java.util.ArrayList<org.bouncycastle.asn1.x509.GeneralName>();
        for (String san : props.getServer().getTlsSans()) {
            if (san.contains(":") && !san.contains(".")) {
                list.add(new org.bouncycastle.asn1.x509.GeneralName(org.bouncycastle.asn1.x509.GeneralName.iPAddress, san));
            } else if (san.matches("\\d+\\.\\d+\\.\\d+\\.\\d+")) {
                list.add(new org.bouncycastle.asn1.x509.GeneralName(org.bouncycastle.asn1.x509.GeneralName.iPAddress, san));
            } else {
                list.add(new org.bouncycastle.asn1.x509.GeneralName(org.bouncycastle.asn1.x509.GeneralName.dNSName, san));
            }
        }
        return new org.bouncycastle.asn1.x509.GeneralNames(list.toArray(new org.bouncycastle.asn1.x509.GeneralName[0]));
    }

    private static KeyPair newKeyPair() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom());
        return gen.generateKeyPair();
    }

    private static BigInteger newSerial() {
        return new BigInteger(63, new SecureRandom());
    }

    private static Date notBefore() { return new Date(System.currentTimeMillis() - 60_000L); }

    private static Date notAfter(int days) { return new Date(System.currentTimeMillis() + days * 24L * 3600 * 1000); }

    private static String toPem(Object obj) throws IOException {
        var sw = new java.io.StringWriter();
        try (JcaPEMWriter pem = new JcaPEMWriter(sw)) {
            pem.writeObject(obj);
        }
        return sw.toString();
    }

    private static List<X509Certificate> loadTransitionCas(Path dir) throws Exception {
        List<X509Certificate> loaded = new ArrayList<>();
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        for (String name : List.of("ca-prev.crt", "ca-next.crt")) {
            Path file = dir.resolve(name);
            if (!Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
                continue;
            }
            if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) || Files.size(file) == 0 || Files.size(file) > 65_536) {
                throw new IllegalStateException("transition_ca_file_invalid:" + name);
            }
            byte[] raw = Files.readAllBytes(file);
            Collection<? extends Certificate> certs;
            try (ByteArrayInputStream in = new ByteArrayInputStream(raw)) {
                certs = cf.generateCertificates(in);
            }
            if (certs == null || certs.isEmpty() || certs.size() > 4) {
                throw new IllegalStateException("transition_ca_bundle_invalid:" + name);
            }
            for (Certificate cert : certs) {
                if (!(cert instanceof X509Certificate x509) || x509.getBasicConstraints() < 0) {
                    throw new IllegalStateException("transition_ca_not_ca:" + name);
                }
                loaded.add(x509);
            }
        }
        return List.copyOf(loaded);
    }

    private static byte[] safeEncoded(X509Certificate cert) {
        try {
            return cert.getEncoded();
        } catch (Exception e) {
            return new byte[0];
        }
    }

    private static String sha256Hex(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (Exception e) {
            return "";
        }
    }

    private static void writePem(Path path, Object obj) throws IOException {
        if(obj instanceof PrivateKey) {
            try {Files.createFile(path,java.nio.file.attribute.PosixFilePermissions.asFileAttribute(java.nio.file.attribute.PosixFilePermissions.fromString("rw-------")));}
            catch(UnsupportedOperationException ignored) {Files.createFile(path);}
        }
        try (JcaPEMWriter pem = new JcaPEMWriter(new FileWriter(path.toFile()))) {
            if (obj instanceof PrivateKey key) {
                pem.writeObject(new PemObject("PRIVATE KEY", key.getEncoded()));
            } else {
                pem.writeObject(obj);
            }
        }
    }

}
