package com.alinksec.service.cert;

import com.alinksec.service.config.AlinkSecProperties;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.ByteArrayInputStream;
import java.io.StringReader;
import java.io.StringWriter;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Date;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CertServiceTest {

    @TempDir Path temp;

    @Test
    void newChainIdentifiesKeysAndPreservesMaterialOnRestart() throws Exception {
        AlinkSecProperties props = initialized("fresh");
        var before = materialSnapshot(props);
        var service = new CertService(props);
        service.init();
        assertMaterialUnchanged(before);

        X509Certificate ca = service.caCert();
        byte[] issuerId = assertSubjectKeyIdentifier(ca);
        assertTrue(ca.getBasicConstraints() >= 0);
        assertTrue(ca.getKeyUsage()[5]);
        X509Certificate server = parseCert(Files.readString(service.serverCertFile().toPath()));
        assertLeaf(server, ca, issuerId, KeyPurposeId.id_kp_serverAuth);
        var client = parseCert(service.issueClientCert("agent-test").certPem());
        assertLeaf(client, ca, issuerId, KeyPurposeId.id_kp_clientAuth);
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void restoredCaUsesExistingIdentifierOrDerivesMissingOneWithoutRewritingCa(boolean customId) throws Exception {
        var props = new AlinkSecProperties();
        Path dir = Files.createDirectory(temp.resolve("certs"));
        props.getServer().setCertDir(dir.toString());
        props.getServer().setWebTlsDir(temp.resolve("web").toString());
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        var keys = generator.generateKeyPair();
        var name = new X500Name("CN=Restored CA");
        long now = System.currentTimeMillis();
        var builder = new JcaX509v3CertificateBuilder(name, BigInteger.ONE,
                new Date(now - 60_000), new Date(now + 86_400_000), name, keys.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        var utils = new JcaX509ExtensionUtils();
        var expected = customId ? utils.createTruncatedSubjectKeyIdentifier(keys.getPublic())
                : utils.createSubjectKeyIdentifier(keys.getPublic());
        if (customId) builder.addExtension(Extension.subjectKeyIdentifier, false, expected);
        try (var cert = new JcaPEMWriter(Files.newBufferedWriter(dir.resolve("ca.crt")));
             var key = new JcaPEMWriter(Files.newBufferedWriter(dir.resolve("ca.key")))) {
            cert.writeObject(builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(keys.getPrivate())));
            key.writeObject(keys.getPrivate());
        }
        var before = materialSnapshot(props);
        var service = new CertService(props);
        service.init();
        assertLeaf(parseCert(Files.readString(service.serverCertFile().toPath())), service.caCert(),
                expected.getKeyIdentifier(), KeyPurposeId.id_kp_serverAuth);
        var client = parseCert(service.issueClientCert("agent-restored").certPem());
        assertLeaf(client, service.caCert(), expected.getKeyIdentifier(), KeyPurposeId.id_kp_clientAuth);
        assertMaterialUnchanged(before);
    }

    private static X509Certificate parseCert(String pem) throws Exception {
        return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(
                new ByteArrayInputStream(pem.getBytes(StandardCharsets.UTF_8)));
    }

    private static byte[] assertSubjectKeyIdentifier(X509Certificate cert) throws Exception {
        var extensions = new JcaX509CertificateHolder(cert).getExtensions();
        assertNotNull(extensions.getExtension(Extension.subjectKeyIdentifier));
        assertFalse(extensions.getExtension(Extension.subjectKeyIdentifier).isCritical());
        var id = SubjectKeyIdentifier.fromExtensions(extensions).getKeyIdentifier();
        assertArrayEquals(new JcaX509ExtensionUtils().createSubjectKeyIdentifier(cert.getPublicKey()).getKeyIdentifier(), id);
        return id;
    }

    private static void assertLeaf(X509Certificate cert, X509Certificate ca, byte[] issuerId,
                                   KeyPurposeId purpose) throws Exception {
        cert.verify(ca.getPublicKey());
        assertEquals(-1, cert.getBasicConstraints());
        assertEquals(List.of(purpose.getId()), cert.getExtendedKeyUsage());
        assertSubjectKeyIdentifier(cert);
        var extensions = new JcaX509CertificateHolder(cert).getExtensions();
        assertNotNull(extensions.getExtension(Extension.authorityKeyIdentifier));
        assertFalse(extensions.getExtension(Extension.authorityKeyIdentifier).isCritical());
        assertArrayEquals(issuerId, AuthorityKeyIdentifier.fromExtensions(extensions).getKeyIdentifier());
    }

    @Test
    void rejectsMismatchedCaKeyBeforeIssuingCertificatesOrPublishingTls() throws Exception {
        AlinkSecProperties original = initialized("original");
        AlinkSecProperties other = initialized("other");
        Path certs = Path.of(original.getServer().getCertDir());
        Files.copy(Path.of(other.getServer().getCertDir(), "ca.key"), certs.resolve("ca.key"),
                java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        var before = materialSnapshot(original);

        assertThrows(IllegalStateException.class, () -> new CertService(original).init());
        assertMaterialUnchanged(before);
    }

    @Test
    void rejectsCaRestoreThatDoesNotMatchExistingServerCertificate() throws Exception {
        AlinkSecProperties original = initialized("original");
        AlinkSecProperties other = initialized("other");
        Path certs = Path.of(original.getServer().getCertDir());
        for (String name : List.of("ca.crt", "ca.key")) {
            Files.copy(Path.of(other.getServer().getCertDir(), name), certs.resolve(name),
                    java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        }
        var before = materialSnapshot(original);

        assertThrows(IllegalStateException.class, () -> new CertService(original).init());
        assertMaterialUnchanged(before);
    }

    private AlinkSecProperties initialized(String name) throws Exception {
        AlinkSecProperties props = new AlinkSecProperties();
        props.getServer().setCertDir(temp.resolve(name).resolve("certs").toString());
        props.getServer().setWebTlsDir(temp.resolve(name).resolve("web-tls").toString());
        new CertService(props).init();
        return props;
    }

    private static java.util.Map<Path, byte[]> materialSnapshot(AlinkSecProperties props) throws Exception {
        var result = new java.util.HashMap<Path, byte[]>();
        try (var files = Files.walk(Path.of(props.getServer().getCertDir()).getParent())) {
            for (Path file : files.filter(Files::isRegularFile).toList()) result.put(file, Files.readAllBytes(file));
        }
        return result;
    }

    private static void assertMaterialUnchanged(java.util.Map<Path, byte[]> before) throws Exception {
        for (var entry : before.entrySet()) assertArrayEquals(entry.getValue(), Files.readAllBytes(entry.getKey()));
    }

    @Test
    void rejectsMissingPlaceholderAndMalformedDeploymentAddresses() {
        for (String host : List.of("", "192.168.1.100", "127.0.0.1", "0.0.0.0",
                "999.1.1.1", "192.168.01.2", "bad_host", "2001:db8::1")) {
            assertThrows(IllegalArgumentException.class, () -> CertService.validatePublicHost(host), host);
        }
        assertDoesNotThrow(() -> CertService.validatePublicHost("192.168.56.10"));
        assertDoesNotThrow(() -> CertService.validatePublicHost("security.example.test"));
    }

    @Test
    void validatesAddressBeforeCreatingCertificateAndRejectsStaleSan() throws Exception {
        AlinkSecProperties props = new AlinkSecProperties();
        Path certs = temp.resolve("certs");
        props.getServer().setCertDir(certs.toString());
        props.getServer().setWebTlsDir(temp.resolve("web-tls").toString());
        props.getServer().setPublicHost("192.168.1.100");
        props.getServer().setTlsSans(List.of("localhost", "192.168.1.100"));

        assertThrows(IllegalArgumentException.class, () -> new CertService(props).init());
        assertFalse(Files.exists(certs));

        props.getServer().setPublicHost("192.168.56.10");
        props.getServer().setTlsSans(List.of("localhost", "192.168.56.10"));
        new CertService(props).init();
        assertTrue(Files.isRegularFile(certs.resolve("server.crt")));
        assertTrue(Files.readString(certs.resolve("ca.key")).startsWith("-----BEGIN PRIVATE KEY-----"));
        assertDoesNotThrow(() -> new CertService(props).init());

        try (PEMParser parser = new PEMParser(new StringReader(Files.readString(certs.resolve("ca.key"))));
             StringWriter output = new StringWriter();
             JcaPEMWriter writer = new JcaPEMWriter(output)) {
            writer.writeObject(new JcaPEMKeyConverter().getPrivateKey((PrivateKeyInfo) parser.readObject()));
            writer.flush();
            Files.writeString(certs.resolve("ca.key"), output.toString());
        }
        assertTrue(Files.readString(certs.resolve("ca.key")).startsWith("-----BEGIN EC PRIVATE KEY-----"));
        CertService restored = new CertService(props);
        restored.init();
        var issued = restored.issueClientCert("agent-test");
        var cert = parseCert(issued.certPem());
        cert.verify(restored.caCert().getPublicKey());
        try (PEMParser parser = new PEMParser(new StringReader(issued.keyPem()))) {
            var keyInfo = (PrivateKeyInfo) parser.readObject();
            var key = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(keyInfo.getEncoded()));
            byte[] challenge = "client-key-round-trip".getBytes(StandardCharsets.UTF_8);
            Signature signature = Signature.getInstance("SHA256withECDSA");
            signature.initSign(key);
            signature.update(challenge);
            byte[] signed = signature.sign();
            signature.initVerify(cert.getPublicKey());
            signature.update(challenge);
            assertTrue(signature.verify(signed));
        }

        props.getServer().setPublicHost("192.168.56.11");
        props.getServer().setTlsSans(List.of("localhost", "192.168.56.11"));
        assertThrows(IllegalStateException.class, () -> new CertService(props).init());
    }

    @Test
    void loadsValidTransitionCaBundleAndRejectsNonCaTransitionFile() throws Exception {
        AlinkSecProperties primary = initialized("ca-primary");
        AlinkSecProperties secondary = initialized("ca-secondary");
        Path primaryCerts = Path.of(primary.getServer().getCertDir());
        Files.copy(Path.of(secondary.getServer().getCertDir(), "ca.crt"), primaryCerts.resolve("ca-prev.crt"));

        CertService service = new CertService(primary);
        service.init();
        assertEquals(2, service.trustedCaCerts().size());
        assertEquals(1, service.caStatus().get("transitionCaCount"));
        assertTrue(service.trustedCaBundlePem().contains(Files.readString(primaryCerts.resolve("ca.crt")).trim()));
        assertTrue(service.trustedCaBundlePem().contains(Files.readString(primaryCerts.resolve("ca-prev.crt")).trim()));

        // Placing a non-CA leaf certificate in ca-next.crt must fail startup cleanly.
        Files.copy(primaryCerts.resolve("server.crt"), primaryCerts.resolve("ca-next.crt"));
        IllegalStateException err = assertThrows(IllegalStateException.class, () -> new CertService(primary).init());
        assertTrue(err.getMessage().contains("transition_ca_not_ca"));
    }

    @Test
    void signsValidEcP256CsrWithEnforcedAgentSubjectAndRejectsTamperedOrRsaCsr() throws Exception {
        AlinkSecProperties props = initialized("csr");
        CertService service = new CertService(props);
        service.init();

        KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
        ecGen.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = ecGen.generateKeyPair();
        var csrBuilder = new JcaPKCS10CertificationRequestBuilder(new X500Name("CN=spoofed-agent"), kp.getPublic());
        var csr = csrBuilder.build(new JcaContentSignerBuilder("SHA256withECDSA")
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .build(kp.getPrivate()));
        StringWriter sw = new StringWriter();
        try (JcaPEMWriter pem = new JcaPEMWriter(sw)) {
            pem.writeObject(csr);
        }
        byte[] csrPem = sw.toString().getBytes(StandardCharsets.UTF_8);

        var issued = service.issueClientCertFromCsr("agent-expected-1", csrPem);
        assertTrue(issued.keyPem() == null);
        assertTrue(issued.expiresAtMs() > System.currentTimeMillis());
        var cert = parseCert(issued.certPem());
        assertLeaf(cert, service.caCert(), assertSubjectKeyIdentifier(service.caCert()), KeyPurposeId.id_kp_clientAuth);
        assertArrayEquals(kp.getPublic().getEncoded(), cert.getPublicKey().getEncoded());
        assertTrue(cert.getSubjectX500Principal().getName().contains("CN=agent-expected-1"));
        assertFalse(cert.getSubjectX500Principal().getName().contains("spoofed-agent"));

        // Tampered CSR bytes must be rejected
        byte[] tampered = sw.toString().replace("A", "B").getBytes(StandardCharsets.UTF_8);
        assertThrows(Exception.class, () -> service.issueClientCertFromCsr("agent-expected-1", tampered));

        // RSA CSR must be rejected
        KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
        rsaGen.initialize(2048);
        KeyPair rsaKp = rsaGen.generateKeyPair();
        var rsaCsr = new JcaPKCS10CertificationRequestBuilder(new X500Name("CN=agent-expected-1"), rsaKp.getPublic())
                .build(new JcaContentSignerBuilder("SHA256withRSA").build(rsaKp.getPrivate()));
        StringWriter rsaSw = new StringWriter();
        try (JcaPEMWriter pem = new JcaPEMWriter(rsaSw)) {
            pem.writeObject(rsaCsr);
        }
        assertThrows(IllegalArgumentException.class,
                () -> service.issueClientCertFromCsr("agent-expected-1", rsaSw.toString().getBytes(StandardCharsets.UTF_8)));
    }
}
