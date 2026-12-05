package comm

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/alinksec/alinksec-agent/internal/config"
	pb "github.com/alinksec/alinksec-agent/internal/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

type testPKI struct {
	caCert    *x509.Certificate
	caKey     *ecdsa.PrivateKey
	caPEM     []byte
	serverTLS tls.Certificate
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srvPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	srvKeyDER, err := x509.MarshalPKCS8PrivateKey(srvKey)
	if err != nil {
		t.Fatal(err)
	}
	srvKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: srvKeyDER})
	srvTLS, err := tls.X509KeyPair(srvPEM, srvKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return &testPKI{caCert: caCert, caKey: caKey, caPEM: caPEM, serverTLS: srvTLS}
}

func (p *testPKI) issueClient(t *testing.T, agentID string, serial int64) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: agentID},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})
	return
}

func (p *testPKI) signCSR(t *testing.T, agentID string, csrPEM []byte, serial int64) []byte {
	t.Helper()
	block, _ := pem.Decode(csrPEM)
	if block == nil {
		t.Fatal("missing CSR PEM block")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatalf("invalid CSR signature: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: agentID},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, csr.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

type mockEnrollServer struct {
	pb.UnimplementedEnrollServiceServer
	pki    *testPKI
	mu     sync.Mutex
	nonces []string
	tokens []string
	failOn int
	calls  int
}

func (s *mockEnrollServer) Enroll(_ context.Context, req *pb.EnrollRequest) (*pb.EnrollResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	s.nonces = append(s.nonces, req.GetNonce())
	s.tokens = append(s.tokens, req.GetEnrollToken())
	if s.calls == s.failOn {
		return nil, errors.New("simulated lost enroll response")
	}
	certPEM, keyPEM := s.pki.issueClient(s.tOrNil(), "agent-123", int64(100+s.calls))
	return &pb.EnrollResponse{
		AgentId:    "agent-123",
		ClientCert: certPEM,
		ClientKey:  keyPEM,
		CaCert:     string(s.pki.caPEM),
		CertSerial: "65",
	}, nil
}

func (s *mockEnrollServer) tOrNil() *testing.T { return &testing.T{} }

func TestEnsureEnrolledReusesPendingNonceOnRetryAndReEnrollReplacesCerts(t *testing.T) {
	pki := newTestPKI(t)
	srv := &mockEnrollServer{pki: pki, failOn: 1}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{pki.serverTLS},
		MinVersion:   tls.VersionTLS12,
	})))
	pb.RegisterEnrollServiceServer(gs, srv)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)

	workDir := t.TempDir()
	caPath := filepath.Join(workDir, "enroll-ca.crt")
	if err := os.WriteFile(caPath, pki.caPEM, 0600); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		ServerAddr:         lis.Addr().String(),
		ServerNameOverride: "localhost",
		EnrollToken:        "ENROLL-TEST-1",
		EnrollCAFile:       caPath,
		HeartbeatInterval:  time.Second,
	}
	c, err := New(cfg, workDir, slog.Default())
	if err != nil {
		t.Fatal(err)
	}

	if err := c.EnsureEnrolled(context.Background()); err == nil {
		t.Fatal("expected first enroll call to fail due to simulated lost response")
	}
	if _, err := os.Stat(filepath.Join(workDir, "state.yml")); !os.IsNotExist(err) {
		t.Fatalf("expected state.yml not created before enroll succeeds, got err=%v", err)
	}
	firstNonce, err := loadPendingEnrollNonce(workDir)
	if err != nil || firstNonce == "" {
		t.Fatalf("expected pending enroll nonce persisted to enroll.nonce, got %q err=%v", firstNonce, err)
	}

	// Reload state from disk to simulate restart before retry
	c2, err := New(cfg, workDir, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	if err := c2.EnsureEnrolled(context.Background()); err != nil {
		t.Fatalf("retry EnsureEnrolled failed: %v", err)
	}
	if remaining, err := loadPendingEnrollNonce(workDir); err != nil || remaining != "" {
		t.Fatalf("expected enroll.nonce cleared after success, got %q err=%v", remaining, err)
	}
	if _, err := os.Stat(pendingEnrollNoncePath(workDir)); !os.IsNotExist(err) {
		t.Fatalf("expected enroll.nonce file removed after success, got err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(workDir, "state.yml")); err != nil {
		t.Fatalf("expected state.yml created after enroll success: %v", err)
	}
	if c2.state.AgentID != "agent-123" || !CertsExist(workDir) {
		t.Fatal("expected agent_id and certs persisted after retry")
	}
	if len(srv.nonces) != 2 || srv.nonces[0] != firstNonce || srv.nonces[1] != firstNonce {
		t.Fatalf("expected identical nonce across lost-response retry, got %v", srv.nonces)
	}

	// ReEnroll replaces certificates using a fresh nonce
	oldCert, _, _ := certPaths(workDir)
	beforeBytes, err := os.ReadFile(oldCert)
	if err != nil {
		t.Fatal(err)
	}
	if err := c2.ReEnroll(context.Background(), "REENROLL-RECOVERY-1", ""); err != nil {
		t.Fatalf("ReEnroll failed: %v", err)
	}
	afterBytes, err := os.ReadFile(oldCert)
	if err != nil {
		t.Fatal(err)
	}
	if string(beforeBytes) == string(afterBytes) {
		t.Fatal("expected ReEnroll to replace client certificate")
	}
	if len(srv.nonces) != 3 || srv.nonces[2] == firstNonce || srv.tokens[2] != "REENROLL-RECOVERY-1" {
		t.Fatalf("expected fresh nonce and recovery token on ReEnroll, got nonces=%v tokens=%v", srv.nonces, srv.tokens)
	}
}

func TestRotateCertCommandGeneratesCSRPersistsCertAndTriggersReconnect(t *testing.T) {
	oldNow := nowUnixMilli
	t.Cleanup(func() { nowUnixMilli = oldNow })
	fixedNow := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC).UnixMilli()
	nowUnixMilli = func() int64 { return fixedNow }

	pki := newTestPKI(t)
	workDir := t.TempDir()
	initCert, initKey := pki.issueClient(t, "agent-rotate-1", 10)
	if err := saveCertsAtomic(workDir, initCert, initKey, pki.caPEM); err != nil {
		t.Fatal(err)
	}

	c := persistentTestClient(t, workDir)
	c.state.AgentID = "agent-rotate-1"
	if err := c.state.Save(workDir); err != nil {
		t.Fatal(err)
	}

	reconnected := make(chan struct{}, 1)
	c.setReconnect(func() {
		select {
		case reconnected <- struct{}{}:
		default:
		}
	})

	// Expired deadline must fail without calling renewCertFn
	renewCalls := 0
	c.renewCertFn = func(_ context.Context, _ *pb.RenewCertRequest) (*pb.RenewCertResponse, error) {
		renewCalls++
		return nil, nil
	}
	expiredAcks := c.handleCommand(&pb.Command{
		CmdId: "cmd-rotate-expired",
		Payload: &pb.Command_AgentControl{AgentControl: &pb.CmdAgentControl{
			Action:                 pb.CmdAgentControl_ROTATE_CERT,
			RotationId:             "rot-expired",
			DispatchDeadlineUnixMs: fixedNow - 1,
		}},
	}, nil, context.Background())
	if len(expiredAcks) < 2 || expiredAcks[1].GetStage() != pb.RptAck_FAILED || renewCalls != 0 {
		t.Fatalf("expected expired ROTATE_CERT to fail closed without RPC, got %+v calls=%d", expiredAcks, renewCalls)
	}

	// Valid deadline generates EC P-256 CSR, persists new cert/key, writes durable ACK, and reconnects
	var capturedCSR []byte
	c.renewCertFn = func(_ context.Context, req *pb.RenewCertRequest) (*pb.RenewCertResponse, error) {
		renewCalls++
		if req.GetAgentId() != "agent-rotate-1" || req.GetRotationId() != "rot-valid" || len(req.GetNonce()) < 16 {
			return nil, errors.New("unexpected RenewCertRequest fields")
		}
		capturedCSR = req.GetCsrPem()
		newCert := pki.signCSR(t, req.GetAgentId(), capturedCSR, 999)
		return &pb.RenewCertResponse{
			AgentId:    req.GetAgentId(),
			ClientCert: newCert,
			CaCert:     string(pki.caPEM),
			CertSerial: "3e7",
		}, nil
	}

	acks := c.handleCommand(&pb.Command{
		CmdId: "cmd-rotate-valid",
		Payload: &pb.Command_AgentControl{AgentControl: &pb.CmdAgentControl{
			Action:                 pb.CmdAgentControl_ROTATE_CERT,
			RotationId:             "rot-valid",
			DispatchDeadlineUnixMs: fixedNow + 60_000,
		}},
	}, nil, context.Background())
	if len(acks) != 2 || acks[1].GetStage() != pb.RptAck_DONE || renewCalls != 1 {
		t.Fatalf("expected DONE ACK after CSR rotation, got %+v calls=%d", acks, renewCalls)
	}

	certPath, keyPath, _ := certPaths(workDir)
	loadedCert, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	loadedKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tls.X509KeyPair(loadedCert, loadedKey); err != nil {
		t.Fatalf("persisted rotated cert/key pair invalid: %v", err)
	}
	if string(loadedKey) == string(initKey) {
		t.Fatal("expected ROTATE_CERT to generate a new private key locally")
	}

	select {
	case <-reconnected:
	case <-time.After(2 * time.Second):
		t.Fatal("expected ROTATE_CERT to trigger channel reconnect for immediate activation")
	}

	// Replay of same cmd_id returns durable DONE without repeating rotation RPC
	replay := c.handleCommand(&pb.Command{
		CmdId: "cmd-rotate-valid",
		Payload: &pb.Command_AgentControl{AgentControl: &pb.CmdAgentControl{
			Action:                 pb.CmdAgentControl_ROTATE_CERT,
			RotationId:             "rot-valid",
			DispatchDeadlineUnixMs: fixedNow + 60_000,
		}},
	}, nil, context.Background())
	if len(replay) != 1 || replay[0].GetStage() != pb.RptAck_DONE || renewCalls != 1 {
		t.Fatalf("expected idempotent replay without second rotation RPC, got %+v calls=%d", replay, renewCalls)
	}
}
