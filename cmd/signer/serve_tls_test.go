package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NerdsWhoFish/signer/internal/sshgate"
	"golang.org/x/crypto/ssh"
)

type proxyTestCert struct {
	certificate *x509.Certificate
	key         ed25519.PrivateKey
	certPEM     []byte
	keyPEM      []byte
}

func issueProxyTestCert(t *testing.T, parent *proxyTestCert, usage x509.ExtKeyUsage) proxyTestCert {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if parent == nil {
		template.IsCA = true
		template.KeyUsage |= x509.KeyUsageCertSign
		parent = &proxyTestCert{certificate: template, key: key}
	} else {
		template.ExtKeyUsage = []x509.ExtKeyUsage{usage}
		template.DNSNames = []string{"signer.internal"}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent.certificate, pub, parent.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return proxyTestCert{
		certificate: cert, key: key,
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}),
	}
}

func writeProxyTestTLS(t *testing.T, dir string, ca, server proxyTestCert) {
	t.Helper()
	for name, data := range map[string][]byte{"ca.crt": ca.certPEM, "tls.crt": server.certPEM, "tls.key": server.keyPEM} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestProxyTLSConfig(t *testing.T) {
	dir := t.TempDir()
	ca := issueProxyTestCert(t, nil, 0)
	server := issueProxyTestCert(t, &ca, x509.ExtKeyUsageServerAuth)
	for _, tc := range []struct {
		name string
		file string
		data []byte
	}{
		{name: "missing client CA", file: "ca.crt"},
		{name: "missing server certificate", file: "tls.crt"},
		{name: "missing server key", file: "tls.key"},
		{name: "malformed client CA", file: "ca.crt", data: []byte("not a certificate")},
		{name: "untrusted leaf as CA", file: "ca.crt", data: server.certPEM},
		{name: "mismatched key pair", file: "tls.key", data: ca.keyPEM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeProxyTestTLS(t, dir, ca, server)
			path := filepath.Join(dir, tc.file)
			var err error
			if tc.data == nil {
				err = os.Remove(path)
			} else {
				err = os.WriteFile(path, tc.data, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := loadProxyTLS(dir); err == nil {
				t.Fatal("accepted invalid proxy TLS configuration")
			}
		})
	}
}

func TestProxyTLSListener(t *testing.T) {
	serverCA := issueProxyTestCert(t, nil, 0)
	proxyCA := issueProxyTestCert(t, nil, 0)
	server := issueProxyTestCert(t, &serverCA, x509.ExtKeyUsageServerAuth)
	proxy := issueProxyTestCert(t, &proxyCA, x509.ExtKeyUsageClientAuth)
	other := issueProxyTestCert(t, &serverCA, x509.ExtKeyUsageClientAuth)
	dir := t.TempDir()
	writeProxyTestTLS(t, dir, proxyCA, server)
	config, err := loadProxyTLS(dir)
	if err != nil {
		t.Fatal(err)
	}
	plainConfig, err := loadProxyTLS("")
	if err != nil {
		t.Fatal(err)
	}

	sshSigner := func(key proxyTestCert) ssh.Signer {
		t.Helper()
		s, err := ssh.NewSignerFromKey(key.key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	host, device := sshSigner(serverCA), sshSigner(proxyCA)
	id := sshgate.Device{User: "alice", Fingerprint: ssh.FingerprintSHA256(device.PublicKey())}
	pass := func(context.Context, sshgate.Device, string) error { return nil }
	gate, err := sshgate.New(host, time.Minute, []sshgate.Device{id}, pass,
		func(context.Context, sshgate.Device, sshgate.Endpoint, io.ReadWriter) {})
	if err != nil {
		t.Fatal(err)
	}
	startListener := func(settings *tls.Config) net.Addr {
		t.Helper()
		l, err := listenServer("127.0.0.1:0", settings)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		r := workers{active: &generation{}}
		go func() { done <- r.serve(ctx, gate, l, nil) }()
		t.Cleanup(func() {
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
		})
		return l.Addr()
	}
	secure, plain := startListener(config), startListener(plainConfig)
	roots := x509.NewCertPool()
	roots.AddCert(serverCA.certificate)
	withProxy := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: "signer.internal"}
	proxyPair, err := tls.X509KeyPair(proxy.certPEM, proxy.keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	withProxy.Certificates = []tls.Certificate{proxyPair}
	missing := withProxy.Clone()
	missing.Certificates = nil
	untrusted := withProxy.Clone()
	otherPair, err := tls.X509KeyPair(other.certPEM, other.keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	untrusted.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &otherPair, nil }
	older := withProxy.Clone()
	older.MinVersion, older.MaxVersion = tls.VersionTLS12, tls.VersionTLS12

	for _, tc := range []struct {
		name   string
		addr   net.Addr
		config *tls.Config
		device ssh.Signer
		want   bool
	}{
		{"direct SSH denied", secure, nil, device, false},
		{"missing client certificate", secure, missing, device, false},
		{"untrusted client certificate", secure, untrusted, device, false},
		{"TLS 1.2 denied", secure, older, device, false},
		{"proxy still needs device approval", secure, withProxy, sshSigner(other), false},
		{"authenticated proxy and approved SSH device", secure, withProxy, device, true},
		{"default permits plain SSH", plain, nil, device, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.DialTimeout("tcp", tc.addr.String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if tc.config != nil {
				conn = tls.Client(conn, tc.config)
			}
			client, _, _, err := ssh.NewClientConn(conn, tc.addr.String(), &ssh.ClientConfig{
				User: "alice", HostKeyCallback: ssh.FixedHostKey(host.PublicKey()),
				Auth: []ssh.AuthMethod{
					ssh.PublicKeys(tc.device), ssh.KeyboardInteractive(func(_, _ string, _ []string, _ []bool) ([]string, error) {
						return []string{"123456"}, nil
					}),
				},
			})
			if client != nil {
				_ = client.Close()
			}
			if (err == nil) != tc.want {
				t.Fatalf("SSH login success = %t, want %t (%v)", err == nil, tc.want, err)
			}
		})
	}
}
