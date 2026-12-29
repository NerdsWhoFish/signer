package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NerdsWhoFish/signer/internal/sshgate"
	"golang.org/x/crypto/ssh"
)

func TestServerInput(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.json")
	cfg := serverConfig{
		Listen: "127.0.0.1:2222", PolicyFile: path, PepperFile: path,
		HostKeyFile: path, RuntimeDir: dir, BundleFile: path, PassphraseFile: path,
		SSHPublicKeyFile: path, Devices: []binding{{User: "fixture", SSH: true}},
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{
		[]byte("{}"), append(bytes.Clone(data), []byte("{}")...),
		bytes.Replace(data, []byte("lifetime"), []byte("unknown"), 1),
		bytes.Replace(data, []byte(path), []byte("relative"), 1),
	} {
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadServer(path); err == nil {
			t.Fatal("accepted invalid config")
		}
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadServer(path); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"0", "-1m", "unknown"} {
		cfg.Lifetime = bad
		if err := cfg.run(t.Context(), ""); err == nil || err.Error() != "invalid session lifetime" {
			t.Fatalf("accepted invalid lifetime %q", bad)
		}
	}
}

func TestServerBindingValidation(t *testing.T) {
	key := func() ssh.PublicKey {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		k, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	host, pub, device := key(), key(), key()
	b := binding{User: "alice", Fingerprint: ssh.FingerprintSHA256(device), SSH: true}
	ids := []sshgate.Device{{User: b.User, Fingerprint: b.Fingerprint}}
	for _, bindings := range [][]binding{
		nil, {b, b}, {{User: "bob", Fingerprint: b.Fingerprint, SSH: true}},
		{{User: b.User, Fingerprint: b.Fingerprint}},
	} {
		if err := (serverConfig{Devices: bindings}).validateBindings(ids, host, pub); err == nil {
			t.Fatal("accepted missing, duplicate or unapproved bindings")
		}
	}
	cfg := serverConfig{Devices: []binding{b}}
	if err := cfg.validateBindings(ids, host, pub); err != nil {
		t.Fatal(err)
	}
	if cfg.validateBindings(ids, device, pub) == nil || cfg.validateBindings(ids, host, device) == nil ||
		cfg.validateBindings(ids, pub, pub) == nil {
		t.Fatal("allowed key reuse")
	}
}

func TestWorkerHandoff(t *testing.T) {
	makeWorker := func() *generation {
		ctx, cancel := context.WithCancel(t.Context())
		return &generation{ctx: ctx, stop: cancel, cleanup: func() error { return nil }}
	}
	first, second := makeWorker(), makeWorker()
	started := make(chan struct{})
	first.ssh = func(ctx context.Context, _ sshgate.Device, _ sshgate.Endpoint, _ io.ReadWriter) {
		close(started)
		<-ctx.Done()
	}
	second.pgp = func(_ context.Context, _ sshgate.Device, _ sshgate.Endpoint, stream io.ReadWriter) {
		_, _ = io.WriteString(stream, "replacement")
	}
	r := workers{active: first}
	go r.dispatch(t.Context(), sshgate.Device{}, sshgate.SSHAgent, new(bytes.Buffer))
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first worker never started")
	}
	if err := r.replace(second); err != nil {
		t.Fatal(err)
	}
	out := new(bytes.Buffer)
	r.dispatch(t.Context(), sshgate.Device{}, sshgate.OpenPGP, out)
	if out.String() != "replacement" {
		t.Fatal("new request missed replacement")
	}
	if err := r.replace(nil); err != nil {
		t.Fatal(err)
	}
}

func TestWorkerExitStopsListener(t *testing.T) {
	agent := make(chan struct{})
	close(agent)
	r := workers{active: &generation{exited: agent}}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := r.serve(ctx, &sshgate.Server{}, l, nil); err == nil || ctx.Err() != nil {
		t.Fatal("worker exit did not stop service")
	}
	if c, err := net.DialTimeout("tcp", l.Addr().String(), time.Second); err == nil {
		_ = c.Close()
		t.Fatal("server still accepting connections")
	}
}
