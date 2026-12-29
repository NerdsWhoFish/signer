//go:build darwin || linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NerdsWhoFish/signer/internal/sshgate"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func testPinentry(t *testing.T, output string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "pinentry")
	script := "#!/bin/sh\ncat >/dev/null\nprintf '%s' '" + output + "'\n"
	if err := os.WriteFile(bin, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	return bin
}

func TestHiddenPrompt(t *testing.T) {
	const ready = "OK ready\nOK\nOK\n"
	for _, output := range []string{"ERR canceled\n", "D 012345\n", "D other!\nOK\n", "D 012345\nERR cancel\n", "D 123456\nD 654321\nOK\n"} {
		if pin, err := pinentry(t.Context(), testPinentry(t, ready+output)); err == nil || pin != nil {
			t.Fatal("accepted malformed or incomplete PIN response")
		}
	}
}

type proofAgent struct {
	agent.Agent
	request chan struct{}
	release chan struct{}
	proofs  atomic.Int32
}

func (s *proofAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	s.proofs.Add(1)
	if s.request != nil {
		close(s.request)
		<-s.release
	}
	return s.Agent.Sign(key, data)
}

func TestClientCLI(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "client-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	keyring := agent.NewKeyring()
	generate := func(name string) ssh.Signer {
		t.Helper()
		_, raw, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key, err := ssh.NewSignerFromKey(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), ssh.MarshalAuthorizedKey(key.PublicKey()), 0600); err != nil {
			t.Fatal(err)
		}
		if name != "host" {
			if err := keyring.Add(agent.AddedKey{PrivateKey: raw}); err != nil {
				t.Fatal(err)
			}
		}
		return key
	}
	host := generate("host")
	generate("other")
	device := generate("device")
	id := sshgate.Device{User: "fixture", Fingerprint: ssh.FingerprintSHA256(device.PublicKey())}
	if _, err := selectDevice(keyring, host.PublicKey()); err == nil {
		t.Fatal("fell back to an unrelated key")
	}
	devicePath := filepath.Join(dir, "agent")
	startAgent := func(a agent.Agent) func() {
		t.Helper()
		l, err := net.Listen("unix", devicePath)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				defer func() { _ = c.Close() }()
				go func() { _ = agent.ServeAgent(a, c) }()
			}
		}()
		shutdown := func() {
			_ = l.Close()
			<-done
		}
		t.Cleanup(shutdown)
		return shutdown
	}
	stalled := &proofAgent{Agent: keyring, request: make(chan struct{}), release: make(chan struct{})}
	defer close(stalled.release)
	stopStalled := startAgent(stalled)
	proof, interrupt := context.WithCancel(ctx)
	defer interrupt()
	signer, err := openDevice(proof, devicePath, device.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := signer.Sign(rand.Reader, []byte("fixture"))
		result <- err
	}()
	select {
	case <-stalled.request:
		interrupt()
	case <-ctx.Done():
		t.Fatal("agent never received signature request")
	}
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("stalled device signed")
		}
	case <-time.After(time.Second):
		t.Fatal("device proof ignored cancellation")
	}
	stopStalled()
	stopOriginal := startAgent(keyring)
	replacement := &proofAgent{Agent: keyring}

	var prompts atomic.Int32
	gate, err := sshgate.New(host, 0, []sshgate.Device{id},
		func(_ context.Context, _ sshgate.Device, pin string) error {
			prompts.Add(1)
			if pin != "012345" {
				return errPrompt
			}
			return nil
		}, func(_ context.Context, _ sshgate.Device, ep sshgate.Endpoint, rw io.ReadWriter) {
			_, _ = io.WriteString(rw, string(ep))
		})
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Lock(id)
	server, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	first := make(chan net.Conn, 1)
	go func() {
		for {
			conn, err := server.Accept()
			if err != nil {
				return
			}
			go func() { _ = gate.ServeConn(ctx, conn) }()
			select {
			case first <- conn:
			default:
			}
		}
	}()

	pin := testPinentry(t, "OK ready\nOK\nOK\nS PINENTRY_LAUNCHED 1\nD 012345\nOK\nOK closing connection\n")
	sshPath, pgpPath := filepath.Join(dir, "ssh"), filepath.Join(dir, "pgp")
	args := []string{"signer", "client", "--server", server.Addr().String(), "--user", id.User,
		"--host-key", filepath.Join(dir, "host"), "--device-key", filepath.Join(dir, "device"),
		"--device-agent", devicePath, "--pinentry", pin, "--ssh-socket", sshPath, "--pgp-socket", pgpPath}
	run, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- command(nil).Run(run, args) }()
	for i, path := range []string{sshPath, pgpPath} {
		ep := sshgate.SSHAgent
		if i == 1 {
			ep = sshgate.OpenPGP
			stopOriginal()
			startAgent(replacement)
			_ = (<-first).Close()
		}
		for {
			conn, err := net.Dial("unix", path)
			if err == nil {
				got, err := io.ReadAll(conn)
				_ = conn.Close()
				if err != nil || string(got) != string(ep) {
					t.Fatalf("wrong endpoint or failed login: %q %v", got, err)
				}
				break
			}
			select {
			case err := <-done:
				t.Fatalf("client stopped: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	if replacement.proofs.Load() != 1 {
		t.Fatal("replacement agent did not sign exactly one proof")
	}
	if prompts.Load() != 1 {
		t.Fatal("reconnect failed to resume the existing unlock")
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{sshPath, pgpPath} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("client socket left behind")
		}
	}
}
