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
	deviceListener, err := net.Listen("unix", devicePath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = deviceListener.Close() }()
	go func() {
		if c, err := deviceListener.Accept(); err == nil {
			defer func() { _ = c.Close() }()
			_ = agent.ServeAgent(keyring, c)
		}
	}()

	gate, err := sshgate.New(host, 0, []sshgate.Device{id},
		func(_ context.Context, _ sshgate.Device, pin string) error {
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
	go func() {
		if conn, err := server.Accept(); err == nil {
			_ = gate.ServeConn(ctx, conn)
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
	for path, ep := range map[string]sshgate.Endpoint{sshPath: sshgate.SSHAgent, pgpPath: sshgate.OpenPGP} {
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
