package policy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/NerdsWhoFish/signer/internal/sshgate"
	"golang.org/x/crypto/ssh"
)

const testPIN = "010203"

func testKey(t *testing.T) ssh.Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func openStore(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path, [32]byte{1})
	check(t, err)
	t.Cleanup(func() { check(t, s.Close()) })
	return s
}

func approve(t *testing.T, s *Store, k ssh.Signer) sshgate.Device {
	t.Helper()
	check(t, s.Approve("alice", k.PublicKey()))
	return sshgate.Device{User: "alice", Fingerprint: ssh.FingerprintSHA256(k.PublicKey())}
}

func TestPINAndPepper(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.db")
	if _, err := Open(path, [32]byte{}); err == nil {
		t.Fatal("accepted empty pepper")
	}
	s := openStore(t, path)
	key := testKey(t)
	if err := s.Approve("alice", key.PublicKey()); err == nil {
		t.Fatal("created account implicitly")
	}
	for _, bad := range []string{"", "12345", "12345x", "1234567890123"} {
		if err := s.SetPIN("alice", bad); err == nil {
			t.Fatal("accepted invalid PIN")
		}
	}
	check(t, s.SetPIN("alice", testPIN))
	id := approve(t, s, key)
	check(t, s.SetPIN("alice", "090909"))
	if s.verify(t.Context(), id, testPIN) == nil {
		t.Fatal("old PIN still works")
	}
	check(t, s.verify(t.Context(), id, "090909"))
	check(t, s.Close())
	if _, err := Open(path, [32]byte{2}); err == nil {
		t.Fatal("opened database with wrong pepper")
	}
	reopened := openStore(t, path)
	check(t, reopened.verify(t.Context(), id, "090909"))
}

func TestConcurrentFailuresSurviveRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.db")
	s := openStore(t, path)
	check(t, s.SetPIN("alice", testPIN))
	key := testKey(t)
	id := approve(t, s, key)
	other := approve(t, s, testKey(t))
	now := time.Now()
	s.now = func() time.Time { return now }
	ctx := t.Context()
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			if s.verify(ctx, id, "999999") == nil {
				t.Error("accepted wrong PIN")
			}
		})
	}
	wg.Wait()
	check(t, s.Close())

	reopened := openStore(t, path)
	reopened.now = func() time.Time { return now }
	approve(t, reopened, key)
	now = now.Add(15*time.Minute - time.Second)
	if reopened.verify(ctx, id, testPIN) == nil {
		t.Fatal("device lockout was lost")
	}
	check(t, reopened.verify(ctx, other, testPIN))
	now = now.Add(time.Second)
	check(t, reopened.verify(ctx, id, testPIN))
}

func TestAccountLimitAcrossDevices(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.db")
	s := openStore(t, path)
	check(t, s.SetPIN("alice", testPIN))
	a := approve(t, s, testKey(t))
	b := approve(t, s, testKey(t))
	c := approve(t, s, testKey(t))
	for _, id := range []sshgate.Device{a, b} {
		for range 5 {
			if s.verify(t.Context(), id, "999999") == nil {
				t.Fatal("accepted wrong PIN")
			}
		}
	}
	check(t, s.Close())
	reopened := openStore(t, path)
	if reopened.verify(t.Context(), c, testPIN) == nil {
		t.Fatal("third device bypassed account lockout")
	}
	check(t, reopened.SetPIN("alice", "123456"))
	check(t, reopened.verify(t.Context(), c, "123456"))
}

func TestRevokeWhileConnected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.db")
	s := openStore(t, path)
	check(t, s.SetPIN("alice", testPIN))
	device, host := testKey(t), testKey(t)
	id := approve(t, s, device)
	start := func(s *Store) string {
		gate, err := s.Bind(host, 0, func(context.Context, sshgate.Device, sshgate.Endpoint, io.ReadWriter) {})
		check(t, err)
		l, err := net.Listen("tcp", "127.0.0.1:0")
		check(t, err)
		t.Cleanup(func() { _ = l.Close() })
		ctx := t.Context()
		go func() {
			conn, err := l.Accept()
			if err == nil {
				_ = gate.ServeConn(ctx, conn)
			}
		}()
		return l.Addr().String()
	}
	prompts := 0
	cfg := &ssh.ClientConfig{
		User: "alice", HostKeyCallback: ssh.FixedHostKey(host.PublicKey()), Timeout: 3 * time.Second,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(device), ssh.KeyboardInteractive(func(string, string, []string, []bool) ([]string, error) {
			prompts++
			return []string{testPIN}, nil
		})},
	}
	c, err := ssh.Dial("tcp", start(s), cfg)
	check(t, err)
	defer func() { _ = c.Close() }()
	if !errors.Is(s.Approve("alice", testKey(t).PublicKey()), errLive) || !errors.Is(s.SetPIN("alice", "777777"), errLive) {
		t.Fatal("changed approvals or PIN while serving")
	}
	check(t, s.Revoke(id))
	closed := make(chan struct{})
	go func() { _ = c.Wait(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("revoked session still connected")
	}
	check(t, s.Close())
	if next, err := ssh.Dial("tcp", start(openStore(t, path)), cfg); err == nil {
		_ = next.Close()
		t.Fatal("revoked key was accepted after restart")
	}
	if prompts != 1 {
		t.Fatal("revoked key reached the PIN prompt")
	}
}
