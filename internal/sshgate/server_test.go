package sshgate_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/NerdsWhoFish/signer/internal/sshgate"
	"golang.org/x/crypto/ssh"
)

type fixture struct {
	server *sshgate.Server
	addr   string
	host   ssh.Signer
	key    ssh.Signer
	raw    ed25519.PrivateKey
	second ssh.Signer
	id     sshgate.Device
}

func signer(t *testing.T) (ssh.Signer, ed25519.PrivateKey) {
	t.Helper()
	_, raw, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewSignerFromKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return k, raw
}

func newGate(t *testing.T, lifetime time.Duration) *fixture {
	t.Helper()
	host, _ := signer(t)
	key, raw := signer(t)
	second, _ := signer(t)
	verify := func(_ context.Context, _ sshgate.Device, pin string) error {
		if pin != "fixture" {
			return errors.New("invalid test PIN")
		}
		return nil
	}
	// Returning the deadline lets clients compare two actual SSH handshakes
	// without relying on a narrow timing window.
	serve := func(ctx context.Context, id sshgate.Device, ep sshgate.Endpoint, rw io.ReadWriter) {
		expiry, _ := ctx.Deadline()
		if _, err := fmt.Fprintf(rw, "%s %s %s %d\n", id.User, id.Fingerprint, ep, expiry.UnixNano()); err != nil {
			return
		}
		_, _ = io.Copy(rw, rw)
	}
	id := sshgate.Device{User: "alice", Fingerprint: ssh.FingerprintSHA256(key.PublicKey())}
	other := sshgate.Device{User: "alice", Fingerprint: ssh.FingerprintSHA256(second.PublicKey())}
	s, err := sshgate.New(host, lifetime, []sshgate.Device{id, other}, verify, serve)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.Revoke(id)
		s.Revoke(other)
	})
	return &fixture{server: s, host: host, key: key, raw: raw, second: second, id: id}
}

func start(t *testing.T, lifetime time.Duration) *fixture {
	return startWithTransport(t, lifetime, nil)
}

func startWithTransport(t *testing.T, lifetime time.Duration, first chan<- net.Conn) *fixture {
	t.Helper()
	f := newGate(t, lifetime)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = l.Close()
	})
	ctx := t.Context()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _ = f.server.ServeConn(ctx, c) }()
			if first != nil {
				first <- c
				first = nil
			}
		}
	}()
	f.addr = l.Addr().String()
	return f
}

func (f *fixture) dial(user string, key ssh.Signer, answer ssh.KeyboardInteractiveChallenge) (*ssh.Client, error) {
	methods := []ssh.AuthMethod{ssh.PublicKeys(key)}
	if answer != nil {
		methods = append(methods, ssh.KeyboardInteractive(answer))
	}
	return ssh.Dial("tcp", f.addr, &ssh.ClientConfig{
		User: user, Auth: methods, Timeout: 3 * time.Second,
		HostKeyCallback: ssh.FixedHostKey(f.host.PublicKey()),
	})
}

func correct(_ string, _ string, questions []string, echo []bool) ([]string, error) {
	if len(questions) != 1 || len(echo) != 1 || echo[0] {
		return nil, errors.New("expected a single hidden prompt")
	}
	return []string{"fixture"}, nil
}

func (f *fixture) connect(t *testing.T, answer ssh.KeyboardInteractiveChallenge) *ssh.Client {
	t.Helper()
	c, err := f.dial("alice", f.key, answer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func (f *fixture) reject(t *testing.T, user string, key ssh.Signer, answer ssh.KeyboardInteractiveChallenge) {
	t.Helper()
	if c, err := f.dial(user, key, answer); err == nil {
		_ = c.Close()
		t.Fatal("unexpected login")
	}
}

func (f *fixture) open(t *testing.T, c *ssh.Client, path string) (net.Conn, time.Time) {
	t.Helper()
	stream, err := c.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stream.Close() })
	var user, fingerprint, endpoint string
	var ns int64
	if _, err := fmt.Fscanln(stream, &user, &fingerprint, &endpoint, &ns); err != nil {
		t.Fatal(err)
	}
	if user != "alice" || fingerprint != f.id.Fingerprint || endpoint != path {
		t.Fatalf("unexpected handler binding: %q %q %q", user, fingerprint, endpoint)
	}
	return stream, time.Unix(0, ns)
}

func disconnected(t *testing.T, c *ssh.Client) {
	t.Helper()
	done := make(chan struct{})
	go func() { _ = c.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("transport survived lock or expiry")
	}
}

func TestUnapprovedDevicesNeverReachPIN(t *testing.T) {
	f := start(t, 0)
	f.connect(t, correct)
	unknown, _ := signer(t)
	unexpected := func(string, string, []string, []bool) ([]string, error) {
		t.Error("offered a PIN challenge without device approval")
		return []string{"fixture"}, nil
	}
	f.reject(t, "alice", unknown, unexpected)
	f.reject(t, "bob", f.key, unexpected)
	f.server.Revoke(f.id)
	f.reject(t, "alice", f.key, unexpected)
}

// Simulate a device agent returning a cached proof on a fresh handshake.
type staleProof struct {
	ssh.Signer
	proof  *ssh.Signature
	reused bool
}

func (s *staleProof) Sign(random io.Reader, data []byte) (*ssh.Signature, error) {
	if s.proof != nil {
		s.reused = true
		return s.proof, nil
	}
	sig, err := s.Signer.Sign(random, data)
	s.proof = sig
	return sig, err
}

func TestPreviousProofCannotResumeUnlockedDevice(t *testing.T) {
	f := start(t, 0)
	device := &staleProof{Signer: f.key}
	first, err := f.dial(f.id.User, device, correct)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Close() }()
	f.reject(t, f.id.User, device, func(string, string, []string, []bool) ([]string, error) {
		t.Error("PIN requested after stale proof")
		return nil, errors.New("unexpected prompt")
	})
	if !device.reused {
		t.Fatal("second handshake never requested the device proof")
	}
	f.open(t, f.connect(t, nil), "/signer/ssh")
}

func TestDeviceBindingAndLock(t *testing.T) {
	f := start(t, 0)
	f.reject(t, "alice", f.key, nil)
	f.reject(t, "alice", f.key, func(string, string, []string, []bool) ([]string, error) {
		return []string{"incorrect"}, nil
	})
	before := time.Now()
	c := f.connect(t, correct)
	_, deadline := f.open(t, c, "/signer/ssh")
	if deadline.Before(before.Add(12*time.Hour)) || deadline.After(time.Now().Add(12*time.Hour)) {
		t.Fatal("default expiry must be 12 hours after unlock")
	}
	f.reject(t, "alice", f.second, nil)
	other, err := f.dial("alice", f.second, correct)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	f.server.Lock(f.id)
	disconnected(t, c)
	f.reject(t, "alice", f.key, nil)
	next := f.connect(t, correct)
	f.server.Revoke(f.id)
	disconnected(t, next)
	f.reject(t, "alice", f.key, correct)
	stream, err := other.Dial("unix", "/signer/ssh")
	if err != nil {
		t.Fatalf("revocation affected another device: %v", err)
	}
	_ = stream.Close()
}

func TestDeadlineClosesEveryTransport(t *testing.T) {
	f := start(t, time.Second)
	first := f.connect(t, correct)
	stream, initial := f.open(t, first, "/signer/ssh")
	second := f.connect(t, nil)
	_, resumed := f.open(t, second, "/signer/openpgp")
	if !initial.Equal(resumed) {
		t.Fatal("reconnect moved the deadline")
	}
	go func() {
		for {
			if _, err := stream.Write([]byte{1}); err != nil {
				return
			}
			if _, err := io.ReadFull(stream, make([]byte, 1)); err != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	disconnected(t, first)
	if time.Now().Before(initial) {
		t.Fatal("active tunnel stopped early")
	}
	disconnected(t, second)
	f.reject(t, "alice", f.key, nil)
	f.connect(t, correct)
}

func TestLockInvalidatesInFlightPrompt(t *testing.T) {
	f := start(t, 0)
	prompted := false
	f.reject(t, "alice", f.key, func(string, string, []string, []bool) ([]string, error) {
		prompted = true
		f.server.Lock(f.id)
		return []string{"fixture"}, nil
	})
	if !prompted {
		t.Fatal("expected PIN prompt")
	}
}

func TestDenyOtherChannels(t *testing.T) {
	f := start(t, 0)
	c := f.connect(t, correct)
	if _, err := c.NewSession(); err == nil {
		t.Fatal("shell session allowed")
	}
	if _, err := c.Dial("tcp", "127.0.0.1:22"); err == nil {
		t.Fatal("TCP forwarding allowed")
	}
	if _, err := c.Dial("unix", "/signer/../S.gpg-agent"); err == nil {
		t.Fatal("arbitrary path allowed")
	}
	if _, _, err := c.OpenChannel("direct-streamlocal@openssh.com", []byte{1}); err == nil {
		t.Fatal("malformed channel allowed")
	}
	if ok, _, err := c.SendRequest("streamlocal-forward@openssh.com", true, nil); err != nil || ok {
		t.Fatalf("unexpected reverse forwarding result: %t, %v", ok, err)
	}
	f.open(t, c, "/signer/openpgp")
}
