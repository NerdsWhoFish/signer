//go:build darwin || linux

package worker_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NerdsWhoFish/signer/internal/sshgate"
	"github.com/NerdsWhoFish/signer/internal/worker"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func newKey(t *testing.T) ssh.Signer {
	t.Helper()
	_, raw, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewSignerFromKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func listen(t *testing.T, network, addr string) net.Listener {
	t.Helper()
	l, err := net.Listen(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func socket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "signer-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "agent")
}

func connect(t *testing.T, ctx context.Context, serve sshgate.ServeAgent, id sshgate.Device) agent.ExtendedAgent {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	go func() {
		defer func() { _ = server.Close() }()
		serve(ctx, id, sshgate.SSHAgent, server)
	}()
	return agent.NewClient(client)
}

func gitInput(namespace, hash string, size int) []byte {
	return append([]byte("SSHSIG"), ssh.Marshal(struct {
		Namespace string
		Reserved  string
		Hash      string
		Digest    []byte
	}{namespace, "", hash, make([]byte, size)})...)
}

const hostBound = "publickey-hostbound-v00@openssh.com"

func loginInput(key ssh.PublicKey, method string, host []byte) []byte {
	data := ssh.Marshal(struct {
		Session []byte
		Message byte
		User    string
		Service string
		Method  string
		Signed  byte
		Algo    string
		Key     []byte
	}{make([]byte, 32), 50, "alice", "ssh-connection", method, 1, key.Type(), key.Marshal()})
	if host != nil {
		data = append(data, ssh.Marshal(struct{ Host []byte }{host})...)
	}
	return data
}

func TestSSHRestrictions(t *testing.T) {
	key := newKey(t).PublicKey()
	other := newKey(t).PublicKey()
	id := sshgate.Device{User: "alice", Fingerprint: ssh.FingerprintSHA256(other)}
	path := socket(t)
	for _, b := range []worker.SSHBinding{{Socket: path, Key: other}, {Socket: path}, {Socket: "relative", Key: key}} {
		if _, err := worker.NewSSH(map[sshgate.Device]worker.SSHBinding{id: b}); err == nil {
			t.Fatal("accepted invalid binding")
		}
	}
	bindings := map[sshgate.Device]worker.SSHBinding{id: {Socket: path, Key: key}}
	serve, err := worker.NewSSH(bindings)
	if err != nil {
		t.Fatal(err)
	}
	delete(bindings, id)
	list := []byte{0, 0, 0, 1, 11}
	for _, tc := range []struct {
		id    sshgate.Device
		ep    sshgate.Endpoint
		frame []byte
	}{
		{sshgate.Device{User: "bob", Fingerprint: id.Fingerprint}, sshgate.SSHAgent, list},
		{sshgate.Device{User: id.User, Fingerprint: "unknown"}, sshgate.SSHAgent, list},
		{id, sshgate.OpenPGP, list},
		{id, sshgate.SSHAgent, []byte{0, 0, 0, 0}},
		{id, sshgate.SSHAgent, []byte{0, 0, 0, 2, 11}},
		{id, sshgate.SSHAgent, []byte{0, 1, 0, 0}},
	} {
		out := new(bytes.Buffer)
		serve(t.Context(), tc.id, tc.ep, struct {
			io.Reader
			io.Writer
		}{bytes.NewReader(tc.frame), out})
		if out.Len() != 0 {
			t.Fatal("unexpected response to denied channel or malformed frame")
		}
	}

	l := listen(t, "unix", path)
	client := connect(t, t.Context(), serve, id)
	valid := gitInput("git", "sha512", 64)
	host := newKey(t).PublicKey().Marshal()
	for _, data := range [][]byte{
		loginInput(other, "publickey", nil), loginInput(other, hostBound, host),
		loginInput(key, "publickey", host), loginInput(key, "unknown", host),
		loginInput(key, hostBound, nil), loginInput(key, hostBound, []byte("invalid")),
		append(loginInput(key, hostBound, host), 0),
		[]byte("opaque"), gitInput("file", "sha512", 64), gitInput("git", "sha1", 20),
		gitInput("git", "sha256", 64), valid[:12], append(bytes.Clone(valid), 0),
	} {
		if _, err := client.Sign(key, data); err == nil {
			t.Fatal("signed forbidden input")
		}
	}
	if _, err := client.Sign(other, valid); err == nil {
		t.Fatal("signed with an unassigned key")
	}
	if _, err := client.SignWithFlags(key, valid, agent.SignatureFlagRsaSha256); err == nil {
		t.Fatal("accepted RSA flags")
	}
	if _, err := client.Extension("session-bind@openssh.com", nil); err == nil {
		t.Fatal("accepted extension")
	}
	if client.RemoveAll() == nil || client.Lock([]byte("test")) == nil {
		t.Fatal("accepted mutation")
	}
	keys, err := client.List()
	if err != nil || len(keys) != 1 || !bytes.Equal(keys[0].Blob, key.Marshal()) || keys[0].Comment != "" {
		t.Fatalf("unexpected identity list after refusals: %v, %v", keys, err)
	}
	if err := l.(*net.UnixListener).SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if c, err := l.Accept(); err == nil {
		_ = c.Close()
		t.Fatal("denied request reached the backend")
	} else if e, ok := err.(net.Error); !ok || !e.Timeout() {
		t.Fatal(err)
	}
}

type testAgent struct {
	agent.Agent
	signer ssh.Signer
}

func (a testAgent) Sign(_ ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.signer.Sign(nil, data)
}

func TestSSHWorker(t *testing.T) {
	key := newKey(t)
	id := sshgate.Device{User: "alice", Fingerprint: ssh.FingerprintSHA256(newKey(t).PublicKey())}
	path := socket(t)
	serve, err := worker.NewSSH(map[sshgate.Device]worker.SSHBinding{id: {Socket: path, Key: key.PublicKey()}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	client := connect(t, ctx, serve, id)
	data := gitInput("git", "sha256", 32)
	if _, err := client.Sign(key.PublicKey(), data); err == nil {
		t.Fatal("signed while backend unavailable")
	}
	l := listen(t, "unix", path)
	for _, tc := range []struct {
		signer ssh.Signer
		input  []byte
	}{
		{newKey(t), data},
		{key, data},
		{key, loginInput(key.PublicKey(), "publickey", nil)},
		{key, loginInput(key.PublicKey(), hostBound, newKey(t).PublicKey().Marshal())},
	} {
		go func() {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }()
			_ = agent.ServeAgent(testAgent{signer: tc.signer}, c)
		}()
		got, err := client.Sign(key.PublicKey(), tc.input)
		if tc.signer != key {
			if err == nil {
				t.Fatal("returned a signature from a different key")
			}
		} else if err != nil || key.PublicKey().Verify(tc.input, got) != nil {
			t.Fatalf("missing or invalid signature: %v", err)
		}
	}

	done := make(chan error, 1)
	go func() {
		_, err := client.Sign(key.PublicKey(), data)
		done <- err
	}()
	if err := l.(*net.UnixListener).SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := c.SetDeadline(time.Now().Add(time.Second)); err != nil || !readRequest(c) {
		t.Fatal("backend did not receive request")
	}
	cancel()
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("worker connection survived cancellation: %v", err)
	}
	if err := <-done; err == nil {
		t.Fatal("canceled request succeeded")
	}
}

func readRequest(c net.Conn) bool {
	var size uint32
	if binary.Read(c, binary.BigEndian, &size) != nil {
		return false
	}
	_, err := io.CopyN(io.Discard, c, int64(size))
	return err == nil
}
