//go:build darwin || linux

package worker_test

import (
	"context"
	"crypto/rand"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NerdsWhoFish/signer/internal/policy"
	"github.com/NerdsWhoFish/signer/internal/sshgate"
	"github.com/NerdsWhoFish/signer/internal/worker"
	"golang.org/x/crypto/ssh"
)

// Only the Docker harness supplies a pinned target and disposable socket.
func TestGnuPGWorker(t *testing.T) {
	dir := os.Getenv("SIGNER_TEST_AGENT_DIR")
	if dir == "" {
		t.Skip("run bash test/agent/run.sh")
	}
	pub, err := os.ReadFile(filepath.Join(dir, "identity.pub"))
	if err != nil {
		t.Fatal(err)
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey(pub)
	if err != nil {
		t.Fatal(err)
	}

	host, device := newKey(t), newKey(t)
	id := sshgate.Device{User: "fixture", Fingerprint: ssh.FingerprintSHA256(device.PublicKey())}
	serve, err := worker.NewSSH(map[sshgate.Device]worker.SSHBinding{
		id: {Socket: filepath.Join(dir, "agent"), Key: key},
	})
	if err != nil {
		t.Fatal(err)
	}
	var pepper [32]byte
	_, _ = rand.Read(pepper[:])
	store, err := policy.Open(filepath.Join(t.TempDir(), "policy.db"), pepper)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	const pin = "123456"
	if err := store.SetPIN(id.User, pin); err != nil {
		t.Fatal(err)
	}
	if err := store.Approve(id.User, device.PublicKey()); err != nil {
		t.Fatal(err)
	}
	gate, err := store.Bind(host, 0, serve)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Lock(id)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	l := listen(t, "tcp", "127.0.0.1:0")
	go func() {
		if c, err := l.Accept(); err == nil {
			_ = gate.ServeConn(ctx, c)
		}
	}()
	client, err := ssh.Dial("tcp", l.Addr().String(), &ssh.ClientConfig{
		User:            id.User,
		HostKeyCallback: ssh.FixedHostKey(host.PublicKey()),
		Auth: []ssh.AuthMethod{
			ssh.PublicKeys(device),
			ssh.KeyboardInteractive(func(_, _ string, _ []string, _ []bool) ([]string, error) {
				return []string{pin}, nil
			}),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()

	socket := filepath.Join(dir, "filtered")
	local := listen(t, "unix", socket)
	go func() {
		for {
			c, err := local.Accept()
			if err != nil {
				return
			}
			go forward(c, client)
		}
	}()
	script, err := filepath.Abs("../../test/agent/ssh.sh")
	if err != nil {
		t.Fatal(err)
	}
	opts := strings.Split(os.Getenv("SIGNER_TEST_SSH_OPTIONS"), "\n")
	cmd := exec.CommandContext(ctx, "bash", append([]string{script}, opts...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+socket)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
}

// Test-only workstation shim. Each local agent connection gets a new channel.
func forward(local net.Conn, client *ssh.Client) {
	defer func() { _ = local.Close() }()
	remote, err := client.Dial("unix", string(sshgate.SSHAgent))
	if err != nil {
		return
	}
	defer func() { _ = remote.Close() }()
	go func() {
		_, _ = io.Copy(remote, local)
		_ = remote.Close()
	}()
	_, _ = io.Copy(local, remote)
}
