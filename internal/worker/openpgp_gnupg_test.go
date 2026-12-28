//go:build darwin || linux

package worker_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NerdsWhoFish/signer/internal/sshgate"
	"github.com/NerdsWhoFish/signer/internal/worker"
	"golang.org/x/crypto/ssh"
)

// The Docker harness supplies the socket and disposable keys.
func TestGnuPGOpenPGPWorker(t *testing.T) {
	dir := os.Getenv("SIGNER_TEST_AGENT_DIR")
	if dir == "" {
		t.Skip("run bash test/agent/run.sh")
	}
	grips, err := os.ReadFile(filepath.Join(dir, "grips"))
	if err != nil {
		t.Fatal(err)
	}
	byUsage := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(string(grips)), "\n") {
		usage, grip, ok := strings.Cut(line, " ")
		if !ok || len(grip) != 40 {
			t.Fatalf("invalid fixture keygrip line")
		}
		byUsage[usage] = grip
	}

	locked := os.Getenv("SIGNER_TEST_OPENPGP_LOCKED") == "1"
	t.Run("both working subkeys", func(t *testing.T) {
		checkOpenPGPFixture(t, dir, byUsage["s"], byUsage["e"], !locked, !locked)
	})
	if !locked {
		t.Run("signing subkey only", func(t *testing.T) {
			checkOpenPGPFixture(t, dir, byUsage["s"], "", true, false)
		})
		t.Run("decryption subkey only", func(t *testing.T) {
			checkOpenPGPFixture(t, dir, "", byUsage["e"], false, true)
		})
	}
}

func checkOpenPGPFixture(t *testing.T, dir, signing, decryption string, wantSign, wantDecrypt bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	device, host := newKey(t), newKey(t)
	id := sshgate.Device{User: "fixture", Fingerprint: ssh.FingerprintSHA256(device.PublicKey())}
	agentSocket := fixtureGPGConf(t, filepath.Join(dir, "client"), "--list-dirs", "agent-socket")
	serve, err := worker.NewOpenPGP(map[sshgate.Device]worker.OpenPGPBinding{
		id: {Socket: agentSocket, Signing: signing, Decryption: decryption},
	})
	if err != nil {
		t.Fatal(err)
	}
	client := openPGPFixtureSSH(t, ctx, host, device, id, serve)

	home, err := os.MkdirTemp(dir, "pgp.")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	clientSocket := fixtureGPGConf(t, home, "--list-dirs", "agent-socket")
	if filepath.Dir(clientSocket) != home {
		fixtureGPGConf(t, home, "--create-socketdir")
		t.Cleanup(func() { fixtureGPGConf(t, home, "--remove-socketdir") })
	}
	socket := listen(t, "unix", clientSocket)
	go func() {
		for {
			conn, err := socket.Accept()
			if err != nil {
				return
			}
			go forwardOpenPGPFixture(conn, client)
		}
	}()

	runGPG := func(args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, "gpg", append([]string{"--no-options", "--batch", "--no-autostart", "--homedir", home}, args...)...)
		cmd.Dir = dir
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Log(stderr.String())
		}
		return out, err
	}
	if _, err := runGPG("--import", "public.gpg"); err != nil {
		t.Fatal(err)
	}
	signature, err := runGPG("--detach-sign", "--output", "-", "message")
	if (err == nil) != wantSign || (len(signature) > 0) != wantSign {
		t.Fatalf("sign returned %d bytes and error %v, want success %t", len(signature), err, wantSign)
	}
	if wantSign {
		signaturePath := filepath.Join(home, "message.sig")
		if err := os.WriteFile(signaturePath, signature, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := runGPG("--verify", signaturePath, "message"); err != nil {
			t.Fatal(err)
		}
	}
	plaintext, err := runGPG("--decrypt", "message.gpg")
	if (err == nil) != wantDecrypt || (len(plaintext) > 0) != wantDecrypt {
		t.Fatalf("decrypt returned %d bytes and error %v, want success %t", len(plaintext), err, wantDecrypt)
	}
	if wantDecrypt && !bytes.Equal(plaintext, []byte("signer fixture\n")) {
		t.Fatal("decrypted fixture differs from the original message")
	}
	keys, err := filepath.Glob(filepath.Join(home, "private-keys-v1.d", "*.key"))
	if err != nil || len(keys) != 0 {
		t.Fatalf("client key files = %d, error %v", len(keys), err)
	}
}

func fixtureGPGConf(t *testing.T, home string, args ...string) string {
	t.Helper()
	out, err := exec.Command("gpgconf", append([]string{"--homedir", home}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("gpgconf %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func openPGPFixtureSSH(t *testing.T, ctx context.Context, host, device ssh.Signer, id sshgate.Device, serve sshgate.ServeAgent) *ssh.Client {
	t.Helper()
	const pin = "123456"
	gate, err := sshgate.New(host, 30*time.Second, []sshgate.Device{id}, func(_ context.Context, _ sshgate.Device, answer string) error {
		if answer != pin {
			return errors.New("invalid test PIN")
		}
		return nil
	}, serve)
	if err != nil {
		t.Fatal(err)
	}
	listener := listen(t, "tcp", "127.0.0.1:0")
	go func() {
		if conn, err := listener.Accept(); err == nil {
			_ = gate.ServeConn(ctx, conn)
		}
	}()
	client, err := ssh.Dial("tcp", listener.Addr().String(), &ssh.ClientConfig{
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
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func forwardOpenPGPFixture(local net.Conn, client *ssh.Client) {
	defer func() { _ = local.Close() }()
	remote, err := client.Dial("unix", string(sshgate.OpenPGP))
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
