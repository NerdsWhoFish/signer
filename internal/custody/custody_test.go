package custody_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NerdsWhoFish/signer/internal/custody"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type fixture struct {
	cfg        custody.Config
	public     []byte
	ciphertext []byte
	primary    string
}

var message = []byte("ciphertext from before the worker existed\n")

func TestGnuPGCustody(t *testing.T) {
	root := os.Getenv("SIGNER_TEST_CUSTODY_DIR")
	if root == "" {
		t.Skip("run bash test/custody/run.sh")
	}
	runtimeDir := os.Getenv("SIGNER_TEST_CUSTODY_RUNTIME")
	f := newFixture(t, root, runtimeDir, randomPassphrase())
	cleartext := newFixture(t, root, runtimeDir, nil)

	t.Run("reject and clean up", func(t *testing.T) {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		otherSSH, err := ssh.NewPublicKey(key.Public())
		if err != nil {
			t.Fatal(err)
		}
		testCases := []struct {
			name string
			edit func(*custody.Config)
			want string
		}{
			{"wrong passphrase", func(c *custody.Config) { c.Passphrase = randomPassphrase() }, "did not unlock every working subkey"},
			{"short secret", func(c *custody.Config) { c.Passphrase = []byte("123456") }, "encode 32 random bytes"},
			{"secret primary", func(c *custody.Config) { c.BundlePath = f.primary }, "primary stub"},
			{"unprotected subkeys", func(c *custody.Config) { c.BundlePath = cleartext.cfg.BundlePath }, "protected v4 subkeys"},
			{"wrong primary fingerprint", func(c *custody.Config) { c.Identity.PrimaryFingerprint = cleartext.cfg.Identity.PrimaryFingerprint }, "pinned offline"},
			{"wrong signing fingerprint", func(c *custody.Config) {
				c.Identity.Signing.Fingerprint = cleartext.cfg.Identity.Signing.Fingerprint
			}, "pinned role"},
			{"wrong encryption grip", func(c *custody.Config) {
				c.Identity.Encryption.Keygrip = cleartext.cfg.Identity.Encryption.Keygrip
			}, "pinned role"},
			{"wrong SSH identity", func(c *custody.Config) { c.Identity.SSHPublicKey = otherSSH }, "pinned public key"},
		}
		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				cfg := f.cfg
				tc.edit(&cfg)
				requireRejected(t, cfg, tc.want)
				requireEmpty(t, runtimeDir)
			})
		}
	})

	t.Run("reject unsafe paths", func(t *testing.T) {
		cfg := f.cfg
		cfg.RuntimeDir = "/tmp"
		requireRejected(t, cfg, "mode 0700")
		cfg.RuntimeDir = "/disk"
		requireRejected(t, cfg, "on tmpfs")

		cfg = f.cfg
		symlink := filepath.Join(root, "link.gpg")
		if err := os.Symlink(f.cfg.BundlePath, symlink); err != nil {
			t.Fatal(err)
		}
		cfg.BundlePath = symlink
		requireRejected(t, cfg, "owner-only regular file")

		cfg.BundlePath = filepath.Join(root, "public-mode.gpg")
		data, err := os.ReadFile(f.cfg.BundlePath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfg.BundlePath, data, 0644); err != nil {
			t.Fatal(err)
		}
		requireRejected(t, cfg, "owner-only regular file")
		requireEmpty(t, runtimeDir)
	})

	t.Run("cancel startup", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if w, err := custody.Start(ctx, f.cfg); w != nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("wanted canceled startup, got %v", err)
		}
		requireEmpty(t, runtimeDir)
	})

	t.Run("use and restore", func(t *testing.T) {
		for range 2 {
			w, err := custody.Start(t.Context(), f.cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := w.Close(); err != nil {
					t.Error(err)
				}
			})
			assertUnlocked(t, root, f, w)
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-w.Done():
			default:
				t.Fatal("worker did not report shutdown")
			}
			for _, socket := range []string{w.SSHSocket, w.OpenPGPSocket} {
				if _, err := os.Lstat(socket); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("socket remained after Close: %v", err)
				}
			}
			requireEmpty(t, runtimeDir)
		}
	})

	t.Run("detect agent loss", func(t *testing.T) {
		w, err := custody.Start(t.Context(), f.cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := w.Close(); err != nil {
				t.Error(err)
			}
		})
		control := filepath.Join(filepath.Dir(w.OpenPGPSocket), "S.gpg-agent")
		cmd := exec.CommandContext(t.Context(), "gpg-connect-agent", "--no-autostart", "--raw-socket", control, "KILLAGENT", "/bye")
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-w.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("worker did not report GnuPG agent exit")
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		requireEmpty(t, runtimeDir)
	})
}

func randomPassphrase() []byte {
	var raw [32]byte
	defer clear(raw[:])
	_, _ = rand.Read(raw[:])
	pass := make([]byte, base64.StdEncoding.EncodedLen(len(raw)))
	base64.StdEncoding.Encode(pass, raw[:])
	return pass
}

func newFixture(t *testing.T, root, runtimeDir string, passphrase []byte) fixture {
	t.Helper()
	offline := temp(t, root, "offline-")
	t.Cleanup(func() {
		_ = exec.Command("gpgconf", "--homedir", offline, "--kill", "all").Run()
		_ = os.RemoveAll(offline)
		clear(passphrase)
	})
	secret := func(args ...string) []byte {
		t.Helper()
		opts := []string{"--pinentry-mode", "loopback", "--passphrase-fd", "0"}
		return gpg(t, offline, append(bytes.Clone(passphrase), '\n'), append(opts, args...)...)
	}
	secret("--quick-gen-key", "Fixture <fixture@example.invalid>", "ed25519", "cert,sign", "1d")
	list := gpg(t, offline, nil, "--with-colons", "--list-keys")
	var primary string
	for _, line := range strings.Split(string(list), "\n") {
		if fields := strings.Split(line, ":"); fields[0] == "fpr" {
			primary = fields[9]
		}
	}
	secret("--quick-add-key", primary, "ed25519", "sign", "1d")
	secret("--quick-add-key", primary, "cv25519", "encr", "1d")
	secret("--quick-add-key", primary, "ed25519", "auth", "1d")

	identity := custody.Identity{PrimaryFingerprint: primary}
	list = gpg(t, offline, nil, "--with-colons", "--with-keygrip", "--list-secret-keys")
	var subkey *custody.Subkey
	for _, line := range strings.Split(string(list), "\n") {
		f := strings.Split(line, ":")
		switch f[0] {
		case "ssb":
			subkey = map[string]*custody.Subkey{
				"s": &identity.Signing, "e": &identity.Encryption, "a": &identity.Authentication,
			}[f[11]]
		case "fpr":
			if subkey != nil {
				subkey.Fingerprint = f[9]
			}
		case "grp":
			if subkey != nil {
				subkey.Keygrip = f[9]
			}
		}
	}
	sshPublic := gpg(t, offline, nil, "--export-ssh-key", identity.Authentication.Fingerprint+"!")
	sshKey, _, _, _, err := ssh.ParseAuthorizedKey(sshPublic)
	if err != nil {
		t.Fatal(err)
	}
	identity.SSHPublicKey = sshKey
	bundle := filepath.Join(offline, "subkeys.gpg")
	if err := os.WriteFile(bundle, secret("--export-secret-subkeys", identity.Signing.Fingerprint+"!",
		identity.Encryption.Fingerprint+"!", identity.Authentication.Fingerprint+"!"), 0600); err != nil {
		t.Fatal(err)
	}
	full := filepath.Join(offline, "primary.gpg")
	if err := os.WriteFile(full, secret("--export-secret-keys", primary), 0600); err != nil {
		t.Fatal(err)
	}
	return fixture{
		cfg:        custody.Config{RuntimeDir: runtimeDir, BundlePath: bundle, Passphrase: passphrase, Identity: identity},
		public:     gpg(t, offline, nil, "--export", primary),
		ciphertext: gpg(t, offline, message, "--encrypt", "--recipient", identity.Encryption.Fingerprint+"!"),
		primary:    full,
	}
}

func assertUnlocked(t *testing.T, root string, f fixture, w *custody.Worker) {
	t.Helper()
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "unix", w.SSHSocket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	sshClient := agent.NewClient(conn)
	signature, err := sshClient.Sign(w.Identity.SSHPublicKey, message)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.cfg.Identity.SSHPublicKey.Verify(message, signature); err != nil {
		t.Fatal(err)
	}
	dir := temp(t, root, "client-")
	gpg(t, dir, f.public, "--no-autostart", "--import")
	if err := os.Symlink(w.OpenPGPSocket, filepath.Join(dir, "S.gpg-agent")); err != nil {
		t.Fatal(err)
	}
	sign := gpg(t, dir, message, "--no-autostart", "--local-user", w.Identity.Signing.Fingerprint+"!", "--detach-sign", "--output", "-")
	signPath := filepath.Join(dir, "signature.gpg")
	if err := os.WriteFile(signPath, sign, 0600); err != nil {
		t.Fatal(err)
	}
	gpg(t, dir, message, "--no-autostart", "--verify", signPath, "-")
	plain := gpg(t, dir, f.ciphertext, "--no-autostart", "--decrypt")
	if !bytes.Equal(plain, message) {
		t.Fatal("wrong plaintext")
	}
	if _, err := os.Stat(filepath.Join(dir, "private-keys-v1.d")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("client has a private key directory: %v", err)
	}
}

func requireRejected(t *testing.T, cfg custody.Config, want string) {
	t.Helper()
	w, err := custody.Start(t.Context(), cfg)
	if w != nil {
		_ = w.Close()
		t.Fatal("unexpected worker on startup failure")
	}
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("wanted error %q, got %v", want, err)
	}
}

func requireEmpty(t *testing.T, path string) {
	t.Helper()
	entries, err := os.ReadDir(path)
	if err != nil || len(entries) != 0 {
		t.Fatalf("worker runtime not empty: %v %v", entries, err)
	}
}

func temp(t *testing.T, parent, prefix string) string {
	t.Helper()
	dir, err := os.MkdirTemp(parent, prefix)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func gpg(t *testing.T, home string, stdin []byte, args ...string) []byte {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "gpg", append([]string{"--no-options", "--batch", "--homedir", home}, args...)...)
	cmd.Env = []string{"LC_ALL=C", "HOME=" + home, "PATH=" + os.Getenv("PATH")}
	cmd.Stdin = bytes.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	data, err := cmd.Output()
	if err != nil {
		t.Fatalf("GnuPG fixture command failed: %v\n%s", err, stderr.String())
	}
	return data
}
