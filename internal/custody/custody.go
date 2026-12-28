// Package custody starts isolated GnuPG workers for previously provisioned
// working subkeys.
package custody

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

type Subkey struct {
	Fingerprint string
	Keygrip     string
}

type Identity struct {
	PrimaryFingerprint                  string
	Authentication, Signing, Encryption Subkey
	SSHPublicKey                        ssh.PublicKey
}

type Config struct {
	RuntimeDir string
	BundlePath string
	// Passphrase is the standard padded base64 encoding of 32 random bytes.
	// Start uses it synchronously. The caller owns clearing the buffer.
	Passphrase []byte
	Identity   Identity
}

// Worker owns one GnuPG home, SSH socket, and restricted OpenPGP socket.
// Call Close after the service stops forwarding requests.
type Worker struct {
	SSHSocket, OpenPGPSocket string
	Identity                 Identity

	home    string
	process *agentProcess
	watch   net.Conn
	done    chan struct{}
	close   sync.Once
	err     error
}

const maxBundleSize = 1 << 20

// Start verifies and unlocks a bundle in a new worker home. The context bounds
// startup. The returned worker remains available until Close.
func Start(ctx context.Context, cfg Config) (_ *Worker, err error) {
	if err := cfg.Identity.validate(); err != nil {
		return nil, err
	}
	if !validPassphrase(cfg.Passphrase) {
		return nil, errors.New("worker passphrase must encode 32 random bytes as padded base64")
	}
	root, err := runtimeRoot(cfg.RuntimeDir)
	if err != nil {
		return nil, err
	}
	bundle, err := readBundle(cfg.BundlePath)
	if err != nil {
		return nil, err
	}
	defer clear(bundle)

	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	home, err := os.MkdirTemp(root, "gpg-")
	if err != nil {
		return nil, errors.New("create private worker home")
	}
	w := &Worker{home: home, Identity: cfg.Identity}
	defer func() {
		if err != nil {
			err = errors.Join(err, w.Close())
		}
	}()
	w.SSHSocket = filepath.Join(home, "S.gpg-agent.ssh")
	w.OpenPGPSocket = filepath.Join(home, "S.gpg-agent.extra")
	if len(w.OpenPGPSocket) > 100 {
		return nil, errors.New("worker runtime path is too long for GnuPG sockets")
	}
	socketDir, err := w.run(ctx, "read GnuPG socket directory", "gpgconf", nil, "--list-dirs", "socketdir")
	if err != nil {
		return nil, err
	}
	if string(bytes.TrimSpace(socketDir)) != home {
		return nil, errors.New("GnuPG socket directory must be inside the private worker home")
	}
	packets, err := w.gpg(ctx, "inspect working subkey bundle", bundle, "--list-packets")
	if err != nil {
		return nil, err
	}
	if err = verifyPackets(packets); err != nil {
		return nil, err
	}
	w.process, err = w.launch(ctx, true)
	if err != nil {
		return nil, err
	}
	if err = w.importBundle(ctx, bundle, cfg.Passphrase); err != nil {
		return nil, err
	}
	if err = w.verifyIdentity(ctx); err != nil {
		return nil, err
	}
	if err = w.verifyPassphrases(ctx, cfg.Passphrase); err != nil {
		return nil, err
	}
	if err = w.process.stop(w); err != nil {
		return nil, err
	}
	w.process = nil
	w.process, err = w.launch(ctx, false)
	if err != nil {
		return nil, err
	}
	if err = w.unlock(ctx, cfg.Passphrase); err != nil {
		return nil, err
	}
	if err = w.watchAgent(ctx); err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	return w, nil
}

// Done closes when the serving agent exits, including during Close.
func (w *Worker) Done() <-chan struct{} { return w.done }

// Close shuts down the agent, dropping its passphrase caches, and removes the
// runtime home. It is safe to call multiple times.
func (w *Worker) Close() error {
	w.close.Do(func() {
		if w.process != nil {
			w.err = w.process.stop(w)
		}
		if w.watch != nil {
			_ = w.watch.Close()
			<-w.done
		}
		if err := os.RemoveAll(w.home); err != nil {
			w.err = errors.Join(w.err, errors.New("remove worker home"))
		}
	})
	return w.err
}

func validPassphrase(value []byte) bool {
	const size = 32
	if len(value) != base64.StdEncoding.EncodedLen(size) || bytes.ContainsAny(value, "\r\n") {
		return false
	}
	var decoded [33]byte
	defer clear(decoded[:])
	n, err := base64.StdEncoding.Strict().Decode(decoded[:], value)
	return err == nil && n == size
}

func readBundle(path string) ([]byte, error) {
	const invalid = "worker bundle must be an owner-only regular file of at most 1 MiB"
	if !filepath.IsAbs(path) {
		return nil, errors.New("worker bundle path must be absolute")
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm()&0077 != 0 || !ownedByWorker(before) {
		return nil, errors.New(invalid)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("open worker bundle")
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !os.SameFile(before, info) || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 ||
		!ownedByWorker(info) || info.Size() > maxBundleSize {
		return nil, errors.New(invalid)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBundleSize+1))
	if err != nil || len(data) == 0 || len(data) > maxBundleSize || data[0]&0x80 == 0 {
		clear(data)
		return nil, errors.New("worker bundle must contain a bounded binary GnuPG subkey export")
	}
	return data, nil
}
