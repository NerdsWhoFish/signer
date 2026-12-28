//go:build darwin || linux

package sshgate_test

import (
	"bytes"
	"context"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestOpenSSHLocalForward(t *testing.T) {
	bin, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("OpenSSH client unavailable")
	}
	f := start(t, 0)
	if err := f.connect(t, correct).Close(); err != nil {
		t.Fatal(err)
	}

	dir, err := os.MkdirTemp("/tmp", "sg-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	}()
	block, err := ssh.MarshalPrivateKey(f.raw, "disposable transport")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key"), pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(f.addr)
	if err != nil {
		t.Fatal(err)
	}
	known := fmt.Sprintf("[127.0.0.1]:%s %s", port, ssh.MarshalAuthorizedKey(f.host.PublicKey()))
	if err := os.WriteFile(filepath.Join(dir, "known"), []byte(known), 0600); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "agent")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-F", "/dev/null", "-N", "-p", port, "-i", "key",
		"-o", "IdentityAgent=none", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+filepath.Join(dir, "known"),
		"-o", "GlobalKnownHostsFile=/dev/null", "-o", "ExitOnForwardFailure=yes",
		"-L", socket+":/signer/openpgp", "alice@127.0.0.1")
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		_ = cmd.Wait()
		if t.Failed() {
			t.Log(stderr.String())
		}
	}()
	for {
		c, err := net.Dial("unix", socket)
		if err == nil {
			defer func() { _ = c.Close() }()
			var user, fp, endpoint string
			var deadline int64
			if _, err := fmt.Fscanln(c, &user, &fp, &endpoint, &deadline); err != nil {
				t.Fatal(err)
			}
			if user != "alice" || fp != f.id.Fingerprint || endpoint != "/signer/openpgp" {
				t.Fatal("OpenSSH reached the wrong handler")
			}
			return
		}
		if ctx.Err() != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
