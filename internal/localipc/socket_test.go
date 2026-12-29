//go:build darwin || linux

package localipc

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestRecoverSocket(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "restart-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "agent")
	l, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate kernel descriptor cleanup after SIGKILL.
	l.SetUnlinkOnClose(false)
	_ = l.UnixListener.Close()
	_ = l.lock.Close()
	l, err = Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	foreign, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = foreign.Close() }()
	if _, err := Listen(path); err == nil {
		t.Fatal("replaced a live foreign agent")
	}
	foreign.SetUnlinkOnClose(false)
	_ = foreign.Close()
	if _, err := Listen(path); err == nil {
		t.Fatal("replaced a stale foreign agent")
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatal("foreign socket was removed")
	}
}

func TestOrphanedLock(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "orphan-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "agent")
	name := path + ".signer-lock"
	for _, data := range []string{"", "signer-v1 123 456\n"} {
		if err := os.WriteFile(name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		l, err := Listen(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(name, []byte("foreign"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(path); err == nil {
		t.Fatal("accepted a foreign sidecar")
	}
	if data, err := os.ReadFile(name); err != nil || string(data) != "foreign" {
		t.Fatal("changed a foreign sidecar")
	}
}

func TestSocketOwnership(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "socket-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "agent")
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(path); err == nil {
		t.Fatal("accepted exposed directory")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	l, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	if _, err := Listen(path); err == nil {
		t.Fatal("replaced an occupied socket")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("socket must be private")
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	peer, err := l.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	if !SameUser(peer) {
		t.Fatal("failed to identify socket owner")
	}
	_ = peer.Close()
	if SameUser(peer) {
		t.Fatal("accepted unknown peer")
	}
}
