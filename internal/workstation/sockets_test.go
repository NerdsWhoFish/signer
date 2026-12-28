//go:build darwin || linux

package workstation

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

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
	if _, err := listen(path); err == nil {
		t.Fatal("accepted exposed directory")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	l, err := listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	if _, err := listen(path); err == nil {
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
	if !sameUser(peer) {
		t.Fatal("failed to identify socket owner")
	}
	_ = peer.Close()
	if sameUser(peer) {
		t.Fatal("accepted unknown peer")
	}
}
