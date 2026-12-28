//go:build darwin || linux

package workstation

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/NerdsWhoFish/signer/internal/sshgate"
)

func sameUser(conn *net.UnixConn) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var ok bool
	err = raw.Control(func(fd uintptr) {
		ok = peerOwned(int(fd), uint32(os.Geteuid()))
	})
	return err == nil && ok
}

func listen(path string) (*net.UnixListener, error) {
	parent, err := os.Lstat(filepath.Dir(path))
	if err != nil || !filepath.IsAbs(path) || !parent.IsDir() || parent.Mode().Perm()&0077 != 0 ||
		parent.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("socket requires an absolute path in an owner-only directory")
	}
	// ListenUnix rejects an occupied path. Never replace another agent.
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, errors.New("cannot bind local socket")
	}
	if err := os.Chmod(path, 0600); err != nil {
		_ = l.Close()
		return nil, errors.New("cannot protect local socket")
	}
	return l, nil
}

func (c *Client) Serve(ctx context.Context, sshPath, pgpPath string) error {
	paths := map[sshgate.Endpoint]string{sshgate.SSHAgent: sshPath}
	if pgpPath != "" {
		paths[sshgate.OpenPGP] = pgpPath
	}
	listeners := make(map[sshgate.Endpoint]*net.UnixListener)
	defer func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	}()
	for ep, path := range paths {
		l, err := listen(path)
		if err != nil {
			return err
		}
		listeners[ep] = l
	}
	failed := make(chan error, len(listeners))
	var loops sync.WaitGroup
	for ep, l := range listeners {
		loops.Go(func() {
			for {
				conn, err := l.AcceptUnix()
				if err != nil {
					failed <- errors.New("agent listener stopped")
					return
				}
				if !sameUser(conn) {
					_ = conn.Close()
					continue
				}
				go func() {
					if err := c.Forward(ep, conn); err != nil {
						slog.Warn("agent request failed", "endpoint", string(ep))
					}
				}()
			}
		})
	}
	slog.Info("agent listeners ready", "openpgp", pgpPath != "")
	var err error
	select {
	case err = <-failed:
	case <-ctx.Done():
	case <-c.ctx.Done():
	}
	for _, l := range listeners {
		_ = l.Close()
	}
	loops.Wait()
	return err
}
