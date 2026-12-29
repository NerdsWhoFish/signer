//go:build darwin || linux

// Package localipc owns Signer's private, same-user Unix sockets.
package localipc

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func SameUser(conn *net.UnixConn) bool {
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

func owned(info os.FileInfo) bool {
	return info.Sys().(*syscall.Stat_t).Uid == uint32(os.Geteuid())
}

func PrivateParent(path string) bool {
	parent, err := os.Lstat(filepath.Dir(path))
	return err == nil && filepath.IsAbs(path) && parent.IsDir() && parent.Mode().Perm()&0077 == 0 && owned(parent)
}

type Listener struct {
	*net.UnixListener
	lock *os.File
	once sync.Once
}

func (l *Listener) Close() (err error) {
	l.once.Do(func() {
		err = errors.Join(l.UnixListener.Close(), os.Remove(l.lock.Name()), l.lock.Close())
	})
	return err
}

func marker(info os.FileInfo) string {
	stat := info.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("signer-v1 %d %d\n", stat.Dev, stat.Ino)
}

var markerFormat = regexp.MustCompile(`^signer-v1 -?[0-9]+ [0-9]+\n$`)

// Only reclaim a previous Signer socket. Neither a missing listener nor
// ownership by our UID is sufficient to identify a foreign agent's socket.
func reclaim(path string, lock *os.File) error {
	refuse := errors.New("occupied socket or unrecognized Signer lock, check the previous listener")
	data, err := io.ReadAll(io.LimitReader(lock, 128))
	if err != nil {
		return err
	}
	old, err := os.Lstat(path)
	// A crash before bind or after unlink can leave only the locked file.
	if errors.Is(err, os.ErrNotExist) && (len(data) == 0 || markerFormat.Match(data)) {
		return nil
	}
	if err != nil || old.Mode()&os.ModeSocket == 0 || !owned(old) || string(data) != marker(old) {
		return refuse
	}
	c, err := net.DialTimeout("unix", path, time.Second)
	if err == nil {
		_ = c.Close()
		return refuse
	}
	current, statErr := os.Lstat(path)
	if !errors.Is(err, syscall.ECONNREFUSED) || statErr != nil || !os.SameFile(old, current) {
		return refuse
	}
	return os.Remove(path)
}

func Listen(path string) (_ *Listener, err error) {
	if !PrivateParent(path) {
		return nil, errors.New("socket requires an absolute path in an owner-only directory")
	}
	name := path + ".signer-lock"
	flags := os.O_RDWR | unix.O_NOFOLLOW | unix.O_NONBLOCK
	lock, err := os.OpenFile(name, flags|os.O_CREATE|os.O_EXCL, 0600)
	fresh := err == nil
	if errors.Is(err, os.ErrExist) {
		lock, err = os.OpenFile(name, flags, 0)
	}
	if err != nil {
		return nil, errors.New("cannot open private socket lock")
	}
	defer func() {
		if err != nil {
			_ = lock.Close()
		}
	}()
	info, err := lock.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || !owned(info) ||
		info.Sys().(*syscall.Stat_t).Nlink != 1 || unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return nil, errors.New("unsafe or busy socket lock")
	}
	current, err := os.Lstat(name)
	if err != nil || !os.SameFile(info, current) {
		return nil, errors.New("socket lock changed")
	}
	if !fresh {
		if err := reclaim(path, lock); err != nil {
			return nil, err
		}
	}
	defer func() {
		if err != nil {
			_ = os.Remove(name)
		}
	}()
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, errors.New("cannot bind local socket, check for an existing agent")
	}
	defer func() {
		if err != nil {
			_ = l.Close()
		}
	}()
	if err := os.Chmod(path, 0600); err != nil {
		return nil, errors.New("cannot protect local socket")
	}
	socket, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	record := marker(socket)
	if _, err := lock.WriteAt([]byte(record), 0); err != nil {
		return nil, err
	}
	if err := lock.Truncate(int64(len(record))); err != nil {
		return nil, err
	}
	return &Listener{UnixListener: l, lock: lock}, nil
}
