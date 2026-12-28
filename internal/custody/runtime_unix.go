//go:build linux || darwin

package custody

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

func ownedByWorker(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid())
}

func runtimeRoot(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", errors.New("worker runtime directory must be absolute")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || !ownedByWorker(info) {
		return "", errors.New("worker runtime directory must be owned by the service with mode 0700")
	}
	root, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", errors.New("resolve worker runtime directory")
	}
	if err := checkRuntimeFS(root); err != nil {
		return "", err
	}
	return root, nil
}
