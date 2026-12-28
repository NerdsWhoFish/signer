package custody

import (
	"errors"
	"syscall"
)

func checkRuntimeFS(path string) error {
	const tmpfsMagic = 0x01021994
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil || stat.Type != tmpfsMagic {
		return errors.New("worker runtime directory must be on tmpfs")
	}
	return nil
}
