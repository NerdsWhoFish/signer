//go:build !linux && !darwin

package custody

import (
	"errors"
	"os"
)

func ownedByWorker(os.FileInfo) bool { return false }

func runtimeRoot(string) (string, error) {
	return "", errors.New("GnuPG custody requires Linux or macOS")
}
