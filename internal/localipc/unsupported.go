//go:build !darwin && !linux

package localipc

import (
	"errors"
	"net"
)

type Listener struct{ *net.UnixListener }

func Listen(string) (*Listener, error) {
	return nil, errors.New("local control requires macOS or Linux")
}

func PrivateParent(string) bool   { return false }
func SameUser(*net.UnixConn) bool { return false }
