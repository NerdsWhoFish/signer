// Package worker restricts the operations sent to service-owned agents.
package worker

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"path/filepath"
	"time"

	"github.com/NerdsWhoFish/signer/internal/sshgate"
	"github.com/NerdsWhoFish/signer/internal/telemetry"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// SSHBinding selects an operator-owned gpg-agent SSH socket and one public key.
type SSHBinding struct {
	Socket string
	Key    ssh.PublicKey
}

func NewSSH(bindings map[sshgate.Device]SSHBinding) (sshgate.ServeAgent, error) {
	transport := make(map[string]bool, len(bindings))
	for id := range bindings {
		transport[id.Fingerprint] = true
	}
	approved := make(map[sshgate.Device]SSHBinding, len(bindings))
	for id, b := range bindings {
		if id.User == "" || id.Fingerprint == "" || !filepath.IsAbs(b.Socket) || b.Key == nil {
			return nil, errors.New("incomplete SSH worker binding")
		}
		key, err := ssh.ParsePublicKey(b.Key.Marshal())
		if err != nil || key.Type() != ssh.KeyAlgoED25519 || transport[ssh.FingerprintSHA256(key)] {
			return nil, errors.New("SSH worker requires a separate Ed25519 signing key")
		}
		approved[id] = SSHBinding{Socket: b.Socket, Key: key}
	}
	return func(ctx context.Context, id sshgate.Device, ep sshgate.Endpoint, stream io.ReadWriter) {
		if b, ok := approved[id]; ok && ep == sshgate.SSHAgent {
			b.serve(ctx, stream)
		} else {
			telemetry.Record(ctx, "worker.ssh.policy", time.Now(), telemetry.BindingDenied)
		}
	}, nil
}

// RFC 9987. Only list and sign can succeed. Extensions never reach the backend.
const (
	failure       = 5
	listKeys      = 11
	keysAnswer    = 12
	signRequest   = 13
	signResponse  = 14
	extension     = 27
	maxPacketSize = 16 << 10
)

func (b SSHBinding) serve(ctx context.Context, stream io.ReadWriter) {
	var header [4]byte
	for ctx.Err() == nil {
		if _, err := io.ReadFull(stream, header[:]); err != nil {
			return
		}
		size := binary.BigEndian.Uint32(header[:])
		if size == 0 || size > maxPacketSize {
			telemetry.Record(ctx, "worker.ssh.policy", time.Now(), telemetry.InvalidFrame)
			return
		}
		msg := make([]byte, size)
		if _, err := io.ReadFull(stream, msg); err != nil || ctx.Err() != nil {
			return
		}
		reply := b.handle(ctx, msg)
		if ctx.Err() != nil {
			return
		}
		frame := binary.BigEndian.AppendUint32(nil, uint32(len(reply)))
		frame = append(frame, reply...)
		if n, err := stream.Write(frame); err != nil || n != len(frame) {
			return
		}
	}
}

func (b SSHBinding) handle(ctx context.Context, msg []byte) []byte {
	key := b.Key.Marshal()
	result := telemetry.OperationDenied
	switch msg[0] {
	case extension:
		// OpenSSH tries a session binding before listing keys. Recognize only
		// the authentication form for telemetry and still return failure.
		var bind struct {
			Name                        string
			HostKey, Session, Signature []byte
			Forwarding                  byte
		}
		if ssh.Unmarshal(msg[1:], &bind) == nil && bind.Name == "session-bind@openssh.com" &&
			len(bind.HostKey) > 0 && len(bind.Session) > 0 && len(bind.Signature) > 0 && bind.Forwarding == 0 {
			result = telemetry.SessionBindProbe
		}
	case listKeys:
		if len(msg) == 1 {
			return ssh.Marshal(struct {
				Type    byte
				Count   uint32
				Key     []byte
				Comment string
			}{keysAnswer, 1, key, ""})
		}
	case signRequest:
		var req struct {
			Key   []byte
			Data  []byte
			Flags uint32
		}
		if ssh.Unmarshal(msg[1:], &req) == nil && req.Flags == 0 &&
			bytes.Equal(req.Key, key) && permitted(req.Data, key) {
			if sig := b.sign(ctx, req.Data); sig != nil {
				return ssh.Marshal(struct {
					Type byte
					Blob []byte
				}{signResponse, ssh.Marshal(sig)})
			}
			return []byte{failure}
		}
	}
	telemetry.Record(ctx, "worker.ssh.policy", time.Now(), result)
	return []byte{failure}
}

// Validate the signed input, not a client-supplied description of its purpose.
// Neither format proves which host or repository the user intended.
func permitted(data, key []byte) bool {
	if body, ok := bytes.CutPrefix(data, []byte("SSHSIG")); ok {
		var sig struct {
			Namespace string
			Reserved  string
			Hash      string
			Digest    []byte
		}
		if ssh.Unmarshal(body, &sig) != nil || sig.Namespace != "git" || sig.Reserved != "" {
			return false
		}
		return sig.Hash == "sha256" && len(sig.Digest) == 32 ||
			sig.Hash == "sha512" && len(sig.Digest) == 64
	}

	// RFC 4252 section 7, publickey authentication with a signature.
	var auth struct {
		Session   []byte
		Message   byte
		User      string
		Service   string
		Method    string
		Signed    byte
		Algorithm string
		Key       []byte
		Extra     []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(data, &auth) != nil {
		return false
	}
	size := len(auth.Session)
	if (size != 32 && size != 48 && size != 64) || auth.Message != 50 ||
		auth.User == "" || auth.Service != "ssh-connection" || auth.Signed != 1 ||
		auth.Algorithm != ssh.KeyAlgoED25519 || !bytes.Equal(auth.Key, key) {
		return false
	}
	switch auth.Method {
	case "publickey":
		return len(auth.Extra) == 0
	case "publickey-hostbound-v00@openssh.com":
		// OpenSSH PROTOCOL 3.1 appends exactly one server host key.
		var binding struct{ HostKey []byte }
		if ssh.Unmarshal(auth.Extra, &binding) != nil {
			return false
		}
		_, err := ssh.ParsePublicKey(binding.HostKey)
		return err == nil
	default:
		return false
	}
}

func (b SSHBinding) sign(ctx context.Context, data []byte) (result *ssh.Signature) {
	ctx, done := telemetry.Start(ctx, "worker.ssh.sign")
	defer func() { done(result != nil) }()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", b.Socket)
	if err != nil {
		return nil
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil || ctx.Err() != nil {
		return nil
	}
	sig, err := agent.NewClient(conn).Sign(b.Key, data)
	if err != nil || ctx.Err() != nil || len(sig.Rest) != 0 || b.Key.Verify(data, sig) != nil {
		return nil
	}
	return sig
}
