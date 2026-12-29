// Package sshgate authenticates enrolled devices and limits their SSH channels
// to Signer's two agent protocols.
package sshgate

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NerdsWhoFish/signer/internal/telemetry"
	"golang.org/x/crypto/ssh"
)

const DefaultLifetime = 12 * time.Hour

const LockRequest = "lock@signer.nerdswhofish.com"

// Endpoint names are protocol selectors. Never use one as a filesystem path.
type Endpoint string

const (
	SSHAgent Endpoint = "/signer/ssh"
	OpenPGP  Endpoint = "/signer/openpgp"
)

// Device identifies the transport key, independently of any signing keys.
type Device struct {
	User        string
	Fingerprint string
}

// VerifyPIN must enforce persistent account and device throttling, including
// concurrent attempts. Only a successful check may return nil.
type VerifyPIN func(context.Context, Device, string) error

// ServeAgent must authorize each operation for the device, check cancellation
// before dispatch and release worker resources when the context ends.
type ServeAgent func(context.Context, Device, Endpoint, io.ReadWriter)

// Closing an SSH channel only asks the peer to close. During worker rotation
// cancel the transport locally so a sleeping peer cannot hold a reader open.
type agentStream struct {
	ssh.Channel
	abort context.CancelFunc
}

func (s agentStream) Interrupt() { s.abort() }

type Server struct {
	host     ssh.Signer
	lifetime time.Duration
	verify   VerifyPIN
	serve    ServeAgent

	mu      sync.Mutex
	devices map[Device]*enrollment
}

// Replacing an enrollment invalidates in-flight PIN challenges.
type enrollment struct {
	session context.Context
	cancel  context.CancelFunc
}

var errDenied = errors.New("authentication denied")

// New snapshots administrator approvals. SSH clients cannot add devices.
func New(host ssh.Signer, lifetime time.Duration, approved []Device, verify VerifyPIN, serve ServeAgent) (*Server, error) {
	if lifetime == 0 {
		lifetime = DefaultLifetime
	}
	if host == nil || verify == nil || serve == nil || lifetime < 0 {
		return nil, errors.New("SSH gate requires a host key, positive lifetime, PIN verifier and agent handler")
	}
	devices := make(map[Device]*enrollment, len(approved))
	for _, id := range approved {
		if id.User == "" || id.Fingerprint == "" {
			return nil, errors.New("device approval requires a user and key fingerprint")
		}
		devices[id] = &enrollment{}
	}
	return &Server{
		host: host, lifetime: lifetime, verify: verify, serve: serve,
		devices: devices,
	}, nil
}

func (s *Server) Lock(id Device)   { s.invalidate(id, false) }
func (s *Server) Revoke(id Device) { s.invalidate(id, true) }

func (s *Server) invalidate(id Device, revoke bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.devices[id]
	if e == nil {
		return
	}
	if e.cancel != nil {
		e.cancel()
	}
	if revoke {
		delete(s.devices, id)
	} else {
		s.devices[id] = &enrollment{}
	}
}

func (s *Server) lookup(id Device) (*enrollment, context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.devices[id]
	if e != nil && e.session != nil {
		if e.session.Err() == nil {
			return e, e.session
		}
		e = &enrollment{}
		s.devices[id] = e
	}
	return e, nil
}

func (s *Server) unlock(ctx context.Context, id Device, expected *enrollment, pin string) (_ context.Context, err error) {
	ctx, done := telemetry.Start(ctx, "gate.unlock")
	defer func() { done(err == nil) }()
	if pin == "" || s.verify(ctx, id, pin) != nil {
		return nil, errDenied
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil || s.devices[id] != expected {
		return nil, errDenied
	}
	// A session outlives individual network connections. The first successful
	// prompt fixes its deadline even if another handshake finishes later.
	if expected.session == nil {
		expected.session, expected.cancel = context.WithTimeout(context.Background(), s.lifetime)
	}
	return expected.session, nil
}

func handshakeResult(err error) telemetry.Result {
	var auth *ssh.ServerAuthError
	var transport net.Error
	switch {
	case err == nil:
		return telemetry.Success
	case errors.As(err, &transport) && transport.Timeout():
		return telemetry.HandshakeTimeout
	case errors.As(err, &auth):
		return telemetry.AuthenticationFailed
	default:
		return telemetry.TransportFailed
	}
}

// ServeConn owns conn and closes it on lock or expiry.
func (s *Server) ServeConn(ctx context.Context, conn net.Conn) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	handshake, done := context.WithTimeout(ctx, time.Minute)
	defer done()
	deadline, _ := handshake.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}

	var id Device
	var session context.Context
	config := &ssh.ServerConfig{
		MaxAuthTries: 4,
		PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if e, _ := s.lookup(Device{c.User(), ssh.FingerprintSHA256(k)}); e == nil {
				return nil, errDenied
			}
			return nil, nil
		},
		VerifiedPublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey, _ *ssh.Permissions, _ string) (*ssh.Permissions, error) {
			id = Device{c.User(), ssh.FingerprintSHA256(k)}
			e, active := s.lookup(id)
			if e == nil {
				return nil, errDenied
			}
			if active != nil {
				session = active
				return nil, nil
			}
			return nil, &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{
				KeyboardInteractiveCallback: func(_ ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
					answers, err := ask("Signer", "", []string{"PIN: "}, []bool{false})
					if err != nil || len(answers) != 1 {
						return nil, errDenied
					}
					session, err = s.unlock(handshake, id, e, answers[0])
					return nil, err
				},
			}}
		},
	}
	config.AddHostKey(s.host)
	started := time.Now()
	_, channels, requests, err := ssh.NewServerConn(conn, config)
	// A TCP probe closes without speaking SSH. Never export the handshake error.
	if !errors.Is(err, io.EOF) {
		telemetry.Record(ctx, "gate.handshake", started, handshakeResult(err))
	}
	if err != nil {
		return err
	}
	done()
	if session == nil || session.Err() != nil {
		return errDenied
	}
	// An SSH key expiry only affects new logins. Bound both the socket and
	// handlers that may already have read a request into memory.
	expires, _ := session.Deadline()
	if err := conn.SetDeadline(expires); err != nil {
		return err
	}
	active, finish := context.WithDeadline(ctx, expires)
	defer finish()
	end := context.AfterFunc(session, cancel)
	defer end()
	var traced atomic.Pointer[context.Context]
	go func() {
		for req := range requests {
			if req.Type == telemetry.TraceRequest && req.WantReply && len(req.Payload) == 55 {
				parent, ok := telemetry.Extract(active, string(req.Payload))
				_ = req.Reply(ok && traced.CompareAndSwap(nil, &parent), nil)
				continue
			}
			if req.Type != LockRequest || len(req.Payload) != 0 || !req.WantReply {
				_ = req.Reply(false, nil)
				continue
			}
			// Keep only this transport alive long enough to acknowledge.
			if !end() {
				return
			}
			finish()
			s.mu.Lock()
			e := s.devices[id]
			current := e != nil && e.session == session
			if current {
				e.cancel()
				s.devices[id] = &enrollment{}
			}
			s.mu.Unlock()
			_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
			_ = req.Reply(current, nil)
			cancel()
			return
		}
	}()
	slots := make(chan struct{}, 16)
	for ch := range channels {
		if ctx.Err() != nil || session.Err() != nil {
			return errDenied
		}
		ep, ok := endpoint(ch)
		if !ok {
			_ = ch.Reject(ssh.Prohibited, "unsupported channel")
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			_ = ch.Reject(ssh.ResourceShortage, "channel limit")
			continue
		}
		stream, reqs, err := ch.Accept()
		if err != nil {
			return err
		}
		go ssh.DiscardRequests(reqs)
		go func() {
			defer func() { <-slots }()
			defer func() { _ = stream.Close() }()
			if session.Err() == nil && active.Err() == nil {
				ctx := active
				if parent := traced.Load(); parent != nil {
					ctx = *parent
				}
				ctx, done := telemetry.Start(ctx, "gate.channel")
				defer func() { done(ctx.Err() == nil) }()
				s.serve(ctx, id, ep, agentStream{stream, cancel})
			}
		}()
	}
	return nil
}

// OpenSSH PROTOCOL section 2.4 includes two reserved fields after the path.
func endpoint(ch ssh.NewChannel) (Endpoint, bool) {
	var msg struct {
		Path     string
		Reserved string
		Port     uint32
	}
	if ch.ChannelType() != "direct-streamlocal@openssh.com" ||
		ssh.Unmarshal(ch.ExtraData(), &msg) != nil || msg.Reserved != "" || msg.Port != 0 {
		return "", false
	}
	ep := Endpoint(msg.Path)
	return ep, ep == SSHAgent || ep == OpenPGP
}
