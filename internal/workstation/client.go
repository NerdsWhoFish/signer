// Package workstation connects local agent sockets to the Signer gate.
package workstation

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/NerdsWhoFish/signer/internal/sshgate"
	"github.com/NerdsWhoFish/signer/internal/telemetry"
	"golang.org/x/crypto/ssh"
)

type Config struct {
	Address string
	User    string
	HostKey ssh.PublicKey
	Device  func(context.Context) (ssh.Signer, error)
	Prompt  func(context.Context) ([]byte, error)
}

type Client struct {
	cfg   Config
	ctx   context.Context
	stop  context.CancelFunc
	slots chan struct{}

	mu      sync.Mutex
	closed  bool
	current *attempt
}

// Share failures too. Serial retries could exhaust the device's PIN budget.
type attempt struct {
	ready chan struct{}
	conn  *ssh.Client
	err   error
}

func New(cfg Config) (*Client, error) {
	if cfg.Address == "" || cfg.User == "" || cfg.HostKey == nil || cfg.Device == nil || cfg.Prompt == nil {
		return nil, errors.New("missing workstation configuration")
	}
	ctx, stop := context.WithCancel(context.Background())
	return &Client{cfg: cfg, ctx: ctx, stop: stop, slots: make(chan struct{}, 16)}, nil
}

var errAuth = errors.New("signer authentication failed")

func (cfg Config) auth(ctx context.Context) ssh.ClientAuthCallback {
	offered, prompted := false, false
	return func(state *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
		if !offered && slices.Contains(state.AllowedMethods, "publickey") {
			offered = true
			device, err := cfg.Device(ctx)
			if err != nil || device == nil || ssh.FingerprintSHA256(cfg.HostKey) == ssh.FingerprintSHA256(device.PublicKey()) {
				return nil, errAuth
			}
			return ssh.PublicKeys(device), nil
		}
		if !offered || prompted || !slices.Equal(state.PartialSuccessMethods, []string{"publickey"}) ||
			!slices.Contains(state.AllowedMethods, "keyboard-interactive") {
			return nil, errAuth
		}
		return ssh.KeyboardInteractive(func(_, _ string, questions []string, echo []bool) ([]string, error) {
			if prompted || len(questions) != 1 || len(echo) != 1 || echo[0] || ctx.Err() != nil {
				return nil, errAuth
			}
			prompted = true
			pin, err := cfg.Prompt(ctx)
			defer clear(pin)
			if err != nil || len(pin) == 0 || ctx.Err() != nil {
				return nil, errAuth
			}
			return []string{string(pin)}, nil
		}), nil
	}
}

func (c *Client) dial() (_ *ssh.Client, result error) {
	ctx, cancel := context.WithTimeout(c.ctx, time.Minute)
	defer cancel()
	ctx, end := telemetry.Start(ctx, "client.connect")
	defer func() { end(result == nil) }()
	raw, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", c.cfg.Address)
	if err != nil {
		return nil, errors.New("signer unreachable")
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	conn, channels, requests, err := ssh.NewClientConn(raw, c.cfg.Address, &ssh.ClientConfig{
		User:            c.cfg.User,
		HostKeyCallback: ssh.FixedHostKey(c.cfg.HostKey),
		AuthCallback:    c.cfg.auth(ctx),
	})
	if err == nil {
		client := ssh.NewClient(conn, channels, requests)
		if parent := telemetry.Parent(ctx); parent != "" {
			_, _, err = client.SendRequest(telemetry.TraceRequest, true, []byte(parent))
		}
		if stop() && err == nil && ctx.Err() == nil {
			return client, nil
		}
	} else {
		stop()
	}
	_ = raw.Close()
	return nil, errAuth
}

func (c *Client) forget(a *attempt) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current == a {
		c.current = nil
	}
}

func (c *Client) session() (*attempt, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	if a := c.current; a != nil {
		c.mu.Unlock()
		<-a.ready
		return a, a.err
	}
	a := &attempt{ready: make(chan struct{})}
	c.current = a
	c.mu.Unlock()

	a.conn, a.err = c.dial()
	close(a.ready)
	if a.err != nil {
		c.forget(a)
		return nil, a.err
	}
	go func() {
		stop := context.AfterFunc(c.ctx, func() { _ = a.conn.Close() })
		defer stop()
		_ = a.conn.Wait()
		c.forget(a)
	}()
	return a, nil
}

func (c *Client) open(ep sshgate.Endpoint) (net.Conn, error) {
	for range 2 {
		a, err := c.session()
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(c.ctx, 10*time.Second)
		stream, err := a.conn.DialContext(ctx, "unix", string(ep))
		cancel()
		if err == nil {
			return stream, nil
		}
		var denied *ssh.OpenChannelError
		if errors.As(err, &denied) {
			return nil, errors.New("agent channel refused")
		}
		// The cached transport may have expired. No request bytes have
		// crossed this channel yet, so reconnecting cannot replay them.
		c.forget(a)
		_ = a.conn.Close()
	}
	return nil, errors.New("cannot open signer channel")
}

// Forward owns local. Never reconnect after starting either copy.
func (c *Client) Forward(ep sshgate.Endpoint, local net.Conn) error {
	defer func() { _ = local.Close() }()
	if ep != sshgate.SSHAgent && ep != sshgate.OpenPGP {
		return errors.New("unknown agent endpoint")
	}
	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	default:
		return errors.New("too many local agent connections")
	}
	remote, err := c.open(ep)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(c.ctx, func() { _ = local.Close() })
	defer stop()
	done := make(chan bool, 2)
	copyStream := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		done <- err == nil
	}
	go copyStream(remote, local)
	go copyStream(local, remote)
	ok := <-done
	_ = local.Close()
	_ = remote.Close()
	<-done
	if !ok {
		return errors.New("agent connection interrupted")
	}
	return nil
}

// Close requests a lock only on an existing connection. Never prompt to exit.
func (c *Client) Close() error {
	c.mu.Lock()
	a := c.current
	c.closed = true
	c.current = nil
	c.mu.Unlock()
	defer c.stop()
	if a == nil {
		return nil
	}
	select {
	case <-a.ready:
	default:
		return errors.New("signer authentication interrupted")
	}
	if a.err != nil {
		return nil
	}
	timer := time.AfterFunc(3*time.Second, func() { _ = a.conn.Close() })
	defer timer.Stop()
	ok, _, err := a.conn.SendRequest(sshgate.LockRequest, true, nil)
	if err != nil || !ok {
		return errors.New("signer lock unconfirmed")
	}
	return nil
}
