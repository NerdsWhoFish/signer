package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/NerdsWhoFish/signer/internal/custody"
	"github.com/NerdsWhoFish/signer/internal/localipc"
	"github.com/NerdsWhoFish/signer/internal/policy"
	"github.com/NerdsWhoFish/signer/internal/sshgate"
	"github.com/NerdsWhoFish/signer/internal/telemetry"
	"github.com/NerdsWhoFish/signer/internal/worker"
	"github.com/urfave/cli/v3"
	"golang.org/x/crypto/ssh"
)

type binding struct {
	User        string `json:"user"`
	Fingerprint string `json:"fingerprint"`
	SSH         bool   `json:"ssh"`
	Sign        bool   `json:"sign"`
	Decrypt     bool   `json:"decrypt"`
}

type serverConfig struct {
	Listen             string         `json:"listen"`
	RevokeSocket       string         `json:"revoke_socket,omitempty"`
	Lifetime           string         `json:"lifetime"`
	PolicyFile         string         `json:"policy_file"`
	PepperFile         string         `json:"pepper_file"`
	HostKeyFile        string         `json:"host_key_file"`
	RuntimeDir         string         `json:"runtime_dir"`
	BundleFile         string         `json:"bundle_file"`
	PassphraseFile     string         `json:"passphrase_file"`
	SSHPublicKeyFile   string         `json:"ssh_public_key_file"`
	PrimaryFingerprint string         `json:"primary_fingerprint"`
	Authentication     custody.Subkey `json:"authentication"`
	Signing            custody.Subkey `json:"signing"`
	Encryption         custody.Subkey `json:"encryption"`
	Devices            []binding      `json:"devices"`
}

func serveCommand() *cli.Command {
	return &cli.Command{
		Name:  "serve",
		Usage: "Serve the SSH gate and isolated GnuPG worker",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "config", Required: true, Usage: "Private server JSON file"},
			&cli.StringFlag{Name: "proxy-tls-dir", Usage: "Private TLS files for an authenticated upstream proxy"},
		},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			if cmd.NArg() != 0 {
				return errors.New("serve accepts only --config and --proxy-tls-dir")
			}
			proxyTLSDir := cmd.String("proxy-tls-dir")
			if cmd.IsSet("proxy-tls-dir") && proxyTLSDir == "" {
				return errors.New("proxy TLS directory must be an absolute path")
			}
			cfg, err := loadServer(cmd.String("config"))
			if err != nil {
				return err
			}
			return cfg.run(ctx, proxyTLSDir)
		},
	}
}

func privateInput(path string, limit int64) ([]byte, error) {
	invalid := errors.New("expected an absolute path to a private regular file")
	info, err := os.Lstat(path)
	if !filepath.IsAbs(path) || err != nil || !privateFile(info) || info.Size() < 1 || info.Size() > limit {
		return nil, invalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, invalid
	}
	defer func() { _ = f.Close() }()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) || !privateFile(current) {
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) > limit {
		clear(raw)
		return nil, invalid
	}
	return raw, nil
}

func loadServer(path string) (serverConfig, error) {
	var cfg serverConfig
	raw, err := privateInput(path, 1<<20)
	if err != nil {
		return cfg, err
	}
	defer clear(raw)
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&cfg) != nil || dec.Decode(new(any)) != io.EOF {
		return cfg, errors.New("invalid server JSON")
	}
	for _, p := range []string{cfg.PolicyFile, cfg.PepperFile, cfg.HostKeyFile, cfg.RuntimeDir,
		cfg.BundleFile, cfg.PassphraseFile, cfg.SSHPublicKeyFile} {
		if !filepath.IsAbs(p) {
			return cfg, errors.New("all server paths must be absolute")
		}
	}
	if cfg.Listen == "" || len(cfg.Devices) == 0 {
		return cfg, errors.New("explicit listen address and device bindings required")
	}
	return cfg, nil
}

func (cfg serverConfig) run(ctx context.Context, proxyTLSDir string) (err error) {
	proxyTLS, err := loadProxyTLS(proxyTLSDir)
	if err != nil {
		return err
	}
	lifetime := sshgate.DefaultLifetime
	if cfg.Lifetime != "" {
		lifetime, err = time.ParseDuration(cfg.Lifetime)
		if err != nil || lifetime <= 0 {
			return errors.New("invalid session lifetime")
		}
	}
	key, err := privateInput(cfg.HostKeyFile, 64<<10)
	if err != nil {
		return errors.New("cannot read private host key file")
	}
	host, err := ssh.ParsePrivateKey(key)
	clear(key)
	if err != nil {
		return errors.New("invalid SSH host key")
	}
	pub, err := readPublicKey(cfg.SSHPublicKeyFile)
	if err != nil {
		return errors.New("invalid working SSH public key")
	}
	for _, path := range []string{cfg.PolicyFile, cfg.PepperFile} {
		if info, err := os.Lstat(path); err != nil || !privateFile(info) {
			return errors.New("provision a private policy database and pepper before serving")
		}
	}
	pepper, err := readPepper(cfg.PepperFile)
	if err != nil {
		return err
	}
	store, err := policy.Open(cfg.PolicyFile, pepper)
	clear(pepper[:])
	if err != nil {
		return errors.New("cannot open policy database with the configured pepper")
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	ids, err := store.Devices()
	if err != nil {
		return err
	}
	if err := cfg.validateBindings(ids, host.PublicKey(), pub); err != nil {
		return err
	}
	root, err := os.MkdirTemp(cfg.RuntimeDir, "s-")
	if err != nil {
		return errors.New("cannot create private runtime directory")
	}
	defer func() { err = errors.Join(err, os.Remove(root)) }()
	start := func(ctx context.Context) (*generation, error) {
		return cfg.start(ctx, root, pub)
	}
	initial, err := start(ctx)
	if err != nil {
		return err
	}
	router := &workers{active: initial}
	defer func() { err = errors.Join(err, router.replace(nil)) }()
	gate, err := store.Bind(host, lifetime, router.dispatch)
	if err != nil {
		return err
	}
	if cfg.RevokeSocket != "" {
		control, err := localipc.Listen(cfg.RevokeSocket)
		if err != nil {
			return err
		}
		live, cancel := context.WithCancel(ctx)
		stopped := make(chan error, 1)
		go func() {
			stopped <- serveRevocations(live, control, store.Revoke)
			cancel()
		}()
		defer func() {
			cancel()
			err = errors.Join(err, control.Close(), <-stopped)
		}()
		ctx = live
	}
	l, err := listenServer(cfg.Listen, proxyTLS)
	if err != nil {
		return err
	}
	if proxyTLS != nil {
		slog.Info("signer proxy TLS enabled")
	}
	return router.serve(ctx, gate, l, start)
}

func listenServer(address string, proxyTLS *tls.Config) (net.Listener, error) {
	l, err := net.Listen("tcp", address)
	if err != nil {
		return nil, errors.New("cannot listen on configured address")
	}
	if proxyTLS != nil {
		// TLS handshakes happen on the gate's first I/O, after it sets the deadline.
		l = tls.NewListener(l, proxyTLS)
	}
	return l, nil
}

func (cfg serverConfig) validateBindings(ids []sshgate.Device, host, pub ssh.PublicKey) error {
	hostFP, workingFP := ssh.FingerprintSHA256(host), ssh.FingerprintSHA256(pub)
	if hostFP == workingFP {
		return errors.New("separate SSH host and working keys required")
	}
	approved := make(map[sshgate.Device]bool, len(ids))
	for _, id := range ids {
		if id.Fingerprint == hostFP || id.Fingerprint == workingFP {
			return errors.New("device key reused as host or working key")
		}
		approved[id] = true
	}
	for _, b := range cfg.Devices {
		id := sshgate.Device{User: b.User, Fingerprint: b.Fingerprint}
		if !approved[id] || (!b.SSH && !b.Sign && !b.Decrypt) {
			return errors.New("unknown, duplicate or empty device binding")
		}
		delete(approved, id)
	}
	if len(approved) != 0 {
		return errors.New("all approved devices need explicit permissions")
	}
	return nil
}

func (cfg serverConfig) start(ctx context.Context, root string, pub ssh.PublicKey) (_ *generation, err error) {
	ctx, finish := telemetry.Start(ctx, "worker.start")
	defer func() { finish(err == nil) }()
	pass, err := privateInput(cfg.PassphraseFile, 128)
	if err != nil {
		return nil, errors.New("cannot read worker passphrase")
	}
	defer clear(pass)
	w, err := custody.Start(ctx, custody.Config{
		RuntimeDir: root, BundlePath: cfg.BundleFile, Passphrase: bytes.TrimSuffix(pass, []byte("\n")),
		Identity: custody.Identity{
			PrimaryFingerprint: cfg.PrimaryFingerprint, Authentication: cfg.Authentication,
			Signing: cfg.Signing, Encryption: cfg.Encryption, SSHPublicKey: pub,
		},
	})
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, w.Close())
		}
	}()
	sshKeys := make(map[sshgate.Device]worker.SSHBinding)
	pgpKeys := make(map[sshgate.Device]worker.OpenPGPBinding)
	for _, b := range cfg.Devices {
		id := sshgate.Device{User: b.User, Fingerprint: b.Fingerprint}
		if b.SSH {
			sshKeys[id] = worker.SSHBinding{Socket: w.SSHSocket, Key: pub}
		}
		pgp := worker.OpenPGPBinding{Socket: w.OpenPGPSocket}
		if b.Sign {
			pgp.Signing = cfg.Signing.Keygrip
		}
		if b.Decrypt {
			pgp.Decryption = cfg.Encryption.Keygrip
		}
		if b.Sign || b.Decrypt {
			pgpKeys[id] = pgp
		}
	}
	auth, err := worker.NewSSH(sshKeys)
	if err != nil {
		return nil, err
	}
	pgp, err := worker.NewOpenPGP(pgpKeys)
	if err != nil {
		return nil, err
	}
	life, stop := context.WithCancel(context.Background())
	return &generation{ctx: life, stop: stop, cleanup: w.Close, ssh: auth, pgp: pgp,
		exited: w.Done()}, nil
}

type generation struct {
	ctx      context.Context
	stop     context.CancelFunc
	cleanup  func() error
	exited   <-chan struct{}
	ssh, pgp sshgate.ServeAgent
	clients  sync.WaitGroup
}

func (g *generation) close() error {
	g.stop()
	g.clients.Wait()
	return g.cleanup()
}

type workers struct {
	mu     sync.Mutex
	active *generation
}

func (r *workers) dispatch(ctx context.Context, id sshgate.Device, ep sshgate.Endpoint, stream io.ReadWriter) {
	r.mu.Lock()
	g := r.active
	if g == nil {
		r.mu.Unlock()
		return
	}
	g.clients.Add(1)
	r.mu.Unlock()
	defer g.clients.Done()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(g.ctx, func() {
		cancel()
		if transport, ok := stream.(interface{ Interrupt() }); ok {
			transport.Interrupt()
		}
	})
	defer stop()
	if g.ctx.Err() != nil {
		return
	}
	switch ep {
	case sshgate.SSHAgent:
		g.ssh(ctx, id, ep, stream)
	case sshgate.OpenPGP:
		g.pgp(ctx, id, ep, stream)
	}
}

func (r *workers) replace(next *generation) error {
	r.mu.Lock()
	old := r.active
	r.active = next
	r.mu.Unlock()
	return old.close()
}

func (r *workers) serve(ctx context.Context, gate *sshgate.Server, l net.Listener, start func(context.Context) (*generation, error)) error {
	parent := ctx
	ctx, cancel := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		var clients sync.WaitGroup
		defer clients.Wait()
		slots := make(chan struct{}, 64)
		for {
			conn, err := l.Accept()
			if err != nil {
				cancel()
				return
			}
			select {
			case slots <- struct{}{}:
				clients.Go(func() {
					defer func() { <-slots }()
					_ = gate.ServeConn(ctx, conn)
				})
			default:
				_ = conn.Close()
			}
		}
	}()
	defer func() {
		cancel()
		_ = l.Close()
		<-stopped
	}()

	slog.Info("signer ready")
	// Rebuild before the agent's 24-hour cache limit. The gate retains
	// device deadlines while old channels close without replay.
	refresh := time.NewTicker(23 * time.Hour)
	defer refresh.Stop()
	for {
		select {
		case <-ctx.Done():
			if parent.Err() == nil {
				return errors.New("signer listener failed")
			}
			return nil
		case <-r.active.exited:
			return errors.New("GnuPG worker exited")
		case <-refresh.C:
			next, err := start(ctx)
			if err != nil {
				return err
			}
			if err := r.replace(next); err != nil {
				return err
			}
		}
	}
}
