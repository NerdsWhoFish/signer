package sshgate_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NerdsWhoFish/signer/internal/sshgate"
	"github.com/NerdsWhoFish/signer/internal/workstation"
	"golang.org/x/crypto/ssh"
)

func (f *fixture) workstation(prompts *atomic.Int32) workstation.Config {
	return workstation.Config{
		Address: f.addr, User: f.id.User, HostKey: f.host.PublicKey(),
		Device: func(context.Context) (ssh.Signer, error) { return f.key, nil },
		Prompt: func(context.Context) ([]byte, error) {
			prompts.Add(1)
			return []byte("fixture"), nil
		},
	}
}

func localStream(t *testing.T, client *workstation.Client, ep sshgate.Endpoint) net.Conn {
	t.Helper()
	local, peer := net.Pipe()
	t.Cleanup(func() { _ = peer.Close() })
	if err := peer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	go func() { _ = client.Forward(ep, local) }()
	return peer
}

func TestSharedUnlockAndClientLock(t *testing.T) {
	f := start(t, 0)
	var prompts atomic.Int32
	cfg := f.workstation(&prompts)
	c, err := workstation.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	var wg sync.WaitGroup
	for i := range 8 {
		ep := sshgate.SSHAgent
		if i%2 != 0 {
			ep = sshgate.OpenPGP
		}
		peer := localStream(t, c, ep)
		wg.Go(func() {
			var user, fp, endpoint string
			var ns int64
			if _, err := fmt.Fscanln(peer, &user, &fp, &endpoint, &ns); err != nil {
				t.Error(err)
			} else if endpoint != string(ep) || user != f.id.User || fp != f.id.Fingerprint {
				t.Error("wrong endpoint or device")
			}
		})
	}
	wg.Wait()
	if prompts.Load() != 1 {
		t.Fatalf("got %d prompts for concurrent requests", prompts.Load())
	}
	other := f.connect(t, nil)
	if ok, _, err := other.SendRequest(sshgate.LockRequest, true, []byte{1}); err != nil || ok {
		t.Fatal("accepted malformed lock")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	disconnected(t, other)
	f.reject(t, f.id.User, f.key, nil)
	if _, err := localStream(t, c, sshgate.SSHAgent).Read(make([]byte, 1)); err == nil {
		t.Fatal("closed client reconnected")
	}
}

func TestClientExpiry(t *testing.T) {
	f := start(t, time.Second)
	var prompts atomic.Int32
	client, err := workstation.New(f.workstation(&prompts))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	for i := range 2 {
		peer := localStream(t, client, sshgate.SSHAgent)
		var user, fp, ep string
		var ns int64
		if _, err := fmt.Fscanln(peer, &user, &fp, &ep, &ns); err != nil {
			t.Fatal(err)
		}
		if got := int(prompts.Load()); got != i+1 {
			t.Fatalf("expected %d prompts, got %d", i+1, got)
		}
		if i == 0 {
			if _, err := peer.Read(make([]byte, 1)); err == nil || time.Now().Before(time.Unix(0, ns)) {
				t.Fatal("expected disconnect at expiry")
			}
		}
	}
}

func TestNetworkLossAcrossExpiry(t *testing.T) {
	link := make(chan net.Conn, 1)
	f := startWithTransport(t, 2*time.Second, link)
	var prompts atomic.Int32
	c, err := workstation.New(f.workstation(&prompts))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	request := func(ep sshgate.Endpoint, want int32) (net.Conn, time.Time) {
		t.Helper()
		peer := localStream(t, c, ep)
		var user, fp, endpoint string
		var ns int64
		if _, err := fmt.Fscanln(peer, &user, &fp, &endpoint, &ns); err != nil {
			t.Fatal(err)
		}
		if got := prompts.Load(); got != want || endpoint != string(ep) {
			t.Fatalf("endpoint %q with %d prompts, want %q with %d", endpoint, got, ep, want)
		}
		return peer, time.Unix(0, ns)
	}
	first, deadline := request(sshgate.SSHAgent, 1)
	if err := (<-link).Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("agent stream survived network loss")
	}
	second, resumed := request(sshgate.OpenPGP, 1)
	if !resumed.Equal(deadline) {
		t.Fatal("network change moved the device deadline")
	}
	if _, err := second.Read(make([]byte, 1)); err != io.EOF || time.Now().Before(deadline) {
		t.Fatal("resumed connection did not close at the original deadline")
	}
	_, next := request(sshgate.SSHAgent, 2)
	_, shared := request(sshgate.OpenPGP, 2)
	if !next.After(deadline) || !shared.Equal(next) {
		t.Fatal("agent sockets did not share the new unlock")
	}
}

func TestClientRejectsBeforePIN(t *testing.T) {
	f := start(t, 0)
	var prompts atomic.Int32
	for _, mode := range []string{"host", "device", "path"} {
		cfg := f.workstation(&prompts)
		ep := sshgate.SSHAgent
		switch mode {
		case "host":
			cfg.HostKey = f.second.PublicKey()
		case "device":
			other, _ := signer(t)
			cfg.Device = func(context.Context) (ssh.Signer, error) { return other, nil }
		case "path":
			ep = "/tmp/arbitrary"
		}
		client, err := workstation.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		local, peer := net.Pipe()
		err = client.Forward(ep, local)
		_ = peer.Close()
		_ = client.Close()
		if err == nil || prompts.Load() != 0 {
			t.Fatalf("accepted or prompted for invalid %s", mode)
		}
	}
}
