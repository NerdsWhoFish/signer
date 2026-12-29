//go:build darwin || linux

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NerdsWhoFish/signer/internal/localipc"
	"github.com/NerdsWhoFish/signer/internal/sshgate"
)

func TestLiveRevocationAcknowledgement(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "revoke-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "control")
	l, err := localipc.Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	defer func() { _ = l.Close() }()
	id := sshgate.Device{User: "alice", Fingerprint: setup(t).fingerprint}
	stopped := make(chan error, 1)
	go func() {
		attempt := 0
		stopped <- serveRevocations(ctx, l, func(got sshgate.Device) error {
			if got != id {
				t.Error("unexpected device")
			}
			attempt++
			if attempt == 1 {
				return errors.New("policy commit failed")
			}
			return nil
		})
	}()
	args := []string{"signer", "revoke", "--socket", path, id.User, id.Fingerprint}
	if err := command(nil).Run(ctx, args); err == nil {
		t.Fatal("acknowledged a failed policy transaction")
	}
	if err := command(nil).Run(ctx, args); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
}
