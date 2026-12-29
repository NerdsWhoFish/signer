//go:build darwin || linux

package workstation

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/NerdsWhoFish/signer/internal/localipc"
	"github.com/NerdsWhoFish/signer/internal/sshgate"
)

func (c *Client) Serve(ctx context.Context, sshPath, pgpPath string) error {
	paths := map[sshgate.Endpoint]string{sshgate.SSHAgent: sshPath}
	if pgpPath != "" {
		paths[sshgate.OpenPGP] = pgpPath
	}
	listeners := make(map[sshgate.Endpoint]*localipc.Listener)
	defer func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	}()
	for ep, path := range paths {
		l, err := localipc.Listen(path)
		if err != nil {
			return fmt.Errorf("%s: %w", ep, err)
		}
		listeners[ep] = l
	}
	failed := make(chan error, len(listeners))
	var loops sync.WaitGroup
	for ep, l := range listeners {
		loops.Go(func() {
			for {
				conn, err := l.AcceptUnix()
				if err != nil {
					failed <- errors.New("agent listener stopped")
					return
				}
				if !localipc.SameUser(conn) {
					_ = conn.Close()
					continue
				}
				go func() {
					if err := c.Forward(ep, conn); err != nil {
						slog.Warn("agent request failed", "endpoint", string(ep))
					}
				}()
			}
		})
	}
	slog.Info("agent listeners ready", "openpgp", pgpPath != "")
	var err error
	select {
	case err = <-failed:
	case <-ctx.Done():
	case <-c.ctx.Done():
	}
	for _, l := range listeners {
		_ = l.Close()
	}
	loops.Wait()
	return err
}
