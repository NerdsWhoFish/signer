package main

import (
	"context"
	"errors"
	"io"
	"net"
	"time"

	"github.com/NerdsWhoFish/signer/internal/localipc"
	"github.com/NerdsWhoFish/signer/internal/sshgate"
	"github.com/NerdsWhoFish/signer/internal/telemetry"
	"github.com/urfave/cli/v3"
	"golang.org/x/crypto/ssh"
)

const maxRevocation = 4096

func revokeCommand() *cli.Command {
	return &cli.Command{
		Name: "revoke", Usage: "Revoke one device on a running local server", ArgsUsage: "USER FINGERPRINT",
		Flags: []cli.Flag{&cli.StringFlag{Name: "socket", Required: true, Usage: "Private server revocation socket"}},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			id := sshgate.Device{User: cmd.Args().First(), Fingerprint: cmd.Args().Get(1)}
			path := cmd.String("socket")
			if cmd.NArg() != 2 || id.User == "" || id.Fingerprint == "" || !localipc.PrivateParent(path) {
				return errors.New("expected a private revocation socket, username and device fingerprint")
			}
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			c, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
			if err != nil {
				return errors.New("cannot connect to local revocation socket")
			}
			defer func() { _ = c.Close() }()
			stop := context.AfterFunc(ctx, func() { _ = c.Close() })
			defer stop()
			conn := c.(*net.UnixConn)
			data := ssh.Marshal(id)
			if !localipc.SameUser(conn) || len(data) > maxRevocation {
				return errors.New("invalid revocation peer or request")
			}
			unconfirmed := errors.New("revocation unconfirmed, stop service and check offline policy")
			if _, err := conn.Write(data); err != nil || conn.CloseWrite() != nil {
				return unconfirmed
			}
			ack, err := io.ReadAll(io.LimitReader(conn, 3))
			if err != nil || string(ack) != "OK" {
				return unconfirmed
			}
			return nil
		},
	}
}

func serveRevocations(ctx context.Context, l *localipc.Listener, revoke func(sshgate.Device) error) error {
	for {
		conn, err := l.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("revocation listener stopped")
		}
		handleRevocation(ctx, conn, revoke)
	}
}

// One length-delimited device tuple per connection. Acknowledge only after
// the policy transaction commits, even if the gate has already disconnected it.
func handleRevocation(ctx context.Context, conn *net.UnixConn, revoke func(sshgate.Device) error) {
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_, done := telemetry.Start(ctx, "admin.revoke")
	ok := false
	defer func() { done(ok) }()
	if !localipc.SameUser(conn) || conn.SetDeadline(time.Now().Add(5*time.Second)) != nil {
		return
	}
	data, err := io.ReadAll(io.LimitReader(conn, maxRevocation+1))
	var id sshgate.Device
	if err != nil || len(data) > maxRevocation || ssh.Unmarshal(data, &id) != nil ||
		id.User == "" || id.Fingerprint == "" || ctx.Err() != nil || revoke(id) != nil {
		return
	}
	ok = true
	_, _ = io.WriteString(conn, "OK")
}
