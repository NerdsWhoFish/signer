package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/NerdsWhoFish/signer/internal/workstation"
	"github.com/urfave/cli/v3"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func clientCommand() *cli.Command {
	return &cli.Command{
		Name:  "client",
		Usage: "Serve local sockets using a separate enrolled device agent",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "server", Required: true, Usage: "Signer host:port"},
			&cli.StringFlag{Name: "user", Required: true, Usage: "Approved account"},
			&cli.StringFlag{Name: "host-key", Required: true, Usage: "Pinned SSH server public key file"},
			&cli.StringFlag{Name: "device-key", Required: true, Usage: "Approved device public key file"},
			&cli.StringFlag{Name: "device-agent", Required: true, Usage: "Socket holding the enrolled device key"},
			&cli.StringFlag{Name: "pinentry", Required: true, Usage: "Absolute path to trusted pinentry"},
			&cli.StringFlag{Name: "ssh-socket", Required: true, Usage: "New local SSH agent socket"},
			&cli.StringFlag{Name: "pgp-socket", Usage: "Optional isolated GnuPG agent socket"},
		},
		Action: runClient,
	}
}

func runClient(ctx context.Context, cmd *cli.Command) (err error) {
	bin := cmd.String("pinentry")
	path := cmd.String("device-agent")
	if cmd.NArg() != 0 || !filepath.IsAbs(bin) || !filepath.IsAbs(path) {
		return errors.New("expected absolute pinentry and device agent paths and no positional arguments")
	}
	host, err := readPublicKey(cmd.String("host-key"))
	if err != nil {
		return err
	}
	pub, err := readPublicKey(cmd.String("device-key"))
	if err != nil {
		return err
	}
	if ssh.FingerprintSHA256(host) == ssh.FingerprintSHA256(pub) {
		return errors.New("host and device keys must be distinct")
	}
	device := func(ctx context.Context) (ssh.Signer, error) {
		return openDevice(ctx, path, pub)
	}
	probe, closeProbe := context.WithCancel(ctx)
	_, err = device(probe)
	closeProbe()
	if err != nil {
		return err
	}
	c, err := workstation.New(workstation.Config{
		Address: cmd.String("server"), User: cmd.String("user"), Device: device, HostKey: host,
		Prompt: func(ctx context.Context) ([]byte, error) { return pinentry(ctx, bin) },
	})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, c.Close()) }()
	return c.Serve(ctx, cmd.String("ssh-socket"), cmd.String("pgp-socket"))
}

// Agent signers retain their socket. Scope it to one proof, including the
// signature response, so a restarted agent is picked up on reconnect.
func openDevice(ctx context.Context, path string, pub ssh.PublicKey) (ssh.Signer, error) {
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, errors.New("cannot connect to the device agent")
	}
	context.AfterFunc(ctx, func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return nil, err
	}
	return selectDevice(agent.NewClient(conn), pub)
}

func selectDevice(a agent.Agent, pub ssh.PublicKey) (ssh.Signer, error) {
	keys, err := a.Signers()
	if err == nil {
		for _, key := range keys {
			if bytes.Equal(key.PublicKey().Marshal(), pub.Marshal()) {
				return key, nil
			}
		}
	}
	return nil, errors.New("enrolled device key unavailable")
}

var errPrompt = errors.New("PIN entry canceled or unavailable")

func pinentry(ctx context.Context, bin string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, bin)
	cmd.Stdin = strings.NewReader("SETDESC Unlock Signer for this device\nSETPROMPT Signer PIN:\nGETPIN\nBYE\n")
	out, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return nil, errPrompt
	}
	scan := bufio.NewScanner(out)
	scan.Buffer(make([]byte, 1024), 4096)
	var pin []byte
	ok := 0
	for scan.Scan() {
		line := scan.Bytes()
		switch {
		case bytes.Equal(line, []byte("OK")) || bytes.HasPrefix(line, []byte("OK ")):
			ok++
		case ok == 3 && pin == nil && bytes.HasPrefix(line, []byte("D ")):
			pin = bytes.Clone(line[2:])
		case bytes.HasPrefix(line, []byte("S PINENTRY_LAUNCHED ")):
		default:
			clear(pin)
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return nil, errPrompt
		}
		clear(line)
	}
	if scan.Err() != nil {
		_ = cmd.Process.Kill()
	}
	if err := cmd.Wait(); err != nil || scan.Err() != nil || ok < 4 || len(pin) < 6 || len(pin) > 12 ||
		len(bytes.Trim(pin, "0123456789")) != 0 {
		clear(pin)
		return nil, errPrompt
	}
	return pin, nil
}
