package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"unicode"

	"github.com/NerdsWhoFish/signer/internal/policy"
	"github.com/NerdsWhoFish/signer/internal/sshgate"
	"github.com/NerdsWhoFish/signer/internal/telemetry"
	"github.com/urfave/cli/v3"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	flush, err := telemetry.Configure(ctx)
	if err != nil {
		return err
	}
	defer flush()
	return command(prompt).Run(ctx, os.Args)
}

func prompt(label string) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("PIN setup requires an interactive terminal")
	}
	fmt.Fprint(os.Stderr, label)
	pin, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	return pin, err
}

type readPIN func(string) ([]byte, error)

func command(read readPIN) *cli.Command {
	return &cli.Command{
		Name:  "signer",
		Usage: "Manage access to a self-hosted signer",
		Commands: []*cli.Command{{
			Name:  "admin",
			Usage: "Manage the policy database with the service stopped",
			Flags: []cli.Flag{
				&cli.StringFlag{Name: "db", Required: true, Usage: "Local policy database path"},
				&cli.StringFlag{Name: "pepper-file", Required: true, Usage: "Private file with 32 raw random bytes"},
			},
			Commands: []*cli.Command{
				{Name: "set-pin", ArgsUsage: "USER", Usage: "Create an account or reset its PIN", Action: admin(1, read)},
				{Name: "approve", ArgsUsage: "USER PUBLIC_KEY_FILE", Usage: "Approve an SSH device public key", Action: admin(2, read)},
				{Name: "devices", Usage: "List approved usernames and device fingerprints", Action: admin(0, read)},
				{Name: "revoke", ArgsUsage: "USER FINGERPRINT", Usage: "Remove a device approval", Action: admin(2, read)},
			},
		}, clientCommand(), serveCommand(), revokeCommand()},
	}
}

func admin(argc int, read readPIN) cli.ActionFunc {
	return func(_ context.Context, cmd *cli.Command) (err error) {
		if cmd.NArg() != argc {
			return fmt.Errorf("usage: %s %s", cmd.FullName(), cmd.ArgsUsage)
		}
		user := cmd.Args().First()
		if argc > 0 && (user == "" || strings.IndexFunc(user, unicode.IsSpace) >= 0 || strings.IndexFunc(user, unicode.IsControl) >= 0) {
			return errors.New("expected a nonempty SSH username without whitespace")
		}
		path := cmd.String("db")
		if info, statErr := os.Stat(path); statErr != nil {
			if !errors.Is(statErr, os.ErrNotExist) || cmd.Name != "set-pin" {
				return statErr
			}
		} else if !privateFile(info) {
			return errors.New("policy database must be a private regular file")
		}

		pepper, err := readPepper(cmd.String("pepper-file"))
		if err != nil {
			return err
		}
		defer clear(pepper[:])
		store, err := policy.Open(path, pepper)
		if err != nil {
			return fmt.Errorf("open policy database with the service stopped: %w", err)
		}
		defer func() { err = errors.Join(err, store.Close()) }()

		out := cmd.Root().Writer
		switch cmd.Name {
		case "set-pin":
			return setPIN(store, user, read)
		case "devices":
			ids, err := store.Devices()
			if err != nil {
				return err
			}
			for _, id := range ids {
				if _, err := fmt.Fprintf(out, "%q\t%s\n", id.User, id.Fingerprint); err != nil {
					return err
				}
			}
			return nil
		case "approve":
			key, err := readPublicKey(cmd.Args().Get(1))
			if err != nil {
				return err
			}
			if err := store.Approve(user, key); err != nil {
				return err
			}
			_, err = fmt.Fprintf(out, "Approved %s for %q\n", ssh.FingerprintSHA256(key), user)
			return err
		case "revoke":
			return store.Revoke(sshgate.Device{User: user, Fingerprint: cmd.Args().Get(1)})
		default:
			return errors.New("unknown admin command")
		}
	}
}

func setPIN(store *policy.Store, user string, read readPIN) error {
	first, err := read("New PIN: ")
	defer clear(first)
	if err != nil {
		return err
	}
	second, err := read("Confirm PIN: ")
	defer clear(second)
	if err != nil {
		return err
	}
	if !bytes.Equal(first, second) {
		return errors.New("PINs do not match")
	}
	return store.SetPIN(user, string(first))
}

func privateFile(info os.FileInfo) bool {
	return info.Mode().IsRegular() && (runtime.GOOS == "windows" || info.Mode().Perm()&0077 == 0)
}

func readPepper(path string) ([32]byte, error) {
	var secret [32]byte
	f, err := os.Open(path)
	if err != nil {
		return secret, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return secret, err
	}
	if !privateFile(info) || info.Size() != int64(len(secret)) {
		return secret, errors.New("pepper must be a private regular file containing exactly 32 bytes")
	}
	_, err = io.ReadFull(f, secret[:])
	return secret, err
}

func readPublicKey(path string) (ssh.PublicKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	const limit = 64 << 10
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	defer clear(data)
	line := bytes.TrimSpace(data)
	if len(data) > limit || bytes.ContainsAny(line, "\r\n") {
		return nil, errors.New("expected a single SSH public key line")
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey(line)
	_, certificate := key.(*ssh.Certificate)
	if err != nil || certificate || len(options) != 0 || len(rest) != 0 {
		return nil, errors.New("expected a plain SSH public key without options")
	}
	return key, nil
}
