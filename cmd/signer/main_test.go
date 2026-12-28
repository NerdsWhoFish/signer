package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

type operator struct {
	db, pepper, key, fingerprint string
}

func setup(t *testing.T) operator {
	t.Helper()
	o := operator{
		db:     filepath.Join(t.TempDir(), "policy.db"),
		pepper: filepath.Join(t.TempDir(), "pepper"),
		key:    filepath.Join(t.TempDir(), "device.pub"),
	}
	if err := os.WriteFile(o.pepper, bytes.Repeat([]byte{42}, 32), 0600); err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	o.fingerprint = ssh.FingerprintSHA256(key)
	if err := os.WriteFile(o.key, ssh.MarshalAuthorizedKey(key), 0600); err != nil {
		t.Fatal(err)
	}
	return o
}

func (o operator) run(t *testing.T, ok bool, pins []string, args ...string) string {
	t.Helper()
	app := command(func(string) ([]byte, error) {
		if len(pins) == 0 {
			t.Error("unexpected PIN prompt")
			return nil, errors.New("no input")
		}
		pin := pins[0]
		pins = pins[1:]
		return []byte(pin), nil
	})
	var output bytes.Buffer
	app.Writer, app.ErrWriter = &output, &output
	argv := []string{"signer", "admin", "--db", o.db, "--pepper-file", o.pepper}
	err := app.Run(t.Context(), append(argv, args...))
	if (err == nil) != ok {
		t.Fatalf("%s: success = %t, error = %v", args[0], err == nil, err)
	}
	for _, secret := range []string{"012345", "987654", strings.Repeat("*", 32)} {
		if strings.Contains(output.String()+fmt.Sprint(err), secret) {
			t.Fatal("secret in CLI output")
		}
	}
	return output.String()
}

func TestOfflineLifecycle(t *testing.T) {
	o := setup(t)
	o.run(t, false, nil, "devices")
	if _, err := os.Stat(o.db); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("listing created an empty database")
	}
	o.run(t, false, []string{"012345", "987654"}, "set-pin", "alice")
	o.run(t, false, nil, "approve", "alice", o.key)
	o.run(t, true, []string{"012345", "012345"}, "set-pin", "alice")
	o.run(t, true, nil, "approve", "alice", o.key)
	o.run(t, true, nil, "approve", "alice", o.key)
	o.run(t, true, []string{"987654", "987654"}, "set-pin", "alice")
	o.run(t, false, nil, "revoke", "alice", "wrong-fingerprint")
	if got := o.run(t, true, nil, "devices"); got != "\"alice\"\t"+o.fingerprint+"\n" {
		t.Fatalf("unexpected approvals: %q", got)
	}
	o.run(t, true, nil, "revoke", "alice", o.fingerprint)
	if o.run(t, true, nil, "devices") != "" {
		t.Fatal("device survived revocation")
	}
}

func TestDeclineUnsafeInput(t *testing.T) {
	o := setup(t)
	o.run(t, false, nil, "set-pin", "alice", "unexpected")
	o.run(t, false, nil, "set-pin", "bad\nname")
	o.run(t, true, []string{"012345", "012345"}, "set-pin", "alice")
	data, err := os.ReadFile(o.key)
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{"not a key", "restrict " + string(data), string(data) + string(data)} {
		if err := os.WriteFile(o.key, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		o.run(t, false, nil, "approve", "alice", o.key)
	}
	if o.run(t, true, nil, "devices") != "" {
		t.Fatal("approved invalid input")
	}
}

func TestPepperFile(t *testing.T) {
	o := setup(t)
	for _, size := range []int{31, 33} {
		if err := os.WriteFile(o.pepper, bytes.Repeat([]byte{42}, size), 0600); err != nil {
			t.Fatal(err)
		}
		o.run(t, false, nil, "set-pin", "alice")
	}
	if runtime.GOOS != "windows" {
		if err := os.WriteFile(o.pepper, bytes.Repeat([]byte{42}, 32), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(o.pepper, 0644); err != nil {
			t.Fatal(err)
		}
		o.run(t, false, nil, "set-pin", "alice")
	}
}
