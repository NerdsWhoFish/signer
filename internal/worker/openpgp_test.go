//go:build darwin || linux

package worker_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/NerdsWhoFish/signer/internal/sshgate"
	"github.com/NerdsWhoFish/signer/internal/worker"
)

const (
	approvedGrip = "1234567890ABCDEF1234567890ABCDEF12345678"
	decryptGrip  = "0123456789ABCDEF0123456789ABCDEF01234567"
	blockedGrip  = "ABCDEF1234567890ABCDEF1234567890ABCDEF12"
	okAssuan     = "OK\n"
	deniedAssuan = "ERR 67109115 OpenPGP operation failed\n"
	noKeyAssuan  = "ERR 67108881 OpenPGP operation failed\n"
	failedAssuan = "ERR 67108865 OpenPGP operation failed\n"
)

var openPGPDevice = sshgate.Device{User: "openpgp", Fingerprint: "device"}

func TestOpenPGPBinding(t *testing.T) {
	for _, binding := range []worker.OpenPGPBinding{
		{Socket: "relative", Signing: approvedGrip},
		{Socket: "/socket\x00tail", Signing: approvedGrip},
		{Socket: "/socket"},
		{Socket: "/socket", Signing: "wrong"},
		{Socket: "/socket", Signing: approvedGrip, Decryption: strings.ToLower(approvedGrip)},
	} {
		if _, err := worker.NewOpenPGP(map[sshgate.Device]worker.OpenPGPBinding{openPGPDevice: binding}); err == nil {
			t.Fatal("accepted invalid binding")
		}
	}
	serve := openPGPTestWorker(t, filepath.Join(t.TempDir(), "missing"))
	var stream bytes.Buffer
	serve(t.Context(), sshgate.Device{User: "other", Fingerprint: openPGPDevice.Fingerprint}, sshgate.OpenPGP, &stream)
	serve(t.Context(), openPGPDevice, sshgate.SSHAgent, &stream)
	if stream.Len() != 0 {
		t.Fatal("opened agent for an unauthorized device or endpoint")
	}
}

func TestOpenPGPCommandAndKeyPolicy(t *testing.T) {
	digest := strings.Repeat("AB", 32)
	l := openPGPTestListener(t)
	serve := openPGPTestWorker(t, l.Addr().String())
	transcripts := monitorAssuanBackend(t, l, [][]assuanStep{
		{{"GETINFO restricted\n", okAssuan}, {"HAVEKEY " + approvedGrip + "\n", okAssuan}},
		{{"GETINFO restricted\n", okAssuan}, {"SIGKEY " + approvedGrip + "\n", okAssuan},
			{"SETHASH 8 " + digest + "\n", okAssuan}, {"PKSIGN\n", "D sig%00%25\nOK\n"}},
	})
	c := openPGPTestClient(t, t.Context(), serve)
	c.command(t, "OPTION ttytype=dumb", deniedAssuan)
	c.command(t, "GETINFO restricted", okAssuan)
	for _, command := range []string{"GETINFO socket_name", "HAVEKEY --list=1000", "KEYINFO --list", "EXPORT_KEY " + approvedGrip, "OPTION pinentry-mode=loopback", "SCD SERIALNO", "RESET extra"} {
		c.command(t, command, deniedAssuan)
	}
	for _, command := range []string{"KEYINFO ", "HAVEKEY ", "SIGKEY ", "SETKEY "} {
		c.command(t, command+blockedGrip, noKeyAssuan)
	}
	c.command(t, "SIGKEY "+decryptGrip, noKeyAssuan)
	c.command(t, "SETKEY "+approvedGrip, noKeyAssuan)
	c.command(t, "HAVEKEY "+blockedGrip+" "+strings.ToLower(approvedGrip), okAssuan)
	c.command(t, "SIGKEY "+approvedGrip, okAssuan)
	c.command(t, "SETHASH 8 "+digest, okAssuan)
	c.command(t, "SIGKEY "+blockedGrip, noKeyAssuan)
	c.command(t, "PKSIGN", noKeyAssuan)

	c.command(t, "SIGKEY "+approvedGrip, okAssuan)
	c.command(t, "SETHASH 8 01", deniedAssuan)
	c.command(t, "PKSIGN", noKeyAssuan)
	c.command(t, "SIGKEY "+strings.ToLower(approvedGrip), okAssuan)
	c.command(t, "SETKEYDESC never+forward+this", okAssuan)
	c.command(t, "SETHASH 8 "+strings.ToLower(digest), okAssuan)
	c.command(t, "PKSIGN", "D sig%00%25\nOK\n")
	c.command(t, "PKSIGN", noKeyAssuan)
	c.command(t, "SIGKEY "+approvedGrip, okAssuan)
	c.command(t, "RESET", okAssuan)
	c.command(t, "PKSIGN", noKeyAssuan)
	assertAssuanBackend(t, transcripts)
}

func TestOpenPGPDecryptInquiry(t *testing.T) {
	l := openPGPTestListener(t)
	serve := openPGPTestWorker(t, l.Addr().String())
	transcripts := monitorAssuanBackend(t, l, [][]assuanStep{{
		{"GETINFO restricted\n", okAssuan}, {"SETKEY " + decryptGrip + "\n", okAssuan},
		{"PKDECRYPT --kem=PGP\n", "S INQUIRE_MAXLEN 4096\nINQUIRE CIPHERTEXT\n"},
		{"D %00abc%25%0A\nEND\n", "S PADDING 0\nD decoded%00\nOK\n"},
	}})

	c := openPGPTestClient(t, t.Context(), serve)
	const inquiry = "S INQUIRE_MAXLEN 4096\nINQUIRE CIPHERTEXT\n"
	c.command(t, "SETKEY "+decryptGrip, okAssuan)
	c.command(t, "PKDECRYPT --kem=CMS", deniedAssuan)
	c.command(t, "SETKEY "+decryptGrip, okAssuan)
	c.command(t, "PKDECRYPT", inquiry)
	c.command(t, "CAN", "ERR 67109141 OpenPGP operation failed\n")
	c.command(t, "PKDECRYPT", noKeyAssuan)
	c.command(t, "SETKEY "+decryptGrip, okAssuan)
	c.command(t, "PKDECRYPT --kem=PGP", inquiry)
	c.command(t, "D \x00abc%25\nD %0a\nEND", "S PADDING 0\nD decoded%00\nOK\n")
	c.command(t, "PKDECRYPT --kem=PGP", noKeyAssuan)
	assertAssuanBackend(t, transcripts)
}

func TestOpenPGPRejectsMalformedInput(t *testing.T) {
	serve := openPGPTestWorker(t, filepath.Join(t.TempDir(), "missing"))
	for _, tc := range []struct {
		name    string
		inquiry bool
		wire    string
	}{
		{name: "oversized line", wire: strings.Repeat("X", 1001) + "\n"},
		{name: "embedded NUL", wire: "RESET\x00\n"},
		{name: "malformed escape", inquiry: true, wire: "D %Q1\n"},
		{name: "unexpected command", inquiry: true, wire: "SIGKEY " + approvedGrip + "\n"},
		{name: "oversized ciphertext", inquiry: true, wire: strings.Repeat("D "+strings.Repeat("A", 900)+"\n", 5)},
		{name: "empty ciphertext", inquiry: true, wire: "END\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := openPGPTestClient(t, t.Context(), serve)
			if tc.inquiry {
				c.command(t, "SETKEY "+decryptGrip, okAssuan)
				c.command(t, "PKDECRYPT", "S INQUIRE_MAXLEN 4096\nINQUIRE CIPHERTEXT\n")
			}
			if _, err := io.WriteString(c.conn, tc.wire); err != nil && !errors.Is(err, io.ErrClosedPipe) {
				t.Fatal(err)
			}
			if data, err := c.in.ReadByte(); !errors.Is(err, io.EOF) {
				t.Fatalf("expected peer close, got %q, %v", data, err)
			}
		})
	}
}

func TestOpenPGPRequiresRestrictedBackend(t *testing.T) {
	l := openPGPTestListener(t)
	transcripts := monitorAssuanBackend(t, l, [][]assuanStep{
		{{"GETINFO restricted\n", "ERR 67108865 agent details\n"}},
		{{"GETINFO restricted\n", okAssuan}, {"KEYINFO " + approvedGrip + "\n", "S KEYINFO " + blockedGrip + " D - - - - - - -\n"}},
		{{"GETINFO restricted\n", okAssuan}, {"SIGKEY " + approvedGrip + "\n", okAssuan},
			{"SETHASH 8 " + strings.Repeat("AB", 32) + "\n", okAssuan}, {"PKSIGN\n", "D partial\nINQUIRE PASSPHRASE\n"}},
	})
	c := openPGPTestClient(t, t.Context(), openPGPTestWorker(t, l.Addr().String()))
	c.command(t, "HAVEKEY "+approvedGrip, failedAssuan)
	c.command(t, "KEYINFO "+approvedGrip, failedAssuan)
	c.command(t, "SIGKEY "+approvedGrip, okAssuan)
	c.command(t, "SETHASH 8 "+strings.Repeat("AB", 32), okAssuan)
	c.command(t, "PKSIGN", failedAssuan)
	assertAssuanBackend(t, transcripts)
}

func TestOpenPGPCancellationClosesBackend(t *testing.T) {
	l := openPGPTestListener(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := openPGPTestClient(t, ctx, openPGPTestWorker(t, l.Addr().String()))
	reachedBackend := make(chan struct{})
	backendClosed := make(chan error, 1)
	digest := strings.Repeat("AB", 32)
	c.command(t, "SIGKEY "+approvedGrip, okAssuan)
	c.command(t, "SETHASH 8 "+digest, okAssuan)
	go func() {
		backendClosed <- readAssuanScript(l, []assuanStep{
			{"GETINFO restricted\n", okAssuan}, {"SIGKEY " + approvedGrip + "\n", okAssuan},
			{"SETHASH 8 " + digest + "\n", okAssuan}, {"PKSIGN\n", "D partial\n"},
		}, reachedBackend)
	}()
	if _, err := io.WriteString(c.conn, "PKSIGN\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-reachedBackend:
	case err := <-backendClosed:
		t.Fatalf("backend closed early: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("worker never reached the backend")
	}
	cancel()
	if data, err := c.in.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("canceled request returned %q, %v", data, err)
	}
	assertAssuanBackend(t, backendClosed)
}

func openPGPTestWorker(t *testing.T, socket string) sshgate.ServeAgent {
	t.Helper()
	bindings := map[sshgate.Device]worker.OpenPGPBinding{
		openPGPDevice: {Socket: socket, Signing: strings.ToLower(approvedGrip), Decryption: decryptGrip},
	}
	serve, err := worker.NewOpenPGP(bindings)
	if err != nil {
		t.Fatal(err)
	}
	delete(bindings, openPGPDevice)
	return serve
}

type testAssuanClient struct {
	conn net.Conn
	in   *bufio.Reader
}

func openPGPTestClient(t *testing.T, ctx context.Context, serve sshgate.ServeAgent) testAssuanClient {
	t.Helper()
	local, remote := net.Pipe()
	t.Cleanup(func() { _ = local.Close() })
	if err := local.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	go func() {
		defer func() { _ = remote.Close() }()
		serve(ctx, openPGPDevice, sshgate.OpenPGP, remote)
	}()
	c := testAssuanClient{conn: local, in: bufio.NewReader(local)}
	c.command(t, "", "OK Signer OpenPGP agent\n")
	return c
}

func (c testAssuanClient) command(t *testing.T, command, want string) {
	t.Helper()
	if command != "" {
		if _, err := io.WriteString(c.conn, command+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	for expected := range strings.SplitSeq(strings.TrimSuffix(want, "\n"), "\n") {
		got, err := c.in.ReadString('\n')
		if err != nil || got != expected+"\n" {
			t.Fatalf("%q returned %q, %v, want %q", command, got, err, expected)
		}
	}
}

func openPGPTestListener(t *testing.T) net.Listener {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "signer-pgp.")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return listen(t, "unix", filepath.Join(dir, "agent"))
}

type assuanStep struct {
	read  string
	write string
}

func monitorAssuanBackend(t *testing.T, l net.Listener, scripts [][]assuanStep) <-chan error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		for _, script := range scripts {
			if err := readAssuanScript(l, script, nil); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	return done
}

func readAssuanScript(l net.Listener, steps []assuanStep, reached chan<- struct{}) error {
	conn, err := l.Accept()
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	if _, err := io.WriteString(conn, "OK disposable mock agent\n"); err != nil {
		return err
	}
	for _, step := range steps {
		got := make([]byte, len(step.read))
		if _, err := io.ReadFull(conn, got); err != nil {
			return err
		}
		if string(got) != step.read {
			return fmt.Errorf("agent received %q, want %q", got, step.read)
		}
		if _, err := io.WriteString(conn, step.write); err != nil {
			return err
		}
	}
	if reached != nil {
		close(reached)
	}
	var next [1]byte
	n, err := conn.Read(next[:])
	// Linux can reset the socket if cancellation leaves a reply unread.
	canceled := reached != nil && errors.Is(err, syscall.ECONNRESET)
	if n != 0 || (!errors.Is(err, io.EOF) && !canceled) {
		return fmt.Errorf("agent did not close after the expected transaction: %d bytes, %v", n, err)
	}
	return nil
}

func assertAssuanBackend(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("worker did not close the backend")
	}
}
