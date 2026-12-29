package sshgate_test

import (
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"
)

// SSH peers can write their version banners simultaneously. A relay in
// each direction lets both writes complete without real network I/O.
func (f *fixture) simulatedTransport(t *testing.T, answer ssh.KeyboardInteractiveChallenge) (*ssh.Client, error) {
	t.Helper()
	server, left := net.Pipe()
	client, right := net.Pipe()
	relay := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		_ = dst.Close()
		_ = src.Close()
	}
	go relay(left, right)
	go relay(right, left)
	ctx := t.Context()
	go func() { _ = f.server.ServeConn(ctx, server) }()
	methods := []ssh.AuthMethod{ssh.PublicKeys(f.key)}
	if answer != nil {
		methods = append(methods, ssh.KeyboardInteractive(answer))
	}
	conn, channels, requests, err := ssh.NewClientConn(client, "fixture", &ssh.ClientConfig{
		User: f.id.User, Auth: methods, HostKeyCallback: ssh.FixedHostKey(f.host.PublicKey()),
	})
	if err != nil {
		_ = client.Close()
		return nil, err
	}
	c := ssh.NewClient(conn, channels, requests)
	t.Cleanup(func() { _ = c.Close() })
	return c, nil
}

func TestDefaultLifetimeUnderLoad(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newGate(t, 0)
		connect := func(answer ssh.KeyboardInteractiveChallenge) *ssh.Client {
			t.Helper()
			c, err := f.simulatedTransport(t, answer)
			if err != nil {
				t.Fatal(err)
			}
			return c
		}
		started := time.Now()
		first := connect(correct)
		stream, expiry := f.open(t, first, "/signer/ssh")
		if !expiry.Equal(started.Add(12 * time.Hour)) {
			t.Fatal("unexpected default deadline")
		}
		roundTrip := func(conn net.Conn) {
			t.Helper()
			if _, err := conn.Write([]byte{42}); err != nil {
				t.Fatal(err)
			}
			var reply [1]byte
			if _, err := io.ReadFull(conn, reply[:]); err != nil || reply[0] != 42 {
				t.Fatalf("agent exchange at %v: %v", time.Since(started), err)
			}
		}
		for range 719 {
			roundTrip(stream)
			time.Sleep(time.Minute)
		}
		second := connect(nil)
		other, resumed := f.open(t, second, "/signer/openpgp")
		if !resumed.Equal(expiry) {
			t.Fatal("reconnection extended the unlock")
		}
		time.Sleep(time.Minute - time.Nanosecond)
		roundTrip(stream)
		roundTrip(other)
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		disconnected(t, first)
		disconnected(t, second)
		if !time.Now().Equal(expiry) {
			t.Fatal("connections did not close at the exact deadline")
		}
		if _, err := f.simulatedTransport(t, nil); err == nil {
			t.Fatal("resumed an expired unlock without a PIN")
		}
		_, next := f.open(t, connect(correct), "/signer/ssh")
		if !next.Equal(expiry.Add(12 * time.Hour)) {
			t.Fatal("fresh unlock did not start a new session")
		}
	})
}
