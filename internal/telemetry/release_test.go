package telemetry_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NerdsWhoFish/signer/internal/sshgate"
	"github.com/NerdsWhoFish/signer/internal/telemetry"
	"github.com/NerdsWhoFish/signer/internal/worker"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/baggage"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const (
	fixtureUser = "private-audit-username"
	rejectedPIN = "741323591804"
	acceptedPIN = "465808423952"
	requestBody = "private-signing-request"
	backendPath = "private-signing-socket"
	baggageText = "private-trace-baggage"
)

func TestReleaseAuditSignals(t *testing.T) {
	var mu sync.Mutex
	signals := make(map[string][]byte)
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-protobuf" {
			t.Error("expected OTLP HTTP protobuf")
		}
		if r.Header.Get("Authorization") != "Bearer disposable-otel-header" {
			t.Error("missing configured collector authorization")
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		mu.Lock()
		signals[r.URL.Path] = body
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(receiver.Close)
	caFile := filepath.Join(t.TempDir(), "collector.pem")
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: receiver.Certificate().Raw})
	if err := os.WriteFile(caFile, certificate, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OTEL_EXPORTER_OTLP_CERTIFICATE", caFile)
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "Authorization=Bearer%20disposable-otel-header")
	logs := runAuditFixture(t, receiver.URL+"/collector")
	mu.Lock()
	defer mu.Unlock()
	traces, metrics := signals["/collector/v1/traces"], signals["/collector/v1/metrics"]
	assertAbsent(t, logs, traces, metrics)
	if bytes.Count(logs, []byte(`"operation":"gate.handshake","outcome":"failure"`)) != 2 ||
		bytes.Count(logs, []byte(`"operation":"gate.unlock","outcome":"failure"`)) != 1 {
		t.Error("expected one rejection before the PIN and one rejected PIN")
	}
	if bytes.Count(logs, []byte(`"operation":"worker.openpgp.policy","outcome":"failure"`)) != 5 ||
		bytes.Count(logs, []byte(`"operation":"worker.ssh.policy","outcome":"failure"`)) != 4 {
		t.Error("expected separate binding and request denials without counting backend failures")
	}
	for _, reason := range []string{
		"agent_option", "smartcard", "key_list", "key_lookup_miss", "session_bind",
		"authentication_failed", "binding_denied", "operation_denied", "key_unavailable",
	} {
		if !bytes.Contains(logs, []byte(`"reason":"`+reason+`"`)) || !bytes.Contains(traces, []byte(reason)) {
			t.Errorf("missing reason %q in spans or logs", reason)
		}
		if bytes.Contains(metrics, []byte(reason)) {
			t.Errorf("reason %q became a metric dimension", reason)
		}
	}
	for _, expected := range []string{
		"gate.handshake", "gate.unlock", "gate.channel", "worker.ssh.policy", "worker.openpgp.policy",
		"worker.openpgp.lookup", "worker.ssh.sign", "success", "failure", "probe",
	} {
		if !bytes.Contains(logs, []byte(expected)) || !bytes.Contains(traces, []byte(expected)) || !bytes.Contains(metrics, []byte(expected)) {
			t.Errorf("missing %q from an audit signal", expected)
		}
	}
	for _, expected := range []string{
		`"operation":"gate.handshake","outcome":"success"`,
		`"operation":"worker.openpgp.lookup","outcome":"failure"`,
		`"operation":"gate.unlock","outcome":"success"`,
		`"operation":"worker.ssh.sign","outcome":"failure"`,
		`"operation":"gate.channel","outcome":"success"`,
	} {
		if !bytes.Contains(logs, []byte(expected)) {
			t.Errorf("missing verified audit outcome %s", expected)
		}
	}
}

func TestOTLPFailureStaysOnConfiguredDestination(t *testing.T) {
	var unexpected atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		unexpected.Add(1)
	}))
	t.Cleanup(other.Close)
	for _, name := range []string{"ENDPOINT", "TRACES_ENDPOINT", "METRICS_ENDPOINT"} {
		t.Setenv("OTEL_EXPORTER_OTLP_"+name, other.URL)
	}
	assertAbsent(t, runAuditFixture(t, ""))

	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusBadRequest} {
		var requests atomic.Int32
		receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if status == http.StatusTemporaryRedirect {
				w.Header().Set("Location", other.URL+r.URL.Path)
			}
			w.WriteHeader(status)
			_, _ = io.WriteString(w, "private-collector-response")
		}))
		logs := runAuditFixture(t, receiver.URL)
		receiver.Close()
		assertAbsent(t, logs)
		if requests.Load() != 2 || !bytes.Contains(logs, []byte("telemetry flush failed")) {
			t.Errorf("missing exporter attempts or failure diagnostic for HTTP %d", status)
		}
	}
	if got := unexpected.Load(); got != 0 {
		t.Fatalf("sent %d requests to an unconfigured destination", got)
	}
}

func runAuditFixture(t *testing.T, endpoint string) []byte {
	t.Helper()
	t.Setenv("SIGNER_OTLP_ENDPOINT", endpoint)
	t.Setenv("SIGNER_TELEMETRY_FIXTURE", "1")
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTelemetryFixture$")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("telemetry fixture failed: %v\n%s", err, out)
	}
	return out
}

func assertAbsent(t *testing.T, signals ...[]byte) {
	t.Helper()
	key, err := ssh.NewPublicKey(fixtureDeviceKey().Public())
	if err != nil {
		t.Fatal(err)
	}
	canaries := []string{fixtureUser, rejectedPIN, acceptedPIN, requestBody, backendPath, baggageText,
		ssh.FingerprintSHA256(key), "disposable-otel-header", "private-collector-response"}
	for i, canary := range canaries {
		for _, signal := range signals {
			if bytes.Contains(signal, []byte(canary)) {
				t.Errorf("canary %d escaped into telemetry", i)
			}
		}
	}
}

func fixtureDeviceKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x34}, ed25519.SeedSize))
}

func TestTelemetryFixture(t *testing.T) {
	if os.Getenv("SIGNER_TELEMETRY_FIXTURE") != "1" {
		t.Skip("run via an audit test")
	}
	ctx := t.Context()
	flush, err := telemetry.Configure(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer flush()
	gateEnded := make(chan struct{}, 1)
	provider := otel.GetTracerProvider().(*sdktrace.TracerProvider)
	provider.RegisterSpanProcessor(sdktrace.NewSimpleSpanProcessor(gateAuditEnd{gateEnded}))
	_, hostPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(hostPrivate)
	if err != nil {
		t.Fatal(err)
	}
	device, err := ssh.NewSignerFromKey(fixtureDeviceKey())
	if err != nil {
		t.Fatal(err)
	}
	id := sshgate.Device{User: fixtureUser, Fingerprint: ssh.FingerprintSHA256(device.PublicKey())}
	backend, err := worker.NewSSH(map[sshgate.Device]worker.SSHBinding{
		id: {Socket: filepath.Join(t.TempDir(), backendPath), Key: host.PublicKey()},
	})
	if err != nil {
		t.Fatal(err)
	}
	gate, err := sshgate.New(host, time.Minute, []sshgate.Device{id}, func(_ context.Context, _ sshgate.Device, pin string) error {
		if pin != acceptedPIN {
			return errors.New("rejected " + pin)
		}
		return nil
	}, backend)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	rejected := make(chan struct{}, 2)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				if gate.ServeConn(ctx, conn) != nil {
					rejected <- struct{}{}
				}
			}()
		}
	}()
	pgp, err := worker.NewOpenPGP(map[sshgate.Device]worker.OpenPGPBinding{
		id: {Socket: filepath.Join(t.TempDir(), backendPath), Signing: strings.Repeat("A", 40)},
	})
	if err != nil {
		t.Fatal(err)
	}
	pgp(ctx, sshgate.Device{}, sshgate.OpenPGP, new(bytes.Buffer))
	pgp(ctx, id, sshgate.OpenPGP, struct {
		io.Reader
		io.Writer
	}{strings.NewReader(strings.Join([]string{
		"OPTION ttytype=" + requestBody, "OPTION allow-pinentry-notify", "SCD SERIALNO",
		"HAVEKEY --list=1000", "HAVEKEY " + strings.Repeat("B", 40),
		"SETKEYDESC " + requestBody, "HAVEKEY --list=1000 extra", "SCD SERIALNO extra",
		"SIGKEY " + strings.Repeat("B", 40), "GETINFO version", "BYE", "",
	}, "\n")), io.Discard})
	dial := func(device ssh.Signer, pin string) (*ssh.Client, error) {
		return ssh.Dial("tcp", listener.Addr().String(), &ssh.ClientConfig{
			User: fixtureUser, HostKeyCallback: ssh.FixedHostKey(host.PublicKey()),
			Timeout: 2 * time.Second, Auth: []ssh.AuthMethod{
				ssh.PublicKeys(device), ssh.KeyboardInteractive(func(string, string, []string, []bool) ([]string, error) {
					return []string{pin}, nil
				}),
			},
		})
	}
	if client, err := dial(host, acceptedPIN); err == nil {
		_ = client.Close()
		t.Fatal("unapproved device accepted")
	}
	if client, err := dial(device, rejectedPIN); err == nil {
		_ = client.Close()
		t.Fatal("bad PIN accepted")
	}
	for range 2 {
		select {
		case <-rejected:
		case <-time.After(3 * time.Second):
			t.Fatal("rejected handshake did not finish")
		}
	}
	client, err := dial(device, acceptedPIN)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	exerciseAuditWorker(t, client, host.PublicKey(), gateEnded)
}

type gateAuditEnd struct{ ended chan<- struct{} }

func (e gateAuditEnd) ExportSpans(_ context.Context, spans []sdktrace.ReadOnlySpan) error {
	for _, span := range spans {
		if span.Name() == "gate.channel" {
			e.ended <- struct{}{}
		}
	}
	return nil
}

func (gateAuditEnd) Shutdown(context.Context) error { return nil }

func exerciseAuditWorker(t *testing.T, client *ssh.Client, key ssh.PublicKey, gateEnded <-chan struct{}) {
	t.Helper()
	bag, err := baggage.Parse("private=" + baggageText)
	if err != nil {
		t.Fatal(err)
	}
	ctx, finish := telemetry.Start(baggage.ContextWithBaggage(t.Context(), bag), "client.connect")
	ok, _, err := client.SendRequest(telemetry.TraceRequest, true, []byte(telemetry.Parent(ctx)))
	finish(ok && err == nil)
	if err != nil || !ok {
		t.Fatal("trace parent was not accepted")
	}
	stream, requests, err := client.OpenChannel("direct-streamlocal@openssh.com", ssh.Marshal(struct {
		Path, Reserved string
		Port           uint32
	}{Path: string(sshgate.SSHAgent)}))
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(requests)
	defer func() { _ = stream.Close() }()
	auth := ssh.Marshal(struct {
		Session               []byte
		Message               byte
		User, Service, Method string
		Signed                byte
		Algorithm             string
		Key                   []byte
	}{make([]byte, 32), 50, requestBody, "ssh-connection", "publickey", 1, ssh.KeyAlgoED25519, key.Marshal()})
	a := agent.NewClient(stream)
	bind := ssh.Marshal(struct {
		Key, Session, Signature []byte
		Forwarding              bool
	}{key.Marshal(), make([]byte, 32), []byte(requestBody), false})
	forward := bytes.Clone(bind)
	forward[len(forward)-1] = 1
	for _, probe := range []struct {
		name string
		data []byte
	}{
		{"session-bind@openssh.com", bind},
		{"session-bind@openssh.com", forward},
		{"session-bind@openssh.com", bind[:len(bind)-1]},
		{requestBody, bind},
	} {
		if _, err := a.Extension(probe.name, probe.data); !errors.Is(err, agent.ErrExtensionUnsupported) {
			t.Fatal("SSH extension was not refused")
		}
	}
	if _, err := a.Sign(key, []byte(requestBody)); err == nil {
		t.Fatal("signed a disallowed request")
	}
	if _, err := a.Sign(key, auth); err == nil {
		t.Fatal("signed without a backend")
	}
	if err := stream.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-gateEnded:
	case <-time.After(3 * time.Second):
		t.Fatal("channel audit did not finish")
	}
}
