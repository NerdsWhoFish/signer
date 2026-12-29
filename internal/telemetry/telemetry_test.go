package telemetry

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/baggage"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

func TestProbeStatus(t *testing.T) {
	previous := otel.GetTracerProvider()
	defer otel.SetTracerProvider(previous)
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	otel.SetTracerProvider(provider)
	defer func() { _ = provider.Shutdown(t.Context()) }()

	for _, tc := range []struct {
		result Result
		status codes.Code
	}{
		{SessionBindProbe, codes.Unset}, {AgentOptionProbe, codes.Unset},
		{KeyListProbe, codes.Unset}, {KeyLookupMiss, codes.Unset}, {SmartcardProbe, codes.Unset},
		{BindingDenied, codes.Error}, {InvalidFrame, codes.Error},
		{KeyUnavailable, codes.Error}, {OperationDenied, codes.Error},
		{AuthenticationFailed, codes.Error}, {TransportFailed, codes.Error},
		{HandshakeTimeout, codes.Error}, {Result(255), codes.Error},
	} {
		recorder.Reset()
		Record(t.Context(), "worker.ssh.policy", time.Now(), tc.result)
		spans := recorder.Ended()
		if len(spans) != 1 || spans[0].Status().Code != tc.status {
			t.Errorf("result %d did not produce a single %s span", tc.result, tc.status)
		}
	}
}

func TestOTLP(t *testing.T) {
	old := slog.Default()
	defer slog.SetDefault(old)
	var mu sync.Mutex
	bodies := map[string][]byte{}
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/x-protobuf" {
			t.Error("expected OTLP protobuf")
		}
		data, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		mu.Lock()
		bodies[r.URL.Path] = append(bodies[r.URL.Path], data...)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()
	t.Setenv("SIGNER_OTLP_ENDPOINT", receiver.URL)
	flush, err := Configure(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	bag, err := baggage.Parse("private=do-not-export")
	if err != nil {
		t.Fatal(err)
	}
	client, end := Start(baggage.ContextWithBaggage(t.Context(), bag), "client.connect")
	server, ok := Extract(context.Background(), Parent(client))
	if !ok || baggage.FromContext(server).Len() != 0 {
		t.Fatal("invalid propagated context")
	}
	end(true)
	worker, finish := Start(server, "worker.ssh.sign")
	finish(false)
	flush()
	sc := trace.SpanContextFromContext(worker)
	if !sc.IsValid() || sc.TraceID() != trace.SpanContextFromContext(client).TraceID() ||
		!strings.Contains(logs.String(), sc.TraceID().String()) || !strings.Contains(logs.String(), sc.SpanID().String()) {
		t.Fatal("missing correlated trace and log")
	}
	mu.Lock()
	defer mu.Unlock()
	for path, want := range map[string]string{"/v1/traces": "worker.ssh.sign", "/v1/metrics": "signer.operation.duration"} {
		body := bodies[path]
		if !bytes.Contains(body, []byte(want)) || !bytes.Contains(body, []byte("failure")) {
			t.Errorf("missing operation or failure in %s", path)
		}
		if bytes.Contains(body, []byte("do-not-export")) || strings.Contains(logs.String(), "do-not-export") {
			t.Error("baggage leaked")
		}
	}
}

func TestRejectInvalidDestinations(t *testing.T) {
	old := slog.Default()
	defer slog.SetDefault(old)
	for _, bad := range []string{"file:///tmp", "https://user@example.invalid", "https://example.invalid/?query"} {
		t.Setenv("SIGNER_OTLP_ENDPOINT", bad)
		if _, err := Configure(t.Context()); err == nil {
			t.Fatal("accepted invalid destination")
		}
	}
	if _, ok := Extract(t.Context(), strings.Repeat("x", 55)); ok {
		t.Fatal("accepted malformed trace context")
	}
}
