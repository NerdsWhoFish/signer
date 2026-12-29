// Package telemetry records fixed operation names, outcomes and reasons.
package telemetry

import (
	"context"
	"errors"
	"log/slog"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/go-logr/logr"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

const TraceRequest = "traceparent@signer.nerdswhofish.com"

func Configure(ctx context.Context) (func(), error) {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	// SDK diagnostics can include exporter configuration and collector data.
	otel.SetLogger(logr.Discard())
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(error) {
		slog.Error("telemetry export failed")
	}))
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))
	res := resource.NewSchemaless(attribute.String("service.name", "signer"))
	traces := []sdktrace.TracerProviderOption{sdktrace.WithResource(res)}
	metrics := []sdkmetric.Option{sdkmetric.WithResource(res)}
	var closeClients func()
	if endpoint := os.Getenv("SIGNER_OTLP_ENDPOINT"); endpoint != "" {
		u, err := url.Parse(endpoint)
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") ||
			u.User != nil || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
			return nil, errors.New("invalid Signer OTLP endpoint")
		}
		traceClient, err := exporterHTTPClient(u.Scheme, "TRACES")
		if err != nil {
			return nil, err
		}
		metricClient, err := exporterHTTPClient(u.Scheme, "METRICS")
		if err != nil {
			return nil, err
		}
		closeClients = func() {
			traceClient.CloseIdleConnections()
			metricClient.CloseIdleConnections()
		}
		spans, err := otlptracehttp.New(ctx, otlptracehttp.WithEndpointURL(u.JoinPath("v1/traces").String()),
			otlptracehttp.WithHTTPClient(traceClient))
		if err != nil {
			return nil, errors.New("cannot configure trace exporter")
		}
		points, err := otlpmetrichttp.New(ctx, otlpmetrichttp.WithEndpointURL(u.JoinPath("v1/metrics").String()),
			otlpmetrichttp.WithHTTPClient(metricClient))
		if err != nil {
			_ = spans.Shutdown(ctx)
			return nil, errors.New("cannot configure metric exporter")
		}
		traces = append(traces, sdktrace.WithBatcher(spans))
		metrics = append(metrics, sdkmetric.WithReader(sdkmetric.NewPeriodicReader(points)))
	}
	tp := sdktrace.NewTracerProvider(traces...)
	mp := sdkmetric.NewMeterProvider(metrics...)
	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if closeClients != nil {
			defer closeClients()
		}
		// Give each signal its full shutdown window when the other is retrying.
		var tracesErr, metricsErr error
		var flush sync.WaitGroup
		flush.Go(func() { tracesErr = tp.Shutdown(ctx) })
		flush.Go(func() { metricsErr = mp.Shutdown(ctx) })
		flush.Wait()
		if errors.Join(tracesErr, metricsErr) != nil {
			slog.Error("telemetry flush failed")
		}
	}, nil
}

// Only traceparent crosses the SSH boundary. Baggage may contain private data.
func Parent(ctx context.Context) string {
	carrier := propagation.MapCarrier{}
	propagation.TraceContext{}.Inject(ctx, carrier)
	return carrier.Get("traceparent")
}

func Extract(ctx context.Context, value string) (context.Context, bool) {
	if len(value) != 55 {
		return ctx, false
	}
	out := propagation.TraceContext{}.Extract(ctx, propagation.MapCarrier{"traceparent": value})
	return out, trace.SpanContextFromContext(out).IsRemote()
}

// Result keeps request text and error strings out of every signal.
type Result uint8

const (
	Failure Result = iota
	Success
	BindingDenied
	InvalidFrame
	OperationDenied
	KeyUnavailable
	AuthenticationFailed
	HandshakeTimeout
	TransportFailed
	SessionBindProbe
	KeyListProbe
	KeyLookupMiss
	AgentOptionProbe
	SmartcardProbe
)

var results = [...]struct{ outcome, reason string }{
	Failure:              {"failure", ""},
	Success:              {"success", ""},
	BindingDenied:        {"failure", "binding_denied"},
	InvalidFrame:         {"failure", "invalid_frame"},
	OperationDenied:      {"failure", "operation_denied"},
	KeyUnavailable:       {"failure", "key_unavailable"},
	AuthenticationFailed: {"failure", "authentication_failed"},
	HandshakeTimeout:     {"failure", "handshake_timeout"},
	TransportFailed:      {"failure", "transport_failed"},
	SessionBindProbe:     {"probe", "session_bind"},
	KeyListProbe:         {"probe", "key_list"},
	KeyLookupMiss:        {"probe", "key_lookup_miss"},
	AgentOptionProbe:     {"probe", "agent_option"},
	SmartcardProbe:       {"probe", "smartcard"},
}

func Start(ctx context.Context, op string) (context.Context, func(bool)) {
	ctx, finish := startAt(ctx, op, time.Now())
	return ctx, func(ok bool) {
		if ok {
			finish(Success)
		} else {
			finish(Failure)
		}
	}
}

func Record(ctx context.Context, op string, started time.Time, result Result) {
	_, done := startAt(ctx, op, started)
	done(result)
}

func startAt(ctx context.Context, op string, started time.Time) (context.Context, func(Result)) {
	ctx, span := otel.Tracer("signer").Start(ctx, op, trace.WithTimestamp(started))
	return ctx, func(result Result) {
		defer span.End()
		if int(result) >= len(results) {
			result = Failure
		}
		outcome, reason := results[result].outcome, results[result].reason
		if outcome == "failure" {
			span.SetStatus(codes.Error, "operation failed")
		}
		span.SetAttributes(attribute.String("outcome", outcome))
		duration := time.Since(started).Seconds()
		hist, err := otel.Meter("signer").Float64Histogram("signer.operation.duration", metric.WithUnit("s"))
		if err == nil {
			hist.Record(ctx, duration, metric.WithAttributes(attribute.String("operation", op), attribute.String("outcome", outcome)))
		}
		sc := span.SpanContext()
		attrs := []slog.Attr{
			slog.String("operation", op), slog.String("outcome", outcome),
			slog.String("trace_id", sc.TraceID().String()), slog.String("span_id", sc.SpanID().String()),
		}
		if reason != "" {
			span.SetAttributes(attribute.String("reason", reason))
			attrs = append(attrs, slog.String("reason", reason))
		}
		slog.LogAttrs(ctx, slog.LevelInfo, "signer operation", attrs...)
	}
}
