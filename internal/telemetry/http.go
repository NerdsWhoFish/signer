package telemetry

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"os"
	"time"
)

func exporterHTTPClient(scheme, signal string) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	client := &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if value := exporterEnv(signal, "TIMEOUT"); value != "" {
		timeout, err := time.ParseDuration(value + "ms")
		if err != nil || timeout < 0 {
			return nil, errors.New("invalid OTLP exporter timeout")
		}
		client.Timeout = timeout
	}

	ca := exporterEnv(signal, "CERTIFICATE")
	cert := exporterEnv(signal, "CLIENT_CERTIFICATE")
	key := exporterEnv(signal, "CLIENT_KEY")
	if ca == "" && cert == "" && key == "" {
		return client, nil
	}
	if scheme != "https" {
		return nil, errors.New("OTLP TLS configuration requires HTTPS")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if ca != "" {
		pem, err := os.ReadFile(ca)
		tlsConfig.RootCAs = x509.NewCertPool()
		if err != nil || !tlsConfig.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("cannot load OTLP CA certificate")
		}
	}
	if cert != "" || key != "" {
		pair, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			return nil, errors.New("cannot load OTLP client key pair")
		}
		tlsConfig.Certificates = []tls.Certificate{pair}
	}
	transport.TLSClientConfig = tlsConfig
	return client, nil
}

func exporterEnv(signal, key string) string {
	if value := os.Getenv("OTEL_EXPORTER_OTLP_" + signal + "_" + key); value != "" {
		return value
	}
	return os.Getenv("OTEL_EXPORTER_OTLP_" + key)
}
