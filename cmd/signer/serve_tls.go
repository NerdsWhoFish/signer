package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"path/filepath"
)

func loadProxyTLS(dir string) (*tls.Config, error) {
	if dir == "" {
		return nil, nil
	}
	if !filepath.IsAbs(dir) {
		return nil, errors.New("proxy TLS directory must be an absolute path")
	}
	const limit = 64 << 10
	ca, err := privateInput(filepath.Join(dir, "ca.crt"), limit)
	if err != nil {
		return nil, errors.New("cannot read proxy TLS client CA")
	}
	roots, err := proxyClientRoots(ca)
	if err != nil {
		return nil, err
	}
	cert, err := privateInput(filepath.Join(dir, "tls.crt"), limit)
	if err != nil {
		return nil, errors.New("cannot read proxy TLS server certificate")
	}
	key, err := privateInput(filepath.Join(dir, "tls.key"), limit)
	if err != nil {
		return nil, errors.New("cannot read proxy TLS server key")
	}
	defer clear(key)
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, errors.New("invalid proxy TLS server key pair")
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{pair},
		ClientAuth:             tls.RequireAndVerifyClientCert,
		ClientCAs:              roots,
		SessionTicketsDisabled: true,
	}, nil
}

func proxyClientRoots(raw []byte) (*x509.CertPool, error) {
	invalid := errors.New("invalid proxy TLS client CA")
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil, invalid
	}
	roots := x509.NewCertPool()
	for len(raw) != 0 {
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, invalid
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.BasicConstraintsValid || !cert.IsCA {
			return nil, invalid
		}
		roots.AddCert(cert)
		raw = bytes.TrimSpace(rest)
	}
	return roots, nil
}
