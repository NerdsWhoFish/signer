# Authenticate the proxy-to-Signer connection

Use mutual TLS on the private leg between a trusted TCP proxy and Signer when other workloads can reach the Signer port. The proxy accepts ordinary SSH from workstations and opens a TLS connection to Signer. SSH host-key pinning, enrolled device authentication, PIN prompts and session expiry still apply.

Stage the following regular files in a private directory readable by the Signer service account. Use mode 0600 and keep the private key in a protected runtime secret mount. With Kubernetes projected Secrets, stage copies owned by the service UID in a memory-backed volume.

| File | Contents |
| --- | --- |
| `ca.crt` | PEM CA certificates issued only for trusted proxy client credentials |
| `tls.crt` | Signer's server certificate followed by any required intermediates |
| `tls.key` | The matching server private key |

```sh
signer serve --config /etc/signer/server.json --proxy-tls-dir /run/signer/proxy-tls
```

Configure the proxy to verify Signer's server certificate and DNS name, negotiate TLS 1.3, and present a client certificate with a chain to the dedicated client CA. Keep the proxy's client key accessible only to the proxy. Restart the signer after rotating the staged files. Connections require a complete mutual authentication on every TLS handshake.

For Helm, set `proxyTLS.existingSecret` to the name of a Secret with these three files. Chart 1.2.0 stages them in memory and passes `--proxy-tls-dir` to the v1.0.2 server. Rotate the Secret and restart the server before either certificate expires.

Exercise the public SSH path through the proxy with a disposable enrolled key. Verify that direct SSH and a TLS connection without the approved proxy credential both fail before a PIN prompt. Without the flag, Signer uses its original plain SSH listener.
