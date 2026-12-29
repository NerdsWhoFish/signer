# Signer telemetry

Signer writes structured JSON events to stderr.
Collect them through the host's log collector.
Signer exports traces and metrics only when the operator sets `SIGNER_OTLP_ENDPOINT` to a trusted OTLP HTTP base URL.
Use HTTPS outside an isolated collector network.
The SDK adds `/v1/traces` and `/v1/metrics` and uses protobuf.
Keep credentials in protected runtime configuration.
Do not embed them in the URL.

The client sends a W3C traceparent over the authenticated SSH transport once per connection.
The gate accepts at most one parent and treats it only as correlation data.
A client can choose its own trace ID.
The gate records PIN verification in a separate trace because it precedes the authenticated channel.
Baggage, trace state and user input stay out of the SSH metadata.

The duration histogram `signer.operation.duration` uses seconds and two dimensions, `operation` and `outcome`.
The outcomes are `success`, `failure` and `probe`. Only failures set the span status to error.
Exclude probes from both sides of a success rate calculation. Count probes separately when investigating changes in client behavior.
Logs include trace and span IDs. Policy and handshake events include a bounded `reason` on refusals in logs and traces only.

`gate.handshake` records the overall handshake including authentication. Reasons distinguish `authentication_failed`, `handshake_timeout` and `transport_failed`. A connection ending with EOF alone is omitted to avoid counting empty probes.

`worker.ssh.policy` and `worker.openpgp.policy` record local refusals. The following requests still receive a negative protocol response and never reach the backend.

| Probe reason | Recognized request |
| --- | --- |
| `session_bind` | OpenSSH session binding for authentication |
| `agent_option` | GnuPG terminal settings or pinentry notification setup |
| `smartcard` | Smartcard serial number discovery |
| `key_list` | GnuPG fast key listing |
| `key_lookup_miss` | A well-formed key discovery request without a matching working key |

The probe classification describes the request shape. It conveys no trust in the caller.
Denied bindings, invalid SSH frame lengths, unavailable key selections and other unsupported operations remain failures with reasons `binding_denied`, `invalid_frame`, `key_unavailable` and `operation_denied`.
An unsuccessful backend request records a failure on its own operation, even when the backend returns the same error code as a local refusal.

`admin.revoke` records the server's local revocation outcome.
A completed channel says nothing about individual signatures.
Exporter failures produce a fixed diagnostic without collector responses.
No PIN, key, fingerprint, username, request body or command line belongs in telemetry.
