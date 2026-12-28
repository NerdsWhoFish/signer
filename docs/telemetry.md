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

The duration histogram `signer.operation.duration` uses seconds, fixed operation names and a success or failure outcome.
Logs include trace and span IDs.
Operation outcomes distinguish transport, unlock and backend failures.
A completed channel says nothing about individual signatures.
Exporter failures produce a fixed diagnostic without collector responses.
No PIN, key, fingerprint, username, request body or command line belongs in telemetry.
