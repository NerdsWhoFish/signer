# Signer v1.0.2 release verification

Use the [CI workflow](../.github/workflows/ci.yml) on the exact release revision. The checks exercise disposable credentials. These tests verify software behavior. They do not establish resistance to extraction by an administrator or constitute a third-party audit.

## Client and session lifetime

Run `go test -race ./...` on macOS and Linux. Run the [agent fixture](../test/agent/run.sh) on both platforms with a Linux Docker engine for OpenSSH login, signed Git commit and tag verification, push, OpenPGP signing and decryption of preexisting ciphertext. The [service fixture](../test/service/smoke.sh) runs the complete client and server in an isolated Linux container without a fallback agent.

The [default lifetime test](../internal/sshgate/lifetime_test.go) runs the real SSH handshakes, sessions and timers with Go's virtual clock. It exchanges traffic every minute, adds another transport in the last minute, exercises both channels one nanosecond before expiry, and checks both disconnect at twelve hours. This does not measure twelve hours of wall-clock uptime.

The [transport tests](../internal/sshgate/server_test.go) also exercise a short wall-clock deadline under load, second-device isolation and refusal of a stale device proof. The [client tests](../internal/sshgate/workstation_test.go) disconnect an active TCP link and verify that reconnecting preserves the deadline. The service fixture suspends the client process across expiry while the server runs, then checks that concurrent SSH and GnuPG requests share one prompt. Physical laptop sleep and a remote VPN handoff depend on the OS and network.

## Enrollment and worker review

The gate requires a verified device proof before prompting. The [policy store tests](../internal/policy/store_test.go) cover bad PINs, persistent lockouts and revocation across restart. The offline admin CLI needs exclusive access. The service fixture verifies that a stale binding after revocation prevents restart. Reconcile revocations before [restoring policy](server.md#restore-a-kubernetes-policy-onto-an-empty-claim). Use `policy.requireExisting` after provisioning to prevent accidental reseeding.

The [custody fixture](../test/custody/run.sh) checks the protected export and identity pins. [Worker tests](../internal/worker) cover prohibited commands, malformed input, incorrect keys, cancellation and an unavailable backend. Only the two filtered endpoints are exposed. Under the [threat model](threat-model.md), processes running as the workstation user can use unlocked sockets, and workload administrators can access live subkeys. Keep the runtime in memory, disable or encrypt swap, and test [proxy authentication](proxy-tls.md) from an unauthorized network peer.

## Telemetry and packaging

The [telemetry tests](../internal/telemetry) cover trace and log correlation, bounded operation outcomes, sensitive inputs, exporter failures and refusal to follow redirects. Check the actual collector for correlated logs, metrics, traces and exporter errors before cutover. See [telemetry configuration](telemetry.md).

The [distribution checks](../.github/scripts/check-distribution.sh) render the chart, exercise recovery guards, and compare the Linux binaries to the amd64 and arm64 images. Verify signed archives using the [installation guide](distribution.md). Keep a tested recovery path until the original identities and old ciphertext work through the new service.
