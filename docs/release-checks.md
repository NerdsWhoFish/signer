# Signer release verification

Use the [CI workflow](../.github/workflows/ci.yml) on the exact release revision. The checks exercise disposable credentials. These tests verify software behavior. They do not establish resistance to extraction by an administrator or constitute a third-party audit.

## Toolchain and dependencies

CI and release builds select the latest Go 1.27 patch. The module requires at least Go 1.27.5.
Keep both workflows and the application and tools modules in sync when switching Go release lines.

Run `go tool -modfile=.github/tools/go.mod govulncheck ./...` from the repository root.
CI checks the source on macOS and Linux. GoReleaser also checks each compiled binary before packaging it, including snapshots. These checks need access to the Go vulnerability database.
Investigate findings before publishing. A binary match can include unreachable code, so use the source scan to check call paths.

Dependabot checks both Go modules, GitHub Actions and Alpine patches weekly.
Review Alpine release line changes and the pinned GnuPG and CA package versions together. Verify package availability for both Linux architectures before changing the base image.

## Client and session lifetime

Run `go test -race ./...` on macOS and Linux. Run the [agent fixture](../test/agent/run.sh) on both platforms with a Linux Docker engine for OpenSSH login, signed Git commit and tag verification, push, OpenPGP signing and decryption of preexisting ciphertext. The [service fixture](../test/service/smoke.sh) runs the complete client and server in an isolated Linux container without a fallback agent.

The [default lifetime test](../internal/sshgate/lifetime_test.go) runs the real SSH handshakes, sessions and timers with Go's virtual clock. It exchanges traffic every minute, adds another transport in the last minute, exercises both channels one nanosecond before expiry, and checks both disconnect at twelve hours. This does not measure twelve hours of wall-clock uptime.

The [transport tests](../internal/sshgate/server_test.go) also exercise a short wall-clock deadline under load, second-device isolation and refusal of a stale device proof. The [client tests](../internal/sshgate/workstation_test.go) disconnect an active TCP link and verify that reconnecting preserves the deadline. The service fixture suspends the client process across expiry while the server runs, then checks that concurrent SSH and GnuPG requests share one prompt. Physical laptop sleep and a remote VPN handoff depend on the OS and network.

## Enrollment and worker review

The gate requires a verified device proof before prompting.
The [policy store tests](../internal/policy/store_test.go) cover bad PINs, persistent lockouts and revocation across restart.
The [service fixture](../test/service/smoke.sh) exercises selective live revocation, refusal of stale bindings and restoration of an older policy after applying subsequent revocations offline.
The retained device must unlock again before decrypting preexisting ciphertext.
The chart checks policy file layout and permissions.
Operators must verify freshness when [restoring policy](server.md#restore-a-kubernetes-policy-onto-an-empty-claim).
Use `policy.requireExisting` after provisioning to prevent accidental reseeding.

The [custody fixture](../test/custody/run.sh) checks the protected export and identity pins. [Worker tests](../internal/worker) cover prohibited commands, malformed input, incorrect keys, cancellation and an unavailable backend. Only the two filtered endpoints are exposed. Under the [threat model](threat-model.md), processes running as the workstation user can use unlocked sockets, and workload administrators can access live subkeys. Keep the runtime in memory, disable or encrypt swap, and test [proxy authentication](proxy-tls.md) from an unauthorized network peer.

## Telemetry and packaging

The [telemetry tests](../internal/telemetry) cover trace and log correlation, bounded operation outcomes, sensitive inputs, exporter failures and refusal to follow redirects. Check the actual collector for correlated logs, metrics, traces and exporter errors before cutover. See [telemetry configuration](telemetry.md).

The [distribution checks](../.github/scripts/check-distribution.sh) render the chart, exercise recovery guards, and compare the Linux binaries to the amd64 and arm64 images. Verify signed archives using the [installation guide](distribution.md). Keep a tested recovery path until the original identities and old ciphertext work through the new service.

## Deployment acceptance

Record the build, OS, date and result for each target with disposable keys.
CI cannot establish these properties on your devices.

1. Unlock on the LAN with a short configured lifetime and put the physical workstation to sleep across expiry.
   After wake, request SSH and OpenPGP operations concurrently and confirm one fresh PIN prompt.
2. Unlock again and switch from LAN to an off-site WireGuard connection before expiry.
   Verify access resumes without a prompt, then repeat both requests just after the original deadline and confirm one prompt.
3. Check the effective route through the [authenticated proxy](proxy-tls.md), attempt a direct connection from another workload and confirm refusal.
   Rehearse recovery on an isolated copy with the independently stored Transit material, policy backup, subsequent revocations and original public pins.
4. On Linux, verify the worker and staged input mounts use tmpfs.
   For the production chart, disable swap on every eligible node and verify that Kubernetes mounts both [memory-backed volumes](https://kubernetes.io/docs/concepts/cluster-administration/swap-memory-management/#memory-backed-volumes) with [noswap](https://docs.kernel.org/filesystems/tmpfs.html).
   Check for a successful `memory.check` in the logs of `stage-config`, `unwrap-transit` and `signer`.
   On failure inspect `/proc/swaps` and `/proc/self/mounts` in an equivalent disposable Pod. The swap table must contain only the header. Verify `/stage` (or `/etc/signer` in the server) and `/run/signer` are both tmpfs with the exact `noswap` option.
   Fix the node or kubelet settings before retrying. The checks run at startup only. Drain workloads before changing paging policy and recheck after changes.
   Standalone deployments must independently verify that swap is disabled or encrypted.
5. macOS client CI does not test a macOS worker.
   Before using one, independently confirm a private RAM-backed runtime mount, protected paging and compatible GnuPG behavior with disposable keys.
   The Darwin worker checks ownership and permissions only.
