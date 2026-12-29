# Signer v0.1

Proposed design for review

Run `git commit -S` on a laptop, enter a PIN once, then push over SSH.
Later, sign a release with GnuPG and decrypt a file without another prompt.
By default, the next private key operation after 12 hours asks for the PIN again.

All four operations belong in the first release.
Keep the existing public identities so users can still decrypt old messages and keep their registered SSH keys.
Keep the OpenPGP primary key offline.

## What stays on each side

The client runs one background process per user.
It exposes private local endpoints for OpenSSH and GnuPG, using Unix sockets on macOS and Linux.
It connects to a self-hosted [SSH service](adr/0001-use-ssh-for-agent-transport.md) and checks its pinned host key.
Clients need the service address and an enrollment, with no shell access, Kubernetes credentials or access to the key store.

| Operation | Client sends | Service returns |
| --- | --- | --- |
| SSH authentication | Selected public key and SSH authentication data | SSH signature |
| Git SSH signing | SSH signature request for the Git namespace | SSH signature |
| OpenPGP signing | Signing subkey selection, digest and algorithm | Signature data for GnuPG |
| OpenPGP decryption | Encrypted session key material and subkey selection | Material GnuPG uses to recover the message key |

Long-lived SSH and OpenPGP private keys stay on the service after import.
Public keys and fingerprints live on the client.
For decryption, local GnuPG holds a temporary message key and produces the plaintext.
The file stays local.
This follows [GnuPG's agent model](https://www.gnupg.org/documentation/manuals/gnupg/Agent-Options.html).

A compromised client can request operations while unlocked and read local plaintext.
A compromised service administrator can change the signer or inspect its memory.
Software alone cannot provide a hardware token's resistance to key extraction.
Users must trust the service host, its administrators and the recovery process.

## Verify agent compatibility

First, run a disposable service-side `gpg-agent` with software subkeys.
Use [OpenSSH Unix socket forwarding](https://man.openbsd.org/ssh#L) in a test environment to connect its SSH socket and restricted extra socket to an isolated client.
Exercise all four operations with stock tools.
Check headless unlock, public key discovery and socket ownership.
Use this baseline to test Signer's SSH transport while keeping cryptographic operations in GnuPG.

## Client and service

Ship one portable Go binary with client and server subcommands using [urfave/cli v3](https://cli.urfave.org/v3/examples/subcommands/basics/).
Keep local agent connections, credential storage, PIN prompts and service startup behind platform-specific interfaces.
Support running in the foreground on any supported platform.
Make launchd an optional way to start the macOS client.
Document which platforms pass the end-to-end checks and which only cross-compile.

1. Point `SSH_AUTH_SOCK` at the client.
   Configure Git with the existing [SSH public signing key](https://git-scm.com/docs/git-config).
   Check for signing wrappers that override the socket.
2. Give GnuPG a public keyring and an isolated agent socket.
   Prevent local agent autostart from taking over that socket.
   Leave unrelated keyrings alone.
   Test the same setup from a terminal and a GUI Git client.
3. Accept only the two named OpenSSH local forwarding channels for the SSH and OpenPGP agents.
   Route them to protocol handlers without resolving client-supplied paths on the server.
   Allow public key discovery and authorized signing or decryption only.
   Validate key selection, algorithms, lengths and protocol state.
   Reject unknown commands, agent forwarding extensions, key mutation and export.
   Never expose a general agent control socket over the network.
4. Keep the service reachable on a private network or VPN.
   Verify the server identity and authenticate each client.
   A reachable network address grants no permission to use a key.

## One unlock per device

Enrollment registers a revocable SSH device key held in the OS credential store.
This is a separate private credential on the laptop.
It cannot sign commits or decrypt mail.
Pair devices through an administrator-approved, single-use flow.
Keep administration separate from the everyday signing API.

- Require proof of the device key before offering an SSH keyboard-interactive PIN challenge.
  Display the challenge through local pinentry.
  A short PIN requires the enrolled device.
  Never use the PIN to encrypt stored keys.
  Rate-limit failures across connections and restarts, with account and device lockouts and a documented recovery path.
- Bind an in-memory session to the authenticated device and permitted keys.
  Let the operator configure a positive session lifetime on the server, defaulting to 12 hours.
  Set the deadline at unlock and check it on every operation, including on open connections.
  Activity and reconnects cannot extend it.
  Close every tunnel for the device at expiry, including active forwards.
  Coalesce simultaneous prompts.
- Support immediate lock and device revocation.
  Request a lock on explicit client shutdown.
  If a disconnect prevents delivery, the device key can reconnect until the original deadline.
  Fail closed on cancellation, service loss or uncertain session state.
  Never switch to a local private key automatically.

An unlocked session authorizes new operations from processes with access to the sockets.
Use owner-only socket directories and verify peer identity where supported.
Locking stops future requests.
It cannot recall a signature, an established SSH login or plaintext already returned.

## Key custody and recovery

Start with GnuPG for all four operations if the compatibility test passes.
Import only working subkeys through a separate administrative procedure.
Compare fingerprints and the SSH public key before activating anything.
Reject a bundle containing a secret primary key.
Never silently generate replacement identities.

Protect stored subkeys with a separate, randomly generated secret.
Prefer [OpenBao Transit](https://openbao.org/docs/secrets/transit/) for wrapping when available.
Allow another operator-managed secret store.
A GnuPG worker needs access to unlocked key material in memory.
Limit its lifetime, isolate its runtime directory and prevent persistent plaintext copies.
A backend that signs directly may keep the SSH key inside the backend.
Verify import and signature compatibility before choosing that path.

Back up encrypted working keys, policy and enrollment state.
Keep recovery material separately and retain an offline copy of the original keys.
Restore into an isolated service and verify old ciphertext and identities.
Invalidate prior sessions on restore and check that revoked devices stay revoked.
Document recovery from loss of the backing store.

## Packaging and distribution

Use GoReleaser to cross-compile each target binary once on the CI runner, outside Docker.
Publish archives, checksums and signatures to GitHub Releases.
Offer the CLI through Homebrew as well.

Use [GoReleaser's Docker v2 integration](https://goreleaser.com/customization/package/dockers_v2/) to publish a multi-architecture image to `ghcr.io/nerdswhofish/signer`.
For Linux amd64 and arm64, copy the matching prebuilt binary from `$TARGETPLATFORM/signer` into a runtime image with GnuPG.
Keep the Go toolchain and compilation out of every Docker stage.
Verify each image contains the same binary as its release archive and run a service smoke test on each architecture.

Support standalone deployments and provide a Helm chart for Kubernetes.
Keep site-specific GitOps configuration outside this repository.

## Release checks

See the [verification guide](docs/release-checks.md) for scope, procedures and limitations.

- [x] Use disposable keys for integration tests on macOS and Linux.
  Log in to a test SSH server, push to a test remote, verify a signed Git commit and tag, verify a detached OpenPGP signature and decrypt an existing fixture.
- [x] Prove a second device stays locked.
  Test a wrong PIN, lockout, revoked enrollment, replay and an untrusted server.
  Exercise both the 12-hour default and a shorter configured lifetime under continuous use.
  Confirm one shared prompt after client process suspension across expiry and reconnect after a dropped TCP link.
- [x] Test malformed agent messages, prohibited commands, wrong keys, backend outages and interrupted requests.
  Check that the client never imports a working private key.
  Test with local fallback agents unavailable.
- [x] Trace client, gateway and backend operations with OpenTelemetry.
  Verify correlated structured logs, bounded metrics, audit outcomes and exporter failures.
  Exclude credentials, PINs, key material, payloads, personal identifiers and raw command lines.
  Export only to configured destinations.
- [x] Publish a threat model, security reporting instructions, license, installation and recovery guides.
  Review the enrollment protocol and worker isolation before using real keys.

## Deployment acceptance

Use [disposable credentials on each target](docs/release-checks.md#deployment-acceptance) and record the results separately from CI.

- [ ] Check physical sleep and wake across expiry, then a LAN to VPN handoff before expiry.
- [ ] Verify runtime mount provenance, paging protection, route isolation and independent recovery on the deployment.

## Migration and later work

Run alongside the existing setup using separate sockets.
Verify all four operations against the original public keys, including a restore test.
Switch SSH, Git and GnuPG individually.
Keep a tested way back until the owner confirms the cutover.
Inventory local copies, synced vaults, replicas and backup retention before separately approving any deletions.

Website passkeys stay with the user's current provider.
Future work can evaluate WebAuthn for gateway login and, separately, a browser or platform passkey provider.
A signing session does not establish user presence for a website.
Native biometric UI and FIDO device emulation are outside v0.1.
