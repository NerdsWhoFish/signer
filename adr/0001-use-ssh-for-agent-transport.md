# 0001. Use SSH for device authentication and agent transport

Accepted for the first transport implementation.

## Context

An enrolled workstation needs two local agent endpoints and one shared PIN prompt.
A short network interruption should preserve the original unlock deadline.
At that deadline, the service must stop requests on existing connections as well as new ones.

## Options considered

- An HTTPS gateway would require a new protocol for carrying both agent streams, handling authentication and reconnecting clients.
- Stock OpenSSH forwards both sockets, but [key expiry](https://man.openbsd.org/sshd#expiry-time) controls new logins.
  In a disposable test, a new login failed after expiry while the existing tunnel still produced a signature.
  [ChannelTimeout](https://man.openbsd.org/sshd_config#ChannelTimeout) measures inactivity.
- An SSH server built with [Go's SSH package](https://pkg.go.dev/golang.org/x/crypto/ssh) can require proof of device key ownership before a PIN challenge and tie connection lifetime to the unlock deadline.

## Decision

Use the Go SSH server with a pinned host key on the client.
Index a device by SSH username and public key fingerprint.
Load the approved pairs from a trusted administrative source at startup.
An empty list denies everyone.
The SSH service cannot enroll devices or restore a revoked approval.
Persist revocations in the administrative source before restarting the service.
The transport key is distinct from the user's signing keys.
Only the verified public key callback may resume an existing unlock or request keyboard-interactive authentication.

Use two fixed names in OpenSSH local forwarding requests, `/signer/ssh` and `/signer/openpgp`.
These select handlers and never resolve to paths on the host.
Deny shell access, arbitrary socket paths, TCP and reverse forwarding.

## Consequences

SSH handles encryption and proof of key ownership.
Signer owns enrollment, PIN verification and throttling, authorization of agent operations, revocation and expiry.
A copied device key can resume that device's active session until it expires or an operator locks the device.
Keep the key in the OS credential store and prefer hardware-backed protection where available.

The first implementation keeps sessions in one server process.
Restarting it drops unlocks.
Supporting replicas would require coordination for expiry, lockouts and revocation.
Until then, run a single authority per device.
