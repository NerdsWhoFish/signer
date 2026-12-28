# Signer

Signer will let a workstation use SSH and OpenPGP private keys held by a self-hosted service.
See the [v0.1 plan](plan.md) and [SSH transport decision](adr/0001-use-ssh-for-agent-transport.md).

## Test the SSH transport

Run `go test -race ./...` to exercise the internal SSH server with disposable transport keys and test handlers.
The server accepts only username and device key pairs approved at startup.
It checks proof of key ownership before asking for a PIN and closes all of a device's connections at its original deadline.
The tests cover reconnects, lock, revocation and channel restrictions.
On Linux and macOS they also exercise the installed OpenSSH client when available.

The [device policy store](adr/0002-persist-device-policy.md) supplies persistent approvals, PIN verification and per-device and per-account lockouts.
The operator CLI, client and production agent handlers are still pending.
There is no deployable server yet.

## Run the agent compatibility test

The first test checks what stock clients can do with a remote GnuPG agent.
It uses stock OpenSSH forwarding as a reference for the Signer transport.
It does not implement device enrollment, PIN verification or session expiry.

On macOS or Linux, use Bash, a local Docker engine, Git with SSH signing support, OpenSSH and GnuPG.
Run this command from the repository root.

```sh
bash test/agent/run.sh
```

Docker needs network access to build the test image.
The test container runs with networking disabled, no published ports and no host mounts.
The SSH client runs the container's SSH server over standard input and output through Docker.
A separate disposable key establishes the tunnel.
The host uses a temporary public keyring, agent sockets and Git repository.

The container creates a disposable OpenPGP identity in memory-backed storage.
It encrypts a fixture, imports only the protected working subkeys into a fresh agent home and discards the original keyring.
The test checks that a locked agent refuses requests, primes the agent caches inside the container and exercises the following operations.

- Authenticate to the test SSH server with the OpenPGP authentication subkey.
- Sign and verify a Git commit and tag, then push both over SSH.
- Make and verify a detached OpenPGP signature.
- Decrypt the original fixture on the client and compare the result byte for byte.

The last check flushes the agent caches and verifies that private key operations fail again.
Exit status zero and five `PASS` lines indicate success.
The test removes the container and local test directory on exit.
Docker can reuse the cached test image on subsequent runs.

## Compatibility findings

A macOS GnuPG 2.5.24 client passed against a Linux 2.5.22 agent.
With a 2.4.9 agent, the same client reported `Wrong secret key used` during forwarded Curve25519 decryption even though the worker could decrypt its fixture directly.
Check the actual client and worker combination before changing key material.

The [restricted extra socket](https://www.gnupg.org/documentation/manuals/gnupg/Agent-Options.html) uses a separate passphrase cache.
The test primes that cache for OpenPGP signing and decryption and the ordinary cache for SSH.
GnuPG may warn about the older agent, restricted key listing and trust in the freshly imported public key.
The verification and decryption checks must still pass.
