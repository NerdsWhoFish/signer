# Signer

Signer lets a workstation use SSH and OpenPGP working keys held by a self-hosted GnuPG service.
Start with disposable keys and the [service setup guide](docs/server.md).
See the [release checks](docs/release-checks.md), [security policy](SECURITY.md) and [SSH transport decision](adr/0001-use-ssh-for-agent-transport.md).

## Test the SSH transport

Run `go test -race ./...` to exercise the internal SSH server with disposable transport keys and test handlers.
The server accepts only username and device key pairs approved at startup.
It checks proof of key ownership before asking for a PIN and closes all of a device's connections at its original deadline.
The tests cover reconnects, lock, revocation and channel restrictions.
On Linux and macOS they also exercise the installed OpenSSH client when available.

The [device policy store](adr/0002-persist-device-policy.md) supplies persistent approvals, PIN verification and per-device and per-account lockouts.
Operators manage accounts offline and can enable local revocation while serving.
The internal SSH worker handler binds each approved device to one Ed25519 public key and an operator-selected GnuPG socket.
It lists only that key and verifies the worker's signature before returning it.
It accepts SSH public key authentication and Git SSH signatures with SHA-256 or SHA-512 digests.
These checks cannot identify the intended host or repository, or tell which process requested a signature.
An unlocked device can sign any correctly formatted request within those limits.

The foreground client shares the SSH connection across local agent sockets.
The [OpenPGP handler](docs/openpgp-worker.md) checks each subkey against its assigned operation.
The [worker](docs/key-custody.md) uses a protected working-subkey export and a separate high-entropy passphrase.

## Run the workstation client

On macOS or Linux, keep a separate enrolled transport key in a trusted SSH agent or hardware-backed credential store.
Give Signer its socket and the matching public key.
Use a dedicated device credential and verify the server public key through an independent channel.
The workstation needs neither a copy of the signing key nor access to the cluster.

Start with a new private socket directory.
Pick an absolute path to a trusted graphical pinentry program.
Run the client in the foreground in its own terminal.

```sh
umask 077
mkdir -p "$HOME/.signer"
signer client --server "$SIGNER_SERVER" --user alice \
  --host-key server.pub --device-key device.pub \
  --device-agent "$SSH_AUTH_SOCK" --pinentry "$PINENTRY" \
  --ssh-socket "$HOME/.signer/ssh"
```

In a separate shell, use the new socket for the working identity.
Keep the original device agent available to the running client.

```sh
export SSH_AUTH_SOCK="$HOME/.signer/ssh"
ssh-add -L
git -c gpg.format=ssh -c user.signingkey="$PWD/identity.pub" commit -S
```

The first connection, including a key listing, can prompt for the PIN.
The client never requests a saved PIN or falls back to a different agent.
Local applications with access to the socket can use the unlocked session.
Stop the client with Ctrl-C to request a lock.
If the connection has already dropped, the server may keep the unlock until its original deadline.
The optional `--pgp-socket` must point at an unused socket path in a separate owner-only GnuPG home.
Keep the normal keyring untouched and disable local agent autostart when testing.
Signer reopens the device agent at the same path for each proof.
After a crash it can reclaim a stale socket identified by its adjacent `.signer-lock` file.
A crash between binding and recording the socket identity can leave an unrecognized socket.
If startup refuses the path, stop the supervisor and verify ownership and the absence of a listener before removing any confirmed Signer leftovers.
Never remove another agent's socket.

## Manage device approvals

Use the [local revocation socket](docs/server.md#revoke-a-device) to revoke one device on a running server configured for it.
Run the following `signer admin` commands on the service host with the service stopped for exclusive database access.
Build the binary with `go build -o signer ./cmd/signer`.

Use a private directory for the database.
Provision the pepper as a separate file of exactly 32 random bytes, with no text encoding or trailing newline.
Store and back it up separately from the database.
Restrict both files to the operator with Unix mode 0600 or equivalent Windows ACLs.
The CLI checks Unix permission bits but cannot verify Windows ACLs.

The first `set-pin` creates the database if needed.
Enter the PIN twice at the hidden terminal prompts.
Running it again for an existing account replaces the PIN and resets retry counters while preserving approved devices.

```sh
signer admin --db "$DB" --pepper-file "$PEPPER_FILE" set-pin alice
```

Verify the transport key fingerprint with the device owner through an independent channel before approving it.
Use a single plain OpenSSH public key in the file.
Keep signing keys and private keys out of this workflow.

```sh
ssh-keygen -lf device.pub
signer admin --db "$DB" --pepper-file "$PEPPER_FILE" approve alice device.pub
signer admin --db "$DB" --pepper-file "$PEPPER_FILE" devices
```

To revoke a device, copy its full `SHA256:` fingerprint from the listing into `FINGERPRINT`.

```sh
signer admin --db "$DB" --pepper-file "$PEPPER_FILE" revoke alice "$FINGERPRINT"
```

## Run the agent compatibility test

This test connects stock SSH and Git to the Signer gate using a temporary approval, PIN and test client.
It checks that a generic signing challenge works directly against the agent and fails through Signer.
OpenPGP tests cover the restricted Signer handler and the original OpenSSH forwarding path.

On macOS or Linux, use Go, Bash, a local Docker engine, Git with SSH signing support, OpenSSH and GnuPG.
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
Look for a zero exit status and all five operation checks.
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
