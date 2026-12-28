# Run the signer service

Start with a disposable identity and a dedicated, unprivileged service account.
The service supports one working identity with an explicit list of allowed devices.
All accounts that you bind to it use that same identity.
Run separate instances with distinct credentials and storage for different identities.

## Provision the inputs

1. Build with `go build -o signer ./cmd/signer` and install GnuPG with its agent and preset helper.
   The disposable tests use Alpine 3.25 and GnuPG 2.5.22.
2. Set up the [protected working subkeys](key-custody.md) and pin the original public identities.
   The offline primary must stay out of the service.
3. Create a separate SSH host key for the service.
   For example, run `ssh-keygen -t ed25519 -f /etc/signer/host -N ''` once in a private directory.
   Verify the public key out of band on each workstation.
4. Use the [offline operator commands](../README.md#manage-device-approvals) to create the PIN and approve each transport key.
   Use a dedicated single-writer database on durable storage.
   Keep the 32-byte raw policy pepper separate from the base64 worker passphrase.
5. Give the service a short writable tmpfs mount at `/run/signer` on Linux.
   The process creates an owner-only directory on that mount.
   Use mode 0600 for the regular configuration and secret files and 0700 for their directories.
   Keep the configuration, credentials and policy out of source control and container images.

## Configure the server

Save the following structure in a private JSON file.
Replace every placeholder with the corresponding pinned value.
Use uppercase 40-character hexadecimal OpenPGP fingerprints and keygrips.
Use the full SSH fingerprint from `signer admin devices` for the transport key.

```json
{
  "listen": "127.0.0.1:2222",
  "lifetime": "12h",
  "policy_file": "/var/lib/signer/policy.db",
  "pepper_file": "/etc/signer/pepper",
  "host_key_file": "/etc/signer/host",
  "runtime_dir": "/run/signer",
  "bundle_file": "/etc/signer/working-subkeys.gpg",
  "passphrase_file": "/etc/signer/worker-passphrase",
  "ssh_public_key_file": "/etc/signer/ssh.pub",
  "primary_fingerprint": "PRIMARY_FINGERPRINT",
  "authentication": {"fingerprint": "AUTH_FINGERPRINT", "keygrip": "AUTH_GRIP"},
  "signing": {"fingerprint": "SIGN_FINGERPRINT", "keygrip": "SIGN_GRIP"},
  "encryption": {"fingerprint": "ENCRYPT_FINGERPRINT", "keygrip": "ENCRYPT_GRIP"},
  "devices": [
    {
      "user": "alice",
      "fingerprint": "SHA256:DEVICE_FINGERPRINT",
      "ssh": true,
      "sign": true,
      "decrypt": true
    }
  ]
}
```

Every device in the policy database must have exactly one matching permission entry.
Omitted permissions default to false.
The SSH permission covers both authentication and Git SSH signatures.
The other two permissions control OpenPGP signing and decryption independently.
Update the configuration and database together while stopped.
Omitting the session lifetime selects 12 hours.

Run `signer serve --config /etc/signer/server.json` in the foreground.
The example listens only on loopback.
To reach it from another machine, bind a private address and restrict ingress to the intended LAN or VPN.
For a container, listen on the pod interface and enforce private access at the network boundary.
Keep a single instance per policy database.

## Lifecycle and checks

Startup verifies the key material before accepting a connection.
Unexpected GnuPG exit stops the service.
Use a supervisor that stops the whole process group on failure.
The service prepares a fresh worker after 23 hours to stay within GnuPG's 24-hour cache lifetime.
The handoff closes existing agent channels and does not extend the device's unlock.
Retry interrupted requests from the application.
A service restart drops every unlock.

Connect a [workstation](../README.md#run-the-workstation-client) with separate sockets and the public certificate.
Use `gpgconf --homedir "$GNUPGHOME" --list-dirs agent-socket` to find the actual GnuPG path on that workstation.
Keep the socket parent private and use `gpg --no-autostart` to avoid a fallback agent.
Verify login, a signed Git commit, an OpenPGP signature and decryption of existing test ciphertext before attempting migration.

See [telemetry](telemetry.md) for local logs and optional OTLP export.
Use the [recovery procedure](key-custody.md#back-up-and-restore) before admitting devices to a restored service.
