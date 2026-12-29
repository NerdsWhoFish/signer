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
Update the configuration and database together while stopped, except for [live revocation](#revoke-a-device).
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
The handoff can disconnect transports with active agent channels.
Reconnects retain the original unlock deadline.
Retry interrupted requests from the application.
A service restart drops every unlock.

Connect a [workstation](../README.md#run-the-workstation-client) with separate sockets and the public certificate.
Use `gpgconf --homedir "$GNUPGHOME" --list-dirs agent-socket` to find the actual GnuPG path on that workstation.
Keep the socket parent private and use `gpg --no-autostart` to avoid a fallback agent.
Verify login, a signed Git commit, an OpenPGP signature and decryption of existing test ciphertext before attempting migration.

See [telemetry](telemetry.md) for local logs and optional OTLP export.
Use the [recovery procedure](key-custody.md#back-up-and-restore) before admitting devices to a restored service.

## Revoke a device

For live revocation on Linux or macOS, set `"revoke_socket": "/var/lib/signer/revoke.sock"` in `server.json` before startup.
Use a writable directory owned by the service UID with mode 0700.
The option is absent by default and requires a server and CLI built with the new command after v1.0.2.
Every local process with that UID and socket access can revoke devices. Keep the socket private and never forward it.
The [socket recovery rules](../README.md#run-the-workstation-client) also apply to this listener.
Run as the service UID using the exact approved username and full SSH device fingerprint.

```sh
signer revoke --socket /var/lib/signer/revoke.sock alice "$FINGERPRINT"
```

The gate disconnects the target and retains other devices' sessions.
Success confirms the database write.
Remove the revoked binding from the source configuration and back up the new policy immediately.
A stale binding prevents the next startup. Stop the service if no bindings remain.
If the command fails, treat revocation as unconfirmed even if the device disconnected.

### Offline fallback

If the socket is disabled or revocation is unconfirmed, stop Signer and confirm the process has released the database.
For Kubernetes, keep Signer stopped throughout the change, including while GitOps reconciles.
Existing Signer unlocks end when the service stops.

Set `DEVICE_USER` to the enrolled account name and `FINGERPRINT` to the full device fingerprint.
List devices with the original pepper. Revoke the device if still present and confirm the binding is gone.

```sh
signer admin --db "$DB" --pepper-file "$PEPPER_FILE" devices
signer admin --db "$DB" --pepper-file "$PEPPER_FILE" revoke "$DEVICE_USER" "$FINGERPRINT"
signer admin --db "$DB" --pepper-file "$PEPPER_FILE" devices
```

Remove the matching entry from `server.json`. Keep the service stopped if no device bindings remain. Back up the updated policy and configuration, keeping the pepper separate from the database. Restart only with both inputs in sync, then verify the old device cannot reach a PIN prompt.

## Restore a Kubernetes policy onto an empty claim

Keep Signer stopped and its client route closed during recovery. Use a dedicated claim and restore a verified backup into `private/policy.db` on its volume, using an offline maintenance environment. Set `private` to mode `0700` and `policy.db` to `0600`, both owned by UID and GID `10001`. Keep the original pepper independently recoverable. Reconcile all later revocations against both the database and `server.json` before resuming the service.

Set `policy.existingClaim` to the prepared claim and `policy.requireExisting: true`. Leave `policy.seedSecret` empty and list only the needed runtime filenames in `config.keys`, excluding `policy.db`. The init container reads the claim without writing to it. An empty claim, missing or empty database, symlink, or incorrect ownership or mode blocks startup. Keep `policy_file` set to `/var/lib/signer/policy.db` and verify Signer accepts the restored policy and rejects revoked devices before reopening client access.
