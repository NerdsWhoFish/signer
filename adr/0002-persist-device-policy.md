# 0002. Persist device approvals and PIN retry limits

## Context

The SSH gate needs an authoritative set of approved device keys at startup.
Restarting the service must drop active sessions while preserving failed attempts and revocations.
A stolen database must not give its holder everything needed to guess a short PIN offline.

## Options considered

- A static approval file leaves retry counts and live revocations in a second store.
- A shared database can coordinate replicas but adds another service to the first installation.
- [bbolt](https://pkg.go.dev/go.etcd.io/bbolt) provides a local transaction with a single writer and fits the [single-server decision](0001-use-ssh-for-agent-transport.md).

## Decision

Use a private bbolt database for account verifiers, approved device fingerprints and retry limits.
Keep the database in an operator-owned directory.
Treat it as trusted policy input and restrict write access accordingly.

An administrator sets a 6 to 12 digit PIN and approves specific SSH transport keys before the service starts.
A PIN reset clears retry limits and preserves existing approvals.
Approving the same key twice leaves its retry count intact.
Only revocation is available while serving.
It disconnects the device immediately and removes the approval from storage.
If that write fails, the operator must repair the database before restarting.

Use a fresh 16-byte salt per PIN and the [memory-constrained Argon2id profile in RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html#section-4).
Store only the salt and an HMAC-SHA256 tag of the derived value.
The [pepper](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#peppering) is a separate 32-byte random secret supplied by the operator.
Back it up separately from the database.
Losing it requires restoring it or provisioning fresh policy from trusted records.
The PIN authorizes access and never encrypts signing keys.

Five consecutive failures lock a device for 15 minutes.
Ten across devices lock PIN verification for the account for 15 minutes.
A successful check clears the account counter and that device's counter.
A lockout affects new PIN checks.
Use explicit lock or revocation to end existing sessions.

## Consequences

Run the check inside a single write transaction so competing attempts see the last committed count.
Commit a failed attempt before returning a denial.
This serializes PIN checks across accounts and bounds the memory used for hashing.
A busy account can delay another account's unlock.

Leave active sessions out of the database.
Before serving a restored backup, reconcile approvals against subsequent revocations.
An older snapshot can contain keys that have since been revoked.
