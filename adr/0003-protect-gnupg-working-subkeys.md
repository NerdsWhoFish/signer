# 0003. Protect GnuPG working subkeys with a separate service passphrase

Proposed with the first managed GnuPG worker.

## Context

Signer must use existing SSH and OpenPGP identities while the primary key stays offline.
The service needs unattended access to working subkeys after restart.
The device PIN authorizes use on the gateway and has far too little entropy to protect a key backup.

## Options considered

- Store a native GnuPG subkey export protected by a random passphrase in an independent secret store. GnuPG can import the same backup on another host with the passphrase and no external service.
- Wrap the bundle with an OpenBao Transit key. This adds online authorization and centralized key management. It also adds a startup and recovery dependency, and the GnuPG worker still receives usable private keys.
- Store unlocked keys on a persistent volume with filesystem permissions. This exposes the keys to a volume snapshot or backup compromise.

## Decision

Use a binary OpenPGP v4 working-subkey export protected by the padded base64 representation of 32 random bytes.
Keep the passphrase separate from the bundle, the device PIN, and the policy database pepper.
Let operators retrieve it from their secret store of choice, including OpenBao.
Keep the original offline key and revocation material independent of the service backup.

Check for a primary stub and protected subkeys before import.
After import, verify the pinned primary and subkey fingerprints, subkey grips, key roles, and SSH public key.
Verify the passphrase for each subkey before exposing either agent socket.
Start a fresh agent after import and seed the ordinary cache for SSH and the restricted cache for OpenPGP.
Keep the worker and all of its sockets in an owner-only ephemeral directory.

## Consequences

Loss of a bundle alone or passphrase alone does not disclose the working keys.
An administrator with access to both, or to the running worker, can use the keys.
GnuPG cache expiry is separate from the SSH gate's device deadlines.
A fresh worker start requires the protected export and its passphrase.
The deployment needs an operational restart procedure and a restore test.
The [custody runbook](../docs/key-custody.md) records the supported export shape and recovery steps.
