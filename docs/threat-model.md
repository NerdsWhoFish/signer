# Signer threat model

The service holds working subkeys and can use them on behalf of an unlocked device.
The primary secret key remains offline.
This document describes the intended trust boundaries.
Use the [release checklist](../plan.md#release-checks) to track verification.

## What a compromise allows

| Attacker | Exposure | Controls and remaining risk |
| --- | --- | --- |
| Network peer | Login attempts, resource exhaustion | Restrict reachability to a private network or VPN. Require an approved device key before PIN entry and apply persistent retry limits. |
| Fake service | Attempts to prompt for a PIN | Pin the host key out of band. Keep the client configuration and pinentry executable under trusted control. |
| Stolen device credential | Reconnection during an active unlock | Use a separate revocable device credential. An active unlock survives a lost connection until lock or expiry. |
| Local process running as the user | Requests through the user's sockets and access to local plaintext | Use private directories and verify peer identity. These controls cannot distinguish processes belonging to one user. |
| Compromised server or cluster administrator | Live key material, PIN interception and forged signatures | Operators and the service host are trusted. Isolate the runtime and restrict access to workloads, debugging tools and backups. Software cannot provide hardware extraction resistance. |
| Copied backup | Offline access to whatever the backup contains | Keep the wrapping secret and PIN pepper separate from encrypted subkeys and the policy database. Test restores in isolation. |

## Operation boundaries

The gate accepts only the two designated agent endpoints.
A device approval grants transport access.
Check the assigned working keys and allowed operation separately on every request.
Never expose an unrestricted agent socket, general SSH shell or arbitrary forwarding.
Treat all agent frames, key selections and forwarded metadata as untrusted.

The SSH worker verifies signing input structure and the resulting signature.
The Git namespace does not identify a particular repository or prove user intent.
Even host-bound login data does not establish a destination allowlist.
An unlocked client can use the service without fresh human approval for each request.

OpenPGP decryption can return session key material to local GnuPG.
The workstation handles the plaintext.
Expiry cannot undo an earlier signature, terminate an authenticated downstream SSH session or recall decrypted data.

## Loss, rotation and recovery

1. Isolate a suspect workstation and [revoke its device](server.md#revoke-a-device) through the service account's private local socket.
   Stop the service immediately if the socket is unavailable or revocation cannot be confirmed.
2. Remove the enrollment from the authoritative policy store and reconcile every server-side binding.
   Verify the old credential fails before admitting a replacement.
3. Treat compromise of the service host, runtime or independent recovery secret as potential exposure of working keys.
   Use the offline primary and the affected providers' recovery procedures if rotation is necessary.
4. Restore encrypted working keys and policy only into an isolated environment.
   Reconcile revocations made after the backup and start without prior unlocks.
   Confirm the original public identities and verify decryption of old test ciphertext before restoring access.
5. Inspect logs and backups for accidental disclosures without copying sensitive material into tickets or traces.

See the decisions on [SSH transport](../adr/0001-use-ssh-for-agent-transport.md) and [device policy](../adr/0002-persist-device-policy.md).
