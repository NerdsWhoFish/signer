# Linux service smoke test

Run `bash test/service/run.sh` with Go and a Linux Docker engine.
The runner builds Signer for the engine's architecture.
It starts the server and client in an unprivileged Alpine container.
The container uses loopback, an in-memory workspace, and disposable keys.

The admin CLI enrolls two device keys held by a separate OpenSSH agent and the fixture saves a policy snapshot.
Stock `ssh-add`, Git, and GnuPG use Signer's forwarded sockets.
The fixture checks key discovery, both types of signature, and decryption.
It checks that both sockets share one PIN prompt.
The client process stops while the server deadline expires. On resume, concurrent SSH and GnuPG requests must share one fresh PIN prompt.
Explicit lock requires another PIN. Shutdown must remove the sockets and worker files.
The fixture kills and restarts the client, then checks that it recovers both sockets and resumes the existing unlock.

The local revocation command disconnects the second device while the first keeps working.
The fixture checks that duplicate revocation fails, audit logs omit device identity and the revoked client cannot reach a PIN prompt.
Stale permissions must prevent server restart.
Finally the fixture restores the older policy snapshot, reapplies the revocation offline and removes the matching binding.
The revoked device stays locked out and the retained device must unlock again to decrypt existing ciphertext.

The runner returns the container's exit status and removes the fixture container.
