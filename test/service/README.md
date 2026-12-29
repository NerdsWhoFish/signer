# Linux service smoke test

Run `bash test/service/run.sh` with Go and a Linux Docker engine.
The runner builds Signer for the engine's architecture.
It starts the server and client in an unprivileged Alpine container.
The container uses loopback, an in-memory workspace, and disposable keys.

The admin CLI enrolls a device whose key lives in a separate OpenSSH agent.
Stock `ssh-add`, Git, and GnuPG use Signer's forwarded sockets.
The fixture checks key discovery, both types of signature, and decryption.
It checks that both sockets share one PIN prompt.
The client process stops while the server deadline expires. On resume, concurrent SSH and GnuPG requests must share one fresh PIN prompt.
Explicit lock requires another PIN. Shutdown must remove the sockets and worker files.
The offline CLI revokes the device and a restart with its stale permission binding must fail before starting the worker.

The runner returns the container's exit status and removes the fixture container.
