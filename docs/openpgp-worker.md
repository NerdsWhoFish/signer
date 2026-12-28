# OpenPGP worker

Bind each enrolled device to the worker's restricted Unix socket, typically `S.gpg-agent.extra`, and to the 40-character keygrips of its working subkeys. Get the socket path with `gpgconf --list-dirs agent-extra-socket` and the keygrips with `gpg --with-keygrip --list-secret-keys` in the worker's GnuPG home. Keep the worker directory private and the primary key offline. The workstation needs only the public keyring.

The extra socket uses a restricted passphrase cache. Prime that cache through the operator's local GnuPG setup. An unlocked Signer session by itself cannot unlock GnuPG's software keys. The handler declines pinentry inquiries and never forwards client-supplied environment, descriptions, or agent options.

The handler supports explicit key presence and metadata queries, SHA-2 digests for signing, and the single-key `PKDECRYPT` and `PKDECRYPT --kem=PGP` operations used by stock GnuPG. GnuPG keeps the signing and decryption implementation. Key selection expires after each signing or decryption request. The worker checks restricted mode on a fresh backend connection before sending key selections, and closes the connection when the request context ends.

Run `bash test/agent/run.sh` with Docker, GnuPG, OpenSSH, and Go installed. The fixture uses disposable software subkeys in a network-disabled Alpine container and verifies detached signing and cv25519 decryption through Signer's SSH transport. It also tests separate keygrip permissions and the cache lock. It was verified with GnuPG 2.5.24 on macOS and 2.5.22 in the container.

See the [GnuPG agent extra socket options](https://www.gnupg.org/documentation/manuals/gnupg/Agent-Options.html).
