# Provision and recover a Signer worker

The worker accepts a binary GnuPG export containing a public primary stub and three protected OpenPGP v4 software subkeys. Use one subkey each for authentication, signing, and encryption. The authentication subkey must export the existing Ed25519 SSH public key. An installation that still needs older encryption subkeys must retain a separate offline decryption path for them.

## Prepare a protected export

Do these steps on the offline key machine with a fresh, owner-only staging directory on a RAM-backed filesystem. Set the four fingerprint variables from a trusted copy of the public certificate. Compare the exported SSH public key's fingerprint with the key already installed on your remotes.

The following commands assume a terminal with working GnuPG pinentry and a private RAM-backed directory in `RAM_TMPDIR`.

~~~sh
umask 077
export GPG_TTY="$(tty)"

stage=$(mktemp -d "$RAM_TMPDIR/signer-provision.XXXXXXXX")
mkdir -m 0700 "$stage/gnupg"

gpg --with-colons --with-keygrip --with-subkey-fingerprint --list-keys "$PRIMARY"
gpg --export-ssh-key "$AUTH!" > "$stage/ssh.pub"
ssh-keygen -lf "$stage/ssh.pub"

gpg --export-secret-subkeys "$AUTH!" "$SIGN!" "$ENCRYPT!" |
  gpg --homedir "$stage/gnupg" --import

gpg --homedir "$stage/gnupg" --with-colons --with-keygrip \
  --with-subkey-fingerprint --list-secret-keys "$PRIMARY"
~~~

Check that the primary record shows field 15 as `#` and the three selected subkey records show `+`. Record each fingerprint and corresponding keygrip. A keygrip identifies the key in GnuPG's agent. The fingerprint identifies the OpenPGP key.

Generate the service passphrase in the independent secret store as padded standard base64 of 32 bytes from its cryptographic random generator. If the store needs you to generate it locally, this produces the required encoding in a private file on the RAM-backed staging mount. Import the file into the store using its protected input mechanism.

~~~sh
openssl rand -base64 32 > "$stage/worker-passphrase"
~~~

In the staging home, change each selected subkey's passphrase through pinentry. Enter the existing subkey passphrase when asked for it and the same new random service passphrase for all three. Use the keygrips from the trusted listing. Check for an `OK` response after every command.

~~~sh
for grip in "$AUTH_GRIP" "$SIGN_GRIP" "$ENCRYPT_GRIP"; do
  gpg-connect-agent --homedir "$stage/gnupg" "PASSWD $grip" /bye
done

gpg --homedir "$stage/gnupg" \
  --export-secret-subkeys "$AUTH!" "$SIGN!" "$ENCRYPT!" > "$stage/working-subkeys.gpg"
~~~

Copy out the protected bundle and the public SSH key. Independently record the primary fingerprint and the fingerprint and grip for each role. These pins must come from your trusted public identity, so keep their integrity separate from the bundle you are checking. Keep the export binary. Use the subkey export command in the example even when the source home has a fully unlocked primary key. After transferring the approved files and verifying the passphrase is stored, stop the staging agent with `gpgconf --homedir "$stage/gnupg" --kill all` and remove the staging directory.

## Run the worker

- Own the bundle and runtime directory with the dedicated service UID. Set the bundle mode to `0600` and the runtime parent mode to `0700`. On Linux the parent must be on tmpfs. Use a short absolute path such as `/run/signer` and keep the host's GnuPG socket directory out of the service account.
- Supply the service passphrase at startup from a protected runtime input. Keep it out of command arguments, environment variables, configuration in Git, and logs. A Kubernetes installation can populate its runtime inputs from separately managed secrets and copy each input with owner-only permissions. OpenBao can deliver the passphrase through the same interface.
- Run on a dedicated host or workload with bounded resources and swap disabled or encrypted. On macOS, the operator must provide a private RAM-backed mount. The worker verifies ownership and mode on macOS and verifies filesystem type on Linux.
- Use GnuPG with an installed `gpg-preset-passphrase` helper. The fixture exercises Alpine 3.25 with GnuPG 2.5.22 on Linux. Test other versions against the same fixture before deploying. GnuPG's packet inspection and restricted cache behavior matter for startup.

The worker restarts its agent after import and checks that the fresh agent exposes only the approved SSH identity and has the two restricted cache entries. The service must route requests through its operation filters. Assign neither the runtime directory nor the worker sockets to clients. The standard GnuPG control socket is for local administration only.

The passphrase caches have a 24-hour maximum from worker startup. Restart the worker before that deadline to maintain uninterrupted service. A worker restart closes the backend sockets. A service restart invalidates device sessions. Gate authorization and its per-device deadline apply even when both caches are warm.

A graceful shutdown stops the agent, discards its caches, and removes its home. Use a workload supervisor that stops the entire process group or container on failure. If a crash leaves files in the tmpfs mount, stop the worker processes before removing that abandoned runtime directory. Root, the service UID, and the workload operator can access key material in use. Treat a compromise of those principals as exposure of the working keys.

## Kubernetes startup with OpenBao Transit

Use this chart option when a copy of Kubernetes Secrets or a Git backup must be insufficient to unlock the protected export. Kubernetes administrators, OpenBao administrators with access to ciphertext, and anyone who can impersonate the workload or inspect its memory remain trusted. Use a new export and fresh secrets if a prior configuration stored both parts together.

1. Create a dedicated, non-exportable Transit key. Give a dedicated Kubernetes auth role only `update` on `transit/decrypt/<key>`. Bind the exact namespace, ServiceAccount and audience. Disable the default policy and set a short TTL and three token uses. Keep encryption permissions with the provisioning operator.
2. Independently encrypt the raw 32-byte pepper, the base64 service passphrase file and the private SSH host key using that Transit key. The [Transit API](https://openbao.org/docs/secrets/transit/) accepts base64 of each file. Preserve each returned ciphertext exactly, without an extra newline. Put these three ciphertexts in a separate Secret under `pepper`, `worker-passphrase` and `host`. Keep the ordinary configuration Secret limited to `server.json`, `working-subkeys.gpg` and `ssh.pub`. Use a separate policy seed when initializing a new claim.
3. Set `config.keys` to those three ordinary filenames. Enable `transit.enabled` and set the following values under `transit`.

| Value | Input |
| --- | --- |
| `image` | OpenBao CLI image pinned by sha256, with BusyBox sh, base64, stat and wc |
| `address`, `caConfigMap` | HTTPS origin and trusted ConfigMap containing `ca.crt` |
| `serviceAccount`, `audience`, `role` | Values matching the Kubernetes login binding |
| `key`, `wrappedSecret` | Key name under the transit mount and Secret containing ciphertexts |

Only the unwrap init container mounts the projected login token. The running server reads staged files from a read-only memory volume. Verify all three paths in the server configuration point into that volume. Failed authentication, missing inputs or failed decryption block startup. A new pod requires a reachable OpenBao. Restart the deployment after changing inputs. Back up the Transit key through the independent OpenBao recovery process and test recovery before relying on this arrangement.

## Back up and restore

1. Keep the protected subkey export, public identity pins, and device policy records in a trusted backup. Store the service passphrase and the policy database pepper separately from the backups they protect. Keep an offline copy of the original certificate, working keys, primary key, and revocation material.
2. Restore under a new private runtime mount with a separate service instance and policies. Retrieve the passphrase from the recovery store. Recheck the pins against the original public certificate before opening access.
3. Confirm SSH authentication and Git signing with the same public key. Verify an OpenPGP signature with the original public certificate, then decrypt a test fixture encrypted before the backup. Reconcile restored approvals against all subsequent revocations before allowing real devices. Require fresh device unlocks.
4. If the service passphrase or protected export is lost, stage a fresh export from the original offline keys with a new random passphrase. Verify it against the same pins and replace the worker inputs. If the original working keys and all usable backups are lost, rotate affected identities through the offline primary key where available. Data encrypted only to a lost encryption key cannot be recovered by Signer.

Run `bash test/custody/run.sh` to check the worker with disposable keys in a network-isolated Docker container.
