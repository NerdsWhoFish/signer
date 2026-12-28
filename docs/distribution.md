# Signer distribution

The packaging configuration covers Linux and macOS on amd64 and arm64.
The container and chart expect the `signer serve` command.
Wait for a reviewed server release before using either with working keys.

## Install and verify

Download the archive for your operating system and architecture from the [release page](https://github.com/NerdsWhoFish/signer/releases).
Download `checksums.txt` and `checksums.txt.sigstore.json` from the same release.
Verify the checksum signature with Cosign 3, then check the downloaded archive.
Set `archive` to the downloaded filename before running these commands.

```sh
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity 'https://github.com/NerdsWhoFish/signer/.github/workflows/release.yml@refs/heads/main' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
grep -F "  $archive" checksums.txt | shasum -a 256 -c
tar -xzf "$archive"
```

Stable releases also update the [Nerds Who Fish tap](https://github.com/NerdsWhoFish/homebrew-tap).
Homebrew checks the archive against the cask's SHA-256 checksum.
On macOS the cask removes quarantine from the binary because it lacks Apple notarization.
Use the archive verification above to verify the release workflow's signature.

```sh
brew install --cask nerdswhofish/tap/signer
```

## Run the service outside Kubernetes

Run a single Signer authority per policy database.
Prepare an operator-owned directory with mode `0700` and a server config and secret files with mode `0600`.
Keep the database and the PIN pepper in separate backups.
Install GnuPG on the service host and use a private memory-backed runtime directory for the worker's GnuPG home and sockets.

```sh
signer serve --config /path/to/private/server.json
```

The container has GnuPG installed and runs as UID and GID `10001`.
Mount the configuration directory read-only and give that identity ownership of the secret files and the writable policy directory.
Set the server to listen on `0.0.0.0:2222` inside the container.
Set the configured runtime directory and policy database under `/run/signer` and `/var/lib/signer` respectively.
Set `SIGNER_IMAGE` to a digest reference such as `ghcr.io/nerdswhofish/signer@sha256:...`.
Set `CONFIG_DIR` to the private configuration directory and `POLICY_DIR` to the persistent policy directory.

```sh
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  --tmpfs /run/signer:rw,nosuid,nodev,noexec,mode=0700,uid=10001,gid=10001 \
  --mount "type=bind,source=$CONFIG_DIR,target=/etc/signer,readonly" \
  --mount "type=bind,source=$POLICY_DIR,target=/var/lib/signer" \
  -p 127.0.0.1:2222:2222 "$SIGNER_IMAGE" \
  serve --config /etc/signer/server.json
```

## Run with Helm

Use the chart from the same tagged source as the image.
Provision the Secret and PVC in the target namespace before installing `charts/signer`.

- Put `server.json` and its referenced private files in an existing Secret.
  Use flat filenames and configure the server to read them under `/etc/signer`.
  The chart copies these files into a private memory-backed volume with mode `0600` at Pod startup.
  Restart the Pod to pick up Secret changes.
- Use a dedicated existing PVC for the policy database.
  Prefer `ReadWriteOncePod` when supported by your storage driver.
  Prepare its directory for UID and GID `10001` with mode `0700`.
  The chart leaves policy permissions under the operator's control.
- Point the server config at TCP `0.0.0.0:2222`, the database under `/var/lib/signer`, and the worker runtime directory under `/run/signer`.
  The chart mounts the runtime directory in memory and creates a ClusterIP Service.
  Set up any external TCP routing and access controls in your own infrastructure.

Set `IMAGE_DIGEST` to the release image's OCI index digest, including the `sha256:` prefix.
The same reference selects either Linux architecture.

```sh
helm upgrade --install signer ./charts/signer --namespace signer \
  --set-string "image.digest=$IMAGE_DIGEST" \
  --set-string config.existingSecret=signer-config \
  --set-string policy.existingClaim=signer-policy
```

The chart uses one replica and replaces the old Pod before starting the new one.
For offline policy administration, stop the Deployment before opening its database.
An upgrade or Pod restart requires users to unlock again.

### Optional first boot

By default Signer opens the existing database at the claim root.
For a new, empty claim, set `policy.seedSecret` to a Secret containing a provisioned `policy.db`.
Give UID 10001 write access to the claim root.
The init container installs the database once under `private/` with owner-only permissions.
Keep this setting on subsequent upgrades so the same directory stays mounted.
The init container rejects a root-level database or damaged private directory.
It never replaces existing policy with a changed seed.
A replacement claim starts from the original seed, so restore current approvals and revocations before accepting clients.
Keep production seed backups separate from the pepper.

The following values suit a disposable boot check with a shared Secret.
List each runtime filename in `config.keys` when sharing a Secret so only the init container sees the seed.

```yaml
config:
  existingSecret: example-config
  keys: [server.json, pepper, host, working-subkeys.gpg, worker-passphrase, ssh.pub]
policy:
  existingClaim: example-policy
  seedSecret: example-config
readiness:
  mode: loopback
telemetry:
  otlpEndpoint: https://collector.example.org:4318
```

Use `readiness.mode: loopback` with `listen` set to `127.0.0.1:2222` in `server.json`.
The probe checks that loopback accepts connections and the Pod IP refuses them.
It only checks the listener. Configure the bind address in the Secret before startup.
The default `tcp` mode checks port 2222 on the Pod IP.
Leave `telemetry.otlpEndpoint` empty to disable OTLP export.
See [telemetry](telemetry.md) for the collector requirements.

## Test the package locally

Use Go, GoReleaser 2.20.6, Docker with Buildx and amd64/arm64 support, Helm, jq, and yq 4.
This command rebuilds the local `dist/` directory.
It checks archive checksums, compares each Linux archive binary against the matching runtime image, and exercises the CLI and GnuPG in both images.
It also renders the chart and checks that its init container stages private files correctly.

```sh
bash .github/scripts/check-distribution.sh
```

Snapshot builds produce one local image per architecture.
The release job uses the same GoReleaser build for the archives and the two architectures of the published image.
Before the first release, exercise the running service on both architectures with disposable settings and complete the [release checks](../plan.md#release-checks).

## Publish a release

Configure the GitHub `release` environment to allow deployments from `main` and require reviewer approval.
Set `TAP_APP_ID` and `TAP_APP_PRIVATE_KEY` in that environment for the GitHub App installed on `NerdsWhoFish/homebrew-tap`.
The workflow mints a token scoped to write contents in that repository.
The workflow uses GitHub Actions OIDC for the checksum signature and the repository's token to publish to GitHub Releases and GHCR.

After CI and human review pass on `main`, create the version tag on that commit and dispatch the Release workflow from `main` with the tag.
The workflow verifies the tag points at its selected commit and checks for the license and server command before publishing.
Prereleases leave the Homebrew cask at its current stable release.
