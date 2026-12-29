# Security policy

For production use, start with v1.0.2 or later and verify the [release checks](plan.md#release-checks) against your deployment using disposable credentials. Earlier versions lack the proxy authentication and recovery controls covered by this review.

Trust the host and workload administrators with the working keys. Keep the primary private key offline. Use [separate custody inputs](docs/key-custody.md) and [authenticated proxy transport](docs/proxy-tls.md) on shared networks. Restore the current policy and reconcile revocations before reopening access. The [release review](docs/release-checks.md) describes the tests and their limits.

For Helm deployments use the [production profile](docs/distribution.md#run-with-helm) and record the [deployment checks](docs/release-checks.md#deployment-acceptance) before admitting real clients.

## Report a vulnerability

Contact the maintainers privately at [nerds@nerdswhofish.com](mailto:nerds@nerdswhofish.com) with the subject `Signer security report`.
Include the affected version or commit, platform, expected behavior and steps using disposable credentials.
Ask for a secure transfer method before sharing sensitive details.
Never include private keys, PINs, passphrases, raw agent traffic or unredacted logs.
Keep vulnerability details out of public issues and pull requests until the maintainers have assessed the report.

Read the [threat model](docs/threat-model.md) before enabling a new client or backend.
