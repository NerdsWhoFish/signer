# 0004. Check memory protection at container startup

Accepted for production Helm deployments.

## Context

Staged credentials and worker files live on memory-backed volumes. The worker also holds secrets in process memory. A node label can outlive the paging configuration it describes.

## Options considered

- Keep the administrator-managed label. It supports encrypted swap but requires a fresh attestation after node changes.
- Check only the volume options. That leaves process memory exposed to swap.
- Check the kernel's swap table and both mounts from the workload before handling secrets.

## Decision

Require an empty swap table and two unambiguous tmpfs mounts with `noswap` in the production profile. Check before copying configuration, before contacting Transit and before starting the server, including container restarts. Reject missing evidence. The container cannot establish whether a swap device is encrypted.

## Consequences

Operators need no custom label or additional Kubernetes permissions. An incompatible node can still receive a Pod, which will fail to start until the configuration is corrected. The checks trust the kernel and cluster administrators and cannot detect changes while the server is running.
