# Security Policy

Netmaker takes the security of its products and services seriously and welcomes responsible vulnerability disclosures from the security community.

## Supported Versions

Security and maintenance fixes are generally provided for the latest supported releases of Netclient.

Netclient may receive security and maintenance fixes without incrementing the unified Netmaker product version.

### Netclient patch identification

Netclient-only patches keep the product version (for example `v1.8.0`) and publish an immutable revision:

| Identifier | Example |
|---|---|
| Product / mutable image tag | `gravitl/netclient:v1.8.0` (latest approved patch) |
| Immutable revision image tag | `gravitl/netclient:v1.8.0-r2` |
| Immutable git revision tag | `v1.8.0-r2` |
| Runtime metadata | `netclient version` / `netclient build-info` (`version`, `build_revision`, `git_commit`, `build_date`) |

The original product git tag (for example `v1.8.0`) is never moved. The first netclient patch for a release is revision `r2` (`r1` is the original release build).

GitHub release assets and fileserver packages under the product version are updated so auto-update (`netclient use` / server-driven upgrades keyed by product version) receives the patched build. Do not treat `vX.Y.Z-rN` as a separate product version for client updates.

Patches are published with the **Netclient Patch Release** workflow; rollbacks use **Netclient Patch Rollback**.

Reports should include the affected product version, build revision or Git commit, and image digest when available.

## Reporting a Vulnerability

Security vulnerabilities should be reported to [security@netmaker.io](mailto:security@netmaker.io).
