# Milestone 1 Gate Findings

| # | Gate | Status | Notes |
|---|------|--------|-------|
| 1 | Metrics TCP extensible without breaking legacy | Implemented | Identity write first; PQ framed read optional |
| 2 | PQ TCP bound to authorized WG peer | Implemented (best-effort) | Overlay IP to actual peer; local addr WG check; platform ingress APIs vary |
| 3 | Actual vs logical relayed peers | Implemented | OverlayFromAllowedIPs / ResolvePeerByOverlayIP ignore CIDRs |
| 4 | Individual peer reset | Implemented | ResetPeerWithPSK |
| 5 | In-place PSK session continuity | Prototype required on each OS | Code path ready; lab validation still required |
| 6 | Activation verification confidence | Heuristic | Handshake-after-commit; uncertainty explicit in PROTOCOL.md |
| 7 | Pending not installed via peer updates | Implemented | MergeInstalledPSKs only |
| 8 | PQC survives internal reinit | Implemented | Process-level singleton InitManager |
| 9 | Process restart invalidation | Implemented | WG-wrapped PQC_INVALIDATE on process start and SIGHUP |
| 10 | First PSK before tunnel | Implemented | Broker AKE; PQC peers held until PSK install |
| 11 | PSK non-persistence | By design | Memory + WG device only |
| 12 | Protocol draft for review | docs/pqc/PROTOCOL.md | Pin X-Wing draft-07 |

## Platform blockers

- Exact PSK-epoch proof is unavailable without WireGuard protocol changes.
- Automatic peer-reset every 120s is not an allowed fallback if in-place rotation fails.
