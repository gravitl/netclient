# Agent runtime parity (desktop ↔ mobile)

Frozen checklist of daemon `startGoRoutines` concerns vs the portable
[`agent`](../agent/) runtime. Update this table when adding loops — do not
discover gaps ad hoc.

## Contract

| Concern | Desktop (`functions`) | Shared `agent.Runtime` | Mobile today | Notes |
|---|---|---|---|---|
| Host pull on start/session | Yes | Via caller (`nmclient.Pull`) | `SetSession` | OK |
| MQTT peer updates | Full broker client | `mqctrl` peers/host + host/update + node/update + dns/sync | Via agent | Portable handlers (no WG iface / local DNS daemon / binary upgrade) |
| MQTT fallback HTTP pull | `mqFallback` | `EnableFallbackPull` | Via agent | Daemon uses agent + `OnPullApplied` for OS side effects |
| Check-in ping | `Checkin` | `EnableCheckIn` | Via agent | HTTP fallback host update |
| Metrics publish | Inside `Checkin` | `EnableMetrics` | Via agent | TCP probes without wgctrl; mobile feeds UAPI via `UpdateWireGuardRuntimeConfig` |
| Public IP / STUN / hole punch | `Checkin` + startup | Hook `DetectPublicIP` → `nmclient.DetectPublicIP` | Via agent (mobile) | Daemon still uses `functions.Checkin` STUN; mobile uses ephemeral-port STUN + HTTP fallback |
| Endpoint detection (peer LAN) | `handleEndpointDetection` | Not yet | No | Requires portable extract from `functions` / `networking` |
| Peer connection watch / signals | `watchPeerConnections` | Not yet | No | WireGuard/signal heavy |
| Auto-relay / egress HA | Dedicated threads | Not yet | No | |
| IGW unhealthy failover | Desktop/device paths | `EnableIGWHealth` | Via agent | Done |
| Desired restore | Yes | Caller | `SetSession` | Done |
| Device/session APIs | `uiapi`/`desktop` | `device`/`mobile` | Done | |
| Firewall / DNS server / SSH | Daemon OS | Never in agent | N/A | OS-owned |
| WireGuard iface / TUN | Daemon / native | Never in agent | Native VPN | OS-owned |

## Rule

If a row is **Not yet** under `agent.Runtime`, it is unfinished product parity.
Implement it in `agent/` (or a portable helper package), then start it from
both `functions.startGoRoutines` and `mobile` via `agent.Options` flags — do
not add a mobile-only copy under `mobile/live.go`.
