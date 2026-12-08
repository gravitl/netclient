# Netclient Mobile SDK Foundation

App-facing overview, TODOs, and build steps: [`mobile/README.md`](../mobile/README.md).

## Approach

The mobile SDK lives in [`mobile/`](../mobile/) as a single gomobile-bindable package. Native Android (`VpnService`) and iOS (`NEPacketTunnelProvider`) own VPN permissions, TUN lifecycle, and OS network settings. The Go SDK owns Netmaker control-plane state (enroll, session/device APIs, pull, MQTT peer apply, connect flags, desired restore, exit latency/failover) and emits an aggregated `TunnelConfig` for the native layer to apply.

Portable HTTP and config-apply logic lives in [`nmclient/`](../nmclient/) and [`device/`](../device/). MQTT control-plane connect/subscribe is in [`mqctrl/`](../mqctrl/). `mobile` must not import the `functions` monolith.

## Architecture

```text
Kotlin / Swift UI                         Electron UI
       │                                        │
       ▼                                        ▼
mobile.Client                          uiapi → desktop/
       │                                        │
       ├── device/  ◄──── shared user-JWT device APIs ────►
       ├── nmclient (host enroll / pull / peer config apply)
       ├── mqctrl   (MQTT peers/host → apply → callback)
       ├── config   (sandbox + desired_connections)
       └── TunnelConfig → native VPN

functions (CLI/daemon) calls nmclient for pull/enroll, then daemon / WireGuard as today.
```

### Packages

| Package | Responsibility |
|---|---|
| `mobile` | Gomobile API + orchestration (session, restore, live, tunnel DTOs) |
| `device` | `/api/v1/device/...`, overlay latency, exit failover policy |
| `nmclient` | Enroll, host pull, peer-update config apply, decrypt helpers |
| `mqctrl` | Broker client; config-only peer updates + handler callbacks |
| `config` | Host/node/server + desired-state persistence |

## Blockers and mitigations

| Blocker | Mitigation |
|---|---|
| `functions` imports daemon, firewall, flow, sshserver, wireguard | `mobile` does **not** import `functions` |
| `GOOS=android` matches `linux`; `GOOS=ios` matches `darwin` | Avoid importing host networking packages from `mobile` |
| `Register` used `FatalLog` / `os.Exit` / `daemon.Restart` | `nmclient.Enroll` returns errors; CLI keeps Restart after apply |
| MQTT historically only inside `functions.Daemon` | Portable `mqctrl` + `nmclient.ApplyPeerUpdateConfig` |
| `auth` imported `daemon` + `wireguard` for 401 cleanup | Cleanup hooks injected from `functions`; nil on mobile |
| Host config paths (`/etc/netclient`, Program Files) | `config.SetRootPath` from `Client.Initialize` |
| `netmaker/models` pulls sqlite transitively | Bind DTOs are local structs in `mobile` |

## Desktop ↔ mobile parity

| Desktop (uiapi) | Mobile SDK |
|---|---|
| PUT /session → RegisterDeviceOnServer | `SetSession` |
| GET /networks | `FetchDeviceNetworks` |
| POST join / DELETE leave | `JoinDeviceNetwork` / `LeaveDeviceNetwork` |
| POST connections (connect) | `ConnectDevice` |
| Exit list / select / nearest | `ListExitNodes` / `SelectExitNode` / `SelectNearestExitNode` |
| Desired exit persistence | `config.SetDesiredExitNode` (same) |
| Desired-network restore on login | `RestoreDesiredConnections` (from `SetSession`) |
| MQTT live peer / host / node push | shared `agent.Runtime` → `mqctrl` (peers + host/update + node/update + dns/sync) → `OnTunnelConfigUpdated` |
| MQTT fallback HTTP pull | shared `agent.Runtime` (`EnableFallbackPull`) |
| Check-in / metrics / public IP | shared `agent.Runtime` + `nmclient.DetectPublicIP` (desktop STUN also still in `functions.Checkin`) |
| Overlay latency ranking | `device.AttachOverlayLatencies` |
| IGW unhealthy failover | `agent.Runtime` + `device.ExitFailover` |

Full frozen checklist: [`docs/agent-parity.md`](agent-parity.md).

## VPN contract

`TunnelConfig`: private key, listen port, MTU, connected addresses, peers, DNS.

**Multi-network:** one OS VPN tunnel; addresses and peer AllowedIPs are the union of all **connected** networks.

| Responsibility | Go SDK | Android | iOS |
|---|---|---|---|
| Enroll / pull / connect / MQTT config | Yes | — | — |
| Emit TunnelConfig | Yes | — | — |
| VPN permission | — | `VpnService.prepare` | NE entitlements |
| Create TUN | — | `VpnService.Builder` | `NEPacketTunnelProvider` |
| Apply routes / DNS | — | Builder APIs | `NEPacketTunnelNetworkSettings` |
| WireGuard datapath | — | Native / wireguard-go + TUN | Native / wireguard-go + TUN |

## Import boundary

`mobile` may import: `agent`, `device`, `nmclient`, `mqctrl`, `config`, `auth`, `ncutils`, `cache` (if needed).

`mobile` must **not** import: `functions`, `daemon`, `desktop`, `uiapi`, `firewall`, `flow`, `sshserver`, `wireguard`, `networking`.

## Build

```bash
./scripts/mobile/bind-android.sh   # → build/mobile/netclient.aar
./scripts/mobile/bind-ios.sh       # → build/mobile/Netclient.xcframework
```

```bash
go test ./mobile/... ./nmclient/... ./device/... ./mqctrl/...
```

## Remaining work

See the TODO checklist in [`mobile/README.md`](../mobile/README.md). iOS app + Packet Tunnel scaffold: sibling repo [`netmaker-ios`](https://github.com/gravitl/netmaker-ios).

High level:

1. WireGuard + TUN on Android from `TunnelConfig` (iOS uses WireGuardKit in `netmaker-ios` — see that repo’s `docs/ios-vpn-bringup.md`)
2. IGW / default routes inside OS VPN frameworks
3. AAR/XCFramework CI (`publish-ios-xcframework.sh` → `netmaker-ios/ThirdParty`)
4. Device posture via platform MDM APIs
5. Optional later: dedupe daemon `HostPeerUpdate` / `mqFallbackPull` onto shared apply
