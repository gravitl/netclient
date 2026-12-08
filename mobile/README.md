# Netclient Mobile SDK

Go SDK for Android and iOS Netmaker clients. Native apps own VPN permissions and the TUN/WireGuard datapath; this package owns control-plane state and emits an aggregated `TunnelConfig` for the OS VPN layer to apply.

Related design notes: [`docs/mobile-sdk-foundation.md`](../docs/mobile-sdk-foundation.md).

## Architecture

```text
┌─────────────────────────────────────────────────────────────┐
│  Kotlin / Swift UI (app process)                            │
│    login, network list, exit picker, connect/disconnect     │
└────────────────────────────┬────────────────────────────────┘
                             │ gomobile (AAR / XCFramework)
                             ▼
┌─────────────────────────────────────────────────────────────┐
│  mobile.Client                                              │
│    session, enroll, device APIs, restore, MQTT, health      │
│    → OnTunnelConfigUpdated / OnStatusChanged / OnError      │
└───────┬──────────┬──────────┬──────────┬────────────────────┘
        │          │          │          │
        ▼          ▼          ▼          ▼
   device/     nmclient/    mqctrl/    config/
   user JWT    host enroll  MQTT peers sandbox paths
   /device/*   pull/apply   decrypt    desired_*.json
                             │
                             ▼
┌─────────────────────────────────────────────────────────────┐
│  Native VPN process                                         │
│  Android: VpnService          iOS: NEPacketTunnelProvider   │
│  Apply TunnelConfig → routes/DNS → WireGuard engine + TUN   │
└─────────────────────────────────────────────────────────────┘
```

**Desktop comparison:** Electron talks to `uiapi` → `desktop/`. Mobile talks to `mobile.Client`. Both share `device/` for `/api/v1/device/...` and `nmclient/` for host enroll/pull. Mobile must **not** import `functions`, `daemon`, `desktop`, `uiapi`, `firewall`, or `wireguard` (`GOOS=android`≈linux, `GOOS=ios`≈darwin).

## Components

| Package / area | Role |
|---|---|
| **`mobile`** | Gomobile-facing API: `Client`, session, networks, exit nodes, tunnel DTOs, restore, live MQTT/health orchestration |
| **`device`** | Portable user-JWT device HTTP client (register, networks, join/leave, exit list/select/nearest, overlay latency, exit failover policy) |
| **`nmclient`** | Portable host enroll, HTTP pull, peer-update config apply, message decrypt helpers |
| **`mqctrl`** | MQTT broker connect + `peers/host/...` subscribe; applies config via `nmclient`, callbacks for tunnel refresh |
| **`config`** | Host/node/server JSON under app sandbox (`SetRootPath`); `desired_connections.json` for restore |
| **`auth`** | JWT / host auth; cleanup hooks are nil on mobile (no daemon restart) |

### What the Go SDK does today

- Enroll host; set user session (`SetSession` → device register + pull)
- List/join/leave/connect networks (device API + local `Connected` flags)
- Exit list / select / nearest (with overlay latency probes when the tunnel is up)
- Persist and restore desired networks + exit intent after login
- Pull refresh + MQTT live peer updates → emit new `TunnelConfig`
- Overlay probe of selected exit → auto failover or clear manual exit

### What native apps must do

- VPN permission / entitlements
- Create and own the TUN
- Apply addresses, routes, DNS, and peers from `TunnelConfig`
- Run (or host) a WireGuard engine against the TUN FD
- Keep the VPN process alive for MQTT/health while connected

## Public API (gomobile)

Package: `github.com/gravitl/netclient/mobile`

| Method | Purpose |
|---|---|
| `NewClient` / `Initialize(configDir)` | Sandbox config root + load state |
| `SetListener` / `Close` | Tunnel/status/error callbacks; stop refresh/MQTT/health |
| `Enroll` | Host enrollment (enrollment key) |
| `SetSession` / `ClearSession` / `SessionToken` | User JWT + device register; restore + start live |
| `FetchDeviceNetworks` / `JoinDeviceNetwork` / `LeaveDeviceNetwork` | Device network catalog |
| `ConnectDevice` / `Connect` / `Disconnect` | Join-if-needed + mark connected; emit tunnel |
| `ListExitNodes` / `GetSelectedExitNode` / `SelectExitNode` / `SelectNearestExitNode` / `ClearExitNode` | Exit UX |
| `RestoreDesiredConnections` | Reconnect last networks/exit (also called from `SetSession`) |
| `Refresh` / `StartPeriodicRefresh` | HTTP host pull |
| `GetTunnelConfig` / `GetNetworks` / `GetStatus` | Snapshots for UI / VPN apply |

Callbacks (`TunnelListener`):

- `OnTunnelConfigUpdated(*TunnelConfig)` — apply to OS VPN
- `OnStatusChanged(*Status)`
- `OnError(code int, message string)`

Gomobile rules: no maps/channels in the exported API; use `*List` types with `Len` / `Get`.

### `TunnelConfig` contract

- Private key, listen port, MTU
- Interface addresses (union of **connected** networks)
- Peers: public key, endpoint, allowed IPs, keepalive
- DNS: nameservers + search domains

One OS VPN tunnel for all connected networks (same aggregation model as host `NewNCIface`).

## Typical app flow

1. `Initialize(appSandboxDir)`
2. `SetListener(...)`
3. User login → `SetSession(server, jwt, username, tenantID)`  
   (register device, pull, restore desired nets/exit, start MQTT)
4. UI: `FetchDeviceNetworks` → `ConnectDevice(network)`
5. On `OnTunnelConfigUpdated`: start/update VpnService / PacketTunnel with config
6. Optional: exit picker → `ListExitNodes` / `SelectNearestExitNode` → refresh tunnel
7. Logout → `ClearSession`; stop OS VPN

## Build

```bash
./scripts/mobile/bind-android.sh   # → build/mobile/netclient.aar
./scripts/mobile/bind-ios.sh       # → build/mobile/Netclient.xcframework (macOS + Xcode)
```

Requires `gomobile` (`go install golang.org/x/mobile/cmd/gomobile@latest && gomobile init`), Android NDK (Android), Xcode (iOS). Device binds typically need `CGO_ENABLED=1`.

Publish the iOS framework into the sibling app repo:

```bash
./scripts/mobile/publish-ios-xcframework.sh   # → ../netmaker-ios/ThirdParty/Netclient.xcframework
```

```bash
go test ./mobile/... ./agent/... ./nmclient/... ./device/... ./mqctrl/...
```

### iOS app integration (`netmaker-ios`)

The UI + Packet Tunnel live in [`gravitl/netmaker-ios`](https://github.com/gravitl/netmaker-ios). Backend adapters there consume this SDK:

| Process | Responsibility |
|---|---|
| Main app (`NetmakerKit` façade) | Login / network list UI calls `SetSession`, `ConnectDevice`, etc. Starts `NETunnelProviderManager` |
| Packet Tunnel extension | `Initialize(App Group path)`, apply `TunnelConfig` → `NEPacketTunnelNetworkSettings`, WireGuard on TUN |

**App Group:** both targets must share one group (default in app repo: `group.io.netmaker.netmaker`). Pass the group container path into `Initialize` so host/node JSON and desired state are visible to the extension.

**gomobile Swift names:** XCFramework module is `Netclient` (`import Netclient`). Go package types bind as `Mobile*` (e.g. `MobileNewClient()`, `MobileClient`, `MobileTunnelConfig`).

See `netmaker-ios/README.md` for project layout and ownership split (VPN backend vs UI).

## TODO

### P0 — datapath (blocks real VPN)

- [x] iOS (`netmaker-ios`): WireGuardKit + `WireGuardAdapter` from `TunnelConfig`
- [ ] Android: `VpnService` builder apply of addresses / routes / DNS / peers from `TunnelConfig`
- [ ] Produce and CI-publish AAR + XCFramework (`scripts/mobile/bind-*.sh`)

### P1 — app product

- [ ] Thin Kotlin wrapper (Android app repo); iOS façade lives in `netmaker-ios/NetmakerKit`
- [ ] Map IGW / internet-exit `AllowedIPs` (`0.0.0.0/0`, `::/0`) through OS VPN frameworks
- [ ] VPN-process lifecycle: keep MQTT + exit-health loop alive while tunnel is up
- [ ] Cold start: re-`Initialize`, restore session token if stored, `RestoreDesiredConnections`
- [ ] Device posture / MDM fields on register (platform collectors)

### P2 — polish / shared daemon work

- [x] Shared `agent.Runtime` for MQTT / fallback / check-in / metrics / IGW (see `docs/agent-parity.md`)
- [ ] Keep this README and `docs/mobile-sdk-foundation.md` in sync with API surface
- [x] Public IP / STUN via `nmclient.DetectPublicIP` on `agent.Options` (mobile)
- [x] Metrics without wgctrl: TCP probes + `UpdateWireGuardRuntimeConfig` (WireGuardKit UAPI)
- [x] MQTT topic parity in `mqctrl` (peers/host, host/update, node/update, dns/sync)
- [ ] Peer LAN endpoint detection / peer-watch onto `agent` hooks
- [ ] If host packages are ever imported from mobile: retag `linux && !android` / `darwin && !ios` + stubs
- [ ] End-to-end smoke: enroll → connect → mesh ping → exit select → failover

## Import boundary

**Allowed:** `agent`, `device`, `nmclient`, `mqctrl`, `config`, `auth`, `ncutils`, `cache` (as needed), `metrics` (via `agent`/`device`).

**Forbidden:** `functions`, `daemon`, `desktop`, `uiapi`, `firewall`, `flow`, `sshserver`, `wireguard`, `networking` (pulls wireguard).

Live control-plane loops (MQTT, fallback pull, check-in, metrics, IGW health) run via shared [`agent.Runtime`](../agent/) — see [`docs/agent-parity.md`](../docs/agent-parity.md).
