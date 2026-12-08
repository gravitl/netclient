# iOS Packet Tunnel handoff (mobile SDK)

Companion to [`netmaker-ios/docs/ios-vpn-bringup.md`](../../netmaker-ios/docs/ios-vpn-bringup.md) (sibling checkout).

## Why the SDK changed

The iOS Network Extension process must own WireGuard + MQTT after VPN is up. The main app must not keep a second agent on the same host while the tunnel starts.

| API | Role |
|---|---|
| `RestoreSession` | Extension: JWT only, no register/pull/MQTT during `startTunnel` |
| `StartLiveUpdates` | Extension: start shared `agent.Runtime` **after** Connected |
| `StopLiveUpdates` | App: stop agent before `startVPNTunnel` so only the extension runs MQTT |
| `GetTunnelConfig` | Snapshot for OS VPN; mobile default keepalive **25s** when unset |
| `StartLiveUpdates` → `DetectPublicIP` | `nmclient.DetectPublicIP` (STUN ephemeral + HTTP); publishes `UpdateHost` on change |
| `StartLiveUpdates` → MQTT | `mqctrl`: `peers/host`, `host/update`, `node/update`, `host/dns/sync` |

## Contract with the app

1. App: `Initialize(App Group/netclient)` → `SetSession` → `ConnectDevice` → optional `Refresh`.
2. App: `StopLiveUpdates`, write tunnel snapshot from `GetTunnelConfig`, then start Packet Tunnel.
3. Extension: start WireGuard from snapshot → `completion(nil)` → `Initialize` + `RestoreSession` + `StartLiveUpdates`.

Do not call `SetSession` / `ConnectDevice` / `Refresh` inside `startTunnel` — that blocks *Connecting…* on iOS.
