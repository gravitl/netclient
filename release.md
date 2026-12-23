# Netclient v1.8.5 Release Notes 🚀

## 🚀 What’s New

### 🔐 Post-Quantum Protection (Experimental)

Opt-in **Post-Quantum Protection** adds ML-KEM based WireGuard preshared-key negotiation between netclients. This feature is **experimental** in v1.8.5.

- When the host has Post-Quantum Protection enabled, netclient negotiates a WireGuard PSK with other PQC-enabled peers.
- The first handshake is relayed by the server. Later PSK rotation uses the WireGuard tunnel.
- WireGuard PSKs rotate automatically while Post-Quantum Protection is enabled.
- Config-file clients that opt in to a server-managed PSK keep that PSK; host-to-host negotiation does not replace it.
- **All peers must have Post-Quantum Protection enabled.** Older clients keep standard WireGuard peering.
- Defaults to **off**. Existing meshes keep classical WireGuard until you enable it.
- Requires **netclient v1.8.5 or later**.

### 🛡️ Hybrid Post-Quantum Control Plane

v1.8.5 hardens encrypted control messages between netclient and the server.

- Netclient **v1.8.5+** and Netmaker **v1.8.5+** use hybrid **X25519 + ML-KEM-768** keys for MQTT / traffic-key messages.
- Older servers or clients keep the previous traffic-key scheme, so mixed-version meshes stay connected.
- Once the server confirms the hybrid key, later control messages use that key.

---

## 🧰 Improvements & Fixes

- **Auto-relay reset** — Admin auto-relay reset now clears the client’s auto-relay retry cache, so peers can renegotiate immediately.
- **Traffic log counters** — Flow byte and packet counters are reported from the source’s point of view.
- **Control-plane encryption** — v1.8.0 servers always encrypt host messages with the ECDH-derived key.
- **Desktop firewall** — macOS Desktop now allows inbound metrics / PQC traffic through default-deny. Linux Desktop no longer opens Managed SSH port 22022, which that build does not run.

---

## 🐞 Known Issues

- **IPv6-only machines**  
  Netclients cannot currently **auto-upgrade** on IPv6-only systems.

- **Multi-network join performance**  
  Multi-network netclient joins using an **enrollment key** still require optimization.

- **systemd-resolved DNS limitation**  
  On systems using **systemd-resolved in uplink mode**, only the **first 3 entries** in `resolv.conf` are honored; additional entries are ignored. This may cause DNS resolution issues. **Stub mode is recommended**.

- **Post-Quantum Protection is experimental**  
  Post-Quantum Protection for WireGuard is experimental in v1.8.5. Hosts on netclient older than **v1.8.5** cannot enable it. Upgrade those clients first.
  - When it is enabled, clients connected to an **exit node** can run into connectivity issues. Leave Post-Quantum Protection off on exit-node paths until this is resolved.
