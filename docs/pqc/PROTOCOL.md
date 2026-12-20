# Netmaker PQ AKE Protocol (Phase 1 draft)

**Status:** Experimental — requires independent security review before production enablement.  
**KEM:** X-Wing (`draft-connolly-cfrg-xwing-kem-07`) = ML-KEM-768 + X25519.  
**Suite ID:** `xwing-mlkem768-x25519+hkdf-sha256+hmac-sha256`  
**Protocol version:** 1

## Roles

- Initiator: lexicographically smaller WireGuard public key string.
- Responder: the other peer.

## Transport

- **First PSK / recovery re-establish:** existing `SignalHost` path (MQTT or HTTP fallback). Outer hop uses host-server traffic keys. Inner PQ frames are AEAD-wrapped with the peers’ WireGuard keys so the server only relays ciphertext.
- **Rotation:** existing Netclient TCP metrics server (default port 51821) over the WireGuard tunnel.
- Legacy metrics behaviour preserved: server writes local WG pubkey immediately.
- PQ frames: magic `NM-PQC/1` | type | u32be length | payload.

Path selection: no installed PSK → broker signal; existing PSK → tunnel.

## Authorization

Broker-signal PQ messages must:

1. Come from a locally known peer (`HostPeers` / cached peer IDs).
2. Decrypt with the local WireGuard private key and that peer’s public key.
3. Bind sender pubkey, recipient pubkey, and action in the AEAD associated data.

Tunnel PQ requests must:

1. Traverse the WireGuard interface (local address is a WG iface address when available).
2. Resolve source overlay IP to an **actual** WG peer’s assigned host route (`/32` or `/128`), not arbitrary AllowedIPs.
3. Match claimed sender WG pubkey to that peer.
4. Target this host’s WG identity as recipient.

## Message flow (initial / rotate)

1. `CAPABILITIES` (bidirectional)
2. `EXCHANGE_INIT` (initiator: exchange_id, WG identities, ephemeral X-Wing PK, epoch)
3. `EXCHANGE_RESP` (responder: ciphertext, responder confirm tag)
4. `KEY_CONFIRM` (initiator confirm tag)
5. `ACTIVATE_PREPARE` / `ACTIVATE_ACK` / `ACTIVATE_COMMIT` (HMAC with activate key)

## Key schedule

Shared secret `ss` from X-Wing.  
`PRK = HKDF-Extract(salt=transcript, ikm=ss)`  
Expand with domain-separated labels:

| Label | Output |
|-------|--------|
| `nm-pqc/v1/psk` | WireGuard PSK (32) |
| `nm-pqc/v1/mac` | Protocol MAC key |
| `nm-pqc/v1/confirm` | Key confirmation key |
| `nm-pqc/v1/activate` | Activation MAC key |

Transcript (length-prefixed fields): version, suite, exchange_id, initiator WGPK, responder WGPK, empty role slot, X-Wing PK, ciphertext, capabilities blob, epoch.

Confirm tags: `HMAC(confirm_key, exchange_id \|\| role \|\| initiatorWG \|\| responderWG \|\| suite \|\| epoch)`.

## Activation

- Initial: PQC peers are withheld from WireGuard until the first PSK is installed, then the peer is added with that PSK.
- Rotation: in-place PSK update (`UpdateOnly`).
- Phases: Negotiated → Installed → Verified (handshake-after-commit heuristic; WG APIs do not expose PSK epoch).

## Recovery

WG-wrapped `PQC_INVALIDATE` carries metadata only (no KEM/PSK material).  
Sent on process start and in-process daemon reset (`SIGHUP`), and only to peers with `EnablePQC`.

## Threat model summary

- Passive HNDL after Verified: protected by ML-KEM-derived PSK.
- First PSK is installed before the WireGuard peer is configured, so the first handshake uses the hybrid PSK.
- Server compromise cannot read or forge WG-wrapped PQC signals; it can still drop or delay them.
- Handshake-after-commit verification does not cryptographically prove which PSK epoch produced the handshake.
