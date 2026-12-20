# Netmaker PQ AKE Protocol (Phase 1 draft)

**Status:** Experimental — requires independent security review before production enablement.  
**KEM:** X-Wing (`draft-connolly-cfrg-xwing-kem-07`) = ML-KEM-768 + X25519.  
**Suite ID:** `xwing-mlkem768-x25519+hkdf-sha256+hmac-sha256`  
**Protocol version:** 1

## Roles

- Initiator: lexicographically smaller WireGuard public key string.
- Responder: the other peer.

## Transport

- Existing Netclient TCP metrics server (default port 51821).
- Legacy behaviour preserved: server writes local WG pubkey immediately.
- PQ frames follow optionally: magic `NM-PQC/1` | type | u32be length | payload.

## Authorization

PQ requests must:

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

- Initial: individual peer remove+add with PSK.
- Rotation: in-place PSK update (`UpdateOnly`).
- Phases: Negotiated → Installed → Verified (handshake-after-commit heuristic; WG APIs do not expose PSK epoch).

## Recovery

MQTT `PQC_INVALIDATE` / recovery actions carry metadata only (no KEM/PSK material).  
Authenticated via host JWT `signalpeer` binding.

## Threat model summary

- Passive HNDL after Verified: protected by ML-KEM-derived PSK.
- Classical traffic before Verified / during recovery: exposed (Phase 1 accepted).
- Management/MQTT compromise: residual downgrade risk (can authorize invalidation).
