# Phase 1 PQ Data Plane — Security Limitations

## Guarantees

- After Verified activation, WireGuard sessions use a hybrid ML-KEM-768 + X25519 derived PSK (X-Wing), providing post-quantum confidentiality against passive HNDL for subsequent session keys.
- The first PSK is negotiated over the broker signal path, WG-wrapped, and installed before the WireGuard peer is configured.
- PQC signal payloads are encrypted to the peers’ WireGuard keys. The server relays ciphertext and cannot read or forge those inner messages.

## Non-guarantees

- No claim of post-quantum peer authentication. Peer identity remains the classical WireGuard keys.
- Handshake-after-commit verification does not cryptographically prove which PSK epoch produced the handshake.
- Go does not guarantee secret zeroization (GC, swap, crash dumps, privileged memory access).
- A compromised WireGuard private key can still decrypt or forge WG-wrapped signals.

## Hop-by-hop relays

WireGuard-terminating relays establish independent PSKs per hop. PQ protection is hop-by-hop, not end-to-end between original source and destination when traffic is relayed.
