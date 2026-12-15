# Phase 1 PQ Data Plane — Security Limitations

## Guarantees

- After Verified activation, WireGuard sessions use a hybrid ML-KEM-768 + X25519 derived PSK (X-Wing), providing post-quantum confidentiality against passive HNDL for subsequent session keys.

## Non-guarantees

- No claim of post-quantum peer authentication.
- Classical application traffic may flow before Verified and during authorized recovery.
- Management server / MQTT compromise can authorize PSK invalidation (downgrade to classical).
- Handshake-after-commit verification does not cryptographically prove which PSK epoch produced the handshake.
- Go does not guarantee secret zeroization (GC, swap, crash dumps, privileged memory access).

## Hop-by-hop relays

WireGuard-terminating relays establish independent PSKs per hop. PQ protection is hop-by-hop, not end-to-end between original source and destination when traffic is relayed.
