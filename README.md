# awport

Leased, firewall-gated, end-to-end encrypted TCP/UDP port forwarding for **AitherMesh** (`10.77.0.0/16` / Headscale `100.64.0.0/10`) and **AitherNet**.

Instead of trusting a forgotten `ssh -L`, a stale netavark DNAT rule, or an unguarded open port, **`awport`** gives you an **Ed25519-signed (`awseal`), TTL-bounded, `awwall` + `AitherFirewall`-gated, live-verified forward** whose opens, closes, denials, and drifts are recorded in **`awdit`** and alerted via **`awlert`**.

## What it composes

- **`awwall`** — fail-closed outbound/egress allowlist before opening any forward.
- **`AitherFirewall`** (`:8213`) — stateful inbound gate (`POST /firewall/evaluate`, `POST /firewall/zone/lookup`) and active threat feedback (`POST /firewall/threat-report`) when peers fail crypto auth or tamper with frames.
- **`awseal`** + `cryptography` — Ed25519 signed leases + forward-secret **X25519 + Ed25519 + AES-256-GCM** encrypted stream relay (`awport/v1`) for untrusted AitherNet hops.
- **`awnet`** — 3-valued upstream reachability (`ok` / `unreachable` / `unknown`) + live listener & round-trip checks.
- **`awdit`** — tamper-evident, anchored hash-chain log of every lease & denial.
- **`awlert`** — signed fleet notifications (Discord ops / `awrelay` / encrypted webhooks) on opens, exposures, denials, and health drift.
- **`awtunnel`** — optional temporary public HTTPS exposure for `--scope public`.

## Quick start

```bash
awport --self-test
awport mesh-ip

# Local/Mesh TCP or UDP forward with hard TTL & firewall gating
awport forward 127.0.0.1:11434 10.77.0.12:11434 --ttl 2h
awport forward 127.0.0.1:25565 10.77.0.12:25565 --proto udp --ttl 4h

# Expose a local port onto the AitherMesh interface (auto-detects 10.77/100.64)
awport expose 47960 --scope mesh --ttl 1h

# End-to-end encrypted AitherNet relay (mutual Ed25519 + X25519 + AES-256-GCM)
awport relay-serve 0.0.0.0:9443 127.0.0.1:8080 --allow-peer <client_ed25519_pubkey_hex>
awport relay-connect 127.0.0.1:8080 relay.example:9443 --expect-peer <server_ed25519_pubkey_hex>

# Daemon & fleet inspection
awport daemon                        # persistent lease manager + TTL reaper + health watchdog
awport ls                            # list active leased forwards + byte/conn counters
awport verify                        # live listener + awnet upstream + round-trip check
awport audit-verify                  # verify awdit hash chain (0 ok / 1 tampered / 2 missing)
awport firewall-status               # check awwall + AitherFirewall (:8213) status
```

Apache-2.0.
