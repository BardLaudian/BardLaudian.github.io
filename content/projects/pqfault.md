---
title: "pqfault — Post-Quantum TLS Diagnostic Tool"
date: 2026-12-05
draft: false
description: "pqfault is a Rust CLI for reproducing and diagnosing TLS compatibility failures caused by the larger ML-KEM ClientHello (X25519MLKEM768). It includes a hostile-persona server, a fault-injecting proxy, a pcap analyser with 13 verdicts, a handshake replayer, a QUIC listener and a TOML scenario runner. Used to measure where an SNI-routing proxy with a 3 s read timeout drops the ML-KEM hello but not the classic one."
tags: ["tls", "post-quantum", "ml-kem", "rust", "networking", "haproxy", "nginx", "open-source"]
categories: ["Personal Projects"]
---

{{< lead >}}
**pqfault** is a Rust CLI for reproducing and diagnosing TLS compatibility failures caused by the larger `X25519MLKEM768` hybrid key exchange ClientHello. It includes a hostile-persona server, a fault-injecting proxy, a pcap analyser with 13 verdicts, a handshake replayer, a QUIC listener and a TOML scenario runner. Also ships as a GitHub Action and Docker image.
{{< /lead >}}

**Repository:** [BardLaudian/pqfault](https://github.com/BardLaudian/pqfault) · MIT License · Rust

---

## The Problem

Chrome, Firefox, Go and OpenSSL 3.5 offer the hybrid group `X25519MLKEM768` by default. The ML-KEM public key pushes the ClientHello from roughly 500 B to roughly 1.5 KB:

| Client | ClientHello size |
|--------|-----------------|
| curl with `--curves X25519` | 517 B |
| Go (`crypto/tls`) | 1510 B (288 B with `GODEBUG=tlsmlkem=0`) |
| curl / OpenSSL 3.5 | 1542 B / 1539 B |
| Firefox 161 | 1858–1869 B |
| Chromium 158 | 1899–1995 B |

That hello no longer fits in a typical 1460 B TCP segment, and in QUIC may need two Initial packets. Some proxies, firewalls and servers reset it, silently drop it or misparse it. To find out if yours does, you need something that provokes the failure deliberately and explains what happened.

---

## Architecture

pqfault is a Rust CLI (~3400 lines) with six independent subcommands:

| Command | What it does |
|---------|-------------|
| `serve` | Pretends to be a broken server or middlebox. Four TCP personas: `sink`, `hrr`, `reset-unknown-group`, `first-segment-only` |
| `proxy --upstream host:port` | Sits in front of a real server and fragments, delays, truncates or resets the ClientHello (`--split`, `--delay-ms`, `--reset-unknown-group`, `--first-segment-bytes`, `--strip-pq`) |
| `analyze <pcap>` | Reassembles TCP flows from a capture and returns one of 13 verdicts |
| `replay <pcap>` | Resends the first ClientHello with its original segmentation |
| `quic` | Listens on UDP, decrypts QUIC v1 Initial packets and prints the ClientHello (no reply) |
| `run <file.toml>` | Runs scenarios described in a TOML file |

### Server Personas (`serve`)

| Persona | Behaviour |
|---------|-----------|
| `sink` | Accepts the connection and never replies |
| `hrr` | Sends a HelloRetryRequest without responding to the second hello |
| `reset-unknown-group` | Resets if the ClientHello contains any group other than x25519 |
| `first-segment-only` | Reads only the first TCP segment, then resets |

### `analyze` Verdicts

`ok` · `server-alert` · `reset-split-hello` · `reset-after-hello` · `closed-without-reply` · `silent-drop` · `no-reply` · `hrr-ok` · `hrr-retry-rejected` · `hrr-retry-unanswered` · `hrr-rejected-by-client` · `hrr-no-retry` · `no-clienthello`

---

## Main Finding: Read Timeout in SNI Routers

> **Summary:** a TCP inspector that reads the hello needs to receive it in full within its time window. Because the ML-KEM hello spans more segments, any per-segment slowness costs proportionally more. `pqfault proxy` lets you measure that threshold for a specific device in minutes.

### Setup

- **Routers under test:** HAProxy 3.5.0 (`tcp-request inspect-delay 3s`) and nginx 1.31.10 (`preread_timeout 3s`), with Caddy 2.11.9 as the upstream. **The 3 s limit is mine.**
- **Client:** curl 8.23.0 with OpenSSL 3.5.10. With ML-KEM it sends 1542 B; with `--curves X25519`, 517 B.
- **Fault injector:** `pqfault proxy --split N --delay-ms D` between curl and the router. The proxy waits `D` ms before each chunk, including the first.

### Results (HAProxy and nginx: identical tables)

Successes out of 3 runs (ML-KEM / classic):

| Chunk (B) | Delay (ms) | ML-KEM | Classic |
|-----------|------------|--------|---------|
| 100 | 100 | 3/3 | 3/3 |
| 100 | 250 | 0/3 | 3/3 |
| 100 | 500 | 0/3 | 0/3 |
| 100 | 1000 | 0/3 | 0/3 |
| 200 | 100 | 3/3 | 3/3 |
| 200 | 250 | 3/3 | 3/3 |
| 200 | 500 | 0/3 | 3/3 |
| 200 | 1000 | 0/3 | 0/3 |
| 400 | 100 | 3/3 | 3/3 |
| 400 | 250 | 3/3 | 3/3 |
| 400 | 500 | 3/3 | 3/3 |
| 400 | 1000 | 0/3 | 3/3 |

The rule that fits all 48 cells: **fails when `chunks × delay ≥ 3000 ms`**. The ML-KEM hello needs 16, 8 and 4 chunks with 100 B, 200 B and 400 B chunk sizes; the classic hello needs 6, 3 and 2.

### Slow-path Capture (`--split 200 --delay-ms 500`, HAProxy leg)

```
 0.501s from cli [P.], len=200
 1.002s from cli [P.], len=200
 1.503s from cli [P.], len=200
 2.004s from cli [P.], len=200
 2.506s from cli [P.], len=200
 3.001s from srv [F.], len=0
 3.008s from cli [P.], len=200
 3.008s from srv [R], len=0
```

HAProxy closes at 3.001 s with 1000 of 1542 B received. `pqfault analyze` labels this flow `no-clienthello`.

### Why ML-KEM Fails and Classic Does Not

The timer starts at connection open and does not reset as bytes arrive. With a fixed per-chunk delay, the time to deliver the full hello is proportional to the chunk count, and the ML-KEM hello is roughly three times larger. With `--split 200 --delay-ms 500` it needs 8 × 0.5 = 4.0 s against a 3.0 s limit; the classic hello needs 3 × 0.5 = 1.5 s.

> **Honesty note:** the 500 ms delay between 200 B chunks was imposed by me. Reaching 3 s with 1.5 KB in practice would require the path to stall for seconds — for example a retransmission timeout after a lost segment. The 3 s limit is also mine; nginx documents a default `preread_timeout` of 30 s. No bug in HAProxy or nginx: both did exactly what their configuration specifies.

---

## Test Coverage

Everything on a single machine (Linux, Docker, loopback or network namespaces, QEMU for firewalls).

| Target | Result |
|--------|--------|
| Traefik 3.8.0, HAProxy 3.5.0, nginx 1.31.10, Apache 2.4.71, Caddy 2.11.9, Envoy 1.40.2 (current) | With `--split 200 --delay-ms 50`: negotiate X25519MLKEM768. With `--reset-unknown-group` + `--first-segment-bytes 1460`: ML-KEM reset, classic passes. With `--strip-pq`: `bad record mac` |
| Older versions (Traefik 2.10.7, HAProxy 2.8.33, nginx 1.18.0, Apache 2.4.46, Caddy 2.6.4, Envoy 1.27.0) | Same results. Those before HAProxy 2.8 don't support ML-KEM and fall back to x25519 |
| OPNsense 26.7 and pfSense CE 2.7.2, default firewall config | **No interference.** The 1542 B hello arrives intact |
| Tailscale 1.104.7 (MTU 1280) | Personas behave the same. The TUN interface merges segments in the capture |
| cloudflared 2026.12.0 (fake token) | 1467 B TCP / 1506–1513 B QUIC ClientHello. Fails on resets and `sink` |
| Firefox 161.0.1 against `first-segment-only` | ML-KEM (default): 1858–1869 B hello, always reset. With `security.tls.enable_kyber=false`: 647 B, passes |
| WireGuard MTU 1420 | 1510 B hello in two segments [1368, 142]; `analyze` → `reset-split-hello` |
| Squid 7.8 (`peek + splice`) | With `--reset-unknown-group` upstream: only ML-KEM fails. With `stare` or `bump`: both clients get 503 — Squid re-originates with its own ML-KEM |

### What Was Not Tested

- Commercial middleboxes (FortiGate, etc.)
- HAProxy/nginx inspecting ALPN or JA3
- Suricata on OPNsense (OOM-killed in a 3 GB VM)
- Browsers over QUIC, QUIC v2, pcapng captures
- Packet loss or reordering

---

## Installation

```bash
# direct binary
cargo install pqfault

# ephemeral
cargo run --release -- serve --persona first-segment-only

# Docker
docker run --rm ghcr.io/bardlaudian/pqfault serve --persona first-segment-only
```

```yaml
# GitHub Action
- uses: BardLaudian/pqfault@v1.0.9
  with:
    target: 'your-server:443'
```

```bash
# key commands
pqfault serve --persona first-segment-only        # fake Traefik/FortiGate at 127.0.0.1:4433
pqfault proxy --upstream host:port --split 200 --delay-ms 50   # fault injector
pqfault analyze /tmp/capture.pcap                 # 13 possible verdicts
pqfault replay /tmp/capture.pcap                  # resend original ClientHello
pqfault quic                                       # QUIC v1 listener, prints ClientHello
pqfault run scenarios.toml                         # TOML scenario suite
```

---

## Reproducing the Threshold Sweep

```bash
git clone https://github.com/BardLaudian/pqfault && cd pqfault
cargo build --release

# full sweep (requires Docker)
SWEEP="100 250 500 1000" ./interop/inspect.sh haproxy
SWEEP="100 250 500 1000" ./interop/inspect.sh nginx

# slow-path capture and analysis
PCAP=/tmp/slow.pcap SWEEP=500 SPLITS=200 REPS=1 ./interop/inspect.sh haproxy
target/release/pqfault analyze /tmp/slow.pcap
```

Saved outputs are in `interop/results/` and the full technical write-up in `docs/findings/2026-12-05-sni-routing-read-limit.md`.

---

## Quality and CI

- ~65 test functions
- 3 fuzz targets: `hello_parse`, `pcap_read`, `quic_initial`
- CI: rustfmt, clippy, `cargo audit`, real Go client interop test, 60 s fuzzing per target

---

## Status

v1.0.9 · MIT · [github.com/BardLaudian/pqfault](https://github.com/BardLaudian/pqfault)

Under active development. Binaries available for Linux, macOS and Windows on the releases page. Contributions and issue reports welcome.
