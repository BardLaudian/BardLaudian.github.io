---
title: "pqfault — Hostile Server and Middlebox for Diagnosing Post-Quantum TLS"
date: 2026-12-05
draft: false
description: "pqfault is a Rust CLI for reproducing and diagnosing TLS compatibility failures caused by the larger ML-KEM ClientHello. It includes a hostile-persona server, a fault-injecting proxy, a pcap analyser with 13 verdicts, a handshake replayer, a QUIC v1 listener and a TOML scenario runner. Tested against HAProxy, nginx, Squid, OPNsense, pfSense, Tailscale, WireGuard, Firefox and cloudflared."
tags: ["tls", "post-quantum", "ml-kem", "quic", "rust", "networking", "fuzzing", "open-source"]
categories: ["Personal Projects"]
---

{{< lead >}}
**pqfault** is a Rust CLI for reproducing and diagnosing TLS compatibility failures caused by the larger `X25519MLKEM768` hybrid ClientHello. It includes a hostile-persona server, a fault-injecting proxy, a pcap analyser with 13 verdicts, a handshake replayer, a QUIC v1 listener and a TOML scenario runner. Used to measure where an SNI-routing proxy with a 3 s read timeout drops the ML-KEM hello but not the classic one — no defect was found in any third-party software.
{{< /lead >}}

**Repository:** [BardLaudian/pqfault](https://github.com/BardLaudian/pqfault) · MIT License · Rust

---

## 1. The Problem

A classic elliptic-curve ClientHello is on the order of 500 B. With `X25519MLKEM768` the client additionally sends an ML-KEM public key of 1184 B plus 32 B for X25519: the `key_share` for that group is 1216 B. Measured across the clients used:

| Client | ClientHello size |
|--------|-----------------|
| curl with `--curves X25519` | 517 B |
| Go (`crypto/tls`) with `GODEBUG=tlsmlkem=0` | 288 B |
| Go (`crypto/tls`) with ML-KEM | 1510 B |
| OpenSSL 3.5 (`s_client`) | 1539 B |
| curl / OpenSSL 3.5 with ML-KEM | 1542 B |
| cloudflared over TCP | 1467 B |
| Firefox 161 | 1858–1869 B |
| Chromium 158 | 1899–1995 B |

With a typical MSS, that message travels in at least two TCP segments (e.g. [1460, 82] in one test, or [1368, 142] behind WireGuard with MTU 1420). In QUIC it may need two Initial packets: quic-go sent 1519 B in two 1280 B datagrams.

A middlebox that assumes the hello arrives complete in the first segment, only knows classic groups, or has a short wait limit can break the connection in different ways: a RST, silence, an orderly close or a protocol error. To find out if yours does, you need something that provokes each case deliberately and explains what happened.

---

## 2. What pqfault Is

A single binary with six subcommands:

| Command | Purpose |
|---------|---------|
| `serve` | Pretends to be a broken server or middlebox. Four TCP personas |
| `proxy` | Sits in front of a real server and fragments, delays, truncates or resets the ClientHello |
| `analyze` | Reads a pcap capture, reassembles TCP flows, and returns a verdict per flow |
| `replay` | Resends a pcap capture's ClientHello to a target with its original segmentation |
| `quic` | Listens on UDP, decrypts QUIC v1 Initial packets and prints the ClientHello (no reply) |
| `run` | Launches `serve`, `proxy` or `quic` from a TOML file |

**Minimal example.** In one terminal:

```bash
pqfault serve --persona first-segment-only
```

Starts a "fake Traefik or FortiGate" at `127.0.0.1:4433`. With curl and ML-KEM you get `Connection reset by peer`; with `--curves X25519` you get a handshake alert. The server prints:

```
== 127.0.0.1:52484  persona: first-segment-only  reads: [1436, 74]
   action: RST: ClientHello not complete in the first 1460 B
   SNI: capture.test
   groups: X25519MLKEM768, x25519, secp256r1, secp384r1, secp521r1
   key_share: X25519MLKEM768 (1216 B)
```

---

## 3. Architecture

A single binary crate (edition 2024, Rust 1.89, MIT) of about 3400 lines across eight modules:

| Module | Lines | Responsibility |
|--------|-------|---------------|
| `main.rs` | 527 | CLI with `clap`, `serve` servers and personas, hello reading, HRR construction, reports |
| `hello.rs` | 434 | Hand-written ClientHello parser and the rewrite that strips groups |
| `proxy.rs` | 682 | TCP proxy that injects faults |
| `pcap.rs` | 413 | Classic pcap reader |
| `analyze.rs` | 708 | TCP reassembly and the 13 verdicts |
| `replay.rs` | 252 | Replaying a captured hello |
| `quic.rs` | 334 | QUIC v1 Initial decryption and UDP listener |
| `scenario.rs` | 64 | TOML scenario loading |

**Dependencies:** `tokio` (async), `clap` (CLI), `serde` and `serde_json` (JSON output), `toml` (scenarios), `thiserror`; for QUIC: `hkdf`, `sha2`, `aes`, `aes-gcm`. **No TLS library is used**: TLS is parsed by hand. Cryptography only appears to decrypt QUIC Initials.

**Design decisions:**
- **Custom parser.** A tool that must accept and produce malformed messages cannot depend on a library that rejects them. The parser returns `Incomplete` if it needs more bytes and `Invalid` if it is not a ClientHello.
- **One task per connection.** Each accepted connection is handled in a `tokio` task; configuration is shared as a static reference.
- **Same analysers in tests and fuzzing.** `fuzz/` reuses `hello.rs`, `pcap.rs`, `analyze.rs` and `quic.rs` as-is.

---

## 4. How Each Piece Works

### 4.1 The ClientHello Parser (`hello.rs`)

Reads the TLS record layer and handshake header. Needs 5 record header bytes; otherwise returns `Incomplete`. Requires record type 0x16 and major version 3, and waits for the complete record before reading it. Accumulates multiple consecutive records — **reassembles a hello spread across multiple TLS records** — and skips the compatibility `ChangeCipherSpec` before a second hello after a HRR.

Interprets only three extensions; the rest are skipped:
- **SNI** (type 0): server name.
- **supported_groups** (type 10): list of offered groups.
- **key_share** (type 51): group and size for each entry.

ALPN and `supported_versions` are not interpreted. Groups are named from a dictionary: `X25519MLKEM768` (0x11EC), `SecP256r1MLKEM768` (0x11EB), `SecP384r1MLKEM1024` (0x11ED), `X25519Kyber768Draft00` (0x6399), the classic groups, ffdhe 0x0100–0x0104, GREASE and `unknown(0x....)`.

The `legacy_known` function decides what groups "an old middlebox" would know: classics and GREASE. Post-quantum hybrids and unknowns are excluded. This implements the `reset-unknown-group` persona and the `--strip-pq` proxy option.

**Rewriting the hello (`strip_groups`):** walks the extensions and reconstructs only `supported_groups` and `key_share`, removing the chosen groups. All other extensions are copied byte-by-byte. It then **recalculates all lengths** (list, extension, block, handshake and record) and writes a single `16 03 01` record. If the result does not fit in one record, it returns an error rather than silently truncating.

### 4.2 `serve` and the Four Personas

The server accepts connections with `TCP_NODELAY`, reads the hello in 4096 B blocks with a 5 s timer and a 64 KiB cap. Each read is logged in `reads` (an approximation of segment boundaries; the kernel may coalesce segments). Then it applies the persona:

| Persona | Behaviour |
|---------|-----------|
| `sink` | Reads the hello and closes with FIN, never replying |
| `hrr` | Builds a HelloRetryRequest requesting `X25519MLKEM768` and waits for a second hello. If the client already sent that key share, notes it as a protocol violation |
| `reset-unknown-group` | If any `key_share` belongs to a group `legacy_known` does not recognise, sends RST; otherwise closes with FIN and no data |
| `first-segment-only` | Takes only the first N bytes (default 1460). If the hello is incomplete, RST; if complete, fatal `handshake_failure` alert |

The RST is generated by setting `SO_LINGER` to zero. The `first-segment-only` cut is **by size**, not by real segments (on loopback the kernel delivers the full hello in one read).

### 4.3 `proxy`: Injecting Faults in Front of a Real Server

Reads the first ClientHello from the client and applies in order:

1. `--reset-unknown-group`: if there is an unknown group, RST.
2. `--first-segment-bytes N`: if the hello is not complete in the first N bytes, RST.
3. `--strip-pq`: rewrites removing hybrid groups. If it cannot, logs the error and forwards the original unchanged.
4. Connects to the real server and writes the hello in `--split N` byte chunks with a `--delay-ms` pause **before each chunk, including the first**.
5. After that, copies bytes in both directions.

Only the first ClientHello is inspected and altered; everything after (including the second hello after a HRR) passes through unchanged.

> **Important consequence of `--strip-pq`:** rewriting the hello without terminating TLS changes the handshake transcript and the real server rejects the `Finished` → `bad record mac`. This models a device that truncates without decrypting; a proxy that re-originates the connection (like Squid) behaves differently.

### 4.4 `analyze`: From pcap to Verdict

**Reading the pcap (`pcap.rs`):** accepts classic pcap only (not pcapng; fails with a message suggesting `editcap -F pcap`). Understands four link types: Ethernet (with stacked VLANs), Linux cooked, raw IP and loopback. Extracts IPv4 and IPv6 (no extension headers) and TCP; discards IP fragments and silences malformed packets.

**Reassembly (`analyze.rs`):** packets are grouped into flows by endpoint pair in order of appearance. The client is whoever sends the first clean SYN (or whoever sends the first data if there is no SYN). Segments are stored by relative sequence number; retransmissions are counted and not duplicated. **Out-of-order segments are correctly reassembled.**

The server side decodes records as: `ServerHello(group)`, `HelloRetryRequest(group)` (distinguished by the fixed HRR random value), named alerts, application data (collapsed), and the first RST or FIN.

**The 13 verdicts**, applied in order:

| Verdict | When given |
|---------|-----------|
| `no-clienthello` | Could not extract a ClientHello |
| `hrr-ok` | HRR → retry → ServerHello |
| `hrr-retry-rejected` | HRR → retry → alert/RST/FIN |
| `hrr-retry-unanswered` | HRR → retry → no recognisable reply |
| `hrr-rejected-by-client` | HRR → no retry → client alert |
| `hrr-no-retry` | HRR → no retry, no alert |
| `ok` | First event: ServerHello (note if offered group ≠ chosen group) |
| `server-alert` | First event: server alert |
| `reset-split-hello` | RST with hello in more than one segment |
| `reset-after-hello` | RST with hello in a single segment |
| `closed-without-reply` | First event: FIN |
| `silent-drop` | No reply, with client retransmissions |
| `no-reply` | No reply, no retransmissions |

Explanations use "consistent with" because **a single capture cannot determine whether the RST was sent by the server or a middlebox**.

> **TSO/GSO note:** if enabled, the kernel may deliver a super-segment to the capture (a 1510 B hello instead of [1436, 74]). Disable with `ethtool -K <if> tso off gso off` or capture on another machine.

### 4.5 `replay`

Takes the chosen flow from a pcap, splits it according to the captured segment sizes and resends it to the target with a 20 ms pause after each segment. Only the first burst of data is sent; the handshake never completes. The 20 ms pause is an estimate, not a measurement.

### 4.6 `quic`

Listens on UDP and **never replies**. For each datagram:

1. Checks it is a QUIC v1 Initial packet (long header and version `00 00 00 01`). QUIC v2 is not supported.
2. Extracts the destination connection ID, token and length.
3. Derives client keys with HKDF-SHA256 (version 1 fixed salt + destination ID), verified against RFC 9001 §A.1 test vectors.
4. Removes header protection with AES-128 using a 16-byte sample.
5. Decrypts with AES-128-GCM (header as associated data).
6. Extracts CRYPTO frames; skips PADDING and PING; stops at any other frame.

CRYPTO frames from multiple datagrams are concatenated by offset (up to the first gap) and fed to the same `hello.rs` parser. Two personas: `sink` (waits for the complete hello) and `first-datagram-only` (drops if the hello is not complete in the first datagram).

> **Note:** fuzzing found a real panic in QUIC when the declared length was shorter than the packet number — fixed and covered by a test.

### 4.7 Scenarios with `run`

`pqfault run file.toml` loads a scenario with a `mode` key (`serve`, `proxy` or `quic`); unknown keys are an error so a typo cannot go unnoticed. The repository includes five scenarios in `scenarios/`:

- `traefik-like.toml`, `legacy-firewall.toml`, `hrr-retry.toml`: `serve` personas.
- `slow-split-proxy.toml`: `proxy` with `split = 200` and `delay_ms = 50`.
- `quic-firewall.toml`: `quic` with `first-datagram-only`.

---

## 5. Installation and CI

```bash
# binary
cargo install pqfault

# Docker (--network host required so the RST reaches the client)
docker run --rm --network host ghcr.io/bardlaudian/pqfault serve --persona first-segment-only
```

```yaml
# GitHub Action — starts the server in the background for the rest of the job
- uses: BardLaudian/pqfault@v1.0.9
  with:
    args: serve --persona first-segment-only
```

> The Action compiles pqfault from source on the runner, launches it in the background and waits (up to 5 s) for the port (default 4433) to accept connections. Not suitable as-is for `quic` mode (waits by TCP).

---

## 6. Quality and Testing

**Tests (~65 functions).** Cover: every prefix of a real hello returning `Incomplete`; a hello spread across multiple records being correctly joined; pcaps with any link type and endianness producing the same packet; no prefix of a real capture causing a panic; the proxy fragmenting and truncating correctly; a connection to a downed server closing the client with an explanation.

**Real captures as fixtures.** `tests/fixtures/` contains 15 files: captures from Go 1.27, OpenSSL 3.5, Chromium, Firefox (with and without ML-KEM), WireGuard, OPNsense and Traefik, and raw hellos from Go and quic-go. Tests verify the exact verdict for each.

**Fuzzing (3 targets).** `hello_parse` (must not panic; rewrite must produce a valid, fully-consumed hello), `pcap_read` (full reader and analyser), `quic_initial` (correctly encrypted Initial around hostile content).

**CI (4 jobs).** `test` (rustfmt, tests, clippy `-D warnings`), `audit` (`cargo audit`), `interop` (real Go client against `first-segment-only`, checks RST with ML-KEM and alert with `GODEBUG=tlsmlkem=0`), `fuzz` (60 s per target).

---

## 7. Interoperability Test Bench

Everything in `interop/`, with pinned Docker image versions and `--network host`. Client is always curl 8.23 with OpenSSL 3.5.10 in Alpine.

- **`run.sh <server>`**: 6-row × 3-column matrix (direct, no fault, `--split 200 --delay-ms 50`, `--reset-unknown-group`, `--first-segment-bytes 1460`, `--strip-pq`) × (ML-KEM, classic, retry client). Servers: Traefik, HAProxy, nginx, Apache, Caddy, Envoy.
- **`squid.sh`**: Squid 7.8 in three TLS inspection modes.
- **`inspect.sh`**: HAProxy/nginx in TCP mode, with threshold sweep and packet capture.
- **`personas.sh`** and **`firefox.sh`**: each persona against curl, `openssl s_client` and Firefox.
- **`opnsense.sh`, `pfsense.sh`, `tailscale.sh`, `cloudflared.sh`**: firewalls under QEMU, Tailscale with Headscale and cloudflared.

### Results

| Target | Result |
|--------|--------|
| Traefik, HAProxy, nginx, Apache, Caddy, Envoy — current versions (3.8, 3.5, 1.31, 2.4.71, 2.11.9, 1.40.2) | With `--split 200 --delay-ms 50`: negotiate X25519MLKEM768. With `--reset-unknown-group` + `--first-segment-bytes 1460`: ML-KEM reset, classic passes. With `--strip-pq`: `bad record mac`. Retry client survives everything except `--strip-pq` |
| Older versions (Traefik 2.10.7, HAProxy 2.8.33, nginx 1.18.0, Apache 2.4.46, Caddy 2.6.4, Envoy 1.27.0) | Same results. Those before HAProxy 2.8 don't support ML-KEM and fall back to x25519. nginx 1.18 responds to `--strip-pq` with a TLS alert instead of `bad record mac` |
| OPNsense 26.7 and pfSense CE 2.7.2, default firewall config (pf + NAT, QEMU without KVM) | **No interference.** The 1542 B hello arrives intact [1460, 82] and receives the persona's reaction. Same with the classic hello and with the retry after HRR |
| Tailscale 1.104.7 (route MTU 1280) | Personas behave the same as on loopback. The TUN interface coalesces segments in the capture |
| cloudflared 2026.12.0 (fake token) | 1467 B TCP / 1506–1513 B QUIC ClientHello. Fails on resets and `sink` |
| Firefox 161.0.1 against `first-segment-only` | ML-KEM (default): 1858–1869 B, always reset. With `security.tls.enable_kyber=false`: 647 B, passes |
| WireGuard MTU 1420 | 1510 B hello in two segments [1368, 142]; `analyze` → `reset-split-hello` |

> The failures in the server rows are caused by the tool itself. They demonstrate that pqfault reproduces and diagnoses them correctly — **not that those servers have any defect of their own**.

---

## 8. Case Study: 3 s Read Timeout

**Question.** HAProxy (`mode tcp`) and nginx (`stream` + `ssl_preread`) route TLS without terminating it, reading the SNI from the ClientHello. They wait a bounded time for the hello to arrive. If the post-quantum hello needs more segments, does it hit the timeout where the classic one does not, and where is the threshold?

**Setup.** HAProxy 3.5.0 (`tcp-request inspect-delay 3s`) and nginx 1.31.10 (`preread_timeout 3s`), with Caddy 2.11.9 as the upstream. **The 3 s limit is mine.** `pqfault proxy --split N --delay-ms D` between curl and the router (D ms before each chunk, including the first).

**Results (HAProxy and nginx: identical tables).** Successes out of 3 runs:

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

The rule that fits all 48 cells: **fails when `chunks × delay ≥ 3000 ms`**. The ML-KEM hello needs 16, 8 and 4 chunks with 100 B, 200 B and 400 B chunk sizes; the classic needs 6, 3 and 2.

**Slow-path capture** (`--split 200 --delay-ms 500`, HAProxy leg):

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

HAProxy closes at 3.001 s with 1000 of 1542 B received. `pqfault analyze` → `no-clienthello` (correct, but does not say "timeout"; that is only visible in the timeline).

**Why ML-KEM fails and classic does not.** The timer starts at connection open and does not reset as bytes arrive. With a fixed per-chunk delay, the time to deliver the full hello is proportional to the chunk count, and the ML-KEM hello is roughly three times larger. With `--split 200 --delay-ms 500` it needs 8 × 0.5 = 4.0 s against a 3.0 s limit; the classic needs 3 × 0.5 = 1.5 s.

> **Is the delay realistic?** No. 500 ms between 200 B chunks requires the path to stall for seconds. With 20 ms the same hello fragmented to 100 B passes on all servers. The limit is also mine: nginx documents a default `preread_timeout` of 30 s — the same arithmetic puts the threshold ten times higher. **No bug in HAProxy or nginx: both did exactly what their configuration specifies.**

---

## 9. Second Candidate: Squid Returns 503 to Both Clients

Squid 7.8 as a TLS-inspecting proxy in three modes:

- **`peek + splice`**: with `--reset-unknown-group` upstream, only ML-KEM fails; the classic client gets HTTP/2 200.
- **`peek + stare + splice`** and **`bump`**: **both clients receive `503 Service Unavailable`** with `X-Squid-Error: ERR_SECURE_CONNECT_FAIL 104`.

Error 104 is a reset connection: what the tool resets is the 1552 B ML-KEM hello that Squid sends to the upstream on its own. Squid re-originates the connection offering ML-KEM to the upstream regardless of what the client offered, so a path that breaks with ML-KEM also breaks classic clients behind it. The 503 is consistent with the documented design, but cannot be called expected behaviour per the documentation. It is not a defect. `tls_outgoing_options` was not tested.

---

## 10. Limitations and What Was Not Tested

**Tool limitations:**

- Cannot reorder packets — a userspace proxy is a TCP endpoint and cannot.
- `--split` makes separate writes with `TCP_NODELAY`, but the kernel may still coalesce them; verify with `tcpdump`.
- `--first-segment-bytes` cuts by size, not by real segments.
- `--strip-pq` models a truncator that does not decrypt and rewrites into a single record.
- The proxy only alters the first ClientHello.
- `analyze` reads classic pcap only (not pcapng), IPv4/IPv6 without extension headers, no IP fragments, no UDP or QUIC.
- QUIC: v1 only, never replies, persona not tested against a real QUIC firewall.
- The parser does not interpret ALPN or `supported_versions`.
- The proxy and QUIC listener have no connection limit or state purge: for testing only.

**Test coverage gaps:**

- Commercial middleboxes (FortiGate, etc.)
- HAProxy/nginx inspecting ALPN or JA3
- Suricata on OPNsense (OOM-killed in a 3 GB VM)
- Browsers over QUIC, QUIC v2, pcapng captures, packet loss or reordering
- Only loopback and local VMs; single client version; three runs per cell; sweep covers only current HAProxy and nginx; firewalls ran under QEMU without KVM

---

## 11. Reproducing It

```bash
git clone https://github.com/BardLaudian/pqfault && cd pqfault
cargo build --release

# threshold sweep (requires Docker)
SWEEP="100 250 500 1000" ./interop/inspect.sh haproxy
SWEEP="100 250 500 1000" ./interop/inspect.sh nginx

# slow-path capture and analysis
PCAP=/tmp/slow.pcap SWEEP=500 SPLITS=200 REPS=1 ./interop/inspect.sh haproxy
target/release/pqfault analyze /tmp/slow.pcap
```

Saved outputs are in `interop/results/`; the technical write-up for the case study is in `docs/findings/2026-12-05-sni-routing-read-limit.md`; the full run table with evidence is in `docs/interop.md`.

---

## Status

v1.0.9 · MIT · [github.com/BardLaudian/pqfault](https://github.com/BardLaudian/pqfault)

Under active development. Binaries available for Linux, macOS and Windows on the releases page. Contributions and issue reports welcome.
