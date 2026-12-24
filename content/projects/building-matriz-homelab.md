---
title: "Building Matriz: A Segmented Cybersecurity & Malware Analysis Homelab on a Single Proxmox Node"
date: 2026-12-23
lastmod: 2026-12-24
draft: false
description: "How I turned one second-hand Xeon server into a layered lab for pentesting, malware analysis and self-hosted services — with a virtual firewall, VLANs, a DMZ, a WireGuard VPN and a fully air-gapped detonation network."
tags: ["homelab", "proxmox", "opnsense", "wireguard", "dmz", "malware-analysis", "flare-vm", "remnux", "networking", "cybersecurity"]
categories: ["Personal Projects"]
---

{{< lead >}}
**TL;DR** — One physical server, one network card, zero budget for upgrades. On top of it:
a virtual **OPNsense** firewall that routes isolated VLANs, publishes a **DMZ** for Internet-facing
services and terminates a **WireGuard** VPN; a **Parrot Security** attack box for HackTheBox; and a
malware lab (**REMnux + FLARE-VM + a Linux sandbox**) on a network that is *physically incapable* of
reaching the Internet or my home. This post walks through every component, the reasoning behind each
decision, how every isolation claim was verified, and the mistakes I learned from along the way.
{{< /lead >}}

{{< badge >}}Proxmox VE 8.4{{< /badge >}}
{{< badge >}}OPNsense 26.7{{< /badge >}}
{{< badge >}}WireGuard{{< /badge >}}
{{< badge >}}Parrot Security 7.5{{< /badge >}}
{{< badge >}}REMnux{{< /badge >}}
{{< badge >}}FLARE-VM{{< /badge >}}


---

## At a glance

| Zone | Network | What lives there | Can reach |
|---|---|---|---|
| 🏠 **Home LAN** | `192.168.1.0/24` | Family devices, hypervisor, DNS (AdGuard Home), firewall WAN | Everything except the malware island |
| 🌐 **DMZ** | VLAN 50 · `10.50.0.0/24` | Self-hosted services published to the Internet | Internet only |
| ⚔️ **Attack** | VLAN 20 · `10.20.0.0/24` | Parrot Security (HTB over VPN) | Internet only |
| 🔑 **VPN** | `10.99.0.0/24` | My phone & laptop when away | Same as Home LAN |
| ☣️ **Malware** | `vmbr2` · `10.66.0.0/24` | REMnux, FLARE-VM, Linux sandbox | **Nothing** — no uplink exists |

---

## Table of Contents

1. [Why build this?](#1-why-build-this)
2. [The hardware](#2-the-hardware)
3. [Design principles](#3-design-principles)
4. [Network architecture](#4-network-architecture)
5. [The edge: OPNsense as a virtual firewall](#5-the-edge-opnsense-as-a-virtual-firewall)
6. [Remote access with WireGuard](#6-remote-access-with-wireguard)
7. [The DMZ: a screened subnet for public services](#7-the-dmz-a-screened-subnet-for-public-services)
8. [Offensive workstation: Parrot Security](#8-offensive-workstation-parrot-security)
9. [The malware lab](#9-the-malware-lab)
10. [Hardening the hypervisor](#10-hardening-the-hypervisor)
11. [Automation & operations](#11-automation--operations)
12. [Lessons learned (the hard way)](#12-lessons-learned-the-hard-way)
13. [Scope decisions & roadmap](#13-scope-decisions--roadmap)
14. [Key takeaways](#14-key-takeaways)

---

## 1. Why build this?

Reading about malware is not the same as watching it try to phone home. My main goal was a safe place
to do **dynamic malware analysis** — detonate a sample, observe what it does on disk, in memory and on the
wire, then roll everything back in seconds.

Around that core goal I wanted:

- a **pentesting workstation** that connects to HackTheBox over VPN — the vulnerable targets live in the
  cloud, not on my hardware;
- a **DMZ** where services I publish to the Internet can live without ever being a stepping stone into my home;
- **secure remote access** to all of it, without exposing a single admin panel to the Internet.

The interesting part of this project is not "install tool X" — it's **how to make hostile, public-facing and
trusted workloads share one machine safely.**

---

## 2. The hardware

| Component | Spec | Notes |
|---|---|---|
| **CPU** | Intel Xeon E5-2680 v4 — 14 cores / 28 threads | Broadwell-EP, VT-x + VT-d, great value second-hand |
| **Motherboard** | X99 chipset board, 4 DIMM slots | Up to 128 GB, supports registered ECC |
| **RAM** | 32 GB DDR4 **ECC Registered** (2 × 16 GB) | ECC turned out to matter — see [Lessons](#12-lessons-learned-the-hard-way) |
| **Storage** | 1 TB NVMe (WD SN770) | LVM-thin pool for VM/CT disks |
| **Network** | **1 × Gigabit NIC** | Every zone is segmented virtually |
| **Backup (pending)** | 1 TB HDD | Waiting on a cable — the classic homelab story |

**Constraint-driven design:** with 32 GB of RAM and no budget, not everything can run at once. Workloads
are organised into **profiles** — an *always-on* baseline plus whichever lab I'm using that day.

```text
Always-on   ████████░░░░░░░░░░░░░░░░  firewall + DNS + DMZ services     (~8 GB)
+ Pentest   ██████████████░░░░░░░░░░  Parrot Security (HTB via VPN)     (~+6 GB)
+ Malware   ████████████████████░░░░  REMnux + FLARE-VM + sandbox       (~+12 GB)
```

---

## 3. Design principles

Before touching a single setting I wrote a short design document with explicit **goals, non-goals and
anti-goals**. The anti-goals were the most useful part:

> ❌ A malware sample can reach my home LAN, the DMZ, or the Internet.
> ❌ A compromised public service can pivot into my home network or the labs.
> ❌ The hypervisor's management interface is reachable from anything but my home network.
> ❌ A change loses service data or configuration.

From those, five principles fell out:

1. **Defence in depth.** No single control is trusted alone. The malware network is isolated by
   *topology* (no uplink), *addressing* (no route), and *host configuration* (the hypervisor has no IP on it).
2. **Default deny between zones.** Traffic between segments is allowed only by explicit rule.
3. **Least exposure.** Only the ports third parties genuinely need are published — and never admin panels.
4. **Disposable by default.** Anything that touches hostile code lives on a snapshot and gets reverted.
5. **Reproducibility.** Unattended installs, cloud-init, APIs and scripts over hand-clicking.

### Approaches considered

| Approach | Pros | Cons | Verdict |
|---|---|---|---|
| Everything flat on the home LAN | Zero effort | No isolation at all | ❌ Unacceptable for malware |
| Proxmox firewall only, no virtual router | Fewer moving parts | No NAT/DHCP/inter-zone policy that's pleasant to maintain | ❌ |
| **Virtual firewall + VLANs + separate air-gapped bridge** | Strong layered isolation with one NIC | More components to run | ✅ **Chosen** |

---

## 4. Network architecture

### 4.1 The big picture

```mermaid
flowchart TB
    PHONE["📱 Remote devices<br/>WireGuard 10.99.0.0/24"] -. "UDP 51820" .-> INET
    INET((Internet)) --- ROUTER[Home router<br/>192.168.1.1]
    ROUTER --- VMBR0

    subgraph HOST["Proxmox VE node &quot;matriz&quot;"]
        direction TB
        VMBR0["vmbr0 — Home LAN bridge<br/>192.168.1.0/24<br/>(bound to the physical NIC)"]

        VMBR0 --- PVE[Proxmox host<br/>host firewall: LAN only]
        VMBR0 --- DNS[AdGuard Home]
        VMBR0 ---|WAN| OPN{{OPNsense VM<br/>+ WireGuard wg0}}

        OPN ---|802.1Q trunk| VMBR1["vmbr1 — VLAN-aware internal bridge<br/>(no physical port)"]
        VMBR1 --- V20["VLAN 20 · ATTACK<br/>10.20.0.0/24<br/>Parrot Security"]
        VMBR1 --- V50["VLAN 50 · DMZ<br/>10.50.0.0/24<br/>public-facing services"]

        VMBR2["vmbr2 — MALWARE island<br/>10.66.0.0/24<br/>NO NIC · NO ROUTER · NO HOST IP"]
        VMBR2 --- REM[REMnux<br/>fake Internet .1]
        VMBR2 --- FLARE[FLARE-VM<br/>.10]
        VMBR2 --- SBX[Linux sandbox<br/>.11]
    end

    style VMBR2 fill:#3b0d0d,stroke:#ff4d4d,color:#fff
    style OPN fill:#2b2b2b,stroke:#ff8c00,color:#fff
    style V50 fill:#0d2b3b,stroke:#4db8ff,color:#fff
```

### 4.2 Three bridges, three trust levels

Proxmox networking is built on **Linux bridges** — software switches inside the kernel. The trick to
segmenting a single-NIC host is that a bridge doesn't *need* a physical port:

| Bridge | Physical port | Purpose | Trust |
|---|---|---|---|
| `vmbr0` | ✅ the NIC | Home LAN; firewall WAN side | Trusted |
| `vmbr1` | ❌ none | Internal VLAN trunk behind OPNsense (Attack, DMZ) | Controlled |
| `vmbr2` | ❌ none | Malware detonation island | **Hostile** |

A bridge with no physical port is like an unplugged switch in a locked room: machines on it can talk
to each other and **nothing else**, unless a VM with a leg on another network deliberately routes for them.
On `vmbr1` that router is OPNsense, enforcing policy. On `vmbr2` there is *no* router at all.

### 4.3 VLAN-aware bridging, explained

Instead of creating one bridge per segment, `vmbr1` is **VLAN-aware**. Each VM NIC gets a *tag*
(e.g. `tag=20`), and the bridge keeps frames from different tags apart — exactly like access ports on a
managed switch. OPNsense connects to the same bridge as a **trunk** and sees each VLAN as its own
interface.

```text
# /etc/network/interfaces (excerpt)
auto vmbr1
iface vmbr1 inet manual
        bridge-ports none          # no physical uplink
        bridge-stp off
        bridge-fd 0
        bridge-vlan-aware yes      # 802.1Q tagging inside the bridge
        bridge-vids 2-4094
        post-up echo 1 > /proc/sys/net/ipv6/conf/vmbr1/disable_ipv6

auto vmbr2
iface vmbr2 inet manual
        bridge-ports none
        bridge-stp off
        bridge-fd 0
        post-up echo 1 > /proc/sys/net/ipv6/conf/vmbr2/disable_ipv6
#MALWARE isolated
```

> 💡 **The IPv6 gotcha.** Even with no IPv4 address configured, Linux happily auto-assigns an IPv6
> **link-local** address (`fe80::/64`) to every interface — including bridges. That meant the hypervisor
> was silently *reachable from the malware network*. The `post-up` lines disable IPv6 on the internal
> bridges so the host has genuinely no presence there. Always verify isolation with `ip a`, not assumptions.

### 4.4 Traffic policy matrix

| From ↓ / To → | Internet | Home LAN | DMZ | Attack | Malware |
|---|:-:|:-:|:-:|:-:|:-:|
| **Internet** | — | ❌ | ⚠️ published ports only | ❌ | ❌ |
| **Home / VPN** | ✅ | ✅ | ✅ | ✅ | ❌ |
| **DMZ** | ✅ | ❌ | — | ❌ | ❌ |
| **Attack** | ✅ (incl. HTB VPN) | ❌ | ❌ | — | ❌ |
| **Malware** | 🚫 *physically impossible* | 🚫 | 🚫 | 🚫 | — |

Read it row by row and a pattern emerges: **trust only flows downhill.** The home network may reach into
the zones it administers; nothing in those zones may reach back.

---

## 5. The edge: OPNsense as a virtual firewall

[OPNsense](https://opnsense.org/) is a FreeBSD-based firewall/router (pf under the hood). Running it as a
VM gives me enterprise-grade segmentation on commodity hardware.

### 5.1 VM layout

| Setting | Value | Why |
|---|---|---|
| vCPU / RAM / disk | 2 / 2 GB / 20 GB | Plenty for a home edge |
| `net0` → `vmbr1` (trunk) | LAN side | Carries the internal VLANs |
| `net1` → `vmbr0` | WAN side, static `192.168.1.100` | "Internet" is my home LAN |
| Boot order | **1st** | Everything behind it depends on it |
| Serial console | enabled | Headless management & scripting |

### 5.2 Double NAT, private WAN — and two checkboxes that bite

Because OPNsense's WAN lives inside my home LAN, its "upstream" is a private network. By default
OPNsense **blocks RFC1918 and bogon sources on WAN** — sensible on a real Internet edge, fatal here. Both
options are disabled on WAN, and management access is scoped by an explicit rule instead:

```text
WAN  pass  tcp  from 192.168.1.0/24  to (self) port 443   # GUI reachable only from home LAN
```

### 5.3 Rules for the ATTACK segment

Order matters — pf on OPNsense evaluates interface rules top-down, *first match wins*:

| # | Action | Source | Destination | Purpose |
|---|---|---|---|---|
| 10 | ✅ pass | ATTACK net | firewall :53 | DNS via local resolver |
| 11 | ✅ pass | ATTACK net | ATTACK net (ICMP) | Local troubleshooting |
| 20 | ⛔ **block + log** | ATTACK net | `PRIVATE_NETWORKS` alias | No lateral movement to home, DMZ or other zones |
| 30 | ✅ pass | ATTACK net | any | Internet + HTB VPN |

`PRIVATE_NETWORKS` is an alias for `10/8, 172.16/12, 192.168/16`. Rule 20 is the important one: the attack
box can reach the Internet (and VPN into CTF platforms) but **can't touch anything I own**.

> 🔐 **Anti-lockout rule.** OPNsense ships with an automatic rule that allows the LAN to reach the web
> GUI — so the attack VM could open the firewall's admin panel. I disabled the anti-lockout rule
> (after confirming WAN-side access worked!) and verified the GUI is unreachable from the lab.

### 5.4 DNS chain

```mermaid
flowchart LR
    P[Attack / DMZ hosts] -->|53| U[Unbound<br/>on OPNsense]
    U -->|forward| A[AdGuard Home<br/>home LAN]
    V[VPN clients] -->|53 via tunnel| A
    A -->|upstream DoH/DoT| I((Internet))
```

Lab and DMZ hosts only ever talk to the firewall's resolver. AdGuard sees a single client (the firewall),
and no zone needs a route into the home LAN just to resolve names.

### 5.5 Managed as code

Instead of clicking through the GUI, most configuration went through the **OPNsense REST API**
(firewall rules, aliases, DHCP reservations, port forwards, source NAT, WireGuard instances and peers) using
an API key/secret pair, plus a small Python helper that drives the **serial console** for first-boot tasks.
The result is repeatable and auditable, and every change set starts with a `config.xml` backup inside the firewall.

```bash
# Example: list firewall rules through the API
curl -sk -u "$APIKEY:$APISECRET" \
  https://192.168.1.100/api/firewall/filter/search_rule | jq '.rows[] | {sequence, description, action}'
```

---

## 6. Remote access with WireGuard

The rule from day one: **nothing administrative is published to the Internet.** The Proxmox UI, the
firewall GUI, DNS and the labs are reachable from home only. So how do I reach them from my phone on
mobile data? A VPN that drops me *inside* the home network — terminated on the firewall itself.

[WireGuard](https://www.wireguard.com/) is a modern VPN protocol: a few thousand lines of code
(vs. hundreds of thousands for OpenVPN/IPsec stacks), state-of-the-art cryptography (Curve25519,
ChaCha20-Poly1305, BLAKE2s) and a design that's easy to reason about. It is built into OPNsense core —
no plugins required.

### 6.1 How it fits together

```mermaid
sequenceDiagram
    participant P as 📱 Phone (mobile data)
    participant R as Home router
    participant O as OPNsense (wg0 10.99.0.1)
    participant H as Home LAN (Proxmox, AdGuard)
    P->>R: UDP 51820 → my-home.duckdns.org
    R->>O: port-forward → 192.168.1.100:51820
    O-->>P: handshake (Noise IK, mutual key auth)
    P->>O: encrypted packet for 192.168.1.95:8006
    O->>H: decrypted, source-NATed to 192.168.1.100
    H-->>O: reply
    O-->>P: encrypted reply
```

### 6.2 Configuration at a glance

| Element | Value | Why |
|---|---|---|
| Instance | `wg0`, tunnel `10.99.0.1/24`, **UDP 51820** | Dedicated, non-overlapping subnet |
| Peers | `phone` → `10.99.0.2/32`, `laptop` → `10.99.0.3/32` | One key pair **per device** — revoke one without touching the other |
| Pre-shared keys | Unique per peer | Extra symmetric layer on top of Curve25519 (post-quantum hedge) |
| Key generation | On the hypervisor, offline | The firewall only ever stores *public* keys of clients |
| Endpoint | Dynamic DNS hostname | Residential IP changes; DDNS keeps clients pointing home |
| Keepalive | 25 s | Keeps mobile carrier NAT mappings alive |

**Firewall rules added:**

```text
WAN        pass  udp  from any            to (self) port 51820   # the only admin-related port on the Internet
WireGuard  pass  any  from 10.99.0.0/24   to any                 # same rights as being at home
```

WireGuard is silent by design: it **never answers** a packet that isn't authenticated with a known key.
To an Internet scanner, port 51820 looks closed. Exposing it is a very different risk from exposing a login page.

### 6.3 The routing problem nobody mentions: source NAT

Devices on my home LAN use the ISP router as their gateway — and the router has never heard of
`10.99.0.0/24`. A VPN client could send a packet to Proxmox, but the reply would go to the router and die.

Two ways to fix it: add a static route on the router (if it even supports one), or **NAT the VPN traffic
on its way into the home LAN** so it appears to come from the firewall's own address. I chose the latter
— it works with any router and keeps the change inside OPNsense:

```text
Firewall ▸ NAT ▸ Source NAT   mode: Hybrid (automatic rules + my manual rule)
WAN  source 10.99.0.0/24  →  translate to WAN address (192.168.1.100)
```

The trade-off: home devices see VPN connections as coming from `.100`, not from the individual phone.
For a homelab, that's a fine price for zero router dependency.

### 6.4 Split tunnel and DNS

The client config only routes what needs to go home:

```ini
[Interface]
PrivateKey = <redacted>
Address    = 10.99.0.2/32
DNS        = 192.168.1.120          # AdGuard Home — ad-blocking follows me everywhere

[Peer]
PublicKey    = <firewall public key>
PresharedKey = <redacted>
Endpoint     = my-home.duckdns.org:51820
AllowedIPs   = 192.168.1.0/24, 10.20.0.0/24, 10.99.0.0/24   # home + attack lab + VPN only
PersistentKeepalive = 25
```

`AllowedIPs` does double duty in WireGuard: on the client it's the **routing table** (what goes into the
tunnel); on the server it's an **access list** (which source IPs a peer may use). Everything else —
normal browsing — leaves through whatever network the phone is on, so my home upload isn't a bottleneck.
The malware subnet isn't listed, and even if it were, nothing routes to it.

Phones are onboarded by scanning a QR code generated with `qrencode`; laptops import the `.conf` file.

### 6.5 Verifying it properly

1. **Throwaway peer first.** Before touching any real device, I created a temporary peer, brought the
   tunnel up from the Parrot VM (which is normally *blocked* from the home LAN) and checked AdGuard, DNS,
   the Proxmox UI and the firewall GUI through it. Success was meaningful precisely because those
   targets are unreachable without the tunnel. Then the peer, the temporary rule and the test packages were removed.
2. **Real device, real outside network.** Then the phone, on mobile data — confirmed on the firewall with
   `wg show` (fresh handshake, bytes transferred, endpoint from a carrier IP).

---

## 7. The DMZ: a screened subnet for public services

Some things in a homelab *have* to be reachable by people outside my home — that's the point of
self-hosting them. The question is what happens **when** (not if) one of them gets compromised.

### 7.1 What a DMZ is, and why it matters

A **DMZ** (demilitarised zone, or *screened subnet*) is a network segment that sits between the untrusted
Internet and the trusted internal network. Services that must accept inbound connections live there, and
the firewall treats the zone as **semi-trusted**:

- the Internet may reach it — but only on the specific ports that are published;
- it may reach the Internet — for updates, APIs, certificates;
- it may **never** initiate connections into the home LAN or the labs.

Without a DMZ, a public service sits on the same flat network as laptops, phones, NAS shares and the
hypervisor's admin panel. One unpatched vulnerability and an attacker has a foothold *inside* your home.
With a DMZ, the same compromise lands in a box with no doors leading inwards.

```mermaid
flowchart LR
    I((Internet)) -->|"published ports only"| FW{{OPNsense}}
    FW --> D["🌐 DMZ<br/>VLAN 50 · 10.50.0.0/24"]
    D -->|"updates, APIs"| FW
    FW -->|"✅"| I
    D -. "⛔ blocked" .-> H["🏠 Home LAN"]
    D -. "⛔ blocked" .-> L["⚔️ Attack / ☣️ Malware"]
    H -->|"✅ administer"| D
    style D fill:#0d2b3b,stroke:#4db8ff,color:#fff
```

### 7.2 How it's built

| Layer | Implementation |
|---|---|
| **Segment** | VLAN 50 on the VLAN-aware `vmbr1` bridge — `10.50.0.0/24`, gateway on OPNsense |
| **Inbound** | Home router forwards only the published ports to the firewall's WAN; OPNsense **port-forwards** each one to exactly one DMZ host |
| **Outbound** | Allowed to the Internet; **blocked** to `PRIVATE_NETWORKS` (home LAN, Attack, VPN) |
| **DNS** | Unbound on OPNsense — DMZ hosts never talk to the home DNS server directly |
| **Admin access** | From the home LAN or the VPN only, never from the Internet |
| **Workload type** | Unprivileged **LXC containers** running Docker — lightweight, but still separated by the firewall |

The rule set follows the same top-down logic as the attack segment:

| # | Action | Source | Destination | Purpose |
|---|---|---|---|---|
| 10 | ✅ pass | DMZ net | firewall :53 | DNS via local resolver |
| 20 | ⛔ **block + log** | DMZ net | `PRIVATE_NETWORKS` | No pivoting inwards — and every attempt is logged |
| 30 | ✅ pass | DMZ net | any | Outbound Internet |

> 💡 **Why log the block rule?** A legitimate public service has no reason to ever touch a private address.
> A hit on that rule is therefore a high-signal indicator that something in the DMZ is misbehaving.

### 7.3 The trade-off I accepted

Putting public services behind a virtual firewall makes OPNsense a **single point of failure**: if the
firewall VM is down, so is everything in the DMZ. I accepted that consciously — the firewall boots first,
it's tiny and stable, and its configuration is backed up before every change. Security over a few minutes
of theoretical availability.

---

## 8. Offensive workstation: Parrot Security

| Setting | Value |
|---|---|
| Image | Official Parrot Security 7.5 qcow2 (SHA-256 verified) |
| Firmware | UEFI (OVMF), q35 machine |
| Resources | 4 vCPU · 6 GB (balloon to 2 GB) · 64 GB |
| Network | `vmbr1`, VLAN 20, DHCP reservation `10.20.0.10` |
| Remote access | **xRDP** via a firewall port-forward (home LAN / VPN only) |
| Extras | **Nessus Essentials** vulnerability scanner |

Why a full VM instead of a container? Offensive tooling often wants raw sockets, kernel modules, VPN
tunnels and a desktop — all much cleaner in a real VM, and **a VM is a hard isolation boundary**, while a
container shares the host kernel.

The targets themselves live on **HackTheBox**: the attack box connects to the platform over its VPN, so
there are no intentionally vulnerable machines on my hardware at all.

**Isolation verification** (run from inside Parrot):

```text
home router       192.168.1.1     ✗ blocked
hypervisor        192.168.1.95    ✗ blocked
DNS server        192.168.1.120   ✗ blocked
firewall GUI      10.20.0.1:443   ✗ blocked
Internet + DNS                    ✓ working
```

---

## 9. The malware lab

This is the heart of the project.

### 9.1 Architecture

```mermaid
flowchart LR
    subgraph ISLAND["vmbr2 — 10.66.0.0/24 (no uplink)"]
        F["FLARE-VM<br/>Windows 10 22H2<br/>10.66.0.10"]
        S["Linux sandbox<br/>Ubuntu 24.04<br/>10.66.0.11"]
        R["REMnux<br/>10.66.0.1<br/>gateway + DNS + INetSim"]
        F -- "any IP / any domain" --> R
        S -- "any IP / any domain" --> R
    end
    X((Real Internet)) -. "no path exists" .- ISLAND
    style ISLAND fill:#1a0505,stroke:#ff4d4d,color:#fff
```

### 9.2 REMnux — the fake Internet

[REMnux](https://remnux.org/) is a Linux distribution for reverse-engineering and analysing malware. In this
lab it plays a second role: **it is the entire Internet** as far as the samples are concerned.

| Function | How |
|---|---|
| **Default gateway** | Static `10.66.0.1/24` — clients point their gateway here |
| **Fake DNS** | INetSim's DNS answers *every* query with `10.66.0.1` |
| **Fake services** | INetSim emulates HTTP/HTTPS, SMTP, POP3, FTP, IRC, NTP… and logs everything |
| **Catch-all for hard-coded IPs** | `iptables` `REDIRECT` on the lab interface sends traffic for *any* destination to the local INetSim listeners |
| **Traffic capture** | tcpdump / Wireshark on the same box |

Why the iptables trick? Plenty of malware skips DNS and connects straight to a hard-coded C2 IP. Without
the redirect, those connections would just time out and the sample might go dormant. With it, the
malware believes it reached its server — and **you get to see what it says**.

Everything is wrapped in a systemd unit so the fake Internet comes up automatically at boot. I also had to
disable `systemd-resolved`'s stub listener so INetSim could own port 53, and pin the network config with no
gateway, no IPv6 and no link-local addressing.

### 9.3 FLARE-VM — Windows reverse-engineering workstation

[FLARE-VM](https://github.com/mandiant/flare-vm) is Mandiant's collection of install scripts that turn a stock
Windows VM into a malware-analysis workstation (Chocolatey-based, 200+ packages).

**Build pipeline — fully unattended:**

```mermaid
flowchart LR
    A[Win10 22H2 ISO] --> B[autounattend.xml<br/>on helper ISO]
    B --> C[Silent install<br/>local admin, no OOBE]
    C --> D[VirtIO drivers +<br/>QEMU guest agent]
    D --> E[Defender disabled<br/>via Group Policy]
    E --> F[📸 snapshot<br/>pre-flare]
    F --> G[FLARE installer<br/>scheduled task, ~3 h]
    G --> H[Disable Windows Update<br/>remove install artefacts]
    H --> I[Move NIC to vmbr2<br/>static 10.66.0.10]
    I --> J[📸 snapshot<br/>clean]
```

Some interesting details:

- **Unattended Windows.** An `autounattend.xml` on a small secondary ISO handles partitioning, locale,
  the local admin account and first-logon commands — no clicks.
- **Guest agent as a control channel.** Once the QEMU guest agent was in, I could run PowerShell inside
  the guest from the hypervisor (`qm guest exec`) over a **virtio-serial** channel — no network needed.
  That's also how the FLARE installer was launched, as a scheduled task in the user's interactive session.
- **Defender must be fully off.** Otherwise it quarantines half the toolkit (and your samples).
  Tamper Protection has to be off first; then policy keys disable real-time protection and sample submission.
- **Windows Update disabled** (`wuauserv`, `UsoSvc`, `WaaSMedicSvc`) so the "clean" baseline never drifts.
- **VirtIO NIC** after install — paravirtualised, faster, and a different adapter identity than the
  build-time NIC.
- **Credential hygiene.** The helper ISO and scripts that contained the install password were deleted
  once the build finished.

**What's inside:** 215 packages from the default FLARE-VM profile — disassemblers and decompilers
(Ghidra), debuggers (x64dbg), PE inspectors (PE-bear, Detect It Easy), Sysinternals tools, network
analysis (Wireshark, FakeNet-NG), capability and string extraction (capa, FLOSS), YARA, Dependency Walker,
and many more.

### 9.4 Linux sandbox — for ELF malware & IoT samples

| Setting | Value |
|---|---|
| Base | Ubuntu 24.04 cloud image, provisioned with **cloud-init** |
| Resources | 2 vCPU · 2 GB · 30 GB |
| Address | `10.66.0.11`, gateway/DNS = REMnux |
| Tooling | `strace`, `ltrace`, **gdb + GEF**, `auditd`, `sysdig`, `tcpdump`/`tshark`, radare2, binwalk, YARA, UPX, `qemu-user-static` |

`qemu-user-static` deserves a mention: lots of Linux malware (Mirai and friends) targets **ARM/MIPS
routers and IoT devices**. With user-mode emulation, those binaries can be run and traced directly on an
x86 sandbox.

The whole VM is defined by a cloud-init YAML snippet (user, packages, GEF install, unattended-upgrades
disabled), so rebuilding it from scratch is a one-command operation.

### 9.5 Proving the isolation

Trust, but verify. With REMnux and FLARE running, from inside FLARE:

```text
Resolve-DnsName evil-malware-c2.com           → 10.66.0.1   (fake DNS ✓)
Invoke-WebRequest http://update.microsoft.com → 200 OK      (INetSim page ✓)
http://192.168.1.1  (home router)             → identical INetSim page — redirected, never left the island ✓
ARP/neighbour table                           → only REMnux's MAC ✓
Bridge ports on vmbr2 (from the host)         → only REMnux + FLARE ✓
```

That third line is the satisfying one: the sample *thinks* it reached my router, but it actually
talked to REMnux.

### 9.6 Getting samples in (and results out) without a network

An air-gapped lab raises an obvious question: *how do samples get in?* Not over the network — there isn't one.

| Direction | Mechanism | Why |
|---|---|---|
| **In** | Sample is wrapped in a small ISO on the hypervisor and attached as a **read-only virtual CD-ROM** | Read-only, no network path, detached and deleted after the session |
| **Out** | Notes and pcaps are pulled through the **QEMU guest agent** (virtio-serial), or via a one-off virtual disk inspected from the host | Never over a network, never via shared folders or clipboard |

Samples always travel as **password-protected ZIPs** (password `infected`, the industry convention), so
no antivirus on the way touches them and nobody can execute one by double-clicking. They are only ever
extracted *inside* the analysis VM.

### 9.7 Operating rules

| Rule | Reason |
|---|---|
| Snapshot → detonate → **revert** | Each analysis starts from a known-clean state |
| Start REMnux first, then the analysis VM | The fake Internet must be up before the sample looks for it |
| To update tools: **revert first**, move to a networked bridge, update, move back, re-snapshot | A machine that has run malware is *never* connected to a real network |
| Nothing is ever detonated on REMnux | It's infrastructure, not a victim |

### 9.8 A typical analysis workflow

```mermaid
sequenceDiagram
    participant Me as Analyst
    participant PVE as Proxmox host
    participant REM as REMnux
    participant FL as FLARE-VM
    Me->>PVE: Upload sample.zip, wrap in ISO
    Me->>REM: Start (fake Internet up)
    Me->>FL: Start from snapshot "clean"
    PVE->>FL: Attach ISO as CD-ROM
    Me->>FL: Static analysis (DIE, PE-bear, capa, FLOSS)
    Me->>FL: Start Procmon / Wireshark, detonate
    FL->>REM: DNS + C2 traffic → captured by INetSim
    Me->>FL: Debug / unpack (x64dbg), write YARA rule
    PVE-->>Me: Export notes & pcaps via guest agent
    Me->>FL: Revert to "clean"
```

---

## 10. Hardening the hypervisor

Every zone above depends on one thing staying uncompromised: **Proxmox itself.** Whoever controls the
hypervisor controls every VM, every disk and every network. It deserves its own layer of protection.

### 10.1 Host firewall — enabled without locking myself out

The Proxmox firewall works at two independent levels: the **host** (traffic to Proxmox itself) and each
**guest** (opt-in per VM/container). I enabled it at the host level with a default-deny inbound policy:

```ini
# /etc/pve/firewall/cluster.fw
[OPTIONS]
enable: 1
policy_in: DROP
policy_out: ACCEPT

[RULES]
IN ACCEPT -source 192.168.1.0/24 -p tcp -dport 8006   # Web UI (home LAN; VPN arrives NATed as .100)
IN ACCEPT -source 192.168.1.0/24 -p tcp -dport 22     # SSH
IN ACCEPT -source 192.168.1.0/24 -p tcp -dport 3128   # SPICE console proxy
IN ACCEPT -source 192.168.1.0/24 -p icmp              # ping
```

Enabling a default-deny firewall on the machine you're managing *through* is the classic way to lock
yourself out. The safety net was a **dead man's switch**: before flipping the switch, a timer was armed to
disable the firewall automatically after five minutes.

```bash
# Armed BEFORE enabling the firewall — cancelled only once everything was verified
systemd-run --unit=fw-rollback --on-active=300 /bin/sh -c \
  "sed -i 's/^enable: 1/enable: 0/' /etc/pve/firewall/cluster.fw; pve-firewall stop"
```

Then, from a LAN client (the same path VPN traffic takes):

| Check | Result |
|---|---|
| Web UI (8006), SSH (22), SPICE (3128) | ✅ open |
| `rpcbind` (111) — previously reachable by the whole LAN | ⛔ blocked |
| Public services, DNS | ✅ unaffected (guest firewalls are a separate layer) |
| The admin session used to make the change | ✅ survived (stateful: established connections are kept) |

Only after all of that passed was the rollback timer cancelled.

### 10.2 The rest of the baseline

| Control | Status |
|---|---|
| Dedicated **non-root administrator** (`@pve` realm, *Administrator* role) for day-to-day use, protected with **TOTP** | ✅ |
| `root` reserved for tasks that require it (host shell, upgrades, hardware passthrough) | ✅ |
| Management plane reachable from home LAN / VPN only | ✅ |
| No-subscription repository; enterprise repos disabled; interrupted upgrade repaired and verified | ✅ |
| IPv6 disabled on internal bridges (host invisible to Attack/DMZ/Malware at layer 3) | ✅ |
| Orphaned volumes and unused ISOs removed (~29 GB of stale data in the thin pool) | ✅ |

---

## 11. Automation & operations

A few small tools made the build far more reliable than clicking through consoles:

| Tool | What it does |
|---|---|
| `vmserial.py` | Drives a VM's serial console over its UNIX socket: send keystrokes, wait for a regex, log with secrets scrubbed |
| `vmshot.py` | Screenshots a VM's display via the QEMU monitor (`screendump`) and converts it to PNG — "eyes" for headless installs |
| `vmtype.py` | Types arbitrary text into a VM with `qm sendkey`, mapped for a **Spanish keyboard layout** (yes, `\` is `AltGr+º`) |
| `opnapi.py` | Tiny OPNsense REST API client used for rules, NAT, WireGuard instances and peers |
| cloud-init snippets | Declarative Linux VM provisioning |
| `systemd-run` units | Long tasks (image decompression, installs, watchers) run detached so a dropped web console can't kill them — and timed jobs like the firewall rollback |
| Install watcher | Polls the guest agent every 10 min during the 3-hour FLARE install, logging progress *and* the host's ECC error counters |

Operational hygiene:

- Official images only, **checksums verified** for every download.
- Secrets in `600`-permission files, never in scripts; anything that embedded a credential is deleted after use.
- Snapshots at every meaningful milestone (`base`, `pre-flare`, `clean`).
- Firewall config backed up inside OPNsense before every change set.
- Every temporary test artefact (peers, rules, packages) is removed — and the removal verified.

---

## 12. Lessons learned (the hard way)

### 🧠 ECC memory earned its keep

Midway through a Proxmox point upgrade, the host **hard-crashed while regenerating the initramfs**, leaving
the package system half-configured and GRUB in a bad state. Digging through the kernel log revealed a
**CMCI storm** — 1,700+ *corrected* ECC errors on a single DIMM seconds before the crash.

- **EDAC** (`/sys/devices/system/edac/mc/*/ce_count`) exposes per-DIMM corrected-error counters. They are
  the canary in the coal mine — I now check them before and during every heavy operation.
- The modules were rated for a lower speed than they were running at. Server RAM pushed past its rating
  under sustained load is a recipe for exactly this.
- Recovery was methodical: repair the bootloader, `dpkg --configure -a`, verify with `dpkg --audit` and
  `pveversion -v`, then move on. **Read the logs before guessing.**

### 🌐 "No IPv4 address" ≠ "not reachable"

The IPv6 link-local surprise (§4.3). Isolation must be **tested from the untrusted side**, every time.

### 🔓 Defaults are designed for someone else's network

OPNsense's anti-lockout rule and private-network blocking are perfect defaults for a normal edge firewall —
and wrong for a nested lab. Understand what each default protects *against* before keeping or removing it.

### 🪂 Always have a way back

Changing a firewall you're connected through, upgrading a hypervisor, rewriting a VM's network — each can
cut the branch you're sitting on. A five-minute automatic rollback, a config backup or a snapshot turns
"I hope this works" into "worst case, I wait five minutes".

### 📶 "It works!" — from the wrong network

The first VPN test came back as a success… while the firewall showed **zero handshakes**. The phone was
still on home Wi-Fi, so the Proxmox UI loaded *without* the tunnel. A test that can't fail proves nothing:
always test remote access from a genuinely remote network, and confirm on the server side
(handshake time, byte counters), not just "the page loaded".

### 📱 One VPN at a time

On iOS (and Android), only **one VPN** can be active. A commercial VPN app with a kill switch or
on-demand rules silently prevents the WireGuard tunnel from being created. Turning it off fixed the
"unable to create tunnel" error instantly. Know your client platform's constraints.

### 🧾 Disk usage lies (a little)

LVM-thin reported some volumes at ~99% usage while real filesystem usage was around a third of that. Thin
pools don't reclaim freed blocks until an `fstrim` runs. Check inside the guest before panicking.

### 🪟 Unattended Windows is fiddly

The first-logon commands didn't fire as expected and a product-key page still popped up. Having
screenshot and keyboard-injection helpers turned a dead end into a two-minute fix. **Build observability
into your automation.**

---

## 13. Scope decisions & roadmap

Good design is also about what you **don't** build. Two segments from the original plan were dropped after
re-evaluating real needs:

| Dropped | Why |
|---|---|
| **VICTIMS VLAN** (local vulnerable VMs from VulnHub & co.) | I practise on **HackTheBox**, whose targets live in the cloud and are reached over VPN from the attack box. Hosting local victims would duplicate that while costing RAM and disk. Easy to revive later (e.g. for Active Directory labs like GOAD). |
| **DEFENCE VLAN** (Wazuh SIEM) | Its main job was watching the local victims during attacks. Without them, the cost (≈4 GB RAM on a 32 GB host) outweighed the benefit for now. |

| Status | Item |
|:-:|---|
| ✅ | Proxmox repos & interrupted upgrade repaired |
| ✅ | OPNsense edge firewall with ATTACK and DMZ VLANs |
| ✅ | Parrot Security VM with xRDP and Nessus, wired for HackTheBox |
| ✅ | Air-gapped malware island: REMnux, FLARE-VM, Linux sandbox |
| ✅ | **WireGuard** remote access (split tunnel, per-device keys, source NAT) |
| ✅ | Hypervisor hardening: host firewall, non-root admin with TOTP, cleanup |
| ⏳ | Nightly backups to the 1 TB HDD (7 daily / 4 weekly retention) — *once the cable arrives* |
| 💡 | Ideas: a one-command sample-ingest script for the malware lab; optional hypervisor hiding in FLARE-VM to defeat anti-VM checks |

---

## 14. Key takeaways

- **Segmentation doesn't need extra hardware.** Port-less Linux bridges + VLAN tagging + a virtual
  firewall give you a multi-zone network on a single NIC.
- **The strongest isolation is topological.** A network with no uplink and no router can't be
  misconfigured into leaking.
- **Public services belong in a DMZ.** Assume they'll be compromised one day, and make sure that day ends at the firewall.
- **Fake the Internet, don't connect it.** REMnux + INetSim + an iptables redirect let malware reveal its
  network behaviour without ever touching the real world.
- **Don't publish admin panels — publish a VPN.** One silent UDP port replaces every exposed login page.
- **Protect the hypervisor like the crown jewels** — because it is.
- **Verify from the attacker's point of view.** Every isolation claim in this post was tested from inside
  the untrusted machine.
- **Always have a way back.** Snapshots, config backups and dead man's switches make bold changes safe.
- **Monitor your hardware.** ECC counters told me the real story behind a crash that looked like a software bug.

---

*Thanks for reading! If you're building something similar or have ideas for the next phase, feel free to reach out.*

> ⚠️ **Disclaimer:** Malware analysis carries real risk. Only handle samples in properly isolated
> environments, follow your local laws, and never analyse malware on a network you don't own.
