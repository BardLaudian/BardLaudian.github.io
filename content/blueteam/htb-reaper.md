---
title: "HTB Sherlock: Reaper"
date: 2026-11-22
draft: false
platform: "HTB Sherlock"
aliases: ["/sherlocks/htb-reaper/"]
description: "Walkthrough for HTB Sherlock Reaper (Very Easy, DFIR / Network Forensics). LLMNR/NBT-NS poisoning and NTLM relay attack traced through a packet capture and a Windows Security event log. The attacker poisons a name query, intercepts arthur.kyle's NTLMv2 handshake, and relays it to Forela-Wkstn001 — authenticated by the IP/hostname mismatch in event 4624."
tags: ["HackTheBox", "DFIR", "Very Easy", "NetworkForensics", "PCAP", "NTLM", "Wireshark", "tshark", "EventLog", "LLMRPoisoning", "NTLMRelay", "Responder", "sherlocks"]
categories: ["HTB Sherlocks"]
---

{{< lead >}}
Walkthrough for **Reaper** on Hack The Box Sherlocks. **Very Easy** difficulty, **DFIR / Network Forensics**. A packet capture (`ntlmrelay.pcapng`) and a Windows Security log (`Security.evtx`) from the `FORELA` domain. The attacker at `172.17.79.135` poisons an LLMNR query, captures `arthur.kyle`'s NTLMv2 handshake, and relays it to `Forela-Wkstn001` — the whole story readable in a single event 4624 where the `WorkstationName` and the source IP do not match.
{{< /lead >}}

{{< badge >}}HackTheBox{{< /badge >}}
{{< badge >}}DFIR{{< /badge >}}
{{< badge >}}Very Easy{{< /badge >}}

---

## 🗺️ Sherlock Info

| Field | Value |
|-------|-------|
| **Name** | Reaper |
| **Category** | DFIR / Network Forensics |
| **Difficulty** | Very Easy |
| **Evidence** | `ntlmrelay.pcapng` (network capture), `Security.evtx` (Windows Security log) |
| **Victim account** | `arthur.kyle` (domain `FORELA`) |
| **Attacker host** | `172.17.79.135` |
| **Techniques** | LLMNR/NBT-NS poisoning · NTLM relay · SMB lateral movement (`T1557.001`, `T1021.002`) |

---

## 1. Scenario and Evidence

The SIEM raised an alert: a **network logon where the source IP and the workstation name do not match**. We receive two artifacts:

| Evidence | Contents |
|----------|----------|
| `ntlmrelay.pcapng` | Full LAN capture: DHCP, NBNS, LLMNR, SMB, NTLM |
| `Security.evtx` | Windows Security log of `Forela-Wkstn001` |

> 💡 **Key idea:** In a normal logon, the machine that sends `WorkstationName: FORELA-WKSTN002` is the machine whose IP appears in the log. If they differ, someone is **relaying** another machine's credentials — the classic NTLM relay fingerprint.

---

## 2. How the Attack Works

This is an **NTLM relay** attack. The attacker never needs to crack a password.

```
(1) User types a wrong share name  →  \\D\...
(2) DNS and NBT-NS fail  →  the victim asks the entire LAN (LLMNR / NBT-NS)
(3) Attacker answers "D is me"     →  victim sends its NTLM login to the attacker
(4) Attacker forwards that login to another machine (relay)  →  logs in as the victim
```

Tooling is typically **Responder** (the poisoned answers) plus **ntlmrelayx** (the relay). Only the PCAP and the event log are needed to prove the full chain.

---

## 3. Identifying the Hosts (Tasks 1-2, 4)

DHCP and NetBIOS announcements map every IP to a hostname.

```bash
tshark -r ntlmrelay.pcapng -Y dhcp -T fields \
  -e frame.time_utc -e ip.src -e eth.src -e dhcp.option.hostname
```

```
04:53:35  172.17.79.129  00:0c:29:9e:0d:ac  Forela-Wkstn001
04:54:59  172.17.79.135  00:0c:29:36:18:82  E9OGH1DCE
```

NetBIOS announcements (`Refresh NB FORELA-WKSTN002<20>`) give the remaining host:

| Host | IP | MAC | Source |
|------|----|-----|--------|
| Forela-Wkstn001 | `172.17.79.129` | `00:0c:29:9e:0d:ac` | DHCP + NBNS |
| Forela-Wkstn002 | `172.17.79.136` | `00:0c:29:f7:7d:94` | NBNS |
| **Unknown device** | `172.17.79.135` | `00:0c:29:36:18:82` | DHCP (hostname `E9OGH1DCE`) |

> 💡 A random hostname that does not follow the company naming convention (`Forela-WkstnXXX`) is an instant red flag for a rogue device.

### 3.1 Task 1: IP of Forela-Wkstn001
✅ **Answer:** `172.17.79.129`

### 3.2 Task 2: IP of Forela-Wkstn002
✅ **Answer:** `172.17.79.136`

### 3.3 Task 4: IP of the unknown device
✅ **Answer:** `172.17.79.135`

---

## 4. The Victim and the Relay (Tasks 3, 5, 6, 10)

### 4.1 The trigger: a mistyped share

At 04:55:12, `Forela-Wkstn002` (`.136`) looks for a host called just **`D`**. DNS fails, so it broadcasts on the LAN:

```
1157  172.17.79.136              Name query NB D<20>
1163  172.17.79.136 → 224.0.0.252   Standard query A D        (LLMNR)
1167  172.17.79.135              Standard query response A D → 172.17.79.135   ← poisoned
```

The attacker answers that `D` is itself. The victim connects over SMB:

```
1195  172.17.79.136:50145 → 172.17.79.135   Session Setup, NTLMSSP_NEGOTIATE
1197  172.17.79.136:50145 → 172.17.79.135   NTLMSSP_AUTH, User: FORELA\arthur.kyle
1199  172.17.79.136:50145 → 172.17.79.135   Tree Connect \\D\IPC$
```

### 4.2 Task 3: Account whose credentials were intercepted

```bash
tshark -r ntlmrelay.pcapng -Y 'ntlmssp.messagetype==0x00000003' \
  -T fields -e ip.src -e ip.dst -e tcp.srcport -e ntlmssp.auth.username
```

✅ **Answer:** `arthur.kyle`

### 4.3 The relay itself

While the victim authenticates to the attacker, the attacker opens its **own** connection to `Forela-Wkstn001` and passes along the challenge/response:

```
1206  172.17.79.135:40252 → 172.17.79.129  Negotiate Protocol Request
1210  172.17.79.135:40252 → 172.17.79.129  NTLMSSP_NEGOTIATE
1211  172.17.79.129       → 172.17.79.135  NTLMSSP_CHALLENGE
1214  172.17.79.135:40252 → 172.17.79.129  NTLMSSP_AUTH, User: FORELA\arthur.kyle  ← relayed
1232  172.17.79.135:40252 → 172.17.79.129  Tree Connect \\172.17.79.129\IPC$
1236  172.17.79.135:40252 → 172.17.79.129  Create Request File: svcctl
```

> 💡 **Key finding:** The same `NTLMSSP_AUTH` for `arthur.kyle` appears twice at nearly the same instant — once as the victim authenticating to the attacker, and once as the attacker authenticating to Wkstn001. The relay then opens `svcctl` (the Service Control Manager pipe), the standard path for remote command execution via tools like `psexec` or `ntlmrelayx`.

### 4.4 Task 6: Source port used in the relayed session on the target workstation
✅ **Answer:** `40252`

### 4.5 Task 10: Share connected to by the attacker's relay tool
✅ **Answer:** `IPC$`

### 4.6 Task 5: File share browsed by the victim

Later (04:55:28), the real user, now connecting to the right server, browses:

```
04:55:28  172.17.79.136 → 172.17.79.4  \\DC01\IPC$
04:55:28  172.17.79.136 → 172.17.79.4  \\DC01\Trip   (multiple requests)
04:55:43  172.17.79.136 → 172.17.79.4  \\DC01\Trip
```

`IPC$` is a technical named-pipe share. The data share the user was browsing is `Trip`.

✅ **Answer:** `\\DC01\Trip`

---

## 5. The Event Log (Tasks 7-9)

`Security.evtx` is the other side of the story. A successful network logon is **event 4624**. Parsing with `python-evtx`:

```python
from evtx import PyEvtxParser
import json
for r in PyEvtxParser("Security.evtx").records_json():
    ev = json.loads(r["data"])["Event"]
    if ev["System"]["EventID"] == 4624:
        # check LogonType and IpAddress
```

Only one 4624 is a network logon (Type 3) for a user account:

| Field | Value |
|-------|-------|
| Time (UTC) | `2024-07-31 04:55:16` |
| Account | `FORELA\arthur.kyle` |
| Logon Type | 3 (network) |
| **WorkstationName** | **`FORELA-WKSTN002`** |
| **IpAddress** | **`172.17.79.135`** |
| IpPort | `40252` |
| Package | NTLM · NTLMv2 |
| TargetLogonId | `0x64a799` |

> 💡 **Why this is the alert:** The log claims the logon came from `FORELA-WKSTN002`, but the IP is `172.17.79.135`. Wkstn002's real IP is `172.17.79.136`. That mismatch is what the SIEM flagged. Port `40252` links this event directly to the relayed connection in the PCAP.

### 5.1 Task 7: Logon ID of the malicious session
✅ **Answer:** `0x64a799`

### 5.2 Task 8: Workstation name and source IP logged in event 4624
✅ **Answer:** `FORELA-WKSTN002` / `172.17.79.135`

### 5.3 Task 9: Time of the malicious logon

> 💡 The NTLM exchange in the PCAP starts at 04:55:13. The event is written when the logon completes. Use the `SystemTime` from the event record, not the first packet timestamp.

✅ **Answer:** `2024-07-31 04:55:16` UTC

---

## 6. Reconstructed Timeline

| Time (UTC) | Event | Source |
|------------|-------|--------|
| 04:53:35 | `Forela-Wkstn001` assigned `172.17.79.129` by DHCP | pcap |
| 04:54:59 | Rogue device `E9OGH1DCE` assigned `172.17.79.135` by DHCP | pcap |
| 04:55:12 | `Wkstn002` queries for host `D`; attacker poisons LLMNR reply | pcap |
| 04:55:13 | `arthur.kyle` sends NTLMv2 login to attacker | pcap |
| 04:55:13 | Attacker relays credentials to `Wkstn001` (port 40252), opens `IPC$` → `svcctl` | pcap |
| 04:55:16 | Event 4624 on `Wkstn001` — Logon ID `0x64a799` | evtx |
| 04:55:28 | Victim browses `\\DC01\Trip` | pcap |

---

## 7. Summary and Lessons Learned

**Compromise path:**

1. A user on `Forela-Wkstn002` mistyped a share name (`\\D\...`).
2. The rogue device `172.17.79.135` poisoned the LLMNR/NBT-NS broadcast.
3. The victim sent `arthur.kyle`'s NTLMv2 handshake to the attacker.
4. The attacker relayed it to `Forela-Wkstn001` and obtained a network session (Logon ID `0x64a799`).
5. The attacker then reached `IPC$` → `svcctl` — the path to remote service execution.

**What I learned:**

- **A relay attack leaves no password to crack.** The key evidence is the `WorkstationName`/`IpAddress` mismatch in event 4624. No hash cracking required — the SIEM alert writes itself.

- **The source port is the bridge between the PCAP and the event log.** Port `40252` appears in the PCAP's `NTLMSSP_AUTH` frame and in the `IpPort` field of the event 4624. Without it, the two artifacts are unlinked.

- **A random hostname in DHCP is an instant IOC.** `E9OGH1DCE` does not follow the `Forela-WkstnXXX` naming scheme. DHCP snooping + anomaly alerting on hostname patterns would have caught this device as soon as it connected.

- **`IPC$` → `svcctl` is the textbook remote execution path.** This sequence is what `psexec`, `ntlmrelayx --smb2support`, and similar tools use. Any SMB access to `svcctl` from an unexpected source deserves an alert.

**Indicators of Compromise:**

| Type | Value |
|------|-------|
| Attacker IP | `172.17.79.135` |
| Attacker MAC / hostname | `00:0c:29:36:18:82` / `E9OGH1DCE` |
| Relayed account | `FORELA\arthur.kyle` |
| Target workstation | `Forela-Wkstn001` (`172.17.79.129`) |
| Malicious session | Logon ID `0x64a799`, source port `40252` |

**Mitigations:**

| Attack vector | Mitigation |
|---------------|------------|
| LLMNR / NBT-NS poisoning | Disable LLMNR (`GPO → Network → DNS Client`) and NetBIOS over TCP/IP on all hosts |
| NTLM relay over SMB | Enable and **require** SMB signing on all workstations and servers |
| NTLM in general | Restrict or disable NTLM; enforce Kerberos |
| Relay to named-pipe services | Enable EPA (Extended Protection for Authentication) on NTLM-capable services |
| Detection | Alert on event 4624 where `WorkstationName` ≠ reverse-DNS of `IpAddress`; alert on SMB access to `svcctl` from unexpected sources |
| Network | DHCP snooping + dynamic ARP inspection to block rogue devices; alert on unknown MAC / non-conforming hostname in DHCP leases |
