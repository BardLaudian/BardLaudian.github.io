---
title: "LetsDefend: SOC104 - Malware Detected (Invoice.exe)"
date: 2026-12-13
draft: false
platform: "LetsDefend"
description: "Walkthrough for the LetsDefend alert SOC104 - Malware Detected (Easy, High severity). An executable disguised as an invoice lands on AdamPRD with Device Action: Allowed. We pivot from the MD5 hash to the Maze-linked C2 at 92.63.8.47, confirm in the logs that the host reached it, isolate the machine and close the case as a True Positive."
tags: ["LetsDefend", "SOC", "Easy", "Malware", "Maze", "C2", "T1204", "BlueTeam", "blueteam"]
categories: ["LetsDefend Alerts"]
---

{{< lead >}}
Walkthrough of the **SOC104 - Malware Detected** alert (EventID 36) from LetsDefend. **Easy** difficulty, **High** severity. A malware detection on a Windows host: we pivot from the file hash to the C2 address, check the logs to see whether the host contacted it, and close the case as a **True Positive**.
{{< /lead >}}

{{< badge >}}LetsDefend{{< /badge >}}
{{< badge >}}SOC{{< /badge >}}
{{< badge >}}Easy{{< /badge >}}

---

## 🗺️ Alert Info

| Field | Value |
|-------|-------|
| **Event ID** | 36 |
| **Event Time** | 2020-12-01 10:23:12 (UTC+3) |
| **Rule** | SOC104 - Malware Detected |
| **Severity** | High |
| **Alert Type** | Malware |
| **MITRE ATT&CK** | T1204 (User Execution) |
| **File Name** | `Invoice.exe` |
| **File Size** | 473.00 KB |
| **File Hash (MD5)** | `f83fb9ce6a83da58b20685c1d7e1e546` |
| **Device Action** | **Allowed** |
| **Source Address** | `10.15.15.18` |
| **Source Hostname** | `AdamPRD` |

> 🔎 **Key detail:** `Device Action: Allowed` already tells us the EDR/AV did **not** block or quarantine the file. That is the first thing to check in any malware alert.

---

## 1. Alert Triage

### 1.1 What the alert tells us

The rule fired on a file called `Invoice.exe` on host `AdamPRD` (`10.15.15.18`). Three things stand out right away:

1. **The name.** An executable disguised as an invoice is a classic phishing lure. It maps to **T1204 (User Execution)**: someone had to run it.
2. **The action.** `Allowed` means the file was not blocked or quarantined.
3. **The severity.** High, because a known-bad file is on a production workstation.

### 1.2 Was it quarantined?

The alert's own `Device Action` field answers this: **Allowed**, so **not quarantined**. To confirm it in the SIEM, filter the logs by the host and look at the EDR/antivirus events:

```text
source_address = 10.15.15.18
raw_log contains: quarantined | blocked | deleted | cleaned | allowed
time range: 2020-12-01 10:00 -> 11:00 (UTC+3)
```

No cleanup event appears for `Invoice.exe`, so the file stayed on disk and was able to run.

---

## 2. Threat Intelligence

We search the MD5 hash in **VirusTotal**:

```text
f83fb9ce6a83da58b20685c1d7e1e546
```

The hash is flagged as malicious and is linked to **Maze ransomware** campaigns. The *Relations* and *Behavior* tabs list the network indicators the sample contacts. The address we care about is:

| Indicator | Type | Role |
|-----------|------|------|
| `92.63.8.47` | IP address | C2 |

> 🧠 **Why the C2 matters:** a hash match only proves the file is malicious. Traffic to its C2 proves it **ran** and **reached out**, which changes the response from "clean up a file" to "treat the host as compromised".

---

## 3. Log Management: Did the host reach the C2?

The question for this stage is whether anyone accessed the malicious address. In **Log Management** we search for the C2 and then narrow down to our host:

```text
destination_address = 92.63.8.47
source_address      = 10.15.15.18
```

Searching `92.63.8.47` inside `raw_log` as well catches proxy and firewall entries that log the address as part of a URL.

Result: the host **AdamPRD (10.15.15.18) communicated with the C2 `92.63.8.47`**, so the answer is **Accessed**. The malware executed and made contact with its command-and-control server.

> ✅ **Conclusion:** the file was allowed, executed, and beaconed out. This is a confirmed infection, not just a detection.

---

## 4. Containment and Artifacts

### 4.1 Containment

Because the host reached the C2 and the malware is tied to ransomware, we isolate it from the network (containment) before doing anything else.

### 4.2 Artifacts

In the *Add Artifacts* step we record the IOCs found during the investigation:

| Value | Type | Comment |
|-------|------|---------|
| `92.63.8.47` | IP Address | C2 server contacted by Invoice.exe |
| `f83fb9ce6a83da58b20685c1d7e1e546` | MD5 Hash | Malicious Invoice.exe |

Setting the right `Type` for each row matters: the form defaults to *URL Address*.

---

## 5. Analyst Note and Verdict

Analyst note used to close the case:

```text
Alert SOC104 - Malware Detected (EventID 36). Host AdamPRD (10.15.15.18)
executed Invoice.exe (MD5 f83fb9ce6a83da58b20685c1d7e1e546, 473 KB). The hash is
flagged as malicious (Maze ransomware / trojan). Device Action was "Allowed", so
the file was NOT quarantined or blocked. Log Management shows the host
communicated with the C2 address 92.63.8.47, confirming the malware executed.
Verdict: True Positive. Actions: isolate the host from the network, block
92.63.8.47 at the firewall, scan the endpoint, reset the user's credentials,
and look for lateral movement from 10.15.15.18.
```

**Final result: True Positive.** 🏁

---

## 6. Summary and Lessons Learned

**Compromise path:**

1. The user receives and runs `Invoice.exe` (T1204 User Execution).
2. The endpoint protection records the detection but takes the action **Allowed**.
3. The malware contacts its C2 at `92.63.8.47`.
4. The SOC confirms the contact in the logs, isolates the host and closes the alert as a True Positive.

**What I learned:**

- **Read `Device Action` first.** A detection that was *allowed* is much more serious than one that was blocked.
- **A hash lookup tells you what the file is. The logs tell you what it did.**
- **Pivot from the sample to its network indicators** (C2 IPs and domains) and search for **every** one in the logs. A single hit is enough to call it "Accessed".
- **Fill in the artifacts with the correct type,** and keep the analyst note consistent with the verdict you choose.

**Indicators of Compromise:**

| Type | Value |
|------|-------|
| File | `Invoice.exe` (473 KB) |
| MD5 | `f83fb9ce6a83da58b20685c1d7e1e546` |
| C2 IP | `92.63.8.47` |
| Affected host | `AdamPRD` (`10.15.15.18`) |

**Mitigations:**

| Vector | Mitigation |
|--------|------------|
| Executable disguised as an invoice | Block `.exe` attachments at the mail gateway and train users on phishing |
| Detection without enforcement (`Allowed`) | Set EDR/AV policy to block or quarantine known-malicious hashes automatically |
| Outbound C2 traffic | Egress filtering plus threat-intel blocklists on the firewall and proxy |
| Slow response | Playbook to isolate the host as soon as C2 contact is confirmed |
