---
title: "LetsDefend: SOC119 - Proxy - Malicious Executable File Detected"
date: 2026-12-13
draft: false
platform: "LetsDefend"
description: "Walkthrough for the LetsDefend alert SOC119 - Proxy - Malicious Executable File Detected (Easy, Medium severity). The proxy flags a user downloading from win-rar.com. We analyze the URL, the destination IP and the surrounding logs, and conclude it is a False Positive: a normal download of legitimate software."
tags: ["LetsDefend", "SOC", "Easy", "Proxy", "FalsePositive", "WinRAR", "T1204", "BlueTeam", "blueteam"]
categories: ["LetsDefend Alerts"]
---

{{< lead >}}
Walkthrough of the **SOC119 - Proxy - Malicious Executable File Detected** alert (EventID 83) from LetsDefend. **Easy** difficulty. The proxy flags a user downloading an executable from `win-rar.com`. We analyze the URL, the destination IP and the activity around the request, and conclude it is a **False Positive**: a normal download of legitimate software.
{{< /lead >}}

{{< badge >}}LetsDefend{{< /badge >}}
{{< badge >}}SOC{{< /badge >}}
{{< badge >}}Easy{{< /badge >}}

---

## 🗺️ Alert Info

| Field | Value |
|-------|-------|
| **Event ID** | 83 |
| **Event Time** | 2021-03-21 13:02:11 (UTC+3) |
| **Rule** | SOC119 - Proxy - Malicious Executable File Detected |
| **Severity** | Medium |
| **Alert Type** | Proxy |
| **MITRE ATT&CK** | T1204 (User Execution) |
| **Username** | Susie |
| **User Agent** | Chrome - Windows |
| **Request URL** | `https://www.win-rar.com/postdownload.html?&L=0&Version=32bit` |
| **Device Action** | Allowed |
| **Source Address** | `172.16.17.5` |
| **Source Hostname** | `SusieHost` |
| **Destination Address** | `51.195.68.163` |
| **Destination Hostname** | `win-rar.com` |

> 🔎 **Key detail:** this is a **proxy** alert, not an endpoint detection. The rule fires on what the proxy sees (an executable being downloaded), so the first job is to decide whether the source of that download is trustworthy.

---

## 1. Alert Triage

### 1.1 What the alert says

User `Susie` on `SusieHost` browsed to the WinRAR download page using **Chrome on Windows**. The proxy allowed the request and the rule matched on a request that leads to an executable file (T1204, User Execution).

### 1.2 Initial observations

1. **The destination is a named vendor site**, `win-rar.com`, not a raw IP or a random domain.
2. **The URL is a normal page**, `postdownload.html`, with plain parameters for language and version (`L=0`, `Version=32bit`). There is no encoding, redirect chain or obfuscation.
3. **The action was user-driven.** A browser request from a real user agent, not a script or an unknown process.

None of these prove anything yet, so we validate them one by one.

---

## 2. URL and IP Analysis

### 2.1 Domain

`win-rar.com` is the official site of **win.rar GmbH**, the vendor of WinRAR. It is an established domain that has been registered for decades.

### 2.2 Destination IP

`51.195.68.163` resolves to `win-rar.com` and is hosted at **OVH**, a common legitimate hosting provider. The IP matches the vendor's own infrastructure.

### 2.3 Threat intelligence

We submit both the URL and the IP to **VirusTotal**:

| Indicator | Result |
|-----------|--------|
| `https://www.win-rar.com/postdownload.html?&L=0&Version=32bit` | No malicious detections |
| `51.195.68.163` | No malicious detections |

The URL is an **HTML page**, not an executable. The rule matched the *download context* of the request, not malicious content.

### 2.4 Cross-check with urlscan.io

A second source helps confirm the reputation: urlscan.io shows the same destination IP, an OVH hosting provider, a domain registered in 2001, a valid TLS certificate and no malicious classification.

### 2.5 Sandbox scores need context

If you check sandbox services such as Hybrid Analysis, a high score is not a verdict by itself. It measures *behavior* in a sandbox (file writes, scripts, network calls), and a normal download page does all of these. Compare it against the reputation sources and read which indicators triggered it: generic ones such as "queries process information" are weak evidence.

> 🧠 **Why this matters:** the rule is built to catch malware delivered as `.exe` files. A clean reputation on both the URL and the IP, plus an official vendor domain, removes the reason the rule exists.

Playbook answer: **Non-malicious**.

---

## 3. Log Review

### 3.1 Log Management

We search **Log Management** for the domain and for the host around the alert time:

```text
raw_log contains = win-rar.com
source_address   = 172.16.17.5
time range       = 2021-03-21 13:00 -> 13:30 (UTC+3)
```

The proxy log that matches the alert shows:

| Field | Value |
|-------|-------|
| Process | `chrome.exe` |
| Parent process | `explorer.exe` |
| Method | GET |
| Port | 443 (HTTPS) |
| Device action | Allowed |

Chrome launched from Explorer and made a plain `GET`: a user clicking in a browser, not a script or an unknown process.

> 🧩 **Match logs to the alert.** Other logs for the same domain can belong to a different host, user or date. Check source IP, URL, method and action before using a log as evidence.

### 3.2 Endpoint check

On `SusieHost` we open the *Endpoint Security* tabs (Processes, Browser History, Network Action, Terminal History).

If the agent is down, there is **no host telemetry**, and "nothing suspicious found" would not mean "the endpoint was checked and clean". In that case the verdict rests on the URL, IP and proxy-log evidence above, and the gap is recorded in the limitations section.

> ✅ **Conclusion:** the proxy log shows a normal browser request to a legitimate vendor page, and nothing in the network or reputation data looks malicious.

---

## 4. Artifacts

Even for a false positive, we record the indicators that were analyzed:

| Value | Type | Comment |
|-------|------|---------|
| `https://www.win-rar.com/postdownload.html?&L=0&Version=32bit` | URL Address | Official WinRAR download page |
| `51.195.68.163` | IP Address | OVH, official win-rar.com infrastructure |
| `win-rar.com` | Domain | Legitimate vendor domain |

Set the right `Type` on each row: the form defaults to *URL Address*.

---

## 5. Analyst Note and Verdict

```text
Alert SOC119 - Proxy - Malicious Executable File Detected (EventID 83). User Susie
(host SusieHost, 172.16.17.5) requested
https://www.win-rar.com/postdownload.html?&L=0&Version=32bit using Chrome on
Windows. The destination 51.195.68.163 (win-rar.com) belongs to the official
WinRAR vendor (win.rar GmbH) and is hosted at OVH. VirusTotal shows no malicious
detections for the URL and the IP. Log Management and endpoint activity show no
suspicious processes or malicious network traffic after the download. The rule
triggered only because the proxy saw an executable download (T1204), which here
is a user-initiated download of legitimate software. Verdict: False Positive. No
containment needed. Recommendation: whitelist the official win-rar.com download
page for this rule to reduce noise.
```

**Final result: False Positive.** 🏁 Playbook score: 5 (100% success rate).

> 💡 **No containment needed:** with a legitimate source, a clean reputation and no follow-up activity, isolating the host would only disrupt the user.

---

## 6. Limitations and Open Items

- **Endpoint telemetry.** If the agent on `SusieHost` was down, we could not verify what was downloaded or whether it was run. Say so explicitly instead of claiming the host was clean.
- **No file hash in this alert.** A proxy alert carries a URL, not a file. If a second alert (for example a malware detection for the downloaded installer) fired on the same host minutes later, correlate the two by host and URL, since they may describe the same download.
- **Historical vs. current scans.** Reputation tools show the site as it is today, not as it was at the alert time.

**Recommendations:**

1. No containment required.
2. Restore endpoint telemetry on the host if the agent was down.
3. Tune the rule to reduce noise for known-good vendor downloads.

---

## 7. Summary and Lessons Learned

**Event path:**

1. Susie opens the official WinRAR download page in Chrome.
2. The proxy allows the request and the rule flags it as an executable download (T1204).
3. The analyst checks the domain, the IP and the URL, and reviews the surrounding logs.
4. Everything is clean, so the alert is closed as a False Positive.

**What I learned:**

- **A proxy alert tells you what the traffic *looks like*, not what it *is*.** Validate the source before assuming malice.
- **Check the full picture:** domain ownership, the hosting of the IP, reputation of both URL and IP, and what the host did afterwards.
- **Recording artifacts is still worth it on a false positive,** since it documents what was verified.
- **Make sure the verdict you select when closing the case matches your analyst note.**

**Indicators analyzed:**

| Type | Value |
|------|-------|
| URL | `https://www.win-rar.com/postdownload.html?&L=0&Version=32bit` |
| IP | `51.195.68.163` (OVH) |
| Domain | `win-rar.com` |
| Host / user | `SusieHost` (`172.16.17.5`) / `Susie` |

**Reducing noise:**

| Cause | Improvement |
|-------|-------------|
| Rule matches any executable download | Add an allowlist for trusted vendor domains such as `win-rar.com` |
| Alert based only on file type | Enrich with domain reputation and category before alerting |
| Analyst time spent on benign downloads | Document the verified vendor URL so future identical alerts close faster |
