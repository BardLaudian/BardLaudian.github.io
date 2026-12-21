---
title: "HTB SOC Range: SOC104 - Malware Detected (Purchase-Order_NO.231101.exe)"
date: 2026-12-20
draft: false
platform: "HTB SOC Range"
aliases: ["/blueteam/letsdefend-soc104-purchase-order/"]
description: "Walkthrough for the HTB SOC Range alert SOC104 - Malware Detected (Easy, Critical severity). An executable disguised as a purchase order is allowed to run on JohnComputer. We confirm the hash is malicious, check it was not quarantined, trace its network indicators in the logs to prove the host reached the C2, and close the case as a True Positive with containment."
tags: ["HackTheBox", "SOC", "Easy", "Malware", "Stealer", "C2", "Phishing", "T1204", "BlueTeam", "blueteam"]
categories: ["HTB SOC Range Alerts"]
---

{{< lead >}}
Walkthrough of a **SOC104 - Malware Detected** alert from HTB SOC Range, raised on 29 Oct 2020. **Easy** difficulty, **Critical** severity. An executable disguised as a purchase order was allowed to run on a workstation. We confirm the hash is malicious, check that the file was not quarantined, and trace its network indicators in the logs to prove the host reached the **C2**. The case closes as a **True Positive** with containment.
{{< /lead >}}

{{< badge >}}HackTheBox{{< /badge >}}
{{< badge >}}SOC{{< /badge >}}
{{< badge >}}Easy{{< /badge >}}

---

## 🗺️ Alert Info

| Field | Value |
|-------|-------|
| **Rule** | SOC104 - Malware Detected |
| **Alert dispatched** | 2020-10-29 16:55 |
| **Incident Type** | Malware |
| **Severity** | Critical |
| **MITRE ATT&CK** | T1204 (User Execution) |
| **File Name** | `Purchase-Order_NO.231101.exe` |
| **File Size** | 616.50 KB |
| **File Hash (MD5)** | `cdde99520664ac313d43964620019c61` |
| **Device Action** | **Allowed** |
| **Source Address** | `172.16.17.82` |
| **Source Hostname** | `JohnComputer` |

> 🔎 **Key detail:** `Device Action: Allowed` plus a `.exe` pretending to be a business document is the classic shape of a phishing-delivered stealer. The file was not blocked, so the question is how far the infection went.

---

## 1. Alert Triage

### 1.1 What the alert says

Host `JohnComputer` (`172.16.17.82`) received `Purchase-Order_NO.231101.exe` and the device action was `Allowed`. The rule matched on the executable (T1204, User Execution).

### 1.2 Initial observations

1. **The name is a lure.** A "purchase order" is a document, yet the file is an `.exe`. Business-document names on executables are a common phishing trick.
2. **The size is typical of a loader or stealer.** About 616 KB is small enough to be delivered as an email attachment.
3. **Nothing blocked it.** `Allowed` means the endpoint protection let it through, so it may have run.

---

## 2. Malware Analysis

We search the hash in **VirusTotal**:

```text
cdde99520664ac313d43964620019c61
```

The hash is flagged as **malicious**. In the *Relations* and *Behavior* tabs we collect everything the sample talks to: IPs, domains and URLs, over any protocol.

> 🧠 **Look at every indicator, not only IPs.** Stealers often exfiltrate over HTTP, FTP, SMTP or a messaging API, so the useful indicator may be a domain, a URL or a mail server instead of a bare IP.

Playbook answer: **Malicious**.

---

## 3. Quarantine Check

The alert shows `Device Action: Allowed`, so the file was **not quarantined or cleaned**. The malicious executable stayed on the host and was able to run.

Playbook answer: **Not Quarantined**.

---

## 4. Log Management: Was the C2 requested?

In **Log Management** we search each network indicator from VirusTotal and then narrow to our host:

```text
destination_address = <C2 IP>
raw_log contains    = <C2 domain or URL>
source_address      = 172.16.17.82
```

Searching the domains and URLs inside `raw_log` as well as `destination_address` is important: proxy, DNS and firewall logs often record a domain rather than an IP.

Result: **`172.16.17.82` communicated with the C2 infrastructure of the sample.** The malware executed and reached out.

> ✅ **Conclusion:** the file was allowed, executed and contacted its C2. This is a confirmed infection, not just a detection.

Playbook answer: **Accessed**.

---

## 5. Containment and Artifacts

### 5.1 Containment

Because the C2 was reached, the host is treated as compromised and is **isolated from the network** (containment).

### 5.2 Artifacts

| Value | Type | Comment |
|-------|------|---------|
| `cdde99520664ac313d43964620019c61` | MD5 Hash | Purchase-Order_NO.231101.exe, malicious |
| C2 IP / domain / URL found in the logs | IP Address / Domain / URL | C2 contacted by the sample |

Set the right `Type` on each row: the form defaults to *URL Address*.

---

## 6. Analyst Note and Verdict

```text
Alert: Malware Detected (Critical). Host JohnComputer (172.16.17.82) received and
was allowed to run Purchase-Order_NO.231101.exe (MD5
cdde99520664ac313d43964620019c61, 616.50 KB). The file is an executable disguised
as a purchase order, a common phishing lure for credential stealers (T1204 User
Execution). VirusTotal flags the hash as malicious. Device Action was "Allowed",
so the file was NOT quarantined, and the logs confirm it was executed on the
host. Log Management shows the host communicated with the C2 indicators linked to
the sample, so the C2 was ACCESSED and the host is confirmed compromised.
Credentials and data stored on the machine may have been exfiltrated. Verdict:
True Positive. Actions: isolate the host (containment), block the file hash and
the C2 indicators, remove persistence (autorun/registry entries) and the dropped
files, reset the user's credentials and any accounts used on the host, and review
the original delivery email and other hosts for the same hash.
```

**Final result: True Positive.** 🏁

| Playbook question | Answer |
|-------------------|--------|
| Check if the malware is quarantined/cleaned | Not Quarantined |
| Analyze malware | Malicious |
| Check if someone requested the C2 | **Accessed** |
| Is this alert True Positive or False Positive? | True Positive |

---

## 7. Summary and Lessons Learned

**Compromise path:**

1. The user receives `Purchase-Order_NO.231101.exe`, an executable disguised as a purchase order, most likely through a phishing email (T1204).
2. The endpoint protection takes the action **Allowed** and the file runs.
3. The malware contacts its C2 and can send out data from the host.
4. The SOC confirms the contact in the logs, isolates the host and closes the alert as a True Positive.

**What I learned:**

- **Check every network indicator before answering the C2 question.** In my first pass I concluded "Not Accessed" after a partial look, and the platform marked it wrong. The fix was to review all IPs, domains and URLs from VirusTotal, in both `destination_address` and `raw_log`.
- **An executable that runs but seems quiet is not harmless.** Stealers can collect credentials locally and send them out later or through a channel you did not search.
- **`Allowed` on a malicious hash means assume execution** until the logs show otherwise.
- **Once the C2 is accessed, containment and credential resets are mandatory,** not optional.

**Indicators of Compromise:**

| Type | Value |
|------|-------|
| File | `Purchase-Order_NO.231101.exe` (616.50 KB) |
| MD5 | `cdde99520664ac313d43964620019c61` |
| Affected host | `JohnComputer` (`172.16.17.82`) |

**Mitigations:**

| Vector | Mitigation |
|--------|------------|
| Executable disguised as a business document | Block `.exe` attachments at the mail gateway and train users on phishing |
| Malicious hash allowed to run | Set endpoint protection to block known-malicious hashes automatically |
| Outbound C2 and exfiltration | Egress filtering, threat-intel blocklists and monitoring of unusual SMTP, FTP and HTTP destinations |
| Stolen credentials | Reset affected accounts, enforce MFA and avoid saving passwords in browsers |
