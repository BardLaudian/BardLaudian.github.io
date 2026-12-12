---
title: "LetsDefend: SOC109 - Emotet Malware Detected (1word.doc)"
date: 2026-12-13
draft: false
platform: "LetsDefend"
description: "Walkthrough for the LetsDefend alert SOC109 - Emotet Malware Detected (Medium). A malicious Word document reaches RichardPRD and the endpoint protection cleans it before the macro can finish. We confirm the hash is Emotet, verify the file was quarantined, check in the logs that nobody reached the C2, and close the case as a True Positive."
tags: ["LetsDefend", "SOC", "Medium", "Emotet", "Malware", "Phishing", "T1204", "BlueTeam", "blueteam"]
categories: ["LetsDefend Alerts"]
---

{{< lead >}}
Walkthrough of the **SOC109 - Emotet Malware Detected** alert (EventID 85) from LetsDefend. **Medium** difficulty. A malicious Word document reaches a workstation and the endpoint protection **cleans** it before the macro can finish its job. We confirm the hash is malicious, check that the file was quarantined, verify in the logs that **nobody reached the C2**, and close the case as a **True Positive**.
{{< /lead >}}

{{< badge >}}LetsDefend{{< /badge >}}
{{< badge >}}SOC{{< /badge >}}
{{< badge >}}Medium{{< /badge >}}

---

## 🗺️ Alert Info

| Field | Value |
|-------|-------|
| **Event ID** | 85 |
| **Event Time** | 2021-03-22 21:06:16 (UTC+3) |
| **Rule** | SOC109 - Emotet Malware Detected |
| **Severity** | Medium |
| **Alert Type** | Malware |
| **MITRE ATT&CK** | T1204 (User Execution) |
| **File Name** | `1word.doc` |
| **File Size** | 188.95 KB |
| **File Hash (MD5)** | `349d13ca99ab03869548d75b99e5a1d0` |
| **Device Action** | **Cleaned** |
| **Source Address** | `172.16.17.45` |
| **Source Hostname** | `RichardPRD` |

> 🔎 **Key detail:** `Device Action: Cleaned` means the endpoint protection already removed the file. The job now is not to "find the malware" but to prove nothing happened **before** the cleanup.

---

## 1. Alert Triage

### 1.1 What is Emotet?

Emotet appeared around 2014 as a banking trojan and later evolved into a **dropper**: it gets onto the machine and then downloads other malware. It spreads mostly through **phishing emails** with malicious Office attachments. The user opens the document, enables macros, and the macro launches `cmd.exe` and PowerShell to download the real payload.

### 1.2 What the alert tells us

1. **The file.** `1word.doc` is a Word document, the typical Emotet carrier.
2. **The technique.** T1204 (User Execution): someone has to open the file and enable content.
3. **The action.** `Cleaned`: the protection removed it.

Even with a cleaned file we still have to check two things: that the file is really malicious, and that it did not talk to its C2 before being removed.

---

## 2. Malware Analysis

We search the MD5 hash in **VirusTotal**:

```text
349d13ca99ab03869548d75b99e5a1d0
```

The hash is flagged as **malicious** and tied to **Emotet**. In the *Relations* and *Behavior* tabs we collect the network indicators the sample contacts (C2 IPs and URLs). Public analyses of this sample also show the macro running an obfuscated, base64-encoded PowerShell command that downloads the payload from several compromised websites.

> 🧠 **Why the C2 list matters:** a malicious verdict on the file proves the threat is real. The C2 list is what we use in the logs to prove whether it succeeded.

Playbook answer: **Malicious**.

---

## 3. Log Management: Was the C2 requested?

In **Log Management** we search for each C2 indicator from the previous step and then narrow down to our host:

```text
destination_address = <C2 IP>
raw_log contains    = <C2 domain or URL>
source_address      = 172.16.17.45
```

Searching the domains and URLs inside `raw_log` as well catches proxy and DNS entries that do not log an IP in `destination_address`.

Result: **no log shows 172.16.17.45 contacting any of the C2 addresses**. Nobody requested the C2.

> ✅ **Conclusion:** the document arrived, was cleaned, and never beaconed out. The infection chain was cut before the payload download.

Playbook answer: **Not Accessed**.

---

## 4. Playbook

| Question | My answer | Why |
|----------|-----------|-----|
| Check if someone requested the C2 | **Not Accessed** | No traffic from the host to any C2 indicator in Log Management |
| Analyze malware | **Malicious** | VirusTotal flags the hash and links it to Emotet |
| Check if the malware is quarantined/cleaned | **Quarantined** | `Device Action: Cleaned` in the alert |

**Threat indicator:** in the *Define Threat Indicator* step the default option (antivirus malfunctioning or disabled) does not apply here. The right choice is the one that describes a **malicious or suspicious file**, since the alert is about a malicious document.

Artifacts added in the case:

| Value | Type | Comment |
|-------|------|---------|
| `349d13ca99ab03869548d75b99e5a1d0` | MD5 Hash | Malicious 1word.doc (Emotet) |
| C2 IPs / URLs from VirusTotal | IP Address / URL | Emotet C2 infrastructure |

Set the correct `Type` on each row: the form defaults to *URL Address*.

---

## 5. Analyst Note and Verdict

```text
Alert SOC109 - Emotet Malware Detected (EventID 85). Host RichardPRD
(172.16.17.45) received the file 1word.doc (MD5 349d13ca99ab03869548d75b99e5a1d0,
188.95 KB). VirusTotal flags the hash as malicious and associates it with Emotet,
a Word-macro dropper that spreads through phishing (T1204 User Execution). Device
Action was "Cleaned", so the endpoint protection removed the file and it was
quarantined. Log Management shows no traffic from 172.16.17.45 to the C2
addresses linked to the sample, so the C2 was NOT accessed and no sign of further
compromise was found. Verdict: True Positive, contained by the EDR. Actions: block
the C2 indicators and the file hash, verify the mail gateway filtered the original
phishing email, and monitor the host for new alerts.
```

**Final result: True Positive.** 🏁 Playbook score: 15 (100% success rate).

> 💡 **True Positive vs. impact:** the alert is a True Positive because the file really was malicious. The fact that it was cleaned and never reached the C2 only lowers the **impact**. It does not make it a false positive.

---

## 6. Summary and Lessons Learned

**Compromise path (stopped early):**

1. A phishing email delivers `1word.doc` to the user on `RichardPRD` (T1204).
2. The endpoint protection detects the malicious macro document and **cleans** it.
3. The macro never completes its PowerShell download, so no traffic reaches the C2.
4. The SOC confirms the hash, the cleanup and the absence of C2 traffic, then closes the alert as a True Positive.

**SOC104 vs. SOC109:**

| | SOC104 (Invoice.exe) | SOC109 (1word.doc) |
|---|----------------------|--------------------|
| Malware | Executable, tied to Maze ransomware | Word macro dropper (Emotet) |
| Device Action | **Allowed** | **Cleaned** |
| Quarantined | No | Yes |
| C2 contacted | Yes | No |
| Response | Isolate host, full incident response | Block IOCs, monitor |
| Verdict | True Positive | True Positive |

**What I learned:**

- **`Device Action` decides the whole investigation:** `Allowed` means assume compromise, `Cleaned` means prove it was stopped in time.
- **A cleaned file still needs a log check.** The cleanup could have happened after the macro had already run.
- **Check every C2 indicator** (IPs, domains and URLs), including those hidden in the decoded PowerShell, not just the first one.
- **A True Positive does not need a compromised host.** Do not confuse "detected and stopped" with "false alarm".

**Indicators of Compromise:**

| Type | Value |
|------|-------|
| File | `1word.doc` (188.95 KB) |
| MD5 | `349d13ca99ab03869548d75b99e5a1d0` |
| Affected host | `RichardPRD` (`172.16.17.45`) |

**Mitigations:**

| Vector | Mitigation |
|--------|------------|
| Phishing email with a Word attachment | Mail gateway filtering and sandboxing of Office attachments |
| Macros enabled by the user | Block macros from the internet via Group Policy, keep Protected View on |
| Macro launching `cmd.exe` and PowerShell | EDR rules for Office spawning script interpreters, PowerShell logging |
| Outbound C2 traffic | Egress filtering and threat-intel blocklists on the proxy and firewall |
