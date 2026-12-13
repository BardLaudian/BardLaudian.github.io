---
title: "LetsDefend: SOC104 - Malware Detected (winrar600.exe)"
date: 2026-12-13
draft: false
platform: "LetsDefend"
description: "Walkthrough for the LetsDefend alert SOC104 - Malware Detected, EventID 84 (Easy, Medium severity). The rule flags winrar600.exe, downloaded and allowed on SusieHost. We analyze the hash, review what the file does, and conclude it is a False Positive: the legitimate WinRAR installer."
tags: ["LetsDefend", "SOC", "Easy", "Malware", "FalsePositive", "WinRAR", "T1204", "BlueTeam", "blueteam"]
categories: ["LetsDefend Alerts"]
---

{{< lead >}}
Walkthrough of the **SOC104 - Malware Detected** alert (EventID 84) from LetsDefend. **Easy** difficulty. The rule flags an executable called `winrar600.exe` that was downloaded and allowed on a workstation. We analyze the hash, review what the file does, and conclude it is a **False Positive**: the legitimate WinRAR installer.
{{< /lead >}}

{{< badge >}}LetsDefend{{< /badge >}}
{{< badge >}}SOC{{< /badge >}}
{{< badge >}}Easy{{< /badge >}}

---

## 🗺️ Alert Info

| Field | Value |
|-------|-------|
| **Event ID** | 84 |
| **Event Time** | 2021-03-21 13:04:51 (UTC+3) |
| **Rule** | SOC104 - Malware Detected |
| **Severity** | Medium |
| **Alert Type** | Malware |
| **MITRE ATT&CK** | T1204 (User Execution) |
| **File Name** | `winrar600.exe` |
| **File Size** | 2.95 MB |
| **File Hash (MD5)** | `c74862e16bcc2b0e02cadb7ab14e3cd6` |
| **Device Action** | **Allowed** |
| **Source Address** | `172.16.17.5` |
| **Source Hostname** | `SusieHost` |

> 🔎 **Key detail:** `Device Action: Allowed` means nothing was blocked or quarantined. With an `Allowed` malware alert the file might have run, so we always verify the file before deciding.

---

## 1. Alert Triage

### 1.1 What the alert says

The host `SusieHost` (`172.16.17.5`) has a file named `winrar600.exe` and the device action was `Allowed`. The rule matched on the executable (T1204, User Execution).

### 1.2 Initial observations

1. **The file name is a known product name and version**: WinRAR 6.00, not a random string or a name made to look like a document.
2. **The size is plausible.** About 2.95 MB is in line with a software installer.
3. **The activity is tied to a user action.** An installer that a user downloads and runs fits normal software installation.

None of this proves the file is clean, so we check the hash.

---

## 2. Malware Analysis

We search the file hash in **VirusTotal**:

```text
MD5     c74862e16bcc2b0e02cadb7ab14e3cd6
SHA-256 aff4bb9b15bccff67a112a7857d28d3f2f436e2e42f11be14930fe496269d573
```

VirusTotal identifies the file as the **WinRAR installer**. There are no meaningful malicious detections: major engines report it as undetected, and a lone low-confidence detection, if present, is a typical false positive on a widely used installer.

In the *Relations* tab, the behavior is what you expect from a WinRAR setup package:

- It contains WinRAR components such as `WinRAR.exe`, `Rar.exe`, `UnRAR.exe` and `Uninstall.exe`.
- It creates Windows shortcuts for the program.
- The contacted hosts are general infrastructure, with no suspicious C2.

> 🧠 **Why this matters:** a detection tells you a file matched a rule. Reputation plus behavior tells you what it actually is. An installer that unpacks its own program and drops shortcuts is normal.

Playbook answer: **Non-malicious**.

---

## 3. Quarantine Check

The playbook asks whether the malware was quarantined or cleaned. The alert shows `Device Action: Allowed`, so the file was **not quarantined**.

Because the file is legitimate, that is the correct state: there is nothing to quarantine and no reason to isolate the host.

Playbook answer: **Not Quarantined**.

---

## 4. Artifacts

We record the indicators that were analyzed, using the correct type for each one:

| Value | Type | Comment |
|-------|------|---------|
| `c74862e16bcc2b0e02cadb7ab14e3cd6` | MD5 Hash | winrar600.exe, official WinRAR installer |
| `aff4bb9b15bccff67a112a7857d28d3f2f436e2e42f11be14930fe496269d573` | SHA-256 Hash | winrar600.exe, official WinRAR installer |

> ⚠️ **Mind the hash type.** The alert gives an MD5 and the VirusTotal link uses the SHA-256. If the type does not match the value, the artifact is recorded wrong.

---

## 5. Analyst Note and Verdict

```text
Alert SOC104 - Malware Detected (EventID 84). Host SusieHost (172.16.17.5)
downloaded and was allowed to keep the file winrar600.exe (MD5
c74862e16bcc2b0e02cadb7ab14e3cd6, SHA-256
aff4bb9b15bccff67a112a7857d28d3f2f436e2e42f11be14930fe496269d573, 2.95 MB).
VirusTotal identifies the file as the WinRAR installer with no meaningful
malicious detections, and its behavior (extracting WinRAR components and creating
shortcuts) is normal installer activity. The file comes from the official
win-rar.com site, in the same browsing session as the related proxy alert SOC119.
The alert triggered because an executable was downloaded and allowed (T1204),
which here is a user-initiated install of legitimate software. Verdict: False
Positive. The file is not malicious, so there is nothing to quarantine and no
containment is needed.
```

**Final result: False Positive.** 🏁 Playbook score: 10 (100% success rate).

> 💡 **No containment needed:** the file is legitimate software, so isolating the host would only disrupt the user.

---

## 6. Limitations and Open Items

- **Endpoint telemetry.** If the endpoint agent on `SusieHost` was not reporting, we could not verify whether the installer was executed. The verdict then rests on the file's reputation and behavior, not on host activity.
- **Scan timing.** VirusTotal shows the file's reputation today, which can differ from what it showed in 2021.

**Recommendations:**

1. No containment required.
2. Restore endpoint telemetry on the host if the agent was down.
3. If policy restricts unapproved software, inform the user or IT. Otherwise treat the install as allowed.
4. Tune the rule to reduce noise for known-good installers from vendor sites.

---

## 7. Summary and Lessons Learned

**Event path:**

1. The user downloads the official WinRAR installer in the browser.
2. The malware rule flags the executable because it was downloaded and allowed (T1204).
3. The analyst checks the hash in VirusTotal, reviews the file's behavior, and confirms it is the legitimate installer.
4. With nothing malicious to quarantine, the alert is closed as a False Positive.

**What I learned:**

- **`Allowed` is a reason to investigate, not a verdict.** The hash and behavior decide.
- **One engine flagging a popular installer is weak evidence.** Look at who detects it, how many do, and what the file really does.
- **Installers legitimately drop files, create shortcuts and unpack components,** so those behaviors alone are not signs of malware.
- **When there is nothing malicious, "Not Quarantined" is the correct playbook answer.**
- **Use the right hash type for each artifact,** and make the verdict you select match the analyst note.

**Indicators analyzed:**

| Type | Value |
|------|-------|
| File | `winrar600.exe` (2.95 MB) |
| MD5 | `c74862e16bcc2b0e02cadb7ab14e3cd6` |
| SHA-256 | `aff4bb9b15bccff67a112a7857d28d3f2f436e2e42f11be14930fe496269d573` |
| Host | `SusieHost` (`172.16.17.5`) |

**Reducing noise:**

| Cause | Improvement |
|-------|-------------|
| Rule alerts on any allowed executable | Allowlist hashes of known-good installers from trusted vendors |
| Detection based on a single engine | Require several engines or enrich with file reputation before alerting |
| Repeated benign installs | Document verified vendor software so future alerts close faster |
