---
title: "HTB Sherlock: ElectricBreeze-1"
date: 2026-11-01
draft: false
platform: "HTB Sherlock"
aliases: ["/sherlocks/htb-electricbreeze-1/"]
description: "Walkthrough for HTB Sherlock ElectricBreeze-1 (Very Easy, CTI). Open-source research on Volt Typhoon (G1017) using MITRE ATT&CK, the Lumen Black Lotus Labs Versa Director report, CISA advisory AA24-038A and VirusTotal. Covers credential dumping techniques, the VersaMem web shell (CVE-2024-39717), IOC pivoting from MITRE to primary sources, and Volt Typhoon's Living off the Land evasion strategy."
tags: ["HackTheBox", "CTI", "Very Easy", "ThreatIntelligence", "MITRE", "VoltTyphoon", "OpenSource", "sherlocks"]
categories: ["HTB Sherlocks"]
---

{{< lead >}}
Walkthrough for **ElectricBreeze-1** on Hack The Box Sherlocks. **Very Easy** difficulty, **CTI (Cyber Threat Intelligence)**. No files to analyse — every answer comes from public sources. The challenge traces **Volt Typhoon** (MITRE `G1017`), a Chinese state-sponsored group, from their credential dumping techniques through the **Versa Director zero-day campaign** (C0039, CVE-2024-39717), pivoting from MITRE to the Lumen Black Lotus Labs report and VirusTotal to find the **VersaMem** web shell sample (`VersaTest.png`), and finishing with the **CISA AA24-038A** advisory on their Living off the Land evasion strategy.
{{< /lead >}}

{{< badge >}}HackTheBox{{< /badge >}}
{{< badge >}}CTI{{< /badge >}}
{{< badge >}}Very Easy{{< /badge >}}

---

## 🗺️ Sherlock Info

| Field | Value |
|-------|-------|
| **Name** | ElectricBreeze-1 |
| **Category** | CTI (Cyber Threat Intelligence) |
| **Difficulty** | Very Easy |
| **Evidence** | None — open-source research only |
| **Subject** | Volt Typhoon (MITRE ATT&CK Group `G1017`) |
| **Sources** | MITRE ATT&CK · Lumen Black Lotus Labs · CISA advisory AA24-038A · VirusTotal |
| **Skills** | MITRE ATT&CK navigation · report reading · IOC pivoting |

---

## 1. Scenario

You are a Threat Intelligence intern. Your manager asks for a report on **Volt Typhoon**, a state-sponsored group, using the **MITRE ATT&CK** framework. There are no files to analyse. Every answer comes from public sources and the **references that MITRE itself links**.

> 💡 **Key idea:** A MITRE page is a *starting point*. The detail — dates, hashes, command lines — lives in the reports that MITRE cites at the bottom of each page.

---

## 2. Method

Each question follows the same chain:

```
MITRE Group page  →  Campaign / Software page  →  Reference (Lumen, CISA)  →  VirusTotal
   G1017               C0039, S1154                 original report               sample details
```

| Page | URL |
|------|-----|
| Group | `https://attack.mitre.org/groups/G1017/` |
| Campaign | `https://attack.mitre.org/campaigns/C0039` |
| Software | `https://attack.mitre.org/software/S1154/` |
| Technique | `https://attack.mitre.org/techniques/T1003/003/` |

---

## 3. The Group in MITRE ATT&CK (Tasks 1-4)

### 3.1 Task 1: Active since

The group page states the activity goes back "since at least 2021".

✅ **Answer:** `2021`

### 3.2 Task 2: The other credential dumping technique

In the *Techniques Used* table of `G1017`, under **T1003 OS Credential Dumping**, there are two rows:

| ID | Name | What Volt Typhoon did |
|----|------|-----------------------|
| T1003.001 | LSASS Memory | Tried to read hashed credentials from LSASS memory |
| **T1003.003** | **NTDS** | Used `ntdsutil` to create domain controller install media containing usernames and password hashes |

✅ **Answer:** `T1003.003`

### 3.3 Task 3: Database targeted

The NTDS technique targets the Active Directory database, stored by default at `%SystemRoot%\NTDS\Ntds.dit` on a domain controller.

> 💡 `NTDS.dit` holds the password hashes of **all domain users**. Obtaining it is effectively equivalent to owning the domain.

✅ **Answer:** `NTDS.dit`

### 3.4 Task 4: Registry hive needed to decrypt it

The hashes inside `NTDS.dit` are encrypted with the *boot key*, which is stored in the **SYSTEM** hive. That is why MITRE's examples of this technique always copy `NTDS.dit` **and** the SYSTEM hive together (e.g. `reg save HKLM\SYSTEM`).

✅ **Answer:** `SYSTEM`

---

## 4. Versa Director Campaign (Tasks 5-7, 12)

The group page lists the campaigns attributed to Volt Typhoon. The relevant one is **C0039 — Versa Director Zero Day Exploitation**, run from early June to August 2024 against Versa Director servers (SD-WAN management platform).

### 4.1 Task 5: Software used

On the group page software list, the only Versa-related entry is **VersaMem (S1154)**.

✅ **Answer:** `VersaMem`

### 4.2 Task 6: Type of malware

In the campaign page `C0039`, the row for **T1505.003 Server Software Component: Web Shell** states the campaign deployed VersaMem for follow-on activity.

✅ **Answer:** `Web shell`

### 4.3 Task 7: Where captured credentials were stored

The VersaMem software page states it captures Versa Director login credentials, encrypts them with AES, encodes them in Base64 and stages them in a local file.

✅ **Answer:** `/tmp/.temp.data`

> 💡 The file is hidden (dot-prefix) and lives in `/tmp`. It is a reliable host-based indicator to hunt for in Versa Director deployments.

### 4.4 Task 12: CVE identifier

Both the MITRE campaign page and the Lumen report name the same flaw — a privilege escalation in Versa Director that allows uploading malicious files, disclosed on August 22, 2024.

✅ **Answer:** `CVE-2024-39717`

---

## 5. Following the Lumen Report (Tasks 8-11)

The only reference on the VersaMem page is the Lumen Black Lotus Labs article *"Taking The Crossroads: The Versa Director Zero-Day Exploitation"* (August 27, 2024). It documents how the malware was discovered.

### 5.1 Task 8: First sample on VirusTotal

Lumen reports that a JAR file was uploaded to VirusTotal on **June 7, 2024**, from Singapore, under a name that disguises its real file type:

✅ **Answer:** `VersaTest.png`

> 💡 A `.png` extension on a Java archive is a simple disguise. The same technique is used in the exploit: the attacker uploads the malicious file as an "image" via the *Change Favicon* option in the Versa GUI.

### 5.2 Task 9: SHA256

The hash is in the caption of Figure 2 of the Lumen article (the VirusTotal screenshot):

✅ **Answer:** `4bcedac20a75e8f8833f4725adfc87577c32990c3783bf6c743f14599a176c37`

### 5.3 Task 10: File type according to VirusTotal

Lumen describes the file as a **JAR archive** built with Apache Maven on June 3, 2024. The VirusTotal screenshot in the article is tagged `jar`.

✅ **Answer:** `JAR` (Java Archive)

### 5.4 Task 11: "Created by" value in the manifest

Open the sample in VirusTotal:

```
https://www.virustotal.com/gui/file/4bcedac20a75e8f8833f4725adfc87577c32990c3783bf6c743f14599a176c37/details
```

Navigate to **Details → Manifest** (or *JAR info*) and read the `Created-By` line.

> 💡 The Lumen article shows other manifest fields (`Main-Class: com.versa.vnms.ui.TestMain`, JDK version, `Built-By`) but does not print the `Created-By` value directly. VirusTotal's Details tab is the authoritative source for this answer.

---

## 6. The CISA Advisory (Tasks 13-14)

CISA advisory **AA24-038A** (*PRC State-Sponsored Actors Compromise and Maintain Persistent Access to U.S. Critical Infrastructure*) is another reference listed on the MITRE Volt Typhoon page.

### 6.1 Task 13: Primary defense evasion strategy

The advisory states that the actors primarily use **living off the land (LOTL)** techniques: they rely on tools already present in the environment, making their activity blend into normal system and network behaviour.

✅ **Answer:** `Living off the Land (LOTL)`

### 6.2 Task 14: File associated with the logon-pattern command

The advisory includes a PowerShell command that exports successful logon events (Event ID 4624) to a file:

```powershell
Get-EventLog security -instanceid 4624 -after [year-month-date] | fl * | Out-File 'C:\users\public\documents\user.dat'
```

CISA notes this suggests interest in user authentication patterns within the network.

✅ **Answer:** `user.dat`

> 💡 A `.dat` file in `C:\Users\Public\Documents` is easy to overlook. Hunt for `Get-EventLog` with event ID `4624` in PowerShell script-block logs.

---

## 7. Summary and Lessons Learned

**Group profile:**

| Item | Detail |
|------|--------|
| Origin | China (state-sponsored) |
| Active since | At least 2021 |
| Credential theft | LSASS Memory (T1003.001), NTDS (T1003.003) |
| Evasion strategy | Living off the Land (LOTL) |
| Campaign studied | Versa Director zero-day (June–August 2024) |
| Malware | VersaMem — Java web shell |
| Vulnerability | CVE-2024-39717 |

**What I learned:**

- **A MITRE page links to primary sources.** The hard answers — specific hashes, exact file paths, CVE numbers — are in the reports MITRE cites, not on the group page itself. Learning to navigate from MITRE to those references is the core CTI skill this challenge teaches.

- **Attackers disguise malware with fake extensions.** `VersaTest.png` is a Java JAR. The disguise served a dual purpose: bypass simple upload filters in the Versa GUI and avoid casual inspection. File-type validation by magic bytes rather than extension would catch this.

- **Staging credentials to a file before exfiltrating them is a common pattern.** `/tmp/.temp.data` accumulates credentials until the attacker collects them. Any EDR or file-integrity monitor watching `/tmp` for new dot-files after a login event would flag it.

- **LOTL means detection must focus on behaviour, not signatures.** Volt Typhoon leaves almost no custom malware footprint outside of VersaMem. Defenders must baseline normal admin tool usage (`ntdsutil`, `wevtutil`, PowerShell `Get-EventLog`) and alert on deviations — particularly when those commands are run outside maintenance windows or by unexpected users.

- **The kill chain from MITRE to IOC is: Group → Campaign → Software → Reference → VirusTotal.** Each hop adds precision. Stopping at the MITRE page misses the actionable intelligence; following all the way to VirusTotal gives you a hash you can drop into your SIEM or EDR.

**Indicators:**

| Type | Value |
|------|-------|
| Malware | VersaMem (`S1154`) |
| First VT sample | `VersaTest.png` |
| SHA256 | `4bcedac20a75e8f8833f4725adfc87577c32990c3783bf6c743f14599a176c37` |
| Credential staging file | `/tmp/.temp.data` |
| Logon-analysis output | `C:\users\public\documents\user.dat` |
| CVE | `CVE-2024-39717` |

**Mitigations:**

| Behaviour | Mitigation |
|-----------|------------|
| Versa Director exploit via file upload | Update to 22.1.4 or later; block management ports from the internet |
| Web shell on a management server | Monitor file uploads and Java process activity; alert on new files in `/tmp` |
| NTDS.dit and LSASS credential dumping | Credential Guard; restrict `ntdsutil` and `reg save`; alert on shadow-copy creation and SYSTEM hive exports |
| Living off the land | Constrained PowerShell; script-block logging; baseline of authorised admin tools |
| Logon-pattern collection | Alert on `Get-EventLog` or `wevtutil` queries targeting Event ID 4624 |
