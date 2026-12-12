---
title: "HTB Sherlock: Baggage"
date: 2026-10-15
draft: false
platform: "HTB Sherlock"
aliases: ["/sherlocks/htb-baggage/"]
description: "Walkthrough for HTB Sherlock Baggage (Very Easy, DFIR). KAPE triage from PROD-WORKSTATIO. Using ShellBags, UserAssist and TypedPaths to reconstruct how an attacker downloaded Everything.exe, browsed sensitive folders, accessed a network share and staged data for exfiltration — all from registry hives alone."
tags: ["HackTheBox", "DFIR", "Very Easy", "ShellBags", "UserAssist", "TypedPaths", "KAPE", "Forensics", "Registry", "sherlocks"]
categories: ["HTB Sherlocks"]
---

{{< lead >}}
Walkthrough for **Baggage** on Hack The Box Sherlocks. **Very Easy** difficulty, **DFIR**. We only have registry hives collected with KAPE (`RegistryHivesUser` target) from `PROD-WORKSTATIO`. No MFT, no Event Logs, no Prefetch. Everything is reconstructed from **ShellBags**, **UserAssist** and **TypedPaths** after replaying the registry transaction logs. The 10-minute attack window covers: downloading and running **Everything** (voidtools) from a ZIP, browsing a password vault and sensitive documents, accessing `\\Prod-ns-2\prodshare`, staging `Dam Construction Engineer Plans.zip` into `Pictures\a`, and compressing it for exfiltration.
{{< /lead >}}

{{< badge >}}HackTheBox{{< /badge >}}
{{< badge >}}DFIR{{< /badge >}}
{{< badge >}}Very Easy{{< /badge >}}

---

## 🗺️ Sherlock Info

| Field | Value |
|-------|-------|
| **Name** | Baggage |
| **Category** | DFIR (Digital Forensics & Incident Response) |
| **Difficulty** | Very Easy |
| **Evidence** | KAPE triage (`RegistryHivesUser` target) from `PROD-WORKSTATIO` |
| **Compromised account** | `steve` |
| **Techniques** | ShellBags · UserAssist · TypedPaths · registry transaction logs · data staging and exfiltration |

---

## 1. Scenario and Evidence

An employee account on a production workstation was compromised. The attacker used it to download a tool, browse the user's files, reach a network share and package data for exfiltration.

We only have the **registry hives** collected with KAPE — not a full disk image. No Event Logs, no MFT, no Prefetch. Everything has to be inferred from what Windows records about *user behaviour* in the registry.

### 1.1 What the KAPE logs tell us

`ConsoleLog.txt` shows how the evidence was collected:

```
Command line: --tsource C: --tdest C:\Windows\Temp\artifacts --tflush --target RegistryHivesUser --gui
System info: Machine name: PROD-WORKSTATIO, 64-bit: true, User: admin OS: "Windows10" (10.0.22621)
Found 18 files ... Copied 18 out of 18 files in 3.5201 seconds
```

`CopyLog.csv` lists the 18 files and their SHA1 hashes. Files with `DeferredCopy = True` (the `NTUSER.DAT`, `UsrClass.dat` and `.LOG1/.LOG2` of logged-in users) were locked by the OS, so KAPE copied them in a second pass.

> 💡 **Key finding:** The collection was run by `admin` at ~07:53 UTC. That is the responder's account. The activity of interest belongs to **`steve`**.

### 1.2 Artifacts used

| Artifact | File | What it tells us |
|----------|------|-----------------|
| **UserAssist** | `NTUSER.DAT` | Programs launched through Explorer, with run count and last run time |
| **TypedPaths** | `NTUSER.DAT` | Paths typed in the Explorer address bar |
| **ShellBags** | `UsrClass.dat` | Folders the user opened in Explorer, including network shares and ZIP files |
| **Transaction logs** | `.LOG1` / `.LOG2` | Recent registry changes not yet written to the hive |

---

## 2. Tooling and Method

Working on Linux with Python and [`regipy`](https://github.com/mkorman90/regipy). Zimmerman's ShellBags Explorer and Registry Explorer give the same results on Windows.

```bash
pip install regipy libfwsi-python libfwps-python
```

### 2.1 Replay the transaction logs first

A live system keeps recent registry writes in `.LOG1` and `.LOG2`. Skipping this step can **miss the latest activity** — exactly the attacker's.

```python
from regipy.recovery import apply_transaction_logs

U = "Users/steve/AppData/Local/Microsoft/Windows/"
apply_transaction_logs(U + "UsrClass.dat", U + "UsrClass.dat.LOG2", None,
                       restored_hive_path="UsrClass_rec.DAT")
```

```
('UsrClass_rec.DAT', 52)   # 52 dirty pages applied
```

> 💡 For `steve`, `UsrClass.dat.LOG1` is empty (0 bytes), so only `LOG2` was passed. Same was done for `NTUSER.DAT`.

### 2.2 Run the plugins

```bash
regipy-plugins-run -p user_assist              -o steve_userassist.json NTUSER_rec.DAT
regipy-plugins-run -p typed_paths              -o steve_typed.json      NTUSER_rec.DAT
regipy-plugins-run -p usrclass_shellbag_plugin -o steve_shellbags.json  UsrClass_rec.DAT
```

> 💡 **How to read ShellBag times:** each folder has its own registry key. The **last write time of that key** is the last time the user interacted with that folder in Explorer. The `Created/Modified/Accessed` values stored *inside* the item are the file system timestamps of the folder itself — not when the attacker browsed it.

All times below are **UTC**.

---

## 3. Execution of the Attacker's Tool (Tasks 1-2)

### 3.1 Task 1: Archive downloaded by the compromised account

UserAssist shows that `steve` opened Edge and then ran a program straight from a ZIP:

| Time (UTC) | UserAssist entry | Runs |
|------------|-----------------|------|
| 07:24:21 | `MicrosoftTeams_8wekyb3d8bbwe!MicrosoftTeams` | 2 |
| 07:25:08 | `MSEdge` | 1 |
| 07:26:57 | `...\Temp\Temp1_Everything-1.4.1.1028.x64.zip\everything.exe` | 1 |

ShellBags show where the file came from:

```
My Computer\Downloads\1.zip                       (created 07:25:48)
...\AppData\Local\Temp\Temp1_1.zip\1\Everything-1.4.1.1028.x64.zip
```

`Temp1_<name>.zip` is the folder Explorer creates when you **open a ZIP by double-clicking**. The user downloaded `1.zip` to `Downloads` with Edge and opened it. Inside was a second archive with the tool.

> 💡 **Key finding:** The archive that landed in `Downloads` is **`1.zip`**. It wrapped `Everything-1.4.1.1028.x64.zip`.

✅ **Answer:** `1.zip`

### 3.2 Task 2: Utility used to search for sensitive data

The UserAssist entry from Task 1 answers it. `everything.exe` was run from inside the ZIP at 07:26:57. This is **Everything** by voidtools — a very fast file-name search tool that indexes the whole disk in seconds. Attackers favour it because it was never installed, leaving no installer artefact.

> 💡 The program ran **from a temp folder** and was never installed. Running executables from `%TEMP%` is a classic indicator of a brought-in tool.

✅ **Answer:** `Everything` (`everything.exe`, version 1.4.1.1028 x64)

---

## 4. Discovery of Sensitive Files (Tasks 3-4)

After launching the tool, `steve` opened three folders under `Documents`:

| ShellBag key last write (UTC) | Folder |
|-------------------------------|--------|
| 07:28:49.014 | `OnePassword MasterPass` |
| 07:29:34.882 | `Engineers Tab` |
| 07:31:05.130 | `OT Station 3 internal VPN` |

The MRU order of the parent key is `2-1-0`, meaning the VPN folder was opened last. Its own key time matches the parent's last write exactly.

### 4.1 Task 3: When was the VPN folder accessed

> 💡 **Watch out:** The folder item also stores `Modified: 07:11:50`. That is when the lab author created the folder, not when the attacker browsed it. The key last write is the correct value.

✅ **Answer:** `2025-09-03 07:31:05` UTC

### 4.2 Task 4: Directory containing the victim's passwords

✅ **Answer:** `OnePassword MasterPass`

---

## 5. Network Share Access (Tasks 5-8)

### 5.1 Task 5: UNC path of the network share

Two artifacts agree. The **TypedPaths** key of `steve` (last write 07:34:52):

```
url1 = \\Prod-ns-2\prodshare
url2 = Documents
```

And ShellBags under `Computers and Devices`:

```
Computers and Devices\Prod-ns-2 (07:32:23)
  \\Prod-ns-2\prodshare
    Construction 2027 (07:34:04)
```

✅ **Answer:** `\\Prod-ns-2\prodshare`

### 5.2 Task 6: When is the dam construction planned

The only folder the attacker opened inside the share is called `Construction 2027`.

✅ **Answer:** `2027`

### 5.3 Task 7: Archive file on the network share

An archive appears in ShellBags, inside the folder Explorer created when the staging ZIP was opened:

```
...\Temp\Temp1_a.zip\a\Dam Construction Engineer Plans.zip
```

Its internal timestamp is `2024-02-16 12:35:02` — much older than the attack. It is the original file from the share that was copied into the staging folder.

✅ **Answer:** `Dam Construction Engineer Plans.zip`

### 5.4 Task 8: When the archive was accessed

The key for `Dam Construction Engineer Plans.zip` inside `Temp1_a.zip\a` was last written at **07:34:40.789**.

> 💡 The attacker was browsing `Construction 2027` on the share at **07:34:04**, and the staging ZIP was opened at **07:34:40**. The key for the archive itself gives 07:34:40. If the platform rejects it, try `07:34:04` (last time the share folder was touched).

✅ **Answer:** `2025-09-03 07:34:40` UTC

---

## 6. Staging and Exfiltration (Tasks 9-10)

### 6.1 Task 9: Staging folder

The `Pictures` node has two children:

| Item | Created (UTC) | Meaning |
|------|---------------|---------|
| `a` (folder) | 07:33:16 | Staging folder, created before the share was browsed |
| `a.zip` | 07:34:24 | The folder compressed |

Windows maps `My Computer\Pictures` to the user profile — that's `steve`.

✅ **Answer:** `C:\Users\steve\Pictures\a`

### 6.2 Task 10: When was the exfiltration archive accessed

The `a.zip` ShellBag key was last written at **07:34:32.626**. Its children (browsed contents) followed at 07:34:37.830, and the extracted view `Temp1_a.zip` at 07:34:40.789.

> 💡 `a.zip` was created at 07:34:24, then opened 8 seconds later. The attacker verified the content before leaving.

✅ **Answer:** `2025-09-03 07:34:32` UTC

---

## 7. Reconstructed Timeline

| Time (UTC) | Event | Source |
|------------|-------|--------|
| 07:24:21 | Microsoft Teams launched | UserAssist |
| 07:25:08 | Edge launched | UserAssist |
| 07:25:48 | `1.zip` created in `Downloads` | ShellBags |
| 07:26:23 | `1.zip` opened (`Temp1_1.zip`) | ShellBags |
| 07:26:57 | `everything.exe` executed from the ZIP | UserAssist |
| 07:28:49 | `OnePassword MasterPass` opened | ShellBags |
| 07:29:34 | `Engineers Tab` opened | ShellBags |
| 07:31:05 | `OT Station 3 internal VPN` opened | ShellBags |
| 07:32:23 | `\\Prod-ns-2` browsed | ShellBags |
| 07:33:16 | Staging folder `Pictures\a` created | ShellBags |
| 07:34:04 | `\\Prod-ns-2\prodshare\Construction 2027` opened | ShellBags |
| 07:34:24 | `a.zip` created | ShellBags |
| 07:34:32 | `a.zip` opened | ShellBags |
| 07:34:40 | `Dam Construction Engineer Plans.zip` seen inside `Temp1_a.zip` | ShellBags |
| 07:53:05 | KAPE collection by `admin` | ConsoleLog |

---

## 8. Summary and Lessons Learned

**Compromise path:**

1. The attacker, using `steve`'s account, downloaded `1.zip` with Edge.
2. Ran **Everything** from inside the ZIP to search the disk rapidly.
3. Opened folders with a password vault, engineering notes and a VPN config.
4. Moved to `\\Prod-ns-2\prodshare` and opened `Construction 2027`.
5. Copied `Dam Construction Engineer Plans.zip` into `Pictures\a`, compressed it into `a.zip` and verified the result.

**What I learned:**

- **ShellBags prove that a folder was opened in Explorer, even if the folder or the ZIP is later deleted.** The registry key persists long after the file is gone.

- **`Temp1_<name>.zip` is a reliable indicator that a ZIP was opened by double-click.** Explorer creates this folder automatically; it appears in ShellBags even if the ZIP was deleted afterward.

- **Always replay `.LOG1/.LOG2` before analysing a live-collected hive.** The most recent activity — including the attacker's last steps — lives in the transaction logs, not the base hive. Missing them can mean missing the entire attack.

- **The timestamps stored *inside* a shell item are the file system times.** They say nothing about when the attacker browsed the folder. Use the **key last write time** for user activity reconstruction.

- **Attackers use legitimate tools to avoid AV detection.** Everything is a signed, well-known utility. The only suspicious indicator was running it from `%TEMP%` without installation. Application allow-listing would have blocked the execution entirely.

**Indicators of Compromise:**

| Type | Value |
|------|-------|
| Archive | `1.zip` |
| Tool | `everything.exe` (Everything 1.4.1.1028 x64) |
| Staging folder | `C:\Users\steve\Pictures\a` |
| Exfil archive | `C:\Users\steve\Pictures\a.zip` |
| Share | `\\Prod-ns-2\prodshare` |
| Stolen file | `Dam Construction Engineer Plans.zip` |

**Mitigations:**

| Attack vector | Mitigation |
|---------------|------------|
| Tool downloaded and run from `%TEMP%` | Application allow-listing (WDAC / AppLocker); block execution from `%TEMP%` |
| Password vault master password in a plain folder | Never store master passwords as files; use hardware keys and MFA |
| Broad access to the production share | Least privilege and per-project ACLs on `prodshare` |
| Bulk copy and compression after share access | DLP rules; EDR alerts for ZIP creation after share access |
| Sensitive notes and VPN data in `Documents` unencrypted | Encrypt at rest; keep VPN profiles in a managed secret store |
| Missing visibility | Enable command-line and file-access auditing; forward logs to a SIEM |
