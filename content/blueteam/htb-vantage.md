---
title: "HTB Sherlock: Vantage"
date: 2026-10-25
draft: false
platform: "HTB Sherlock"
aliases: ["/sherlocks/htb-vantage/"]
description: "Walkthrough for HTB Sherlock Vantage (Very Easy, DFIR / Network Forensics). Two PCAPs from an OpenStack cloud (Horizon dashboard + APIs). Tracing an attacker from vhost fuzzing with ffuf, through a password-guessing login to Horizon, OpenStack API enumeration, Swift data theft (user-details.csv, employee-details.csv), and persistence via a new admin user (jellibean) — all in plain-HTTP traffic."
tags: ["HackTheBox", "DFIR", "Very Easy", "NetworkForensics", "PCAP", "OpenStack", "Wireshark", "tshark", "CloudSecurity", "Swift", "Keystone", "sherlocks"]
categories: ["HTB Sherlocks"]
---

{{< lead >}}
Walkthrough for **Vantage** on Hack The Box Sherlocks. **Very Easy** difficulty, **DFIR / Network Forensics**. Two packet captures from `vantage.tech`: one from the web server (Horizon dashboard) and one from the OpenStack controller node (Keystone, Swift, Nova…). The attacker — `117.200.21.26` — fuzzes vhosts with **ffuf**, guesses the Horizon admin password in 3 attempts, downloads the **openrc** file, moves to the API directly, lists Swift containers, steals two CSV files with user and employee records, and creates a backdoor admin account (`jellibean`). All traffic is plain HTTP.
{{< /lead >}}

{{< badge >}}HackTheBox{{< /badge >}}
{{< badge >}}DFIR{{< /badge >}}
{{< badge >}}Very Easy{{< /badge >}}

---

## 🗺️ Sherlock Info

| Field | Value |
|-------|-------|
| **Name** | Vantage |
| **Category** | DFIR / Network Forensics |
| **Difficulty** | Very Easy |
| **Evidence** | `web-server.2025-07-01.pcap` (14 MB), `controller.2025-07-01.pcap` (7 MB) |
| **Target** | `vantage.tech`, an OpenStack cloud (Horizon dashboard + APIs) |
| **Attacker IP** | `117.200.21.26` |
| **Techniques** | Subdomain fuzzing · password guessing · OpenStack API abuse · cloud data theft · persistence with new admin user |

---

## 1. Scenario and Evidence

A company runs a private cloud on **OpenStack**. We get two packet captures from the same day:

| Capture | What it sees |
|---------|-------------|
| `web-server` | Traffic of the public web server. Hosts websites and the **Horizon** dashboard (`cloud.vantage.tech`) |
| `controller` | Traffic of the OpenStack **controller node**. Has all APIs (Keystone, Nova, Swift…) |

### 1.1 How the pieces connect

```
Attacker 117.200.21.26
   |  (1) fuzzing + dashboard login
   v
Web server 10.116.0.3  ---(Horizon calls the API for the user)--->  Controller 134.209.71.220
   |                                                                   ^
   +-- (2) attacker later talks to the controller API directly --------+
```

> 💡 **Why it matters:** In the web-server capture every request appears **twice** — once from the attacker to the proxy and once from the proxy to the backend (`10.116.0.3`). Count each action only once. All times are **UTC**.

---

## 2. Tooling

```bash
sudo apt install tshark
tshark -r web-server.2025-07-01.pcap -q -z io,phs   # protocol overview
```

Wireshark gives the same results. Because OpenStack is plain HTTP + JSON here, no decryption is needed.

Helper to read a response body:

```bash
tshark -r controller.pcap -Y "frame.number==9003" -T fields -e http.file_data \
  | python3 -c "import sys;print(bytes.fromhex(sys.stdin.read().strip()).decode())"
```

---

## 3. Reconnaissance (Tasks 1-2)

### 3.1 Task 1: Tool used to fuzz the web server

The attacker's `User-Agent` is not a browser:

```bash
tshark -r web-server.pcap -Y http.request -T fields -e ip.src -e http.host -e http.user_agent \
  | sort | uniq -c | sort -rn
```

```
2  117.200.21.26  www.vantage.tech   Fuzz Faster U Fool v2.1.0-dev
2  117.200.21.26  wiki.vantage.tech  Fuzz Faster U Fool v2.1.0-dev
...
```

"Fuzz Faster U Fool" is the full name of **ffuf**. The attacker changes the `Host` header (`www1`, `dev`, `blog`, `webmail`…) — this is **virtual host fuzzing**.

✅ **Answer:** `ffuf@2.1.0-dev`

### 3.2 Task 2: Subdomain discovered

With ffuf, almost every wrong guess returns the **same response**. A hit is the one that differs. Grouping all ffuf responses by status code and size:

```
3694 responses → 200, 3121 bytes   (default page, wrong guesses)
   2 responses → 302,  304 bytes   (different = valid host)
```

```
cloud.vantage.tech   302 → http://cloud.vantage.tech/dashboard/
rachel.vantage.tech  302 → http://cloud.vantage.tech/dashboard/
```

> 💡 **Key finding:** Two names answered differently, but only `cloud` is used afterwards. The next browser traffic goes to `cloud.vantage.tech/dashboard/` (Horizon). `rachel` redirects to the same place — just another alias.

✅ **Answer:** `cloud.vantage.tech`

---

## 4. Initial Access to the Dashboard (Tasks 3-4)

### 4.1 Task 3: Login attempts before success

The login form posts to `/dashboard/auth/login/`:

| # | Time (UTC) | Username / Password | Keystone result |
|---|------------|--------------------|-----------------:|
| 1 | 09:39:16 | `admin` / `admin` | 401 |
| 2 | 09:39:27 | `demo` / `demo` | 401 |
| 3 | 09:39:33 | `root` / `root` | 401 |
| 4 | 09:40:07 | `admin` / `StrongAdminSecret` | **201 (success)** |

Confirmed on the controller capture: Horizon asks Keystone for a token (`POST /identity/v3/auth/tokens`) and the first three return `401 Unauthorized`.

> 💡 The first guesses are default credentials, showing **manual guessing** rather than a large brute-force. The password `StrongAdminSecret` was weak or reused.

✅ **Answer:** `3` failed attempts

### 4.2 Task 4: Download of the OpenStack API config file

Right after login, the attacker requests the *RC file* — the script that sets environment variables to use the CLI:

```bash
tshark -r web-server.pcap -Y 'http.request.uri contains "openrc"' \
  -T fields -e frame.time_utc -e http.request.uri
```

```
Jul 1, 2025 09:40:29.954 UTC   /dashboard/project/api_access/openrc/
```

✅ **Answer:** `2025-07-01 09:40:29` UTC

---

## 5. Attacker Moves to the API (Tasks 5-8)

With the RC file, the attacker no longer needs the dashboard. They use the CLI directly against the controller from their own IP.

### 5.1 Task 5: First interaction with the API

Before this point all requests to the controller came from `10.116.0.3` (the web server, acting for Horizon). Filtering for the attacker IP:

```bash
tshark -r controller.pcap -Y 'http.request && ip.src==117.200.21.26' \
  -T fields -e frame.time_utc -e http.request.method -e http.request.uri | head -3
```

```
09:41:44.667  GET   /identity
09:41:45.271  POST  /identity/v3/auth/tokens
09:41:45.863  GET   /identity/v3/services
```

> 💡 `GET /identity` is the version discovery that every OpenStack client performs first. Each CLI command repeats the pattern: discovery → token → real call.

✅ **Answer:** `2025-07-01 09:41:44` UTC

### 5.2 Task 6: Project ID of the default project

The token request is scoped to project `admin` in the `Default` domain. Keystone's response contains:

```
9fb84977ff7c4a0baf0d5dbb57e235c7   admin   (domain: default)
```

The same ID is later used as the `default_project_id` of the backdoor user.

✅ **Answer:** `9fb84977ff7c4a0baf0d5dbb57e235c7`

### 5.3 Task 7: Authentication service

The attacker lists services with `GET /identity/v3/services`:

| Service | Type |
|---------|------|
| **keystone** | **identity** |
| nova | compute |
| glance | image |
| neutron | network |
| cinder | block-storage |
| placement | placement |
| **swift** | **object-store** |

✅ **Answer:** `Keystone`

### 5.4 Task 8: Endpoint URL of Swift

`GET /identity/v3/endpoints` shows, for the swift service:

```
admin   http://134.209.71.220:8080
public  http://134.209.71.220:8080/v1/AUTH_$(project_id)s
```

`$(project_id)s` is a template — the real URL substitutes the project ID, as in `.../v1/AUTH_9fb84977ff7c4a0baf0d5dbb57e235c7`.

✅ **Answer:** `http://134.209.71.220:8080/v1/AUTH_$(project_id)s`

---

## 6. Data Theft from Swift (Tasks 9-11)

**Swift** is OpenStack's object storage, similar to S3. It has *containers* (buckets) with *objects* (files).

### 6.1 Task 9: Containers discovered

`GET /v1/AUTH_9fb8.../?format=json` at 09:43:27 lists the account:

```json
[{"name": "dev-files"}, {"name": "employee-data"}, {"name": "user-data"}]
```

The attacker then lists `user-data` (09:43:47) and `employee-data` (09:44:05).

✅ **Answer:** `3` (`dev-files`, `employee-data`, `user-data`)

### 6.2 Task 10: Download of the sensitive user data file

```
09:45:23.060  GET /v1/AUTH_9fb8.../user-data/user-details.csv
09:45:47.435  GET /v1/AUTH_9fb8.../employee-data/employee-details.csv
```

The user data file is `user-details.csv`. The employee file was taken 24 seconds later.

✅ **Answer:** `2025-07-01 09:45:23` UTC

### 6.3 Task 11: Number of user records

The response body size (1367 bytes) matches `Content-Length` — file is complete.

```
Full Name,Email,Phone Number
John Doe,john.doe@example.com,(123) 456-7890
...
Zoe Lee,z.lee@example.com,(890) 123-4567
```

One header line + **28 data rows**.

> 💡 Do not count lines by eye. The file ends with an empty line, which can inflate the count to 29 or 30.

✅ **Answer:** `28`

---

## 7. Persistence (Tasks 12-14)

### 7.1 Task 12: New admin user

At 09:48:02 the attacker creates a user, and at 09:49:15 assigns a role:

```
POST /identity/v3/users
{"user": {"name": "jellibean", "password": "P@$$word", "enabled": true,
          "default_project_id": "9fb84977ff7c4a0baf0d5dbb57e235c7"}}

PUT  /identity/v3/projects/9fb84977.../users/c373da67.../roles/0501401642...
```

The attacker first looked up the role `admin` (`GET /identity/v3/roles?name=admin`) and the user `jellibean`, then linked them. That is the admin privilege grant.

✅ **Answer:** `jellibean`

### 7.2 Task 13: Password of the new user

It is in clear text in the body of the `POST /identity/v3/users` request, because the API runs over plain HTTP.

✅ **Answer:** `P@$$word`

### 7.3 Task 14: MITRE technique

Creating a new account in the cloud to maintain access if the original account is blocked.

✅ **Answer:** `T1136.003` (Create Account: Cloud Account)

---

## 8. Reconstructed Timeline

| Time (UTC) | Event | Capture |
|------------|-------|---------|
| 09:37–09:38 | ffuf virtual host fuzzing against `vantage.tech` | web-server |
| 09:39:07 | Attacker opens `cloud.vantage.tech/dashboard/` | web-server |
| 09:39:16–09:39:33 | 3 failed logins (`admin`, `demo`, `root`) | both |
| 09:40:07 | Successful login as `admin` / `StrongAdminSecret` | both |
| 09:40:29 | Downloads `openrc` file | web-server |
| 09:41:44 | First direct API call from `117.200.21.26` | controller |
| 09:41:45 | Lists services and endpoints | controller |
| 09:43:27 | Lists Swift containers | controller |
| 09:45:23 | Downloads `user-details.csv` | controller |
| 09:45:47 | Downloads `employee-details.csv` | controller |
| 09:48:02 | Creates user `jellibean` | controller |
| 09:49:15 | Grants `admin` role to `jellibean` | controller |

---

## 9. Summary and Lessons Learned

**Compromise path:**

1. Found `cloud.vantage.tech` with **ffuf** virtual host fuzzing.
2. Guessed the Horizon password (`admin` / `StrongAdminSecret`) after 3 failed tries with defaults.
3. Downloaded the **openrc** file and switched to direct API access.
4. Enumerated services, endpoints and Swift containers.
5. Stole `user-details.csv` (28 records) and `employee-details.csv`.
6. Created backdoor admin user `jellibean` with password `P@$$word` for persistence.

**What I learned:**

- **With ffuf, look for the response that differs from the many identical ones.** A valid vhost stands out by its status code or response size, not by content. Filtering in Wireshark/tshark by response length is the fastest way to find it.

- **When a dashboard proxies an API, every action appears twice in the PCAP.** The first request is from the attacker to the proxy; the second is from the proxy to the backend. For timeline reconstruction, use the first occurrence (attacker → proxy). For API responses, the backend copy has the full JSON body.

- **A `401` → `201` sequence on `/identity/v3/auth/tokens` is a clean, unambiguous way to count login attempts.** No inference needed — Keystone's HTTP response codes tell the whole story.

- **Plain HTTP on management APIs is catastrophic.** The attacker's new account password (`P@$$word`) is visible in clear text in the PCAP. TLS on internal networks is not optional when administrative credentials transit them.

- **The openrc file is a skeleton key.** Once an attacker has it, they bypass the UI entirely and talk to every API as a first-class client. Access to the openrc download endpoint should require MFA and be logged with alerting.

- **T1136.003 (Create Account: Cloud Account) is cheap and hard to detect without CADF logs.** A single API call grants an attacker a persistent foothold that survives a password reset on the original account. Alerting on `POST /v3/users` and role assignments, combined with regular admin user audits, is the minimum viable detection.

**Indicators of Compromise:**

| Type | Value |
|------|-------|
| Attacker IP | `117.200.21.26` |
| Tool | `ffuf 2.1.0-dev` (UA: `Fuzz Faster U Fool v2.1.0-dev`) |
| Compromised account | `admin` (Default domain, project `admin`) |
| Backdoor account | `jellibean` |
| Stolen files | `user-data/user-details.csv`, `employee-data/employee-details.csv` |

**Mitigations:**

| Attack vector | Mitigation |
|---------------|------------|
| vhosts discoverable by fuzzing | Wildcard deny for unknown hosts; restrict Horizon access by IP or VPN |
| Weak / default admin password | Strong unique passwords and MFA for Horizon and Keystone |
| No lockout on repeated failures | Rate-limit and lock logins (`lockout_failure_attempts` in Keystone); alert on 401 bursts |
| Plain HTTP on APIs | TLS everywhere, including internal controller-to-service calls |
| API accessible from the internet | Expose OpenStack APIs only over VPN or an IP allow-list |
| Sensitive data in Swift with broad access | Private containers, least-privilege roles, server-side encryption |
| New admin user created silently | Alert on `POST /v3/users` and role assignments; periodic admin user audits via CADF logs |
