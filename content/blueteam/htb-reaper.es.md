---
title: "HTB Sherlock: Reaper"
date: 2026-11-22
draft: false
platform: "HTB Sherlock"
aliases: ["/sherlocks/htb-reaper/"]
description: "Walkthrough del HTB Sherlock Reaper (Very Easy, DFIR / Network Forensics). Ataque de envenenamiento LLMNR/NBT-NS y relay NTLM rastreado a través de una captura de paquetes y un log de eventos de Windows. El atacante envenena una consulta de nombre, intercepta el handshake NTLMv2 de arthur.kyle y lo reenvía a Forela-Wkstn001 — evidenciado por la discrepancia entre IP y WorkstationName en el evento 4624."
tags: ["HackTheBox", "DFIR", "Very Easy", "NetworkForensics", "PCAP", "NTLM", "Wireshark", "tshark", "EventLog", "LLMRPoisoning", "NTLMRelay", "Responder", "sherlocks"]
categories: ["HTB Sherlocks"]
---

{{< lead >}}
Walkthrough de **Reaper** en Hack The Box Sherlocks. Dificultad **Very Easy**, categoría **DFIR / Network Forensics**. Una captura de paquetes (`ntlmrelay.pcapng`) y el log de seguridad de Windows (`Security.evtx`) del dominio `FORELA`. El atacante en `172.17.79.135` envenena una consulta LLMNR, captura el handshake NTLMv2 de `arthur.kyle` y lo reenvía a `Forela-Wkstn001` — toda la historia legible en un único evento 4624 donde el `WorkstationName` y la IP de origen no coinciden.
{{< /lead >}}

{{< badge >}}HackTheBox{{< /badge >}}
{{< badge >}}DFIR{{< /badge >}}
{{< badge >}}Very Easy{{< /badge >}}

---

## 🗺️ Sherlock Info

| Campo | Valor |
|-------|-------|
| **Nombre** | Reaper |
| **Categoría** | DFIR / Network Forensics |
| **Dificultad** | Very Easy |
| **Evidencias** | `ntlmrelay.pcapng` (captura de red), `Security.evtx` (log de seguridad de Windows) |
| **Cuenta víctima** | `arthur.kyle` (dominio `FORELA`) |
| **Host atacante** | `172.17.79.135` |
| **Técnicas** | Envenenamiento LLMNR/NBT-NS · Relay NTLM · Movimiento lateral SMB (`T1557.001`, `T1021.002`) |

---

## 1. Escenario y Evidencias

El SIEM lanzó una alerta: un **inicio de sesión de red donde la IP de origen y el nombre de equipo no coinciden**. Recibimos dos artefactos:

| Evidencia | Contenido |
|-----------|-----------|
| `ntlmrelay.pcapng` | Captura completa de la LAN: DHCP, NBNS, LLMNR, SMB, NTLM |
| `Security.evtx` | Log de seguridad de Windows de `Forela-Wkstn001` |

> 💡 **Idea clave:** En un inicio de sesión normal, el equipo que envía `WorkstationName: FORELA-WKSTN002` es el equipo cuya IP aparece en el log. Si difieren, alguien está **reenviando** las credenciales de otra máquina — la huella clásica de un relay NTLM.

---

## 2. Cómo Funciona el Ataque

Este es un ataque de **relay NTLM**. El atacante nunca necesita crackear una contraseña.

```
(1) El usuario escribe mal un nombre de recurso compartido  →  \\D\...
(2) DNS y NBT-NS fallan  →  la víctima pregunta a toda la LAN (LLMNR / NBT-NS)
(3) El atacante responde "D soy yo"  →  la víctima envía su login NTLM al atacante
(4) El atacante reenvía ese login a otra máquina (relay)  →  se autentica como la víctima
```

Las herramientas habituales son **Responder** (las respuestas envenenadas) y **ntlmrelayx** (el relay). Solo la captura y el log de eventos son necesarios para probarlo.

---

## 3. Identificar los Hosts (Tareas 1-2, 4)

DHCP y los anuncios NetBIOS mapean cada IP a un hostname.

```bash
tshark -r ntlmrelay.pcapng -Y dhcp -T fields \
  -e frame.time_utc -e ip.src -e eth.src -e dhcp.option.hostname
```

```
04:53:35  172.17.79.129  00:0c:29:9e:0d:ac  Forela-Wkstn001
04:54:59  172.17.79.135  00:0c:29:36:18:82  E9OGH1DCE
```

Los anuncios NetBIOS (`Refresh NB FORELA-WKSTN002<20>`) dan el tercer host:

| Host | IP | MAC | Fuente |
|------|----|-----|--------|
| Forela-Wkstn001 | `172.17.79.129` | `00:0c:29:9e:0d:ac` | DHCP + NBNS |
| Forela-Wkstn002 | `172.17.79.136` | `00:0c:29:f7:7d:94` | NBNS |
| **Dispositivo desconocido** | `172.17.79.135` | `00:0c:29:36:18:82` | DHCP (hostname `E9OGH1DCE`) |

> 💡 Un hostname aleatorio que no sigue la convención de nombres de la empresa (`Forela-WkstnXXX`) es un indicador inmediato de dispositivo no autorizado.

### 3.1 Tarea 1: IP de Forela-Wkstn001
✅ **Respuesta:** `172.17.79.129`

### 3.2 Tarea 2: IP de Forela-Wkstn002
✅ **Respuesta:** `172.17.79.136`

### 3.3 Tarea 4: IP del dispositivo desconocido
✅ **Respuesta:** `172.17.79.135`

---

## 4. La Víctima y el Relay (Tareas 3, 5, 6, 10)

### 4.1 El desencadenante: un nombre de recurso mal escrito

A las 04:55:12, `Forela-Wkstn002` (`.136`) busca un host llamado simplemente **`D`**. DNS falla, así que hace broadcast en la LAN:

```
1157  172.17.79.136              Name query NB D<20>
1163  172.17.79.136 → 224.0.0.252   Standard query A D        (LLMNR)
1167  172.17.79.135              Standard query response A D → 172.17.79.135   ← envenenada
```

El atacante responde que `D` es él mismo. La víctima se conecta por SMB:

```
1195  172.17.79.136:50145 → 172.17.79.135   Session Setup, NTLMSSP_NEGOTIATE
1197  172.17.79.136:50145 → 172.17.79.135   NTLMSSP_AUTH, User: FORELA\arthur.kyle
1199  172.17.79.136:50145 → 172.17.79.135   Tree Connect \\D\IPC$
```

### 4.2 Tarea 3: Cuenta cuyas credenciales fueron interceptadas

```bash
tshark -r ntlmrelay.pcapng -Y 'ntlmssp.messagetype==0x00000003' \
  -T fields -e ip.src -e ip.dst -e tcp.srcport -e ntlmssp.auth.username
```

✅ **Respuesta:** `arthur.kyle`

### 4.3 El relay en sí

Mientras la víctima se autentica contra el atacante, éste abre su **propia** conexión contra `Forela-Wkstn001` y reenvía el challenge/response:

```
1206  172.17.79.135:40252 → 172.17.79.129  Negotiate Protocol Request
1210  172.17.79.135:40252 → 172.17.79.129  NTLMSSP_NEGOTIATE
1211  172.17.79.129       → 172.17.79.135  NTLMSSP_CHALLENGE
1214  172.17.79.135:40252 → 172.17.79.129  NTLMSSP_AUTH, User: FORELA\arthur.kyle  ← reenviado
1232  172.17.79.135:40252 → 172.17.79.129  Tree Connect \\172.17.79.129\IPC$
1236  172.17.79.135:40252 → 172.17.79.129  Create Request File: svcctl
```

> 💡 **Hallazgo clave:** El mismo `NTLMSSP_AUTH` de `arthur.kyle` aparece dos veces casi simultáneamente: una vez como la víctima autenticándose contra el atacante, y otra como el atacante autenticándose contra Wkstn001. A continuación el atacante abre `svcctl` (la pipe del Administrador de Servicios), el camino estándar para ejecución remota de comandos con herramientas como `psexec` o `ntlmrelayx`.

### 4.4 Tarea 6: Puerto de origen usado en la sesión relay contra el equipo objetivo
✅ **Respuesta:** `40252`

### 4.5 Tarea 10: Recurso compartido al que se conectó la herramienta de relay
✅ **Respuesta:** `IPC$`

### 4.6 Tarea 5: Recurso compartido navegado por la víctima

Más tarde (04:55:28), el usuario real, ahora conectándose al servidor correcto, navega por:

```
04:55:28  172.17.79.136 → 172.17.79.4  \\DC01\IPC$
04:55:28  172.17.79.136 → 172.17.79.4  \\DC01\Trip   (múltiples peticiones)
04:55:43  172.17.79.136 → 172.17.79.4  \\DC01\Trip
```

`IPC$` es un recurso técnico para named pipes. El recurso de datos que el usuario estaba explorando es `Trip`.

✅ **Respuesta:** `\\DC01\Trip`

---

## 5. El Log de Eventos (Tareas 7-9)

`Security.evtx` es el otro lado de la historia. Un inicio de sesión de red exitoso es el **evento 4624**. Parseando con `python-evtx`:

```python
from evtx import PyEvtxParser
import json
for r in PyEvtxParser("Security.evtx").records_json():
    ev = json.loads(r["data"])["Event"]
    if ev["System"]["EventID"] == 4624:
        # comprobar LogonType e IpAddress
```

Solo un 4624 es un inicio de sesión de red (Tipo 3) para una cuenta de usuario:

| Campo | Valor |
|-------|-------|
| Hora (UTC) | `2024-07-31 04:55:16` |
| Cuenta | `FORELA\arthur.kyle` |
| Tipo de inicio de sesión | 3 (red) |
| **WorkstationName** | **`FORELA-WKSTN002`** |
| **IpAddress** | **`172.17.79.135`** |
| IpPort | `40252` |
| Paquete | NTLM · NTLMv2 |
| TargetLogonId | `0x64a799` |

> 💡 **Por qué se generó la alerta:** El log indica que el inicio de sesión vino de `FORELA-WKSTN002`, pero la IP es `172.17.79.135`. La IP real de Wkstn002 es `172.17.79.136`. Esa discrepancia es lo que detectó el SIEM. El puerto `40252` vincula este evento directamente con la conexión relay en la captura.

### 5.1 Tarea 7: ID de inicio de sesión de la sesión maliciosa
✅ **Respuesta:** `0x64a799`

### 5.2 Tarea 8: Nombre de equipo e IP de origen en el evento 4624
✅ **Respuesta:** `FORELA-WKSTN002` / `172.17.79.135`

### 5.3 Tarea 9: Hora del inicio de sesión malicioso

> 💡 El intercambio NTLM en la captura comienza a las 04:55:13. El evento se escribe cuando el inicio de sesión se completa. Usar el `SystemTime` del registro del evento, no el timestamp del primer paquete.

✅ **Respuesta:** `2024-07-31 04:55:16` UTC

---

## 6. Línea de Tiempo Reconstruida

| Hora (UTC) | Evento | Fuente |
|------------|--------|--------|
| 04:53:35 | `Forela-Wkstn001` obtiene `172.17.79.129` por DHCP | pcap |
| 04:54:59 | Dispositivo desconocido `E9OGH1DCE` obtiene `172.17.79.135` por DHCP | pcap |
| 04:55:12 | `Wkstn002` consulta por el host `D`; el atacante envenena la respuesta LLMNR | pcap |
| 04:55:13 | `arthur.kyle` envía login NTLMv2 al atacante | pcap |
| 04:55:13 | El atacante reenvía las credenciales a `Wkstn001` (puerto 40252), abre `IPC$` → `svcctl` | pcap |
| 04:55:16 | Evento 4624 en `Wkstn001` — Logon ID `0x64a799` | evtx |
| 04:55:28 | La víctima navega `\\DC01\Trip` | pcap |

---

## 7. Resumen y Lecciones Aprendidas

**Cadena de compromiso:**

1. Un usuario en `Forela-Wkstn002` escribió mal un nombre de recurso (`\\D\...`).
2. El dispositivo no autorizado `172.17.79.135` envenenó el broadcast LLMNR/NBT-NS.
3. La víctima envió el handshake NTLMv2 de `arthur.kyle` al atacante.
4. El atacante lo reenviró a `Forela-Wkstn001` y obtuvo una sesión de red (Logon ID `0x64a799`).
5. El atacante accedió a `IPC$` → `svcctl` — el camino hacia la ejecución remota de servicios.

**Lo que aprendí:**

- **Un ataque de relay no requiere crackear ninguna contraseña.** La evidencia clave es la discrepancia entre `WorkstationName` e `IpAddress` en el evento 4624. La alerta del SIEM se escribe sola.

- **El puerto de origen es el puente entre la captura y el log de eventos.** El puerto `40252` aparece en el frame `NTLMSSP_AUTH` de la captura y en el campo `IpPort` del evento 4624. Sin él, los dos artefactos quedarían desvinculados.

- **Un hostname aleatorio en DHCP es un IOC inmediato.** `E9OGH1DCE` no sigue el esquema `Forela-WkstnXXX`. El DHCP snooping más alertas sobre patrones de hostname anómalos habrían detectado este dispositivo en el momento de la conexión.

- **`IPC$` → `svcctl` es el camino clásico de ejecución remota.** Esta secuencia es la que usan `psexec`, `ntlmrelayx --smb2support` y herramientas similares. Cualquier acceso SMB a `svcctl` desde una fuente inesperada merece una alerta.

**Indicadores de Compromiso:**

| Tipo | Valor |
|------|-------|
| IP atacante | `172.17.79.135` |
| MAC / hostname atacante | `00:0c:29:36:18:82` / `E9OGH1DCE` |
| Cuenta comprometida | `FORELA\arthur.kyle` |
| Equipo objetivo | `Forela-Wkstn001` (`172.17.79.129`) |
| Sesión maliciosa | Logon ID `0x64a799`, puerto de origen `40252` |

**Mitigaciones:**

| Vector de ataque | Mitigación |
|------------------|------------|
| Envenenamiento LLMNR / NBT-NS | Deshabilitar LLMNR (`GPO → Red → Cliente DNS`) y NetBIOS over TCP/IP en todos los hosts |
| Relay NTLM por SMB | Habilitar y **exigir** firma SMB en todos los equipos y servidores |
| NTLM en general | Restringir o deshabilitar NTLM; forzar Kerberos |
| Relay a servicios de named pipe | Habilitar EPA (Extended Protection for Authentication) en servicios compatibles con NTLM |
| Detección | Alertar en evento 4624 cuando `WorkstationName` ≠ DNS inverso de `IpAddress`; alertar en acceso SMB a `svcctl` desde fuentes inesperadas |
| Red | DHCP snooping + inspección ARP dinámica para bloquear dispositivos no autorizados; alertar en MACs desconocidas o hostnames no conformes en las concesiones DHCP |
