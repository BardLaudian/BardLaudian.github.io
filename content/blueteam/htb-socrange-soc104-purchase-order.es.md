---
title: "HTB SOC Range: SOC104 - Malware Detected (Purchase-Order_NO.231101.exe)"
date: 2026-12-20
draft: false
platform: "HTB SOC Range"
aliases: ["/blueteam/letsdefend-soc104-purchase-order/"]
description: "Walkthrough de la alerta HTB SOC Range SOC104 - Malware Detected (Easy, severidad Critical). Un ejecutable disfrazado de orden de compra se permite ejecutar en JohnComputer. Confirmamos que el hash es malicioso, comprobamos que no hubo cuarentena, rastreamos sus indicadores de red en los logs para probar que el host alcanzó el C2 y cerramos el caso como True Positive con contención."
tags: ["HackTheBox", "SOC", "Easy", "Malware", "Stealer", "C2", "Phishing", "T1204", "BlueTeam", "blueteam"]
categories: ["HTB SOC Range Alerts"]
---

{{< lead >}}
Walkthrough de una alerta **SOC104 - Malware Detected** de HTB SOC Range, generada el 29 de octubre de 2020. Dificultad **Easy**, severidad **Critical**. Un ejecutable disfrazado de orden de compra pudo ejecutarse en una estación de trabajo. Confirmamos que el hash es malicioso, comprobamos que el fichero no fue puesto en cuarentena y rastreamos sus indicadores de red en los logs para probar que el host alcanzó el **C2**. El caso se cierra como **True Positive** con contención.
{{< /lead >}}

{{< badge >}}HackTheBox{{< /badge >}}
{{< badge >}}SOC{{< /badge >}}
{{< badge >}}Easy{{< /badge >}}

---

## 🗺️ Alert Info

| Campo | Valor |
|-------|-------|
| **Regla** | SOC104 - Malware Detected |
| **Alerta generada** | 2020-10-29 16:55 |
| **Tipo de incidente** | Malware |
| **Severidad** | Critical |
| **MITRE ATT&CK** | T1204 (User Execution) |
| **Nombre del fichero** | `Purchase-Order_NO.231101.exe` |
| **Tamaño** | 616.50 KB |
| **Hash (MD5)** | `cdde99520664ac313d43964620019c61` |
| **Device Action** | **Allowed** |
| **IP de origen** | `172.16.17.82` |
| **Hostname de origen** | `JohnComputer` |

> 🔎 **Detalle clave:** `Device Action: Allowed` más un `.exe` que se hace pasar por un documento de negocio es la forma clásica de un stealer entregado por phishing. El fichero no se bloqueó, así que la pregunta es hasta dónde llegó la infección.

---

## 1. Triaje de la alerta

### 1.1 Qué dice la alerta

El host `JohnComputer` (`172.16.17.82`) recibió `Purchase-Order_NO.231101.exe` y la acción del dispositivo fue `Allowed`. La regla saltó por el ejecutable (T1204, User Execution).

### 1.2 Observaciones iniciales

1. **El nombre es un señuelo.** Una "orden de compra" es un documento, pero el fichero es un `.exe`. Poner nombres de documentos de negocio a ejecutables es un truco habitual de phishing.
2. **El tamaño es típico de un loader o stealer.** Unos 616 KB son lo bastante pequeños para entregarse como adjunto de correo.
3. **Nada lo bloqueó.** `Allowed` significa que la protección del endpoint lo dejó pasar, así que pudo ejecutarse.

---

## 2. Análisis del malware

Buscamos el hash en **VirusTotal**:

```text
cdde99520664ac313d43964620019c61
```

El hash está marcado como **malicioso**. En las pestañas *Relations* y *Behavior* recopilamos todo con lo que se comunica la muestra: IPs, dominios y URLs, por cualquier protocolo.

> 🧠 **Mira todos los indicadores, no solo las IPs.** Los stealers suelen exfiltrar por HTTP, FTP, SMTP o la API de una aplicación de mensajería, así que el indicador útil puede ser un dominio, una URL o un servidor de correo en lugar de una IP.

Respuesta del playbook: **Malicious**.

---

## 3. Comprobación de cuarentena

La alerta muestra `Device Action: Allowed`, así que el fichero **no fue puesto en cuarentena ni limpiado**. El ejecutable malicioso permaneció en el host y pudo ejecutarse.

Respuesta del playbook: **Not Quarantined**.

---

## 4. Log Management: ¿se solicitó el C2?

En **Log Management** buscamos cada indicador de red de VirusTotal y luego acotamos a nuestro host:

```text
destination_address = <IP del C2>
raw_log contains    = <dominio o URL del C2>
source_address      = 172.16.17.82
```

Buscar los dominios y URLs dentro de `raw_log` además de en `destination_address` es importante: los logs de proxy, DNS y firewall suelen registrar un dominio en lugar de una IP.

Resultado: **`172.16.17.82` se comunicó con la infraestructura C2 de la muestra.** El malware se ejecutó y llamó a casa.

> ✅ **Conclusión:** el fichero se permitió, se ejecutó y contactó con su C2. Es una infección confirmada, no solo una detección.

Respuesta del playbook: **Accessed**.

---

## 5. Contención y artefactos

### 5.1 Contención

Como se alcanzó el C2, el host se trata como comprometido y se **aísla de la red** (contención).

### 5.2 Artefactos

| Valor | Tipo | Comentario |
|-------|------|------------|
| `cdde99520664ac313d43964620019c61` | MD5 Hash | Purchase-Order_NO.231101.exe, malicioso |
| IP / dominio / URL del C2 encontrados en los logs | IP Address / Domain / URL | C2 contactado por la muestra |

Pon el `Type` correcto en cada fila: el formulario viene por defecto con *URL Address*.

---

## 6. Nota del analista y veredicto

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

**Resultado final: True Positive.** 🏁

| Pregunta del playbook | Respuesta |
|-----------------------|-----------|
| Comprobar si el malware está en cuarentena/limpiado | Not Quarantined |
| Analizar el malware | Malicious |
| Comprobar si alguien solicitó el C2 | **Accessed** |
| ¿La alerta es True Positive o False Positive? | True Positive |

---

## 7. Resumen y lecciones aprendidas

**Ruta del compromiso:**

1. El usuario recibe `Purchase-Order_NO.231101.exe`, un ejecutable disfrazado de orden de compra, muy probablemente por un correo de phishing (T1204).
2. La protección del endpoint toma la acción **Allowed** y el fichero se ejecuta.
3. El malware contacta con su C2 y puede sacar datos del host.
4. El SOC confirma el contacto en los logs, aísla el host y cierra la alerta como True Positive.

**Lo que aprendí:**

- **Revisa todos los indicadores de red antes de responder la pregunta del C2.** En mi primer intento concluí "Not Accessed" tras una revisión parcial, y la plataforma lo marcó como incorrecto. La solución fue revisar todas las IPs, dominios y URLs de VirusTotal, tanto en `destination_address` como en `raw_log`.
- **Un ejecutable que se ejecuta pero parece silencioso no es inofensivo.** Los stealers pueden recopilar credenciales en local y enviarlas más tarde o por un canal que no buscaste.
- **`Allowed` sobre un hash malicioso implica asumir ejecución** hasta que los logs demuestren lo contrario.
- **Una vez accedido el C2, la contención y el reseteo de credenciales son obligatorios,** no opcionales.

**Indicadores de compromiso:**

| Tipo | Valor |
|------|-------|
| Fichero | `Purchase-Order_NO.231101.exe` (616.50 KB) |
| MD5 | `cdde99520664ac313d43964620019c61` |
| Host afectado | `JohnComputer` (`172.16.17.82`) |

**Mitigaciones:**

| Vector | Mitigación |
|--------|------------|
| Ejecutable disfrazado de documento de negocio | Bloquear adjuntos `.exe` en la pasarela de correo y formar a los usuarios en phishing |
| Hash malicioso con permiso de ejecución | Configurar la protección del endpoint para bloquear automáticamente hashes maliciosos conocidos |
| C2 saliente y exfiltración | Filtrado de egreso, listas de bloqueo de threat intel y monitorización de destinos SMTP, FTP y HTTP inusuales |
| Credenciales robadas | Resetear las cuentas afectadas, exigir MFA y evitar guardar contraseñas en navegadores |
