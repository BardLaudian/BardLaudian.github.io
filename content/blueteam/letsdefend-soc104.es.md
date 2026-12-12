---
title: "LetsDefend: SOC104 - Malware Detected (Invoice.exe)"
date: 2026-12-13
draft: false
platform: "LetsDefend"
description: "Walkthrough de la alerta LetsDefend SOC104 - Malware Detected (Easy, severidad High). Un ejecutable disfrazado de factura aparece en AdamPRD con Device Action: Allowed. Pivotamos desde el hash MD5 hasta el C2 asociado a Maze (92.63.8.47), confirmamos en los logs que el host lo contactó, aislamos la máquina y cerramos el caso como True Positive."
tags: ["LetsDefend", "SOC", "Easy", "Malware", "Maze", "C2", "T1204", "BlueTeam", "blueteam"]
categories: ["LetsDefend Alerts"]
---

{{< lead >}}
Walkthrough de la alerta **SOC104 - Malware Detected** (EventID 36) de LetsDefend. Dificultad **Easy**, severidad **High**. Una detección de malware en un host Windows: pivotamos desde el hash del fichero hasta la dirección del C2, comprobamos en los logs si el host la contactó y cerramos el caso como **True Positive**.
{{< /lead >}}

{{< badge >}}LetsDefend{{< /badge >}}
{{< badge >}}SOC{{< /badge >}}
{{< badge >}}Easy{{< /badge >}}

---

## 🗺️ Alert Info

| Campo | Valor |
|-------|-------|
| **Event ID** | 36 |
| **Event Time** | 2020-12-01 10:23:12 (UTC+3) |
| **Regla** | SOC104 - Malware Detected |
| **Severidad** | High |
| **Tipo de alerta** | Malware |
| **MITRE ATT&CK** | T1204 (User Execution) |
| **Nombre del fichero** | `Invoice.exe` |
| **Tamaño** | 473.00 KB |
| **Hash (MD5)** | `f83fb9ce6a83da58b20685c1d7e1e546` |
| **Device Action** | **Allowed** |
| **IP de origen** | `10.15.15.18` |
| **Hostname de origen** | `AdamPRD` |

> 🔎 **Detalle clave:** `Device Action: Allowed` ya nos dice que el EDR/AV **no** bloqueó ni puso en cuarentena el fichero. Es lo primero que hay que mirar en cualquier alerta de malware.

---

## 1. Triaje de la alerta

### 1.1 Qué nos dice la alerta

La regla saltó con un fichero llamado `Invoice.exe` en el host `AdamPRD` (`10.15.15.18`). Tres cosas llaman la atención enseguida:

1. **El nombre.** Un ejecutable disfrazado de factura es un señuelo de phishing clásico. Encaja con **T1204 (User Execution)**: alguien tuvo que ejecutarlo.
2. **La acción.** `Allowed` significa que el fichero no fue bloqueado ni puesto en cuarentena.
3. **La severidad.** High, porque hay un fichero conocido como malicioso en un equipo de producción.

### 1.2 ¿Se puso en cuarentena?

El propio campo `Device Action` de la alerta lo responde: **Allowed**, es decir, **no hubo cuarentena**. Para confirmarlo en el SIEM, filtramos los logs por el host y miramos los eventos del EDR/antivirus:

```text
source_address = 10.15.15.18
raw_log contains: quarantined | blocked | deleted | cleaned | allowed
time range: 2020-12-01 10:00 -> 11:00 (UTC+3)
```

No aparece ningún evento de limpieza para `Invoice.exe`, así que el fichero siguió en disco y pudo ejecutarse.

---

## 2. Threat Intelligence

Buscamos el hash MD5 en **VirusTotal**:

```text
f83fb9ce6a83da58b20685c1d7e1e546
```

El hash está marcado como malicioso y vinculado a campañas del ransomware **Maze**. Las pestañas *Relations* y *Behavior* listan los indicadores de red que contacta la muestra. La dirección que nos interesa es:

| Indicador | Tipo | Rol |
|-----------|------|-----|
| `92.63.8.47` | Dirección IP | C2 |

> 🧠 **Por qué importa el C2:** una coincidencia de hash solo prueba que el fichero es malicioso. El tráfico hacia su C2 prueba que **se ejecutó** y **llamó a casa**, lo que cambia la respuesta de "limpiar un fichero" a "tratar el host como comprometido".

---

## 3. Log Management: ¿el host alcanzó el C2?

La pregunta de esta fase es si alguien accedió a la dirección maliciosa. En **Log Management** buscamos el C2 y luego acotamos a nuestro host:

```text
destination_address = 92.63.8.47
source_address      = 10.15.15.18
```

Buscar también `92.63.8.47` dentro de `raw_log` captura las entradas de proxy y firewall que registran la dirección como parte de una URL.

Resultado: el host **AdamPRD (10.15.15.18) se comunicó con el C2 `92.63.8.47`**, así que la respuesta es **Accessed**. El malware se ejecutó y contactó con su servidor de comando y control.

> ✅ **Conclusión:** el fichero se permitió, se ejecutó y emitió beacons. Es una infección confirmada, no solo una detección.

---

## 4. Contención y artefactos

### 4.1 Contención

Como el host alcanzó el C2 y el malware está ligado a ransomware, lo aislamos de la red (contención) antes de hacer nada más.

### 4.2 Artefactos

En el paso *Add Artifacts* registramos los IOCs encontrados durante la investigación:

| Valor | Tipo | Comentario |
|-------|------|------------|
| `92.63.8.47` | IP Address | Servidor C2 contactado por Invoice.exe |
| `f83fb9ce6a83da58b20685c1d7e1e546` | MD5 Hash | Invoice.exe malicioso |

Es importante elegir el `Type` correcto en cada fila: el formulario viene por defecto con *URL Address*.

---

## 5. Nota del analista y veredicto

Nota del analista usada para cerrar el caso:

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

**Resultado final: True Positive.** 🏁

---

## 6. Resumen y lecciones aprendidas

**Ruta del compromiso:**

1. El usuario recibe y ejecuta `Invoice.exe` (T1204 User Execution).
2. La protección del endpoint registra la detección pero toma la acción **Allowed**.
3. El malware contacta con su C2 en `92.63.8.47`.
4. El SOC confirma el contacto en los logs, aísla el host y cierra la alerta como True Positive.

**Lo que aprendí:**

- **Lee `Device Action` primero.** Una detección *permitida* es mucho más grave que una bloqueada.
- **La consulta del hash te dice qué es el fichero. Los logs te dicen qué hizo.**
- **Pivota desde la muestra a sus indicadores de red** (IPs y dominios de C2) y busca **todos** en los logs. Un solo acierto basta para marcarlo como "Accessed".
- **Rellena los artefactos con el tipo correcto** y mantén la nota del analista coherente con el veredicto elegido.

**Indicadores de compromiso:**

| Tipo | Valor |
|------|-------|
| Fichero | `Invoice.exe` (473 KB) |
| MD5 | `f83fb9ce6a83da58b20685c1d7e1e546` |
| IP del C2 | `92.63.8.47` |
| Host afectado | `AdamPRD` (`10.15.15.18`) |

**Mitigaciones:**

| Vector | Mitigación |
|--------|------------|
| Ejecutable disfrazado de factura | Bloquear adjuntos `.exe` en la pasarela de correo y formar a los usuarios en phishing |
| Detección sin bloqueo (`Allowed`) | Configurar la política EDR/AV para bloquear o poner en cuarentena automáticamente los hashes maliciosos conocidos |
| Tráfico C2 saliente | Filtrado de egreso y listas de bloqueo de threat intel en firewall y proxy |
| Respuesta lenta | Playbook para aislar el host en cuanto se confirme contacto con el C2 |
