---
title: "LetsDefend: SOC109 - Emotet Malware Detected (1word.doc)"
date: 2026-12-13
draft: false
platform: "LetsDefend"
description: "Walkthrough de la alerta LetsDefend SOC109 - Emotet Malware Detected (Medium). Un documento Word malicioso llega a RichardPRD y la protección del endpoint lo limpia antes de que la macro termine. Confirmamos que el hash es Emotet, verificamos la cuarentena, comprobamos en los logs que nadie alcanzó el C2 y cerramos el caso como True Positive."
tags: ["LetsDefend", "SOC", "Medium", "Emotet", "Malware", "Phishing", "T1204", "BlueTeam", "blueteam"]
categories: ["LetsDefend Alerts"]
---

{{< lead >}}
Walkthrough de la alerta **SOC109 - Emotet Malware Detected** (EventID 85) de LetsDefend. Dificultad **Medium**. Un documento Word malicioso llega a una estación de trabajo y la protección del endpoint lo **limpia** antes de que la macro complete su tarea. Confirmamos que el hash es malicioso, comprobamos que el fichero quedó en cuarentena, verificamos en los logs que **nadie alcanzó el C2** y cerramos el caso como **True Positive**.
{{< /lead >}}

{{< badge >}}LetsDefend{{< /badge >}}
{{< badge >}}SOC{{< /badge >}}
{{< badge >}}Medium{{< /badge >}}

---

## 🗺️ Alert Info

| Campo | Valor |
|-------|-------|
| **Event ID** | 85 |
| **Event Time** | 2021-03-22 21:06:16 (UTC+3) |
| **Regla** | SOC109 - Emotet Malware Detected |
| **Severidad** | Medium |
| **Tipo de alerta** | Malware |
| **MITRE ATT&CK** | T1204 (User Execution) |
| **Nombre del fichero** | `1word.doc` |
| **Tamaño** | 188.95 KB |
| **Hash (MD5)** | `349d13ca99ab03869548d75b99e5a1d0` |
| **Device Action** | **Cleaned** |
| **IP de origen** | `172.16.17.45` |
| **Hostname de origen** | `RichardPRD` |

> 🔎 **Detalle clave:** `Device Action: Cleaned` significa que la protección del endpoint ya eliminó el fichero. El trabajo ahora no es "encontrar el malware", sino demostrar que no pasó nada **antes** de la limpieza.

---

## 1. Triaje de la alerta

### 1.1 ¿Qué es Emotet?

Emotet apareció hacia 2014 como troyano bancario y evolucionó después a **dropper**: entra en el equipo y luego descarga otro malware. Se propaga sobre todo mediante **correos de phishing** con adjuntos de Office maliciosos. El usuario abre el documento, habilita las macros y la macro lanza `cmd.exe` y PowerShell para descargar la carga real.

### 1.2 Qué nos dice la alerta

1. **El fichero.** `1word.doc` es un documento Word, el vehículo típico de Emotet.
2. **La técnica.** T1204 (User Execution): alguien tiene que abrir el fichero y habilitar el contenido.
3. **La acción.** `Cleaned`: la protección lo eliminó.

Aun con el fichero limpiado hay que comprobar dos cosas: que realmente es malicioso y que no contactó con su C2 antes de ser eliminado.

---

## 2. Análisis del malware

Buscamos el hash MD5 en **VirusTotal**:

```text
349d13ca99ab03869548d75b99e5a1d0
```

El hash está marcado como **malicioso** y asociado a **Emotet**. En las pestañas *Relations* y *Behavior* recopilamos los indicadores de red que contacta la muestra (IPs y URLs de C2). Los análisis públicos de esta muestra también muestran la macro ejecutando un comando PowerShell ofuscado y codificado en base64 que descarga la carga desde varias webs comprometidas.

> 🧠 **Por qué importa la lista de C2:** el veredicto malicioso del fichero prueba que la amenaza es real. La lista de C2 es lo que usamos en los logs para demostrar si tuvo éxito.

Respuesta del playbook: **Malicious**.

---

## 3. Log Management: ¿se solicitó el C2?

En **Log Management** buscamos cada indicador de C2 del paso anterior y luego acotamos a nuestro host:

```text
destination_address = <IP del C2>
raw_log contains    = <dominio o URL del C2>
source_address      = 172.16.17.45
```

Buscar también los dominios y URLs dentro de `raw_log` captura las entradas de proxy y DNS que no registran una IP en `destination_address`.

Resultado: **ningún log muestra a 172.16.17.45 contactando con alguna de las direcciones de C2**. Nadie solicitó el C2.

> ✅ **Conclusión:** el documento llegó, fue limpiado y nunca emitió beacons. La cadena de infección se cortó antes de la descarga de la carga.

Respuesta del playbook: **Not Accessed**.

---

## 4. Playbook

| Pregunta | Mi respuesta | Por qué |
|----------|--------------|---------|
| Comprobar si alguien solicitó el C2 | **Not Accessed** | Ningún tráfico del host hacia indicadores de C2 en Log Management |
| Analizar el malware | **Malicious** | VirusTotal marca el hash y lo vincula a Emotet |
| Comprobar si el malware está en cuarentena/limpiado | **Quarantined** | `Device Action: Cleaned` en la alerta |

**Indicador de amenaza:** en el paso *Define Threat Indicator* la opción por defecto (antivirus averiado o desactivado) no aplica aquí. La opción correcta es la que describe un **fichero malicioso o sospechoso**, ya que la alerta trata de un documento malicioso.

Artefactos añadidos al caso:

| Valor | Tipo | Comentario |
|-------|------|------------|
| `349d13ca99ab03869548d75b99e5a1d0` | MD5 Hash | 1word.doc malicioso (Emotet) |
| IPs / URLs de C2 de VirusTotal | IP Address / URL | Infraestructura C2 de Emotet |

Pon el `Type` correcto en cada fila: el formulario viene por defecto con *URL Address*.

---

## 5. Nota del analista y veredicto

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

**Resultado final: True Positive.** 🏁 Puntuación del playbook: 15 (100% de acierto).

> 💡 **True Positive vs. impacto:** la alerta es True Positive porque el fichero realmente era malicioso. Que fuera limpiado y nunca llegara al C2 solo reduce el **impacto**. No lo convierte en falso positivo.

---

## 6. Resumen y lecciones aprendidas

**Ruta del compromiso (detenida pronto):**

1. Un correo de phishing entrega `1word.doc` al usuario de `RichardPRD` (T1204).
2. La protección del endpoint detecta el documento con macro maliciosa y lo **limpia**.
3. La macro nunca completa su descarga PowerShell, así que no llega tráfico al C2.
4. El SOC confirma el hash, la limpieza y la ausencia de tráfico C2, y cierra la alerta como True Positive.

**SOC104 vs. SOC109:**

| | SOC104 (Invoice.exe) | SOC109 (1word.doc) |
|---|----------------------|--------------------|
| Malware | Ejecutable, ligado a ransomware Maze | Dropper con macro Word (Emotet) |
| Device Action | **Allowed** | **Cleaned** |
| En cuarentena | No | Sí |
| C2 contactado | Sí | No |
| Respuesta | Aislar el host, respuesta a incidente completa | Bloquear IOCs, monitorizar |
| Veredicto | True Positive | True Positive |

**Lo que aprendí:**

- **`Device Action` decide toda la investigación:** `Allowed` implica asumir compromiso, `Cleaned` implica demostrar que se detuvo a tiempo.
- **Un fichero limpiado sigue necesitando revisión de logs.** La limpieza pudo producirse después de que la macro ya se hubiera ejecutado.
- **Revisa todos los indicadores de C2** (IPs, dominios y URLs), incluidos los ocultos en el PowerShell decodificado, no solo el primero.
- **Un True Positive no requiere un host comprometido.** No confundas "detectado y detenido" con "falsa alarma".

**Indicadores de compromiso:**

| Tipo | Valor |
|------|-------|
| Fichero | `1word.doc` (188.95 KB) |
| MD5 | `349d13ca99ab03869548d75b99e5a1d0` |
| Host afectado | `RichardPRD` (`172.16.17.45`) |

**Mitigaciones:**

| Vector | Mitigación |
|--------|------------|
| Correo de phishing con adjunto Word | Filtrado en la pasarela de correo y sandboxing de adjuntos Office |
| Macros habilitadas por el usuario | Bloquear macros de Internet por GPO y mantener la Vista protegida |
| Macro lanzando `cmd.exe` y PowerShell | Reglas EDR para Office lanzando intérpretes de scripts, logging de PowerShell |
| Tráfico C2 saliente | Filtrado de egreso y listas de bloqueo de threat intel en proxy y firewall |
