---
title: "LetsDefend: SOC104 - Malware Detected (winrar600.exe)"
date: 2026-12-13
draft: false
platform: "LetsDefend"
description: "Walkthrough de la alerta LetsDefend SOC104 - Malware Detected, EventID 84 (Easy, severidad Medium). La regla marca winrar600.exe, descargado y permitido en SusieHost. Analizamos el hash, revisamos qué hace el fichero y concluimos que es un Falso Positivo: el instalador legítimo de WinRAR."
tags: ["LetsDefend", "SOC", "Easy", "Malware", "FalsePositive", "WinRAR", "T1204", "BlueTeam", "blueteam"]
categories: ["LetsDefend Alerts"]
---

{{< lead >}}
Walkthrough de la alerta **SOC104 - Malware Detected** (EventID 84) de LetsDefend. Dificultad **Easy**. La regla marca un ejecutable llamado `winrar600.exe` que fue descargado y permitido en una estación de trabajo. Analizamos el hash, revisamos qué hace el fichero y concluimos que es un **Falso Positivo**: el instalador legítimo de WinRAR.
{{< /lead >}}

{{< badge >}}LetsDefend{{< /badge >}}
{{< badge >}}SOC{{< /badge >}}
{{< badge >}}Easy{{< /badge >}}

---

## 🗺️ Alert Info

| Campo | Valor |
|-------|-------|
| **Event ID** | 84 |
| **Event Time** | 2021-03-21 13:04:51 (UTC+3) |
| **Regla** | SOC104 - Malware Detected |
| **Severidad** | Medium |
| **Tipo de alerta** | Malware |
| **MITRE ATT&CK** | T1204 (User Execution) |
| **Nombre del fichero** | `winrar600.exe` |
| **Tamaño** | 2.95 MB |
| **Hash (MD5)** | `c74862e16bcc2b0e02cadb7ab14e3cd6` |
| **Device Action** | **Allowed** |
| **IP de origen** | `172.16.17.5` |
| **Hostname de origen** | `SusieHost` |

> 🔎 **Detalle clave:** `Device Action: Allowed` significa que no se bloqueó ni se puso en cuarentena nada. Con una alerta de malware `Allowed` el fichero pudo ejecutarse, así que siempre verificamos el fichero antes de decidir.

---

## 1. Triaje de la alerta

### 1.1 Qué dice la alerta

El host `SusieHost` (`172.16.17.5`) tiene un fichero llamado `winrar600.exe` y la acción del dispositivo fue `Allowed`. La regla saltó por el ejecutable (T1204, User Execution).

### 1.2 Observaciones iniciales

1. **El nombre es el de un producto y versión conocidos**: WinRAR 6.00, no una cadena aleatoria ni un nombre hecho para parecer un documento.
2. **El tamaño es plausible.** Unos 2.95 MB encajan con un instalador de software.
3. **La actividad está ligada a una acción del usuario.** Un instalador que un usuario descarga y ejecuta encaja con una instalación normal de software.

Nada de esto prueba que el fichero esté limpio, así que comprobamos el hash.

---

## 2. Análisis del malware

Buscamos el hash del fichero en **VirusTotal**:

```text
MD5     c74862e16bcc2b0e02cadb7ab14e3cd6
SHA-256 aff4bb9b15bccff67a112a7857d28d3f2f436e2e42f11be14930fe496269d573
```

VirusTotal identifica el fichero como el **instalador de WinRAR**. No hay detecciones maliciosas relevantes: los motores principales lo reportan como no detectado, y una detección aislada de baja confianza, si existe, es un falso positivo típico de un instalador muy extendido.

En la pestaña *Relations*, el comportamiento es el esperable de un paquete de instalación de WinRAR:

- Contiene componentes de WinRAR como `WinRAR.exe`, `Rar.exe`, `UnRAR.exe` y `Uninstall.exe`.
- Crea accesos directos de Windows para el programa.
- Los hosts contactados son infraestructura general, sin C2 sospechoso.

> 🧠 **Por qué importa:** una detección te dice que un fichero coincidió con una regla. Reputación más comportamiento te dicen qué es en realidad. Un instalador que descomprime su propio programa y crea accesos directos es normal.

Respuesta del playbook: **Non-malicious**.

---

## 3. Comprobación de cuarentena

El playbook pregunta si el malware fue puesto en cuarentena o limpiado. La alerta muestra `Device Action: Allowed`, así que el fichero **no fue puesto en cuarentena**.

Como el fichero es legítimo, ese es el estado correcto: no hay nada que poner en cuarentena ni motivo para aislar el host.

Respuesta del playbook: **Not Quarantined**.

---

## 4. Artefactos

Registramos los indicadores analizados, usando el tipo correcto para cada uno:

| Valor | Tipo | Comentario |
|-------|------|------------|
| `c74862e16bcc2b0e02cadb7ab14e3cd6` | MD5 Hash | winrar600.exe, instalador oficial de WinRAR |
| `aff4bb9b15bccff67a112a7857d28d3f2f436e2e42f11be14930fe496269d573` | SHA-256 Hash | winrar600.exe, instalador oficial de WinRAR |

> ⚠️ **Cuidado con el tipo de hash.** La alerta da un MD5 y el enlace de VirusTotal usa el SHA-256. Si el tipo no coincide con el valor, el artefacto queda mal registrado.

---

## 5. Nota del analista y veredicto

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

**Resultado final: False Positive.** 🏁 Puntuación del playbook: 10 (100% de acierto).

> 💡 **Sin contención:** el fichero es software legítimo, así que aislar el host solo molestaría al usuario.

---

## 6. Limitaciones y puntos abiertos

- **Telemetría del endpoint.** Si el agente del endpoint en `SusieHost` no estaba reportando, no pudimos verificar si el instalador se ejecutó. El veredicto descansa entonces en la reputación y el comportamiento del fichero, no en la actividad del host.
- **Momento del escaneo.** VirusTotal muestra la reputación del fichero hoy, que puede diferir de la de 2021.

**Recomendaciones:**

1. No se requiere contención.
2. Restaurar la telemetría del endpoint en el host si el agente estaba caído.
3. Si la política restringe el software no aprobado, informar al usuario o a IT. Si no, tratar la instalación como permitida.
4. Ajustar la regla para reducir ruido con instaladores de confianza de sitios de fabricantes.

---

## 7. Resumen y lecciones aprendidas

**Ruta del evento:**

1. El usuario descarga el instalador oficial de WinRAR en el navegador.
2. La regla de malware marca el ejecutable porque se descargó y se permitió (T1204).
3. El analista comprueba el hash en VirusTotal, revisa el comportamiento del fichero y confirma que es el instalador legítimo.
4. Al no haber nada malicioso que poner en cuarentena, la alerta se cierra como Falso Positivo.

**Lo que aprendí:**

- **`Allowed` es un motivo para investigar, no un veredicto.** El hash y el comportamiento deciden.
- **Que un solo motor marque un instalador popular es una evidencia débil.** Mira quién lo detecta, cuántos lo hacen y qué hace realmente el fichero.
- **Los instaladores sueltan ficheros, crean accesos directos y descomprimen componentes de forma legítima,** así que esos comportamientos por sí solos no indican malware.
- **Cuando no hay nada malicioso, "Not Quarantined" es la respuesta correcta del playbook.**
- **Usa el tipo de hash correcto en cada artefacto** y haz que el veredicto elegido coincida con la nota del analista.

**Indicadores analizados:**

| Tipo | Valor |
|------|-------|
| Fichero | `winrar600.exe` (2.95 MB) |
| MD5 | `c74862e16bcc2b0e02cadb7ab14e3cd6` |
| SHA-256 | `aff4bb9b15bccff67a112a7857d28d3f2f436e2e42f11be14930fe496269d573` |
| Host | `SusieHost` (`172.16.17.5`) |

**Reducir el ruido:**

| Causa | Mejora |
|-------|--------|
| La regla alerta con cualquier ejecutable permitido | Allowlist de hashes de instaladores conocidos de fabricantes de confianza |
| Detección basada en un solo motor | Exigir varios motores o enriquecer con reputación del fichero antes de alertar |
| Instalaciones benignas repetidas | Documentar el software verificado de fabricantes para cerrar antes alertas futuras |
