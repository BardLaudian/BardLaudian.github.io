---
title: "LetsDefend: SOC119 - Proxy - Malicious Executable File Detected"
date: 2026-12-13
draft: false
platform: "LetsDefend"
description: "Walkthrough de la alerta LetsDefend SOC119 - Proxy - Malicious Executable File Detected (Easy, severidad Medium). El proxy marca a un usuario descargando desde win-rar.com. Analizamos la URL, la IP de destino y los logs de alrededor, y concluimos que es un Falso Positivo: una descarga normal de software legítimo."
tags: ["LetsDefend", "SOC", "Easy", "Proxy", "FalsePositive", "WinRAR", "T1204", "BlueTeam", "blueteam"]
categories: ["LetsDefend Alerts"]
---

{{< lead >}}
Walkthrough de la alerta **SOC119 - Proxy - Malicious Executable File Detected** (EventID 83) de LetsDefend. Dificultad **Easy**. El proxy marca a un usuario descargando un ejecutable desde `win-rar.com`. Analizamos la URL, la IP de destino y la actividad alrededor de la petición, y concluimos que es un **Falso Positivo**: una descarga normal de software legítimo.
{{< /lead >}}

{{< badge >}}LetsDefend{{< /badge >}}
{{< badge >}}SOC{{< /badge >}}
{{< badge >}}Easy{{< /badge >}}

---

## 🗺️ Alert Info

| Campo | Valor |
|-------|-------|
| **Event ID** | 83 |
| **Event Time** | 2021-03-21 13:02:11 (UTC+3) |
| **Regla** | SOC119 - Proxy - Malicious Executable File Detected |
| **Severidad** | Medium |
| **Tipo de alerta** | Proxy |
| **MITRE ATT&CK** | T1204 (User Execution) |
| **Usuario** | Susie |
| **User Agent** | Chrome - Windows |
| **URL solicitada** | `https://www.win-rar.com/postdownload.html?&L=0&Version=32bit` |
| **Device Action** | Allowed |
| **IP de origen** | `172.16.17.5` |
| **Hostname de origen** | `SusieHost` |
| **IP de destino** | `51.195.68.163` |
| **Hostname de destino** | `win-rar.com` |

> 🔎 **Detalle clave:** es una alerta de **proxy**, no una detección de endpoint. La regla salta por lo que ve el proxy (la descarga de un ejecutable), así que lo primero es decidir si el origen de esa descarga es de confianza.

---

## 1. Triaje de la alerta

### 1.1 Qué dice la alerta

El usuario `Susie` en `SusieHost` navegó a la página de descarga de WinRAR usando **Chrome en Windows**. El proxy permitió la petición y la regla saltó por una petición que lleva a un fichero ejecutable (T1204, User Execution).

### 1.2 Observaciones iniciales

1. **El destino es el sitio de un fabricante conocido**, `win-rar.com`, no una IP directa ni un dominio aleatorio.
2. **La URL es una página normal**, `postdownload.html`, con parámetros simples de idioma y versión (`L=0`, `Version=32bit`). No hay codificación, cadena de redirecciones ni ofuscación.
3. **La acción la inició el usuario.** Una petición de navegador con un user agent real, no un script ni un proceso desconocido.

Nada de esto prueba aún nada, así que lo validamos punto por punto.

---

## 2. Análisis de URL e IP

### 2.1 Dominio

`win-rar.com` es el sitio oficial de **win.rar GmbH**, el fabricante de WinRAR. Es un dominio consolidado, registrado desde hace décadas.

### 2.2 IP de destino

`51.195.68.163` resuelve a `win-rar.com` y está alojada en **OVH**, un proveedor de hosting legítimo y habitual. La IP coincide con la infraestructura del propio fabricante.

### 2.3 Threat intelligence

Enviamos la URL y la IP a **VirusTotal**:

| Indicador | Resultado |
|-----------|-----------|
| `https://www.win-rar.com/postdownload.html?&L=0&Version=32bit` | Sin detecciones maliciosas |
| `51.195.68.163` | Sin detecciones maliciosas |

La URL es una **página HTML**, no un ejecutable. La regla saltó por el *contexto de descarga* de la petición, no por contenido malicioso.

### 2.4 Contraste con urlscan.io

Una segunda fuente ayuda a confirmar la reputación: urlscan.io muestra la misma IP de destino, un proveedor de hosting OVH, un dominio registrado en 2001, un certificado TLS válido y ninguna clasificación maliciosa.

### 2.5 Las puntuaciones de sandbox necesitan contexto

Si consultas servicios de sandbox como Hybrid Analysis, una puntuación alta no es un veredicto por sí sola. Mide *comportamiento* en un sandbox (escrituras de ficheros, scripts, llamadas de red), y una página de descarga normal hace todo eso. Compárala con las fuentes de reputación y revisa qué indicadores la dispararon: los genéricos, como "queries process information", son una evidencia débil.

> 🧠 **Por qué importa:** la regla está pensada para detectar malware entregado como ficheros `.exe`. Una reputación limpia tanto de la URL como de la IP, más un dominio oficial del fabricante, elimina la razón de ser de la regla.

Respuesta del playbook: **Non-malicious**.

---

## 3. Revisión de logs

### 3.1 Log Management

Buscamos en **Log Management** el dominio y el host alrededor de la hora de la alerta:

```text
raw_log contains = win-rar.com
source_address   = 172.16.17.5
time range       = 2021-03-21 13:00 -> 13:30 (UTC+3)
```

El log de proxy que coincide con la alerta muestra:

| Campo | Valor |
|-------|-------|
| Proceso | `chrome.exe` |
| Proceso padre | `explorer.exe` |
| Método | GET |
| Puerto | 443 (HTTPS) |
| Device action | Allowed |

Chrome se lanzó desde Explorer e hizo un `GET` simple: un usuario haciendo clic en un navegador, no un script ni un proceso desconocido.

> 🧩 **Empareja los logs con la alerta.** Otros logs del mismo dominio pueden pertenecer a otro host, usuario o fecha. Comprueba IP de origen, URL, método y acción antes de usar un log como evidencia.

### 3.2 Revisión del endpoint

En `SusieHost` abrimos las pestañas de *Endpoint Security* (Processes, Browser History, Network Action, Terminal History).

Si el agente está caído, **no hay telemetría del host**, y "no se encontró nada sospechoso" no equivaldría a "el endpoint se revisó y está limpio". En ese caso el veredicto descansa en la evidencia de URL, IP y logs de proxy de arriba, y la laguna se registra en la sección de limitaciones.

> ✅ **Conclusión:** el log de proxy muestra una petición normal de navegador a una página legítima del fabricante, y nada en los datos de red ni de reputación parece malicioso.

---

## 4. Artefactos

Incluso en un falso positivo registramos los indicadores analizados:

| Valor | Tipo | Comentario |
|-------|------|------------|
| `https://www.win-rar.com/postdownload.html?&L=0&Version=32bit` | URL Address | Página oficial de descarga de WinRAR |
| `51.195.68.163` | IP Address | OVH, infraestructura oficial de win-rar.com |
| `win-rar.com` | Domain | Dominio legítimo del fabricante |

Pon el `Type` correcto en cada fila: el formulario viene por defecto con *URL Address*.

---

## 5. Nota del analista y veredicto

```text
Alert SOC119 - Proxy - Malicious Executable File Detected (EventID 83). User Susie
(host SusieHost, 172.16.17.5) requested
https://www.win-rar.com/postdownload.html?&L=0&Version=32bit using Chrome on
Windows. The destination 51.195.68.163 (win-rar.com) belongs to the official
WinRAR vendor (win.rar GmbH) and is hosted at OVH. VirusTotal shows no malicious
detections for the URL and the IP. Log Management and endpoint activity show no
suspicious processes or malicious network traffic after the download. The rule
triggered only because the proxy saw an executable download (T1204), which here
is a user-initiated download of legitimate software. Verdict: False Positive. No
containment needed. Recommendation: whitelist the official win-rar.com download
page for this rule to reduce noise.
```

**Resultado final: False Positive.** 🏁 Puntuación del playbook: 5 (100% de acierto).

> 💡 **Sin contención:** con un origen legítimo, una reputación limpia y ninguna actividad posterior, aislar el host solo molestaría al usuario.

---

## 6. Limitaciones y puntos abiertos

- **Telemetría del endpoint.** Si el agente de `SusieHost` estaba caído, no pudimos verificar qué se descargó ni si se ejecutó. Dilo explícitamente en lugar de afirmar que el host estaba limpio.
- **Sin hash de fichero en esta alerta.** Una alerta de proxy lleva una URL, no un fichero. Si una segunda alerta (por ejemplo, una detección de malware del instalador descargado) saltó en el mismo host minutos después, correlaciona ambas por host y URL, ya que pueden describir la misma descarga.
- **Escaneos históricos vs. actuales.** Las herramientas de reputación muestran el sitio tal como es hoy, no como era en el momento de la alerta.

**Recomendaciones:**

1. No se requiere contención.
2. Restaurar la telemetría del endpoint en el host si el agente estaba caído.
3. Ajustar la regla para reducir ruido en descargas de fabricantes de confianza.

---

## 7. Resumen y lecciones aprendidas

**Ruta del evento:**

1. Susie abre la página oficial de descarga de WinRAR en Chrome.
2. El proxy permite la petición y la regla la marca como descarga de ejecutable (T1204).
3. El analista comprueba el dominio, la IP y la URL, y revisa los logs de alrededor.
4. Todo está limpio, así que la alerta se cierra como Falso Positivo.

**Lo que aprendí:**

- **Una alerta de proxy te dice a qué *se parece* el tráfico, no qué *es*.** Valida el origen antes de asumir malicia.
- **Mira el panorama completo:** propiedad del dominio, hosting de la IP, reputación de URL e IP, y qué hizo el host después.
- **Registrar artefactos sigue valiendo la pena en un falso positivo,** porque documenta lo que se verificó.
- **Asegúrate de que el veredicto que seleccionas al cerrar el caso coincide con tu nota de analista.**

**Indicadores analizados:**

| Tipo | Valor |
|------|-------|
| URL | `https://www.win-rar.com/postdownload.html?&L=0&Version=32bit` |
| IP | `51.195.68.163` (OVH) |
| Dominio | `win-rar.com` |
| Host / usuario | `SusieHost` (`172.16.17.5`) / `Susie` |

**Reducir el ruido:**

| Causa | Mejora |
|-------|--------|
| La regla salta con cualquier descarga de ejecutable | Añadir una allowlist de dominios de fabricantes de confianza como `win-rar.com` |
| Alerta basada solo en el tipo de fichero | Enriquecer con reputación y categoría del dominio antes de alertar |
| Tiempo de analista gastado en descargas benignas | Documentar la URL verificada del fabricante para cerrar antes alertas idénticas futuras |
