---
title: "HTB Sherlock: ElectricBreeze-1"
date: 2026-11-01
draft: false
platform: "HTB Sherlock"
aliases: ["/sherlocks/htb-electricbreeze-1/"]
description: "Walkthrough del Sherlock ElectricBreeze-1 de HTB (Muy Fácil, CTI). Investigación open-source sobre Volt Typhoon (G1017) usando MITRE ATT&CK, el informe Versa Director de Lumen Black Lotus Labs, el aviso CISA AA24-038A y VirusTotal. Cubre técnicas de robo de credenciales, el web shell VersaMem (CVE-2024-39717), pivotaje de IOCs desde MITRE hasta fuentes primarias, y la estrategia de evasión Living off the Land de Volt Typhoon."
tags: ["HackTheBox", "CTI", "Very Easy", "ThreatIntelligence", "MITRE", "VoltTyphoon", "OpenSource", "sherlocks"]
categories: ["HTB Sherlocks"]
---

{{< lead >}}
Walkthrough de **ElectricBreeze-1** en Hack The Box Sherlocks. Dificultad **Very Easy**, categoría **CTI (Cyber Threat Intelligence)**. Sin ficheros que analizar — cada respuesta proviene de fuentes públicas. El reto rastrea a **Volt Typhoon** (MITRE `G1017`), un grupo patrocinado por el estado chino, desde sus técnicas de robo de credenciales hasta la **campaña del zero-day en Versa Director** (C0039, CVE-2024-39717), pivotando desde MITRE hasta el informe de Lumen Black Lotus Labs y VirusTotal para localizar la muestra del web shell **VersaMem** (`VersaTest.png`), y terminando con el aviso **CISA AA24-038A** sobre su estrategia de evasión Living off the Land.
{{< /lead >}}

{{< badge >}}HackTheBox{{< /badge >}}
{{< badge >}}CTI{{< /badge >}}
{{< badge >}}Very Easy{{< /badge >}}

---

## 🗺️ Información del Sherlock

| Campo | Valor |
|-------|-------|
| **Nombre** | ElectricBreeze-1 |
| **Categoría** | CTI (Cyber Threat Intelligence) |
| **Dificultad** | Very Easy |
| **Evidencia** | Ninguna — solo investigación open-source |
| **Sujeto** | Volt Typhoon (MITRE ATT&CK Group `G1017`) |
| **Fuentes** | MITRE ATT&CK · Lumen Black Lotus Labs · Aviso CISA AA24-038A · VirusTotal |
| **Habilidades** | Navegación por MITRE ATT&CK · lectura de informes · pivotaje de IOCs |

---

## 1. Escenario

Eres un becario de Inteligencia de Amenazas. Tu responsable te pide un informe sobre **Volt Typhoon**, un grupo patrocinado por un estado, usando el framework **MITRE ATT&CK**. No hay ficheros que analizar. Cada respuesta proviene de fuentes públicas y de las **referencias que el propio MITRE enlaza**.

> 💡 **Idea clave:** Una página de MITRE es un *punto de partida*. El detalle — fechas, hashes, líneas de comando — vive en los informes que MITRE cita al final de cada página.

---

## 2. Método

Cada pregunta sigue la misma cadena:

```
Página del Grupo MITRE  →  Página Campaña / Software  →  Referencia (Lumen, CISA)  →  VirusTotal
      G1017                     C0039, S1154                 informe original              detalles muestra
```

| Página | URL |
|--------|-----|
| Grupo | `https://attack.mitre.org/groups/G1017/` |
| Campaña | `https://attack.mitre.org/campaigns/C0039` |
| Software | `https://attack.mitre.org/software/S1154/` |
| Técnica | `https://attack.mitre.org/techniques/T1003/003/` |

---

## 3. El Grupo en MITRE ATT&CK (Tareas 1-4)

### 3.1 Tarea 1: Activo desde

La página del grupo indica que la actividad se remonta "al menos desde 2021".

✅ **Respuesta:** `2021`

### 3.2 Tarea 2: La otra técnica de robo de credenciales

En la tabla *Techniques Used* de `G1017`, bajo **T1003 OS Credential Dumping**, hay dos filas:

| ID | Nombre | Qué hizo Volt Typhoon |
|----|--------|-----------------------|
| T1003.001 | LSASS Memory | Intentó leer hashes de credenciales de la memoria de LSASS |
| **T1003.003** | **NTDS** | Usó `ntdsutil` para crear medios de instalación del controlador de dominio con nombres de usuario y hashes de contraseñas |

✅ **Respuesta:** `T1003.003`

### 3.3 Tarea 3: Base de datos objetivo

La técnica NTDS apunta a la base de datos de Active Directory, almacenada por defecto en `%SystemRoot%\NTDS\Ntds.dit` en un controlador de dominio.

> 💡 `NTDS.dit` contiene los hashes de contraseñas de **todos los usuarios del dominio**. Obtenerlo equivale prácticamente a comprometer el dominio entero.

✅ **Respuesta:** `NTDS.dit`

### 3.4 Tarea 4: Hive de registro necesario para descifrarla

Los hashes dentro de `NTDS.dit` están cifrados con la *boot key*, que se almacena en el hive **SYSTEM**. Por eso los ejemplos de MITRE para esta técnica siempre copian `NTDS.dit` **y** el hive SYSTEM juntos (p. ej. `reg save HKLM\SYSTEM`).

✅ **Respuesta:** `SYSTEM`

---

## 4. Campaña Versa Director (Tareas 5-7, 12)

La página del grupo lista las campañas atribuidas a Volt Typhoon. La relevante es **C0039 — Versa Director Zero Day Exploitation**, ejecutada desde principios de junio hasta agosto de 2024 contra servidores Versa Director (plataforma de gestión SD-WAN).

### 4.1 Tarea 5: Software utilizado

En la lista de software de la página del grupo, la única entrada relacionada con Versa es **VersaMem (S1154)**.

✅ **Respuesta:** `VersaMem`

### 4.2 Tarea 6: Tipo de malware

En la página de la campaña `C0039`, la fila de **T1505.003 Server Software Component: Web Shell** indica que la campaña desplegó VersaMem para actividad posterior.

✅ **Respuesta:** `Web shell`

### 4.3 Tarea 7: Dónde se almacenaban las credenciales capturadas

La página del software VersaMem indica que captura las credenciales de inicio de sesión de Versa Director, las cifra con AES, las codifica en Base64 y las guarda en un fichero local.

✅ **Respuesta:** `/tmp/.temp.data`

> 💡 El fichero está oculto (comienza con punto) y vive en `/tmp`. Es un indicador basado en host fiable para buscar en despliegues de Versa Director.

### 4.4 Tarea 12: Identificador CVE

Tanto la página de la campaña de MITRE como el informe de Lumen nombran el mismo fallo — una escalada de privilegios en Versa Director que permite subir ficheros maliciosos, divulgada el 22 de agosto de 2024.

✅ **Respuesta:** `CVE-2024-39717`

---

## 5. Siguiendo el Informe de Lumen (Tareas 8-11)

La única referencia en la página de VersaMem es el artículo de Lumen Black Lotus Labs *"Taking The Crossroads: The Versa Director Zero-Day Exploitation"* (27 de agosto de 2024). Documenta cómo se descubrió el malware.

### 5.1 Tarea 8: Primera muestra en VirusTotal

Lumen reporta que un fichero JAR fue subido a VirusTotal el **7 de junio de 2024**, desde Singapur, con un nombre que disfraza su tipo real:

✅ **Respuesta:** `VersaTest.png`

> 💡 Una extensión `.png` para un archivo Java es un disfraz simple. La misma técnica se usa en el exploit: el atacante sube el fichero malicioso como una "imagen" a través de la opción *Change Favicon* de la GUI de Versa.

### 5.2 Tarea 9: SHA256

El hash aparece en el pie de figura 2 del artículo de Lumen (la captura de pantalla de VirusTotal):

✅ **Respuesta:** `4bcedac20a75e8f8833f4725adfc87577c32990c3783bf6c743f14599a176c37`

### 5.3 Tarea 10: Tipo de fichero según VirusTotal

Lumen describe el fichero como un **archivo JAR** construido con Apache Maven el 3 de junio de 2024. La captura de VirusTotal en el artículo está etiquetada como `jar`.

✅ **Respuesta:** `JAR` (Java Archive)

### 5.4 Tarea 11: Valor "Created by" en el manifiesto

Abrir la muestra en VirusTotal:

```
https://www.virustotal.com/gui/file/4bcedac20a75e8f8833f4725adfc87577c32990c3783bf6c743f14599a176c37/details
```

Navegar a **Details → Manifest** (o *JAR info*) y leer la línea `Created-By`.

> 💡 El artículo de Lumen muestra otros campos del manifiesto (`Main-Class: com.versa.vnms.ui.TestMain`, versión JDK, `Built-By`) pero no imprime directamente el valor `Created-By`. La pestaña Details de VirusTotal es la fuente autorizada para esta respuesta.

---

## 6. El Aviso CISA (Tareas 13-14)

El aviso CISA **AA24-038A** (*PRC State-Sponsored Actors Compromise and Maintain Persistent Access to U.S. Critical Infrastructure*) es otra referencia listada en la página de MITRE de Volt Typhoon.

### 6.1 Tarea 13: Estrategia principal de evasión de defensas

El aviso indica que los actores utilizan principalmente técnicas de **living off the land (LOTL)**: se apoyan en herramientas ya presentes en el entorno, haciendo que su actividad se mezcle con el comportamiento normal del sistema y la red.

✅ **Respuesta:** `Living off the Land (LOTL)`

### 6.2 Tarea 14: Fichero asociado al comando de análisis de patrones de inicio de sesión

El aviso incluye un comando de PowerShell que exporta eventos de inicio de sesión exitoso (Event ID 4624) a un fichero:

```powershell
Get-EventLog security -instanceid 4624 -after [year-month-date] | fl * | Out-File 'C:\users\public\documents\user.dat'
```

CISA señala que esto sugiere interés en los patrones de autenticación de usuarios dentro de la red.

✅ **Respuesta:** `user.dat`

> 💡 Un fichero `.dat` en `C:\Users\Public\Documents` es fácil de pasar por alto. Buscar `Get-EventLog` con el ID de evento `4624` en los logs de script-block de PowerShell.

---

## 7. Resumen y Lecciones Aprendidas

**Perfil del grupo:**

| Elemento | Detalle |
|----------|---------|
| Origen | China (patrocinado por el estado) |
| Activo desde | Al menos 2021 |
| Robo de credenciales | LSASS Memory (T1003.001), NTDS (T1003.003) |
| Estrategia de evasión | Living off the Land (LOTL) |
| Campaña estudiada | Zero-day Versa Director (junio–agosto 2024) |
| Malware | VersaMem — web shell Java |
| Vulnerabilidad | CVE-2024-39717 |

**Qué aprendí:**

- **Una página de MITRE enlaza a las fuentes primarias.** Las respuestas difíciles — hashes específicos, rutas exactas de ficheros, números CVE — están en los informes que MITRE cita, no en la página del grupo. Aprender a navegar desde MITRE hasta esas referencias es la habilidad CTI central que enseña este reto.

- **Los atacantes disfrazan el malware con extensiones falsas.** `VersaTest.png` es en realidad un JAR de Java. El disfraz cumplía un doble propósito: eludir filtros simples de subida en la GUI de Versa y evitar la inspección casual. La validación del tipo de fichero por magic bytes en lugar de por extensión lo habría detectado.

- **Almacenar credenciales en un fichero antes de exfiltrarlas es un patrón común.** `/tmp/.temp.data` acumula credenciales hasta que el atacante las recoge. Cualquier EDR o monitor de integridad de ficheros que vigile `/tmp` para nuevos ficheros con punto tras un evento de inicio de sesión lo habría detectado.

- **LOTL significa que la detección debe centrarse en el comportamiento, no en las firmas.** Volt Typhoon deja casi ninguna huella de malware personalizado fuera de VersaMem. Los defensores deben establecer una línea base de uso normal de herramientas de administración (`ntdsutil`, `wevtutil`, `Get-EventLog` de PowerShell) y alertar sobre desviaciones — especialmente cuando esos comandos se ejecutan fuera de las ventanas de mantenimiento o por usuarios inesperados.

- **La cadena kill desde MITRE hasta el IOC es: Grupo → Campaña → Software → Referencia → VirusTotal.** Cada salto añade precisión. Detenerse en la página de MITRE hace perder la inteligencia accionable; seguir hasta VirusTotal da un hash que se puede meter directamente en el SIEM o EDR.

**Indicadores:**

| Tipo | Valor |
|------|-------|
| Malware | VersaMem (`S1154`) |
| Primera muestra en VT | `VersaTest.png` |
| SHA256 | `4bcedac20a75e8f8833f4725adfc87577c32990c3783bf6c743f14599a176c37` |
| Fichero de staging de credenciales | `/tmp/.temp.data` |
| Salida del análisis de logon | `C:\users\public\documents\user.dat` |
| CVE | `CVE-2024-39717` |

**Mitigaciones:**

| Comportamiento | Mitigación |
|----------------|------------|
| Exploit de Versa Director via subida de fichero | Actualizar a 22.1.4 o posterior; bloquear puertos de gestión desde Internet |
| Web shell en un servidor de gestión | Monitorizar subidas de ficheros y actividad de procesos Java; alertar sobre nuevos ficheros en `/tmp` |
| Volcado de credenciales NTDS.dit y LSASS | Credential Guard; restringir `ntdsutil` y `reg save`; alertar sobre creación de shadow copies y exportaciones del hive SYSTEM |
| Living off the land | PowerShell en modo restringido; script-block logging; línea base de herramientas de administración autorizadas |
| Recopilación de patrones de logon | Alertar sobre `Get-EventLog` o `wevtutil` consultando el Event ID 4624 |
