---
title: "HTB Sherlock: Baggage"
date: 2026-10-15
draft: false
platform: "HTB Sherlock"
aliases: ["/sherlocks/htb-baggage/"]
description: "Walkthrough del Sherlock Baggage de HTB (Muy Fácil, DFIR). Triaje KAPE de PROD-WORKSTATIO. Uso de ShellBags, UserAssist y TypedPaths para reconstruir cómo el atacante descargó Everything.exe, exploró carpetas sensibles, accedió a un recurso de red y preparó datos para exfiltración — todo a partir de hives de registro."
tags: ["HackTheBox", "DFIR", "Very Easy", "ShellBags", "UserAssist", "TypedPaths", "KAPE", "Forensics", "Registry", "sherlocks"]
categories: ["HTB Sherlocks"]
---

{{< lead >}}
Walkthrough de **Baggage** en Hack The Box Sherlocks. Dificultad **Very Easy**, categoría **DFIR**. Solo disponemos de los hives de registro recopilados con KAPE (`RegistryHivesUser`) de `PROD-WORKSTATIO`. Sin MFT, sin registros de eventos, sin Prefetch. Todo se reconstruye a partir de **ShellBags**, **UserAssist** y **TypedPaths**, una vez reproducidos los transaction logs del registro. La ventana de ataque de 10 minutos incluye: descarga y ejecución de **Everything** (voidtools) desde un ZIP, exploración de una bóveda de contraseñas y documentos sensibles, acceso a `\\Prod-ns-2\prodshare`, preparación de `Dam Construction Engineer Plans.zip` en `Pictures\a` y compresión del paquete para exfiltración.
{{< /lead >}}

{{< badge >}}HackTheBox{{< /badge >}}
{{< badge >}}DFIR{{< /badge >}}
{{< badge >}}Very Easy{{< /badge >}}

---

## 🗺️ Información del Sherlock

| Campo | Valor |
|-------|-------|
| **Nombre** | Baggage |
| **Categoría** | DFIR (Digital Forensics & Incident Response) |
| **Dificultad** | Very Easy |
| **Evidencia** | Triaje KAPE (target `RegistryHivesUser`) de `PROD-WORKSTATIO` |
| **Cuenta comprometida** | `steve` |
| **Técnicas** | ShellBags · UserAssist · TypedPaths · transaction logs del registro · preparación y exfiltración de datos |

---

## 1. Escenario y Evidencia

La cuenta de un empleado en una estación de trabajo de producción fue comprometida. El atacante la usó para descargar una herramienta, explorar los ficheros del usuario, acceder a un recurso de red y empaquetar datos para exfiltrarlos.

Solo disponemos de los **hives de registro** recopilados con KAPE, no de una imagen completa del disco. Sin registros de eventos, sin MFT, sin Prefetch. Todo hay que inferirlo a partir de lo que Windows registra sobre el *comportamiento del usuario* en el registro.

### 1.1 Qué nos dicen los logs de KAPE

`ConsoleLog.txt` muestra cómo se recopiló la evidencia:

```
Command line: --tsource C: --tdest C:\Windows\Temp\artifacts --tflush --target RegistryHivesUser --gui
System info: Machine name: PROD-WORKSTATIO, 64-bit: true, User: admin OS: "Windows10" (10.0.22621)
Found 18 files ... Copied 18 out of 18 files in 3.5201 seconds
```

`CopyLog.csv` lista los 18 ficheros con sus hashes SHA1. Los ficheros con `DeferredCopy = True` (el `NTUSER.DAT`, `UsrClass.dat` y `.LOG1/.LOG2` de los usuarios con sesión abierta) estaban bloqueados por el SO, así que KAPE los copió en un segundo pase.

> 💡 **Hallazgo clave:** La recopilación la ejecutó `admin` a las ~07:53 UTC. Esa es la cuenta del respondedor. La actividad que nos interesa pertenece a **`steve`**.

### 1.2 Artefactos utilizados

| Artefacto | Fichero | Qué nos dice |
|-----------|---------|--------------|
| **UserAssist** | `NTUSER.DAT` | Programas lanzados desde el Explorador, con contador de ejecuciones y hora |
| **TypedPaths** | `NTUSER.DAT` | Rutas tecleadas en la barra de direcciones del Explorador |
| **ShellBags** | `UsrClass.dat` | Carpetas que el usuario abrió en el Explorador, incluidos recursos de red y ZIPs |
| **Transaction logs** | `.LOG1` / `.LOG2` | Cambios recientes en el registro aún no escritos al hive |

---

## 2. Herramientas y Método

Trabajo en Linux con Python y [`regipy`](https://github.com/mkorman90/regipy). ShellBags Explorer y Registry Explorer de Zimmerman dan los mismos resultados en Windows.

```bash
pip install regipy libfwsi-python libfwps-python
```

### 2.1 Reproducir los transaction logs primero

Un sistema en vivo guarda las escrituras recientes en `.LOG1` y `.LOG2`. Saltarse este paso puede hacer que **perdamos la actividad más reciente** — precisamente la del atacante.

```python
from regipy.recovery import apply_transaction_logs

U = "Users/steve/AppData/Local/Microsoft/Windows/"
apply_transaction_logs(U + "UsrClass.dat", U + "UsrClass.dat.LOG2", None,
                       restored_hive_path="UsrClass_rec.DAT")
```

```
('UsrClass_rec.DAT', 52)   # 52 páginas sucias aplicadas
```

> 💡 Para `steve`, `UsrClass.dat.LOG1` está vacío (0 bytes), así que solo se pasó `LOG2`. Lo mismo se hizo con `NTUSER.DAT`.

### 2.2 Ejecutar los plugins

```bash
regipy-plugins-run -p user_assist              -o steve_userassist.json NTUSER_rec.DAT
regipy-plugins-run -p typed_paths              -o steve_typed.json      NTUSER_rec.DAT
regipy-plugins-run -p usrclass_shellbag_plugin -o steve_shellbags.json  UsrClass_rec.DAT
```

> 💡 **Cómo leer los tiempos de ShellBag:** cada carpeta tiene su propia clave de registro. El **tiempo de última escritura de esa clave** es la última vez que el usuario interactuó con esa carpeta en el Explorador. Los valores `Created/Modified/Accessed` almacenados *dentro* del item son los timestamps del sistema de ficheros de la carpeta — no indican cuándo la exploró el atacante.

Todos los tiempos siguientes están en **UTC**.

---

## 3. Ejecución de la Herramienta del Atacante (Tareas 1-2)

### 3.1 Tarea 1: Archivo descargado por la cuenta comprometida

UserAssist muestra que `steve` abrió Edge y luego ejecutó un programa directamente desde un ZIP:

| Hora (UTC) | Entrada UserAssist | Ejecuciones |
|------------|-------------------|-------------|
| 07:24:21 | `MicrosoftTeams_8wekyb3d8bbwe!MicrosoftTeams` | 2 |
| 07:25:08 | `MSEdge` | 1 |
| 07:26:57 | `...\Temp\Temp1_Everything-1.4.1.1028.x64.zip\everything.exe` | 1 |

Los ShellBags muestran de dónde vino el fichero:

```
My Computer\Downloads\1.zip                       (creado 07:25:48)
...\AppData\Local\Temp\Temp1_1.zip\1\Everything-1.4.1.1028.x64.zip
```

`Temp1_<nombre>.zip` es la carpeta que el Explorador crea al **abrir un ZIP haciendo doble clic**. El usuario descargó `1.zip` a `Downloads` con Edge y lo abrió. Dentro había un segundo archivo con la herramienta.

> 💡 **Hallazgo clave:** El archivo que llegó a `Downloads` es **`1.zip`**. Contenía `Everything-1.4.1.1028.x64.zip`.

✅ **Respuesta:** `1.zip`

### 3.2 Tarea 2: Utilidad utilizada para buscar datos sensibles

La entrada de UserAssist de la Tarea 1 lo responde. `everything.exe` se ejecutó desde dentro del ZIP a las 07:26:57. Se trata de **Everything** de voidtools — una herramienta de búsqueda de ficheros por nombre extremadamente rápida que indexa el disco completo en segundos. Los atacantes la prefieren porque nunca se instala, no deja artefacto de instalador.

> 💡 El programa se ejecutó **desde una carpeta temporal** y nunca se instaló. Ejecutar ejecutables desde `%TEMP%` es un indicador clásico de herramienta traída por el atacante.

✅ **Respuesta:** `Everything` (`everything.exe`, versión 1.4.1.1028 x64)

---

## 4. Descubrimiento de Ficheros Sensibles (Tareas 3-4)

Tras lanzar la herramienta, `steve` abrió tres carpetas en `Documents`:

| Última escritura clave ShellBag (UTC) | Carpeta |
|--------------------------------------|---------|
| 07:28:49.014 | `OnePassword MasterPass` |
| 07:29:34.882 | `Engineers Tab` |
| 07:31:05.130 | `OT Station 3 internal VPN` |

El orden MRU de la clave padre es `2-1-0`, lo que significa que la carpeta VPN fue la última en abrirse. El tiempo de su propia clave coincide exactamente con el tiempo de última escritura del padre.

### 4.1 Tarea 3: Cuándo se accedió a la carpeta VPN

> 💡 **Atención:** El item de la carpeta también almacena `Modified: 07:11:50`. Eso es cuando el autor del laboratorio creó la carpeta, no cuando el atacante la exploró. El tiempo de última escritura de la clave es el valor correcto.

✅ **Respuesta:** `2025-09-03 07:31:05` UTC

### 4.2 Tarea 4: Directorio que contenía las contraseñas de la víctima

✅ **Respuesta:** `OnePassword MasterPass`

---

## 5. Acceso al Recurso de Red (Tareas 5-8)

### 5.1 Tarea 5: Ruta UNC del recurso de red

Dos artefactos coinciden. La clave **TypedPaths** de `steve` (última escritura 07:34:52):

```
url1 = \\Prod-ns-2\prodshare
url2 = Documents
```

Y los ShellBags bajo `Computers and Devices`:

```
Computers and Devices\Prod-ns-2 (07:32:23)
  \\Prod-ns-2\prodshare
    Construction 2027 (07:34:04)
```

✅ **Respuesta:** `\\Prod-ns-2\prodshare`

### 5.2 Tarea 6: Cuándo está planificada la construcción de la presa

La única carpeta que el atacante abrió dentro del recurso se llama `Construction 2027`.

✅ **Respuesta:** `2027`

### 5.3 Tarea 7: Archivo comprimido en el recurso de red

Un archivo aparece más tarde en los ShellBags, dentro de la carpeta que el Explorador creó al abrir el ZIP de preparación:

```
...\Temp\Temp1_a.zip\a\Dam Construction Engineer Plans.zip
```

Su timestamp interno es `2024-02-16 12:35:02` — muy anterior al ataque. Es el fichero original del recurso de red que fue copiado a la carpeta de preparación.

✅ **Respuesta:** `Dam Construction Engineer Plans.zip`

### 5.4 Tarea 8: Cuándo se accedió al archivo

La clave de `Dam Construction Engineer Plans.zip` dentro de `Temp1_a.zip\a` se escribió por última vez a las **07:34:40.789**.

> 💡 El atacante estaba explorando `Construction 2027` en el recurso a las **07:34:04**, y el ZIP de preparación se abrió a las **07:34:40**. La clave del archivo da 07:34:40. Si la plataforma lo rechaza, prueba con `07:34:04` (última vez que se tocó la carpeta del recurso).

✅ **Respuesta:** `2025-09-03 07:34:40` UTC

---

## 6. Preparación y Exfiltración (Tareas 9-10)

### 6.1 Tarea 9: Carpeta de preparación (staging)

El nodo `Pictures` tiene dos hijos:

| Item | Creado (UTC) | Significado |
|------|--------------|-------------|
| `a` (carpeta) | 07:33:16 | Carpeta de preparación, creada antes de explorar el recurso |
| `a.zip` | 07:34:24 | La carpeta comprimida |

Windows mapea `My Computer\Pictures` al perfil del usuario — en este caso, `steve`.

✅ **Respuesta:** `C:\Users\steve\Pictures\a`

### 6.2 Tarea 10: Cuándo se accedió al archivo de exfiltración

La clave ShellBag de `a.zip` se escribió por última vez a las **07:34:32.626**. Sus hijos (contenido explorado) siguieron a las 07:34:37.830, y la vista extraída `Temp1_a.zip` a las 07:34:40.789.

> 💡 `a.zip` se creó a las 07:34:24 y se abrió 8 segundos después. El atacante verificó el contenido antes de salir.

✅ **Respuesta:** `2025-09-03 07:34:32` UTC

---

## 7. Línea de Tiempo Reconstruida

| Hora (UTC) | Evento | Fuente |
|------------|--------|--------|
| 07:24:21 | Microsoft Teams lanzado | UserAssist |
| 07:25:08 | Edge lanzado | UserAssist |
| 07:25:48 | `1.zip` creado en `Downloads` | ShellBags |
| 07:26:23 | `1.zip` abierto (`Temp1_1.zip`) | ShellBags |
| 07:26:57 | `everything.exe` ejecutado desde el ZIP | UserAssist |
| 07:28:49 | `OnePassword MasterPass` abierto | ShellBags |
| 07:29:34 | `Engineers Tab` abierto | ShellBags |
| 07:31:05 | `OT Station 3 internal VPN` abierto | ShellBags |
| 07:32:23 | `\\Prod-ns-2` explorado | ShellBags |
| 07:33:16 | Carpeta de staging `Pictures\a` creada | ShellBags |
| 07:34:04 | `\\Prod-ns-2\prodshare\Construction 2027` abierto | ShellBags |
| 07:34:24 | `a.zip` creado | ShellBags |
| 07:34:32 | `a.zip` abierto | ShellBags |
| 07:34:40 | `Dam Construction Engineer Plans.zip` visto dentro de `Temp1_a.zip` | ShellBags |
| 07:53:05 | Recopilación KAPE por `admin` | ConsoleLog |

---

## 8. Resumen y Lecciones Aprendidas

**Cadena de compromiso:**

1. El atacante, usando la cuenta de `steve`, descargó `1.zip` con Edge.
2. Ejecutó **Everything** desde dentro del ZIP para buscar ficheros rápidamente en el disco.
3. Abrió carpetas con una bóveda de contraseñas, notas de ingeniería y una configuración VPN.
4. Accedió a `\\Prod-ns-2\prodshare` y abrió `Construction 2027`.
5. Copió `Dam Construction Engineer Plans.zip` en `Pictures\a`, lo comprimió en `a.zip` y verificó el resultado.

**Qué aprendí:**

- **Los ShellBags demuestran que una carpeta fue abierta en el Explorador, incluso si la carpeta o el ZIP se borraron después.** La clave de registro persiste mucho después de que el fichero desaparezca.

- **`Temp1_<nombre>.zip` es un indicador fiable de que un ZIP fue abierto con doble clic.** El Explorador crea esta carpeta automáticamente; aparece en ShellBags aunque el ZIP se borrara después.

- **Siempre hay que reproducir `.LOG1/.LOG2` antes de analizar un hive recopilado en vivo.** La actividad más reciente — incluidos los últimos pasos del atacante — vive en los transaction logs, no en el hive base. Saltárselos puede significar perderse el ataque completo.

- **Los timestamps almacenados *dentro* de un shell item son los tiempos del sistema de ficheros.** No dicen nada sobre cuándo el atacante exploró la carpeta. Usar el **tiempo de última escritura de la clave** para reconstruir la actividad del usuario.

- **Los atacantes usan herramientas legítimas para evitar la detección del antivirus.** Everything es una utilidad firmada y conocida. El único indicador sospechoso fue ejecutarla desde `%TEMP%` sin instalación previa. El allow-listing de aplicaciones habría bloqueado la ejecución por completo.

**Indicadores de Compromiso:**

| Tipo | Valor |
|------|-------|
| Archivo | `1.zip` |
| Herramienta | `everything.exe` (Everything 1.4.1.1028 x64) |
| Carpeta de staging | `C:\Users\steve\Pictures\a` |
| Archivo de exfiltración | `C:\Users\steve\Pictures\a.zip` |
| Recurso de red | `\\Prod-ns-2\prodshare` |
| Fichero robado | `Dam Construction Engineer Plans.zip` |

**Mitigaciones:**

| Vector de ataque | Mitigación |
|------------------|------------|
| Herramienta descargada y ejecutada desde `%TEMP%` | Allow-listing de aplicaciones (WDAC / AppLocker); bloquear ejecución desde `%TEMP%` |
| Contraseña maestra de bóveda en carpeta sin cifrar | No guardar contraseñas maestras en ficheros; usar claves hardware y MFA |
| Acceso amplio al recurso de producción | Principio de mínimo privilegio y ACLs por proyecto en `prodshare` |
| Copia masiva y compresión de datos tras acceso al recurso | Reglas DLP; alertas en EDR para creación de ZIPs tras acceso a recursos compartidos |
| Notas sensibles y perfiles VPN en `Documents` sin cifrar | Cifrado en reposo; guardar perfiles VPN en un gestor de secretos gestionado |
| Visibilidad insuficiente | Habilitar auditoría de línea de comandos y acceso a ficheros; enviar logs a un SIEM |
