---
title: "HTB Sherlock: Vantage"
date: 2026-10-25
draft: false
platform: "HTB Sherlock"
aliases: ["/sherlocks/htb-vantage/"]
description: "Walkthrough del Sherlock Vantage de HTB (Muy Fácil, DFIR / Forense de Red). Dos PCAPs de una nube OpenStack (dashboard Horizon + APIs). Seguimos al atacante desde el fuzzing de vhosts con ffuf, el acceso al dashboard mediante adivinación de contraseña, la enumeración de la API de OpenStack, el robo de datos en Swift (user-details.csv, employee-details.csv) y la persistencia con un nuevo usuario admin (jellibean) — todo en tráfico HTTP en claro."
tags: ["HackTheBox", "DFIR", "Very Easy", "NetworkForensics", "PCAP", "OpenStack", "Wireshark", "tshark", "CloudSecurity", "Swift", "Keystone", "sherlocks"]
categories: ["HTB Sherlocks"]
---

{{< lead >}}
Walkthrough de **Vantage** en Hack The Box Sherlocks. Dificultad **Very Easy**, categoría **DFIR / Forense de Red**. Dos capturas de paquetes de `vantage.tech`: una del servidor web (dashboard Horizon) y otra del nodo controlador de OpenStack (Keystone, Swift, Nova…). El atacante — `117.200.21.26` — fuzzea vhosts con **ffuf**, adivina la contraseña admin de Horizon en 3 intentos, descarga el fichero **openrc**, pasa a la API directamente, lista los contenedores de Swift, roba dos CSV con datos de usuarios y empleados, y crea una cuenta admin de puerta trasera (`jellibean`). Todo el tráfico es HTTP en claro.
{{< /lead >}}

{{< badge >}}HackTheBox{{< /badge >}}
{{< badge >}}DFIR{{< /badge >}}
{{< badge >}}Very Easy{{< /badge >}}

---

## 🗺️ Información del Sherlock

| Campo | Valor |
|-------|-------|
| **Nombre** | Vantage |
| **Categoría** | DFIR / Forense de Red |
| **Dificultad** | Very Easy |
| **Evidencia** | `web-server.2025-07-01.pcap` (14 MB), `controller.2025-07-01.pcap` (7 MB) |
| **Objetivo** | `vantage.tech`, nube OpenStack (dashboard Horizon + APIs) |
| **IP atacante** | `117.200.21.26` |
| **Técnicas** | Fuzzing de subdominios · adivinación de contraseña · abuso de API OpenStack · robo de datos en la nube · persistencia con nuevo usuario admin |

---

## 1. Escenario y Evidencia

Una empresa gestiona una nube privada sobre **OpenStack**. Disponemos de dos capturas de paquetes del mismo día:

| Captura | Qué registra |
|---------|-------------|
| `web-server` | Tráfico del servidor web público. Aloja los sitios y el dashboard **Horizon** (`cloud.vantage.tech`) |
| `controller` | Tráfico del **nodo controlador** de OpenStack. Contiene todas las APIs (Keystone, Nova, Swift…) |

### 1.1 Cómo se conectan las piezas

```
Atacante 117.200.21.26
   |  (1) fuzzing + login al dashboard
   v
Servidor web 10.116.0.3  ---(Horizon llama a la API por el usuario)--->  Controlador 134.209.71.220
   |                                                                        ^
   +-- (2) el atacante luego habla con la API del controlador directamente --+
```

> 💡 **Por qué importa:** En la captura del servidor web cada petición aparece **dos veces** — una del atacante al proxy y otra del proxy al backend (`10.116.0.3`). Contar cada acción solo una vez. Todos los tiempos en **UTC**.

---

## 2. Herramientas

```bash
sudo apt install tshark
tshark -r web-server.2025-07-01.pcap -q -z io,phs   # resumen de protocolos
```

Wireshark da los mismos resultados. Como OpenStack usa HTTP en claro + JSON aquí, no hace falta descifrar nada.

Ayudante para leer el cuerpo de una respuesta:

```bash
tshark -r controller.pcap -Y "frame.number==9003" -T fields -e http.file_data \
  | python3 -c "import sys;print(bytes.fromhex(sys.stdin.read().strip()).decode())"
```

---

## 3. Reconocimiento (Tareas 1-2)

### 3.1 Tarea 1: Herramienta usada para fuzzear el servidor web

El `User-Agent` del atacante no es un navegador:

```bash
tshark -r web-server.pcap -Y http.request -T fields -e ip.src -e http.host -e http.user_agent \
  | sort | uniq -c | sort -rn
```

```
2  117.200.21.26  www.vantage.tech   Fuzz Faster U Fool v2.1.0-dev
2  117.200.21.26  wiki.vantage.tech  Fuzz Faster U Fool v2.1.0-dev
...
```

"Fuzz Faster U Fool" es el nombre completo de **ffuf**. El atacante cambia la cabecera `Host` (`www1`, `dev`, `blog`, `webmail`…) — esto es **fuzzing de virtual hosts**.

✅ **Respuesta:** `ffuf@2.1.0-dev`

### 3.2 Tarea 2: Subdominio descubierto

Con ffuf, casi todas las adivinanzas incorrectas devuelven la **misma respuesta**. Un acierto es el que difiere. Agrupando todas las respuestas de ffuf por código de estado y tamaño:

```
3694 respuestas → 200, 3121 bytes   (página por defecto, adivinanzas incorrectas)
   2 respuestas → 302,  304 bytes   (distinto = host válido)
```

```
cloud.vantage.tech   302 → http://cloud.vantage.tech/dashboard/
rachel.vantage.tech  302 → http://cloud.vantage.tech/dashboard/
```

> 💡 **Hallazgo clave:** Dos nombres respondieron diferente, pero solo `cloud` se usa después. El siguiente tráfico de navegador va a `cloud.vantage.tech/dashboard/` (Horizon). `rachel` redirige al mismo sitio — es simplemente otro alias.

✅ **Respuesta:** `cloud.vantage.tech`

---

## 4. Acceso Inicial al Dashboard (Tareas 3-4)

### 4.1 Tarea 3: Intentos de login antes del éxito

El formulario de login hace un `POST` a `/dashboard/auth/login/`:

| # | Hora (UTC) | Usuario / Contraseña | Resultado Keystone |
|---|------------|---------------------|--------------------|
| 1 | 09:39:16 | `admin` / `admin` | 401 |
| 2 | 09:39:27 | `demo` / `demo` | 401 |
| 3 | 09:39:33 | `root` / `root` | 401 |
| 4 | 09:40:07 | `admin` / `StrongAdminSecret` | **201 (éxito)** |

Confirmado en la captura del controlador: Horizon pide un token a Keystone (`POST /identity/v3/auth/tokens`) y los tres primeros devuelven `401 Unauthorized`.

> 💡 Los primeros intentos son credenciales por defecto, lo que indica **adivinación manual** y no un brute-force masivo. La contraseña `StrongAdminSecret` era débil o reutilizada.

✅ **Respuesta:** `3` intentos fallidos

### 4.2 Tarea 4: Descarga del fichero de configuración de la API

Justo tras el login, el atacante solicita el fichero *RC* — el script que configura las variables de entorno para usar el CLI:

```bash
tshark -r web-server.pcap -Y 'http.request.uri contains "openrc"' \
  -T fields -e frame.time_utc -e http.request.uri
```

```
Jul 1, 2025 09:40:29.954 UTC   /dashboard/project/api_access/openrc/
```

✅ **Respuesta:** `2025-07-01 09:40:29` UTC

---

## 5. El Atacante Pasa a la API (Tareas 5-8)

Con el fichero RC, el atacante ya no necesita el dashboard. Usa el CLI directamente contra el controlador desde su propia IP.

### 5.1 Tarea 5: Primera interacción con la API

Hasta este punto todas las peticiones al controlador venían de `10.116.0.3` (el servidor web, actuando en nombre de Horizon). Filtrando por la IP del atacante:

```bash
tshark -r controller.pcap -Y 'http.request && ip.src==117.200.21.26' \
  -T fields -e frame.time_utc -e http.request.method -e http.request.uri | head -3
```

```
09:41:44.667  GET   /identity
09:41:45.271  POST  /identity/v3/auth/tokens
09:41:45.863  GET   /identity/v3/services
```

> 💡 `GET /identity` es el descubrimiento de versión que hace siempre un cliente OpenStack. Cada comando CLI repite el patrón: descubrimiento → token → llamada real.

✅ **Respuesta:** `2025-07-01 09:41:44` UTC

### 5.2 Tarea 6: ID del proyecto por defecto

La petición de token tiene alcance al proyecto `admin` del dominio `Default`. La respuesta de Keystone contiene:

```
9fb84977ff7c4a0baf0d5dbb57e235c7   admin   (domain: default)
```

Este mismo ID se usa luego como `default_project_id` del usuario de puerta trasera.

✅ **Respuesta:** `9fb84977ff7c4a0baf0d5dbb57e235c7`

### 5.3 Tarea 7: Servicio de autenticación

El atacante lista los servicios con `GET /identity/v3/services`:

| Servicio | Tipo |
|----------|------|
| **keystone** | **identity** |
| nova | compute |
| glance | image |
| neutron | network |
| cinder | block-storage |
| placement | placement |
| **swift** | **object-store** |

✅ **Respuesta:** `Keystone`

### 5.4 Tarea 8: URL del endpoint de Swift

`GET /identity/v3/endpoints` muestra, para el servicio swift:

```
admin   http://134.209.71.220:8080
public  http://134.209.71.220:8080/v1/AUTH_$(project_id)s
```

`$(project_id)s` es una plantilla — la URL real sustituye el ID de proyecto, como en `.../v1/AUTH_9fb84977ff7c4a0baf0d5dbb57e235c7`.

✅ **Respuesta:** `http://134.209.71.220:8080/v1/AUTH_$(project_id)s`

---

## 6. Robo de Datos en Swift (Tareas 9-11)

**Swift** es el almacenamiento de objetos de OpenStack, similar a S3. Tiene *contenedores* (carpetas) con *objetos* (ficheros).

### 6.1 Tarea 9: Contenedores descubiertos

`GET /v1/AUTH_9fb8.../?format=json` a las 09:43:27 lista la cuenta:

```json
[{"name": "dev-files"}, {"name": "employee-data"}, {"name": "user-data"}]
```

El atacante luego lista `user-data` (09:43:47) y `employee-data` (09:44:05).

✅ **Respuesta:** `3` (`dev-files`, `employee-data`, `user-data`)

### 6.2 Tarea 10: Descarga del fichero de datos de usuarios

```
09:45:23.060  GET /v1/AUTH_9fb8.../user-data/user-details.csv
09:45:47.435  GET /v1/AUTH_9fb8.../employee-data/employee-details.csv
```

El fichero de datos de usuarios es `user-details.csv`. El de empleados se tomó 24 segundos después.

✅ **Respuesta:** `2025-07-01 09:45:23` UTC

### 6.3 Tarea 11: Número de registros de usuarios

El tamaño del cuerpo de la respuesta (1367 bytes) coincide con `Content-Length` — el fichero está completo.

```
Full Name,Email,Phone Number
John Doe,john.doe@example.com,(123) 456-7890
...
Zoe Lee,z.lee@example.com,(890) 123-4567
```

Una línea de cabecera + **28 filas de datos**.

> 💡 No contar las líneas a ojo. El fichero termina con una línea vacía que puede inflar el recuento a 29 o 30.

✅ **Respuesta:** `28`

---

## 7. Persistencia (Tareas 12-14)

### 7.1 Tarea 12: Nuevo usuario admin

A las 09:48:02 el atacante crea un usuario, y a las 09:49:15 le asigna un rol:

```
POST /identity/v3/users
{"user": {"name": "jellibean", "password": "P@$$word", "enabled": true,
          "default_project_id": "9fb84977ff7c4a0baf0d5dbb57e235c7"}}

PUT  /identity/v3/projects/9fb84977.../users/c373da67.../roles/0501401642...
```

El atacante primero buscó el rol `admin` (`GET /identity/v3/roles?name=admin`) y el usuario `jellibean`, y luego los vinculó.

✅ **Respuesta:** `jellibean`

### 7.2 Tarea 13: Contraseña del nuevo usuario

Está en texto claro en el cuerpo de la petición `POST /identity/v3/users`, porque la API corre sobre HTTP en claro.

✅ **Respuesta:** `P@$$word`

### 7.3 Tarea 14: Técnica MITRE

Crear una nueva cuenta en la nube para mantener el acceso si la cuenta original es bloqueada.

✅ **Respuesta:** `T1136.003` (Create Account: Cloud Account)

---

## 8. Línea de Tiempo Reconstruida

| Hora (UTC) | Evento | Captura |
|------------|--------|---------|
| 09:37–09:38 | Fuzzing de virtual hosts contra `vantage.tech` con ffuf | web-server |
| 09:39:07 | El atacante abre `cloud.vantage.tech/dashboard/` | web-server |
| 09:39:16–09:39:33 | 3 logins fallidos (`admin`, `demo`, `root`) | ambas |
| 09:40:07 | Login exitoso como `admin` / `StrongAdminSecret` | ambas |
| 09:40:29 | Descarga del fichero `openrc` | web-server |
| 09:41:44 | Primera llamada directa a la API desde `117.200.21.26` | controller |
| 09:41:45 | Listado de servicios y endpoints | controller |
| 09:43:27 | Listado de contenedores de Swift | controller |
| 09:45:23 | Descarga de `user-details.csv` | controller |
| 09:45:47 | Descarga de `employee-details.csv` | controller |
| 09:48:02 | Creación del usuario `jellibean` | controller |
| 09:49:15 | Asignación del rol `admin` a `jellibean` | controller |

---

## 9. Resumen y Lecciones Aprendidas

**Cadena de compromiso:**

1. Encontró `cloud.vantage.tech` con fuzzing de virtual hosts con **ffuf**.
2. Adivinó la contraseña de Horizon (`admin` / `StrongAdminSecret`) tras 3 intentos fallidos con credenciales por defecto.
3. Descargó el fichero **openrc** y pasó al acceso directo a la API.
4. Enumeró servicios, endpoints y contenedores de Swift.
5. Robó `user-details.csv` (28 registros) y `employee-details.csv`.
6. Creó el usuario admin de puerta trasera `jellibean` con contraseña `P@$$word` para persistencia.

**Qué aprendí:**

- **Con ffuf, hay que buscar la respuesta que difiere de las muchas idénticas.** Un vhost válido destaca por su código de estado o tamaño de respuesta, no por el contenido. Filtrar en Wireshark/tshark por longitud de respuesta es la forma más rápida de encontrarlo.

- **Cuando un dashboard actúa como proxy de una API, cada acción aparece dos veces en el PCAP.** La primera petición es del atacante al proxy; la segunda es del proxy al backend. Para la reconstrucción de la línea de tiempo, usar la primera ocurrencia (atacante → proxy). Para los cuerpos de respuesta de la API, la copia del backend tiene el JSON completo.

- **Una secuencia `401` → `201` en `/identity/v3/auth/tokens` es una forma limpia e inequívoca de contar intentos de login.** Sin inferencias — los códigos de respuesta HTTP de Keystone cuentan la historia completa.

- **HTTP en claro en las APIs de gestión es catastrófico.** La contraseña de la nueva cuenta del atacante (`P@$$word`) es visible en texto claro en el PCAP. TLS en redes internas no es opcional cuando credenciales administrativas las atraviesan.

- **El fichero openrc es una llave maestra.** Una vez que un atacante lo tiene, omite completamente la interfaz gráfica y habla con cada API como un cliente de primera clase. El acceso al endpoint de descarga del openrc debería requerir MFA y estar registrado con alertas.

- **T1136.003 (Create Account: Cloud Account) es barato y difícil de detectar sin logs CADF.** Una sola llamada a la API garantiza al atacante un punto de apoyo persistente que sobrevive al restablecimiento de contraseña de la cuenta original. Alertar sobre `POST /v3/users` y asignaciones de roles, combinado con auditorías periódicas de usuarios admin, es la detección mínima viable.

**Indicadores de Compromiso:**

| Tipo | Valor |
|------|-------|
| IP atacante | `117.200.21.26` |
| Herramienta | `ffuf 2.1.0-dev` (UA: `Fuzz Faster U Fool v2.1.0-dev`) |
| Cuenta comprometida | `admin` (dominio Default, proyecto `admin`) |
| Cuenta de puerta trasera | `jellibean` |
| Ficheros robados | `user-data/user-details.csv`, `employee-data/employee-details.csv` |

**Mitigaciones:**

| Vector de ataque | Mitigación |
|------------------|------------|
| vhosts descubribles por fuzzing | Denegar por defecto hosts desconocidos; restringir acceso a Horizon por IP o VPN |
| Contraseña admin débil / por defecto | Contraseñas únicas y fuertes + MFA para Horizon y Keystone |
| Sin bloqueo ante fallos repetidos | Rate-limiting y bloqueo de logins (`lockout_failure_attempts` en Keystone); alertar en ráfagas de 401 |
| HTTP en claro en las APIs | TLS en todas partes, incluidas las llamadas internas controlador-servicios |
| API accesible desde Internet | Exponer las APIs de OpenStack solo por VPN o lista de IPs permitidas |
| Datos sensibles en Swift con acceso amplio | Contenedores privados, roles de mínimo privilegio, cifrado en servidor |
| Nuevo usuario admin creado sin alertas | Alertar sobre `POST /v3/users` y asignaciones de roles; auditorías periódicas de usuarios admin mediante logs CADF |
