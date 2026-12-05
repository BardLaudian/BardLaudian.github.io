---
title: "pqfault — Servidor y Middlebox Hostil para Diagnosticar TLS Post-Cuántico"
date: 2026-12-05
draft: false
description: "pqfault es una herramienta CLI en Rust para reproducir y diagnosticar fallos de compatibilidad TLS causados por el ClientHello más grande de ML-KEM. Incluye un servidor de personas hostiles, un proxy inyector de fallos, un analizador de capturas pcap con 13 veredictos, un reproductor de handshakes, un oyente QUIC y un runner de escenarios TOML. Probado contra HAProxy, nginx, Squid, OPNsense, pfSense, Tailscale, WireGuard, Firefox y cloudflared."
tags: ["tls", "post-quantum", "ml-kem", "quic", "rust", "networking", "fuzzing", "open-source"]
categories: ["Personal Projects"]
---

{{< lead >}}
**pqfault** es una herramienta CLI en Rust para reproducir y diagnosticar fallos de compatibilidad TLS causados por el mayor tamaño del ClientHello en el intercambio de claves híbrido `X25519MLKEM768`. Incluye un servidor de personas hostiles, un proxy inyector de fallos, un analizador de capturas pcap con 13 veredictos, un reproductor de handshakes, un oyente QUIC v1 y un runner de escenarios TOML. Se usó para medir en qué punto un router SNI con límite de lectura de 3 s descarta el hello ML-KEM pero no el clásico — no encontré ningún defecto en software ajeno.
{{< /lead >}}

**Repositorio:** [BardLaudian/pqfault](https://github.com/BardLaudian/pqfault) · Licencia MIT · Rust

---

## 1. El Problema

Un ClientHello clásico con curvas elípticas ocupa del orden de 500 B. Con `X25519MLKEM768` el cliente envía además una clave pública de ML-KEM de 1184 B más los 32 B de X25519: el `key_share` de ese grupo mide 1216 B. El resultado, medido en los clientes usados:

| Cliente | Tamaño del ClientHello |
|---------|------------------------|
| curl con `--curves X25519` | 517 B |
| Go (`crypto/tls`) con `GODEBUG=tlsmlkem=0` | 288 B |
| Go (`crypto/tls`) con ML-KEM | 1510 B |
| OpenSSL 3.5 (`s_client`) | 1539 B |
| curl / OpenSSL 3.5 con ML-KEM | 1542 B |
| cloudflared por TCP | 1467 B |
| Firefox 161 | 1858–1869 B |
| Chromium 158 | 1899–1995 B |

Con un MSS típico, ese mensaje viaja en al menos dos segmentos TCP (p. ej. [1460, 82] en una de las pruebas, o [1368, 142] detrás de WireGuard con MTU 1420). En QUIC puede necesitar dos paquetes Initial: quic-go envió 1519 B en dos datagramas de 1280 B.

Un middlebox que asuma que el hello llega entero en el primer segmento, que solo conozca grupos clásicos o que tenga un límite de espera corto puede romper la conexión de formas distintas: un RST, un silencio, un cierre ordenado o un error de protocolo. Para saber si el tuyo lo hace, hace falta algo que provoque cada caso a propósito y que explique qué pasó.

---

## 2. Qué es pqfault

Un único binario con seis subcomandos:

| Comando | Para qué sirve |
|---------|----------------|
| `serve` | Se hace pasar por un servidor o middlebox roto. Cuatro personas TCP |
| `proxy` | Se coloca delante de un servidor real y trocea, retrasa, recorta o reinicia el ClientHello |
| `analyze` | Lee una captura pcap, reensambla flujos TCP y da un veredicto por flujo |
| `replay` | Reenvía a un destino el ClientHello de una captura con su segmentación original |
| `quic` | Escucha UDP, descifra Initial de QUIC v1 y muestra el ClientHello (no responde) |
| `run` | Lanza `serve`, `proxy` o `quic` a partir de un fichero TOML |

**Ejemplo mínimo.** En una terminal:

```bash
pqfault serve --persona first-segment-only
```

Levanta un "falso Traefik o FortiGate" en `127.0.0.1:4433`. Con curl y ML-KEM recibes `Connection reset by peer`; con `--curves X25519` recibes una alerta de handshake. El servidor imprime:

```
== 127.0.0.1:52484  persona: first-segment-only  reads: [1436, 74]
   action: RST: ClientHello not complete in the first 1460 B
   SNI: capture.test
   groups: X25519MLKEM768, x25519, secp256r1, secp384r1, secp521r1
   key_share: X25519MLKEM768 (1216 B)
```

---

## 3. Arquitectura

Un único crate binario (edición 2024, Rust 1.89, MIT) de unas 3400 líneas en ocho módulos:

| Módulo | Líneas | Responsabilidad |
|--------|--------|-----------------|
| `main.rs` | 527 | CLI con `clap`, servidores `serve` y personas, lectura del hello, construcción del HRR, informes |
| `hello.rs` | 434 | Parser del ClientHello escrito a mano y la reescritura que quita grupos |
| `proxy.rs` | 682 | Proxy TCP que inyecta fallos |
| `pcap.rs` | 413 | Lector de pcap clásico |
| `analyze.rs` | 708 | Reensamblado TCP y los 13 veredictos |
| `replay.rs` | 252 | Reenvío de un hello capturado |
| `quic.rs` | 334 | Descifrado de Initial QUIC v1 y escucha UDP |
| `scenario.rs` | 64 | Carga de escenarios TOML |

**Dependencias:** `tokio` (asíncrono), `clap` (CLI), `serde` y `serde_json` (salida JSON), `toml` (escenarios), `thiserror`; para QUIC: `hkdf`, `sha2`, `aes`, `aes-gcm`. **No usa ninguna biblioteca TLS**: TLS se parsea a mano. La criptografía solo aparece para descifrar los Initial de QUIC.

**Decisiones de diseño:**
- **Parser propio.** Una herramienta que debe aceptar y producir mensajes malformados no puede depender de una biblioteca que los rechace. El parser devuelve `Incomplete` si necesita más bytes e `Invalid` si no es un ClientHello.
- **Una tarea por conexión.** Cada conexión aceptada se atiende en una tarea de `tokio`; la configuración se comparte como referencia estática.
- **Los mismos analizadores en tests y fuzzing.** `fuzz/` reutiliza `hello.rs`, `pcap.rs`, `analyze.rs` y `quic.rs` tal cual.

---

## 4. Cómo Funciona Cada Pieza

### 4.1 El Parser del ClientHello (`hello.rs`)

Lee la capa de registros TLS y el encabezado de handshake. Necesita 5 bytes de encabezado de registro; si no, devuelve `Incomplete`. Exige tipo 0x16 y versión mayor 3, y espera el registro completo antes de leerlo. Acumula varios registros consecutivos — **reensambla un hello repartido en varios registros TLS** — y salta el `ChangeCipherSpec` de compatibilidad antes del segundo hello tras un HRR.

Interpreta solo tres extensiones; el resto se salta:
- **SNI** (tipo 0): nombre del servidor.
- **supported_groups** (tipo 10): lista de grupos ofrecidos.
- **key_share** (tipo 51): grupo y tamaño de cada entrada.

ALPN y `supported_versions` no se interpretan. Los grupos se nombran con un diccionario: `X25519MLKEM768` (0x11EC), `SecP256r1MLKEM768` (0x11EB), `SecP384r1MLKEM1024` (0x11ED), `X25519Kyber768Draft00` (0x6399), los clásicos, ffdhe 0x0100–0x0104, GREASE y `unknown(0x....)`.

La función `legacy_known` decide qué grupos conocería "un middlebox antiguo": los clásicos y GREASE. Los híbridos post-cuánticos y los desconocidos quedan fuera. Con ella se implementan la persona `reset-unknown-group` y la opción `--strip-pq`.

**Reescribir el hello (`strip_groups`):** recorre las extensiones y reconstruye solo `supported_groups` y `key_share` quitando los grupos elegidos. Las demás extensiones se copian byte a byte. Después recalcula **todas las longitudes** (lista, extensión, bloque, handshake y registro) y escribe un único registro `16 03 01`. Si el resultado no cabe en un registro, devuelve error en lugar de truncar en silencio.

### 4.2 `serve` y las Cuatro Personas

El servidor acepta conexiones con `TCP_NODELAY`, lee el hello en bloques de 4096 B con un temporizador de 5 s y un tope de 64 KiB. Cada lectura queda anotada en `reads` (aproximación de las fronteras de segmento; el kernel puede juntar segmentos). Después aplica la persona:

| Persona | Comportamiento |
|---------|---------------|
| `sink` | Lee el hello y cierra con FIN, sin contestar nunca |
| `hrr` | Construye un HelloRetryRequest que pide `X25519MLKEM768` y espera un segundo hello. Si el cliente ya había enviado esa clave, lo anota como violación del protocolo |
| `reset-unknown-group` | Si algún `key_share` pertenece a un grupo que `legacy_known` no reconoce, envía un RST; si no, cierra con FIN sin datos |
| `first-segment-only` | Toma solo los primeros N bytes (1460 por defecto). Si el hello está incompleto, RST; si está completo, alerta fatal `handshake_failure` |

El RST se genera con `SO_LINGER` a cero. El corte de `first-segment-only` es **por tamaño**, no por segmentos reales (en loopback el kernel entrega el hello entero de una vez).

### 4.3 `proxy`: Inyectar Fallos Delante de un Servidor Real

Lee el primer ClientHello del cliente y aplica por orden:

1. `--reset-unknown-group`: si hay grupo desconocido, RST.
2. `--first-segment-bytes N`: si el hello no está completo en los primeros N bytes, RST.
3. `--strip-pq`: reescribe quitando grupos híbridos. Si no puede, anota el error y reenvía el original sin cambios.
4. Conecta con el servidor real y escribe el hello en trozos de `--split N` bytes con pausa de `--delay-ms` **antes de cada trozo, incluido el primero**.
5. A partir de ahí copia bytes en ambos sentidos.

Solo se inspecciona y altera el primer ClientHello; todo lo posterior pasa sin tocar.

> **Consecuencia importante de `--strip-pq`:** reescribir el hello sin terminar TLS cambia la transcripción del handshake, y el servidor real rechaza el `Finished` → `bad record mac`. Modela un equipo que recorta sin descifrar; un proxy que reorigina la conexión (como Squid) se comporta distinto.

### 4.4 `analyze`: del pcap al Veredicto

**Lectura del pcap (`pcap.rs`):** acepta el formato clásico (no pcapng; falla con mensaje que sugiere `editcap -F pcap`). Entiende cuatro tipos de enlace: Ethernet (con VLANs apiladas), Linux cooked, IP crudo y loopback. Extrae IPv4 e IPv6 (sin cabeceras de extensión) y TCP; descarta fragmentos IP y silencia paquetes mal formados.

**Reensamblado (`analyze.rs`):** los paquetes se agrupan por par de extremos en orden de aparición. El cliente es quien manda el primer SYN puro (o quien manda el primer dato si no hay SYN). Los segmentos se guardan por número de secuencia relativo; las retransmisiones se cuentan y no se duplican. Los **segmentos fuera de orden se reensamblan bien**.

Del lado del servidor se decodifican los registros como: `ServerHello(grupo)`, `HelloRetryRequest(grupo)` (distinguido por el valor aleatorio fijo del HRR), alertas con nombre, datos de aplicación (colapsados) y el primer RST o FIN.

**Los 13 veredictos**, aplicados en orden:

| Veredicto | Cuándo se da |
|-----------|--------------|
| `no-clienthello` | No se pudo extraer un ClientHello |
| `hrr-ok` | HRR → reintento → ServerHello |
| `hrr-retry-rejected` | HRR → reintento → alerta/RST/FIN |
| `hrr-retry-unanswered` | HRR → reintento → sin respuesta reconocible |
| `hrr-rejected-by-client` | HRR → sin reintento → alerta del cliente |
| `hrr-no-retry` | HRR → sin reintento ni alerta |
| `ok` | Primer evento: ServerHello (nota si grupo ofrecido ≠ elegido) |
| `server-alert` | Primer evento: alerta del servidor |
| `reset-split-hello` | RST con hello en más de un segmento |
| `reset-after-hello` | RST con hello en un solo segmento |
| `closed-without-reply` | Primer evento: FIN |
| `silent-drop` | Sin respuesta con retransmisiones del cliente |
| `no-reply` | Sin respuesta ni retransmisiones |

Las explicaciones usan "coherente con" porque **una sola captura no permite saber si el RST lo envió el servidor o un middlebox**.

> **Precaución con TSO/GSO:** si están activos, el kernel puede entregar a la captura un super-segmento (un hello de 1510 B en vez de [1436, 74]). Desactivar con `ethtool -K <if> tso off gso off` o capturar en otro equipo.

### 4.5 `replay`

Toma el flujo elegido de un pcap, lo parte según los tamaños de segmento capturados y lo reenvía al destino con una pausa de 20 ms tras cada segmento. Solo envía la primera tanda de datos; el handshake nunca se completa. La pausa de 20 ms es una estimación, no una medida.

### 4.6 `quic`

Escucha UDP y **no contesta nunca**. Para cada datagrama:

1. Comprueba que es un paquete Initial de QUIC v1 (cabecera larga y versión `00 00 00 01`). QUIC v2 no se soporta.
2. Extrae el identificador de conexión de destino, el token y la longitud.
3. Deriva las claves del cliente con HKDF-SHA256 (sal fija de la versión 1 + identificador de destino), verificado con los vectores del RFC 9001 §A.1.
4. Quita la protección de cabecera con AES-128 usando una muestra de 16 bytes.
5. Descifra con AES-128-GCM (cabecera como datos asociados).
6. Extrae tramas CRYPTO; salta PADDING y PING; se detiene en cualquier otra.

Las tramas CRYPTO de varios datagramas se concatenan por desplazamiento (hasta el primer hueco) y se parsean con el mismo `hello.rs`. Dos personas: `sink` (espera el hello completo) y `first-datagram-only` (descarta si el hello no está en el primer datagrama).

> **Nota:** el fuzzing encontró un pánico real en QUIC cuando la longitud declarada era menor que la del número de paquete — corregido y con su test.

### 4.7 Escenarios con `run`

`pqfault run fichero.toml` carga un escenario con clave `mode` (`serve`, `proxy` o `quic`); las claves desconocidas son un error para que un typo no pase inadvertido. El repositorio incluye cinco escenarios en `scenarios/`:

- `traefik-like.toml`, `legacy-firewall.toml`, `hrr-retry.toml`: personas de `serve`.
- `slow-split-proxy.toml`: `proxy` con `split = 200` y `delay_ms = 50`.
- `quic-firewall.toml`: `quic` con `first-datagram-only`.

---

## 5. Instalación y CI

```bash
# binario
cargo install pqfault

# Docker (--network host obligatorio para que el RST llegue al cliente)
docker run --rm --network host ghcr.io/bardlaudian/pqfault serve --persona first-segment-only
```

```yaml
# GitHub Action — levanta el servidor en segundo plano durante el resto del job
- uses: BardLaudian/pqfault@v1.0.9
  with:
    args: serve --persona first-segment-only
```

> La Action compila pqfault desde el código del runner, lo lanza en segundo plano y espera (hasta 5 s) a que el puerto (por defecto 4433) acepte conexiones. No sirve tal cual para el modo `quic` (espera el puerto por TCP).

---

## 6. Calidad y Pruebas

**Tests (~65 funciones).** Cubren, entre otras cosas: que todo prefijo de un hello real sea `Incomplete`; que un hello repartido en varios registros se una bien; que los pcap de cualquier tipo de enlace y endianness den el mismo paquete; que ningún prefijo de una captura real provoque un pánico; que el proxy trocee y recorte como debe; y que una conexión a un servidor caído cierre al cliente con una explicación.

**Capturas reales como fixtures.** `tests/fixtures/` contiene 15 ficheros: capturas de Go 1.27, OpenSSL 3.5, Chromium, Firefox (con y sin ML-KEM), WireGuard, OPNsense y Traefik, y hellos crudos de Go y quic-go. Los tests comprueban el veredicto exacto de cada una.

**Fuzzing (3 objetivos).** `hello_parse` (no debe entrar en pánico; la reescritura debe producir un hello válido y consumido por completo), `pcap_read` (lector y analizador completos), `quic_initial` (Initial correctamente cifrado alrededor de contenido hostil).

**CI (4 trabajos).** `test` (formato, tests, clippy `-D warnings`), `audit` (`cargo audit`), `interop` (cliente Go real contra `first-segment-only`, comprueba RST con ML-KEM y alerta con `GODEBUG=tlsmlkem=0`), `fuzz` (60 s por objetivo).

---

## 7. Banco de Pruebas de Interoperabilidad

Todo en `interop/`, con imágenes Docker de versión fija y `--network host`. El cliente es siempre curl 8.23 con OpenSSL 3.5.10 en Alpine.

- **`run.sh <servidor>`**: matriz de 6 filas (directo, sin fallo, `--split 200 --delay-ms 50`, `--reset-unknown-group`, `--first-segment-bytes 1460`, `--strip-pq`) × 3 columnas (ML-KEM, clásico, con reintento). Servidores: Traefik, HAProxy, nginx, Apache, Caddy, Envoy.
- **`squid.sh`**: Squid 7.8 en tres modos de inspección TLS.
- **`inspect.sh`**: HAProxy/nginx en modo TCP, con barrido de umbral y captura de paquetes.
- **`personas.sh`** y **`firefox.sh`**: cada persona contra curl, `openssl s_client` y Firefox.
- **`opnsense.sh`, `pfsense.sh`, `tailscale.sh`, `cloudflared.sh`**: firewalls bajo QEMU, Tailscale con Headscale y cloudflared.

### Resultados

| Objetivo | Resultado |
|----------|-----------|
| Traefik, HAProxy, nginx, Apache, Caddy, Envoy — versiones actuales (3.8, 3.5, 1.31, 2.4.71, 2.11.9, 1.40.2) | Con `--split 200 --delay-ms 50`: negocian X25519MLKEM768. Con `--reset-unknown-group` + `--first-segment-bytes 1460`: ML-KEM reiniciado, clásico pasa. Con `--strip-pq`: `bad record mac`. El cliente con reintento sobrevive a todo salvo `--strip-pq` |
| Versiones antiguas (Traefik 2.10.7, HAProxy 2.8.33, nginx 1.18.0, Apache 2.4.46, Caddy 2.6.4, Envoy 1.27.0) | Mismos resultados. Las anteriores a HAProxy 2.8 no soportan ML-KEM y negocian x25519. nginx 1.18 responde a `--strip-pq` con alerta TLS en lugar de `bad record mac` |
| OPNsense 26.7 y pfSense CE 2.7.2, configuración por defecto (pf + NAT, QEMU sin KVM) | **No interfieren.** El hello de 1542 B llega intacto [1460, 82] y recibe la reacción de la persona. Igual con el hello clásico y con el reintento tras HRR |
| Tailscale 1.104.7 (MTU 1280) | Personas se comportan igual que en loopback. La interfaz TUN fusiona segmentos en la captura |
| cloudflared 2026.12.0 (token inventado) | 1467 B TCP / 1506–1513 B QUIC. Falla con reinicios y `sink` |
| Firefox 161.0.1 contra `first-segment-only` | ML-KEM (por defecto): 1858–1869 B, reiniciado siempre. Con `security.tls.enable_kyber=false`: 647 B, pasa |
| WireGuard MTU 1420 | Hello de 1510 B en dos segmentos [1368, 142]; `analyze` → `reset-split-hello` |

> Los fallos en las filas de servidores los provoca la herramienta. Lo que demuestran es que pqfault los reproduce y los diagnostica bien, **no que esos servidores tengan ningún defecto por su cuenta**.

---

## 8. Caso de Estudio: Límite de Lectura de 3 s

**Pregunta.** HAProxy (`mode tcp`) y nginx (`stream` + `ssl_preread`) enrutan TLS sin terminarlo, leyendo el SNI. Si el hello post-cuántico necesita más segmentos, ¿alcanza el límite donde el clásico no, y dónde está el umbral?

**Montaje.** HAProxy 3.5.0 (`tcp-request inspect-delay 3s`) y nginx 1.31.10 (`preread_timeout 3s`), con Caddy 2.11.9 como origen. **El límite de 3 s lo puse yo.** `pqfault proxy --split N --delay-ms D` entre curl y el router (D ms antes de cada trozo, incluido el primero).

**Resultados (HAProxy y nginx: tablas idénticas).** Éxitos sobre 3 repeticiones:

| Trozo (B) | Retraso (ms) | ML-KEM | Clásico |
|-----------|--------------|--------|---------|
| 100 | 100 | 3/3 | 3/3 |
| 100 | 250 | 0/3 | 3/3 |
| 100 | 500 | 0/3 | 0/3 |
| 100 | 1000 | 0/3 | 0/3 |
| 200 | 100 | 3/3 | 3/3 |
| 200 | 250 | 3/3 | 3/3 |
| 200 | 500 | 0/3 | 3/3 |
| 200 | 1000 | 0/3 | 0/3 |
| 400 | 100 | 3/3 | 3/3 |
| 400 | 250 | 3/3 | 3/3 |
| 400 | 500 | 3/3 | 3/3 |
| 400 | 1000 | 0/3 | 3/3 |

La regla que encaja con las 48 celdas: **falla cuando `trozos × retraso ≥ 3000 ms`**. El hello ML-KEM necesita 16, 8 y 4 trozos con fragmentos de 100, 200 y 400 B; el clásico, 6, 3 y 2.

**Captura del caso lento** (`--split 200 --delay-ms 500`, tramo HAProxy):

```
 0.501s from cli [P.], len=200
 1.002s from cli [P.], len=200
 1.503s from cli [P.], len=200
 2.004s from cli [P.], len=200
 2.506s from cli [P.], len=200
 3.001s from srv [F.], len=0
 3.008s from cli [P.], len=200
 3.008s from srv [R], len=0
```

HAProxy cierra a los 3,001 s con 1000 de 1542 B recibidos. `pqfault analyze` → `no-clienthello` (correcto, pero no dice "timeout"; eso solo se ve en la línea de tiempo).

**Por qué falla ML-KEM y no el clásico.** El temporizador arranca al abrir la conexión y no se reinicia al llegar bytes. Con un retraso fijo por trozo el tiempo para completar el hello es proporcional al número de trozos, y el hello ML-KEM es unas tres veces mayor. Con `--split 200 --delay-ms 500` necesita 8 × 0,5 = 4,0 s contra un límite de 3,0 s; el clásico, 3 × 0,5 = 1,5 s.

> **¿Es realista el retraso?** No. 500 ms entre trozos de 200 B requeriría que la ruta se detuviera segundos. Con 20 ms el mismo hello troceado a 100 B pasa en todos los servidores. El límite también es mío: nginx documenta un `preread_timeout` por defecto de 30 s — el umbral sube diez veces. **Ningún bug en HAProxy ni nginx: ambos hicieron lo que su configuración especifica.**

---

## 9. Segundo Candidato: Squid Devuelve 503 a los Dos Clientes

Squid 7.8 como proxy con inspección TLS en tres modos:

- **`peek + splice`**: con `--reset-unknown-group` delante del origen solo falla ML-KEM; el clásico recibe HTTP/2 200.
- **`peek + stare + splice`** y **`bump`**: **ambos clientes reciben `503 Service Unavailable`** con `X-Squid-Error: ERR_SECURE_CONNECT_FAIL 104`.

El error 104 es una conexión reiniciada: lo que reinicia la herramienta es el hello ML-KEM de 1552 B que Squid envía al origen por su cuenta. Squid reorigina la conexión ofreciendo ML-KEM al origen sea cual sea lo que ofreció el cliente, así que un camino que se rompe con ML-KEM rompe también a los clientes clásicos. El 503 es coherente con el diseño documentado, pero no puedo llamarlo comportamiento esperado según la documentación. No es un defecto. No se probó `tls_outgoing_options`.

---

## 10. Limitaciones y Lo que No Se Probó

**De la herramienta:**

- No reordena paquetes — un proxy en espacio de usuario es un extremo TCP y no puede.
- `--split` hace escrituras separadas con `TCP_NODELAY`, pero el kernel puede juntarlas; confirmar con `tcpdump`.
- `--first-segment-bytes` corta por tamaño, no por segmentos reales.
- `--strip-pq` modela un recortador que no descifra y reescribe en un único registro.
- El proxy solo altera el primer ClientHello.
- `analyze` solo lee pcap clásico (no pcapng), IPv4/IPv6 sin cabeceras de extensión, sin fragmentos IP, sin UDP ni QUIC.
- QUIC: solo v1, no contesta, persona no probada contra un firewall con QUIC real.
- El parser no interpreta ALPN ni `supported_versions`.
- El proxy y el receptor QUIC no tienen límite de conexiones ni purga de estado: son para pruebas.

**De las pruebas:**

- Middleboxes comerciales (FortiGate, etc.)
- HAProxy/nginx inspeccionando ALPN o JA3
- Suricata en OPNsense (proceso matado por OOM en VM de 3 GB)
- Navegadores sobre QUIC, QUIC v2, capturas pcapng, pérdida o reordenación de paquetes
- Solo loopback y VMs locales; una sola versión de cliente; tres repeticiones por celda; firewalls bajo QEMU sin KVM

---

## 11. Reproducirlo

```bash
git clone https://github.com/BardLaudian/pqfault && cd pqfault
cargo build --release

# barrido de umbral (necesita Docker)
SWEEP="100 250 500 1000" ./interop/inspect.sh haproxy
SWEEP="100 250 500 1000" ./interop/inspect.sh nginx

# captura del caso lento y su análisis
PCAP=/tmp/slow.pcap SWEEP=500 SPLITS=200 REPS=1 ./interop/inspect.sh haproxy
target/release/pqfault analyze /tmp/slow.pcap
```

Salidas guardadas en `interop/results/`; texto técnico del caso en `docs/findings/2026-12-05-sni-routing-read-limit.md`; tabla completa con evidencias en `docs/interop.md`.

---

## Estado

v1.0.9 · MIT · [github.com/BardLaudian/pqfault](https://github.com/BardLaudian/pqfault)

En desarrollo activo. Binarios disponibles para Linux, macOS y Windows en la página de releases. Contribuciones e informes de issues bienvenidos.
