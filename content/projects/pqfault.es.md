---
title: "pqfault — Herramienta de Diagnóstico TLS Post-Cuántico"
date: 2026-12-05
draft: false
description: "pqfault es una herramienta CLI en Rust para reproducir y diagnosticar fallos de compatibilidad TLS causados por el ClientHello más grande de ML-KEM (X25519MLKEM768). Incluye un servidor de personas, un proxy inyector de fallos, un analizador de capturas pcap con 13 veredictos, un reproductor de handshakes, un oyente QUIC y un runner de escenarios TOML. Se usó para medir en qué punto un router SNI con límite de lectura de 3 s descarta el hello ML-KEM pero no el clásico."
tags: ["tls", "post-quantum", "ml-kem", "rust", "networking", "haproxy", "nginx", "open-source"]
categories: ["Personal Projects"]
---

{{< lead >}}
**pqfault** es una herramienta CLI en Rust para reproducir y diagnosticar fallos de compatibilidad TLS causados por el mayor tamaño del ClientHello en el intercambio de claves híbrido `X25519MLKEM768`. Incluye un servidor de *personas* hostiles, un proxy inyector de fallos, un analizador de capturas pcap con 13 veredictos, un reproductor de handshakes, un oyente QUIC y un runner de escenarios TOML. También se distribuye como GitHub Action y como imagen Docker.
{{< /lead >}}

**Repositorio:** [BardLaudian/pqfault](https://github.com/BardLaudian/pqfault) · Licencia MIT · Rust

---

## El Problema

Chrome, Firefox, Go y OpenSSL 3.5 ofrecen por defecto el grupo híbrido `X25519MLKEM768`. La clave pública de ML-KEM hace que el ClientHello pase de unos 500 B a unos 1,5 KB:

| Cliente | Tamaño del ClientHello |
|---------|------------------------|
| curl con `--curves X25519` | 517 B |
| Go (`crypto/tls`) | 1510 B (288 B con `GODEBUG=tlsmlkem=0`) |
| curl / OpenSSL 3.5 | 1542 B / 1539 B |
| Firefox 161 | 1858–1869 B |
| Chromium 158 | 1899–1995 B |

Ese hello ya no cabe en un segmento TCP típico de 1460 B, y en QUIC puede necesitar dos paquetes Initial. Algunos proxies, firewalls y servidores lo reinician, lo descartan en silencio o lo interpretan mal. Para saber si el tuyo lo hace, hace falta algo que lo provoque a propósito y que explique qué pasó.

---

## Arquitectura

pqfault es un CLI en Rust (~3400 líneas) con seis subcomandos independientes:

| Comando | Qué hace |
|---------|----------|
| `serve` | Se hace pasar por un servidor o middlebox roto. Cuatro personas TCP: `sink`, `hrr`, `reset-unknown-group`, `first-segment-only` |
| `proxy --upstream host:port` | Se pone delante de un servidor real y trocea, retrasa, recorta o reinicia el ClientHello (`--split`, `--delay-ms`, `--reset-unknown-group`, `--first-segment-bytes`, `--strip-pq`) |
| `analyze <pcap>` | Reensambla los flujos TCP de una captura y da un veredicto entre 13 posibles |
| `replay <pcap>` | Reenvía el primer ClientHello con su segmentación original |
| `quic` | Escucha UDP, descifra Initial de QUIC v1 y muestra el ClientHello (no responde) |
| `run <fichero.toml>` | Ejecuta escenarios descritos en un fichero |

### Personas del servidor (`serve`)

| Persona | Comportamiento |
|---------|---------------|
| `sink` | Acepta la conexión y no responde nunca |
| `hrr` | Manda un HelloRetryRequest sin responder al segundo hello |
| `reset-unknown-group` | Reinicia si el ClientHello contiene cualquier grupo que no sea x25519 |
| `first-segment-only` | Lee solo el primer segmento TCP y luego reinicia |

### Veredictos de `analyze`

`ok` · `server-alert` · `reset-split-hello` · `reset-after-hello` · `closed-without-reply` · `silent-drop` · `no-reply` · `hrr-ok` · `hrr-retry-rejected` · `hrr-retry-unanswered` · `hrr-rejected-by-client` · `hrr-no-retry` · `no-clienthello`

---

## Hallazgo Principal: Límite de Lectura en Routers SNI

> **Resumen:** un inspector TCP que lee el hello necesita recibirlo entero dentro de su ventana de tiempo. Como el hello ML-KEM ocupa más segmentos, cualquier lentitud por segmento le cuesta proporcionalmente más. `pqfault proxy` permite medir ese umbral en un equipo concreto en minutos.

### Montaje

- **Routers bajo prueba:** HAProxy 3.5.0 (`tcp-request inspect-delay 3s`) y nginx 1.31.10 (`preread_timeout 3s`), con Caddy 2.11.9 como origen.
- **Cliente:** curl 8.23.0 con OpenSSL 3.5.10. Con ML-KEM manda 1542 B; con `--curves X25519`, 517 B.
- **Inyector:** `pqfault proxy --split N --delay-ms D` entre curl y el router. El proxy espera `D` ms antes de cada trozo, el primero incluido.

### Resultados (HAProxy y nginx: tablas idénticas)

Éxitos sobre 3 repeticiones (ML-KEM / clásico):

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

La regla que encaja con las 48 celdas es: **falla cuando `trozos × retraso ≥ 3000 ms`**. El hello ML-KEM necesita 16, 8 y 4 trozos con fragmentos de 100, 200 y 400 B; el clásico, 6, 3 y 2.

### Captura del Caso Lento (`--split 200 --delay-ms 500`, tramo HAProxy)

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

HAProxy cierra a los 3,001 s con 1000 de 1542 B recibidos. `pqfault analyze` marca ese flujo como `no-clienthello`.

### Por Qué Falla ML-KEM y No el Clásico

El temporizador arranca al abrir la conexión y no se reinicia al llegar bytes. Con un retraso fijo por trozo, el tiempo para completar el hello es proporcional al número de trozos, y el hello ML-KEM es unas tres veces mayor. Con `--split 200 --delay-ms 500` necesita 8 × 0,5 = 4,0 s contra un límite de 3,0 s; el clásico, 3 × 0,5 = 1,5 s.

> **Nota de honestidad:** el retraso de 500 ms entre trozos de 200 B lo impuse yo. Para llegar a 3 s con 1,5 KB, la ruta tendría que detenerse segundos — por ejemplo por timeout de retransmisión tras perder un segmento. El límite de 3 s también lo configuré yo; nginx documenta un `preread_timeout` por defecto de 30 s. Ningún bug en HAProxy ni nginx: ambos hicieron lo que su configuración especifica.

---

## Cobertura de Pruebas

Todo en una máquina (Linux, Docker, loopback o namespaces de red, QEMU para los firewalls).

| Objetivo | Resultado |
|----------|-----------|
| Traefik 3.8.0, HAProxy 3.5.0, nginx 1.31.10, Apache 2.4.71, Caddy 2.11.9, Envoy 1.40.2 (versiones actuales) | Con `--split 200 --delay-ms 50`: negocian X25519MLKEM768. Con `--reset-unknown-group` y `--first-segment-bytes 1460`: ML-KEM reiniciado, clásico pasa. Con `--strip-pq`: `bad record mac` |
| Versiones antiguas (Traefik 2.10.7, HAProxy 2.8.33, nginx 1.18.0, Apache 2.4.46, Caddy 2.6.4, Envoy 1.27.0) | Mismos resultados. Las anteriores a HAProxy 2.8 no soportan ML-KEM y negocian x25519 |
| OPNsense 26.7 y pfSense CE 2.7.2, configuración por defecto | **No interfieren.** El hello de 1542 B llega intacto |
| Tailscale 1.104.7 (MTU 1280) | Personas se comportan igual. La interfaz TUN fusiona segmentos en la captura |
| cloudflared 2026.12.0 (token inventado) | ClientHello de 1467 B TCP / 1506–1513 B QUIC. Falla con reinicios y `sink` |
| Firefox 161.0.1 contra `first-segment-only` | ML-KEM (por defecto): hello de 1858–1869 B, reiniciado. Con `security.tls.enable_kyber=false`: 647 B, pasa |
| WireGuard MTU 1420 | Hello de 1510 B en dos segmentos [1368, 142]; `analyze` → `reset-split-hello` |
| Squid 7.8 (`peek + splice`) | Con `--reset-unknown-group` delante: solo falla ML-KEM. Con `stare` o `bump`: ambos clientes reciben 503 — Squid reorigina con ML-KEM propio |

### Qué No Se Probó

- Middleboxes comerciales (FortiGate, etc.)
- HAProxy/nginx inspeccionando ALPN o JA3
- Suricata en OPNsense (proceso matado por OOM en VM de 3 GB)
- Navegadores sobre QUIC, QUIC v2, capturas pcapng
- Pérdida o reordenación de paquetes

---

## Instalación

```bash
# binario directo
cargo install pqfault

# ephemeral
cargo run --release -- serve --persona first-segment-only

# Docker
docker run --rm ghcr.io/bardlaudian/pqfault serve --persona first-segment-only
```

```yaml
# GitHub Action
- uses: BardLaudian/pqfault@v1.0.9
  with:
    target: 'your-server:443'
```

```bash
# comandos principales
pqfault serve --persona first-segment-only        # falso Traefik/FortiGate en 127.0.0.1:4433
pqfault proxy --upstream host:port --split 200 --delay-ms 50   # inyector de fallos
pqfault analyze /tmp/capture.pcap                 # 13 veredictos posibles
pqfault replay /tmp/capture.pcap                  # reenvía el ClientHello original
pqfault quic                                       # oyente QUIC v1, muestra ClientHello
pqfault run escenarios.toml                        # suite de escenarios TOML
```

---

## Reproducir el Barrido de Umbral

```bash
git clone https://github.com/BardLaudian/pqfault && cd pqfault
cargo build --release

# barrido completo (necesita Docker)
SWEEP="100 250 500 1000" ./interop/inspect.sh haproxy
SWEEP="100 250 500 1000" ./interop/inspect.sh nginx

# captura del caso lento y su análisis
PCAP=/tmp/slow.pcap SWEEP=500 SPLITS=200 REPS=1 ./interop/inspect.sh haproxy
target/release/pqfault analyze /tmp/slow.pcap
```

Las salidas guardadas están en `interop/results/` y el texto técnico completo en `docs/findings/2026-12-05-sni-routing-read-limit.md`.

---

## Calidad y CI

- ~65 funciones de test
- 3 objetivos de fuzzing: `hello_parse`, `pcap_read`, `quic_initial`
- CI: formato, clippy, `cargo audit`, prueba de interoperabilidad con cliente Go real, 60 s de fuzzing por objetivo

---

## Estado

v1.0.9 · MIT · [github.com/BardLaudian/pqfault](https://github.com/BardLaudian/pqfault)

En desarrollo activo. Binarios disponibles para Linux, macOS y Windows en la página de releases. Contribuciones e informes de issues bienvenidos.
