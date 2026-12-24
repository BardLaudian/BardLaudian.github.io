---
title: "Construyendo Matriz: un homelab segmentado de ciberseguridad y análisis de malware en un único nodo Proxmox"
date: 2026-12-23
lastmod: 2026-12-24
draft: false
description: "Cómo convertí un servidor Xeon de segunda mano en un laboratorio por capas para pentesting, análisis de malware y servicios autoalojados: con firewall virtual, VLANs, una DMZ, una VPN WireGuard y una red de detonación completamente aislada (air-gapped)."
tags: ["homelab", "proxmox", "opnsense", "wireguard", "dmz", "malware-analysis", "flare-vm", "remnux", "networking", "cybersecurity"]
categories: ["Personal Projects"]
---

{{< lead >}}
**TL;DR** — Un servidor físico, una tarjeta de red y cero presupuesto para ampliaciones. Encima: un firewall virtual **OPNsense** que enruta VLANs aisladas, publica una **DMZ** para servicios expuestos a Internet y termina una VPN **WireGuard**; una máquina de ataque **Parrot Security** para HackTheBox; y un laboratorio de malware (**REMnux + FLARE-VM + un sandbox Linux**) en una red *físicamente incapaz* de llegar a Internet o a mi casa. Este post recorre cada componente, el razonamiento detrás de cada decisión, cómo se verificó cada afirmación de aislamiento y los errores de los que aprendí por el camino.
{{< /lead >}}

{{< badge >}}Proxmox VE 8.4{{< /badge >}}
{{< badge >}}OPNsense 26.7{{< /badge >}}
{{< badge >}}WireGuard{{< /badge >}}
{{< badge >}}Parrot Security 7.5{{< /badge >}}
{{< badge >}}REMnux{{< /badge >}}
{{< badge >}}FLARE-VM{{< /badge >}}

---

## De un vistazo

| Zona | Red | Qué vive ahí | Alcanza |
|---|---|---|---|
| 🏠 **LAN doméstica** | `192.168.1.0/24` | Dispositivos de casa, hipervisor, DNS (AdGuard Home), WAN del firewall | Todo excepto la isla de malware |
| 🌐 **DMZ** | VLAN 50 · `10.50.0.0/24` | Servicios autoalojados publicados en Internet | Solo Internet |
| ⚔️ **Ataque** | VLAN 20 · `10.20.0.0/24` | Parrot Security (HTB por VPN) | Solo Internet |
| 🔑 **VPN** | `10.99.0.0/24` | Mi móvil y portátil cuando estoy fuera | Lo mismo que la LAN doméstica |
| ☣️ **Malware** | `vmbr2` · `10.66.0.0/24` | REMnux, FLARE-VM, sandbox Linux | **Nada** — no existe uplink |

---

## Índice

1. [¿Por qué construir esto?](#1-por-qué-construir-esto)
2. [El hardware](#2-el-hardware)
3. [Principios de diseño](#3-principios-de-diseño)
4. [Arquitectura de red](#4-arquitectura-de-red)
5. [El borde: OPNsense como firewall virtual](#5-el-borde-opnsense-como-firewall-virtual)
6. [Acceso remoto con WireGuard](#6-acceso-remoto-con-wireguard)
7. [La DMZ: una subred apantallada para servicios públicos](#7-la-dmz-una-subred-apantallada-para-servicios-públicos)
8. [Estación ofensiva: Parrot Security](#8-estación-ofensiva-parrot-security)
9. [El laboratorio de malware](#9-el-laboratorio-de-malware)
10. [Hardening del hipervisor](#10-hardening-del-hipervisor)
11. [Automatización y operaciones](#11-automatización-y-operaciones)
12. [Lecciones aprendidas (por las malas)](#12-lecciones-aprendidas-por-las-malas)
13. [Decisiones de alcance y roadmap](#13-decisiones-de-alcance-y-roadmap)
14. [Conclusiones clave](#14-conclusiones-clave)

---

## 1. ¿Por qué construir esto?

Leer sobre malware no es lo mismo que verlo intentar "llamar a casa". Mi objetivo principal era un lugar seguro donde hacer **análisis dinámico de malware**: detonar una muestra, observar qué hace en disco, en memoria y en la red, y revertirlo todo en segundos.

Alrededor de ese objetivo quería:

- una **estación de pentesting** que se conecte a HackTheBox por VPN: las máquinas vulnerables viven en la nube, no en mi hardware;
- una **DMZ** donde los servicios que publico en Internet puedan vivir sin ser jamás un trampolín hacia mi casa;
- **acceso remoto seguro** a todo ello, sin exponer ni un solo panel de administración a Internet.

Lo interesante de este proyecto no es "instalar la herramienta X", sino **cómo hacer que cargas hostiles, públicas y de confianza compartan una sola máquina de forma segura.**

---

## 2. El hardware

| Componente | Especificación | Notas |
|---|---|---|
| **CPU** | Intel Xeon E5-2680 v4 — 14 núcleos / 28 hilos | Broadwell-EP, VT-x + VT-d, excelente relación calidad-precio de segunda mano |
| **Placa base** | Placa con chipset X99, 4 ranuras DIMM | Hasta 128 GB, admite ECC registrada |
| **RAM** | 32 GB DDR4 **ECC Registered** (2 × 16 GB) | La ECC resultó importar: ver [Lecciones](#12-lecciones-aprendidas-por-las-malas) |
| **Almacenamiento** | 1 TB NVMe (WD SN770) | Pool LVM-thin para discos de VM/CT |
| **Red** | **1 × NIC Gigabit** | Toda zona se segmenta de forma virtual |
| **Backup (pendiente)** | 1 TB HDD | A la espera de un cable: la clásica historia de homelab |

**Diseño condicionado por restricciones:** con 32 GB de RAM y sin presupuesto, no todo puede ejecutarse a la vez. Las cargas se organizan en **perfiles**: una base *siempre encendida* más el laboratorio que use ese día.

```text
Siempre     ████████░░░░░░░░░░░░░░░░  firewall + DNS + servicios DMZ    (~8 GB)
+ Pentest   ██████████████░░░░░░░░░░  Parrot Security (HTB por VPN)     (~+6 GB)
+ Malware   ████████████████████░░░░  REMnux + FLARE-VM + sandbox       (~+12 GB)
```

---

## 3. Principios de diseño

Antes de tocar un solo ajuste escribí un breve documento de diseño con **objetivos, no-objetivos y anti-objetivos** explícitos. Los anti-objetivos fueron la parte más útil:

> ❌ Que una muestra de malware pueda alcanzar mi LAN doméstica, la DMZ o Internet.
> ❌ Que un servicio público comprometido pueda pivotar hacia mi red doméstica o los laboratorios.
> ❌ Que la interfaz de gestión del hipervisor sea accesible desde algo que no sea mi red doméstica.
> ❌ Que un cambio haga perder datos de servicios o configuración.

De ahí salieron cinco principios:

1. **Defensa en profundidad.** Ningún control se considera fiable por sí solo. La red de malware está aislada por *topología* (sin uplink), por *direccionamiento* (sin ruta) y por *configuración del host* (el hipervisor no tiene IP en ella).
2. **Denegación por defecto entre zonas.** El tráfico entre segmentos solo se permite mediante regla explícita.
3. **Mínima exposición.** Solo se publican los puertos que terceros necesitan de verdad, y nunca paneles de administración.
4. **Desechable por defecto.** Todo lo que toca código hostil vive sobre un snapshot y se revierte.
5. **Reproducibilidad.** Instalaciones desatendidas, cloud-init, APIs y scripts en vez de hacer clic a mano.

### Enfoques considerados

| Enfoque | Pros | Contras | Veredicto |
|---|---|---|---|
| Todo plano en la LAN doméstica | Cero esfuerzo | Ningún aislamiento | ❌ Inaceptable para malware |
| Solo firewall de Proxmox, sin router virtual | Menos piezas móviles | Sin NAT/DHCP ni política entre zonas cómoda de mantener | ❌ |
| **Firewall virtual + VLANs + bridge aislado separado** | Aislamiento fuerte por capas con una sola NIC | Más componentes que mantener | ✅ **Elegido** |

---

## 4. Arquitectura de red

### 4.1 La visión general

```mermaid
flowchart TB
    PHONE["📱 Dispositivos remotos<br/>WireGuard 10.99.0.0/24"] -. "UDP 51820" .-> INET
    INET((Internet)) --- ROUTER[Router doméstico<br/>192.168.1.1]
    ROUTER --- VMBR0

    subgraph HOST["Nodo Proxmox VE &quot;matriz&quot;"]
        direction TB
        VMBR0["vmbr0 — bridge LAN doméstica<br/>192.168.1.0/24<br/>(unido a la NIC física)"]

        VMBR0 --- PVE[Host Proxmox<br/>firewall del host: solo LAN]
        VMBR0 --- DNS[AdGuard Home]
        VMBR0 ---|WAN| OPN{{VM OPNsense<br/>+ WireGuard wg0}}

        OPN ---|trunk 802.1Q| VMBR1["vmbr1 — bridge interno VLAN-aware<br/>(sin puerto físico)"]
        VMBR1 --- V20["VLAN 20 · ATAQUE<br/>10.20.0.0/24<br/>Parrot Security"]
        VMBR1 --- V50["VLAN 50 · DMZ<br/>10.50.0.0/24<br/>servicios públicos"]

        VMBR2["vmbr2 — isla de MALWARE<br/>10.66.0.0/24<br/>SIN NIC · SIN ROUTER · SIN IP DEL HOST"]
        VMBR2 --- REM[REMnux<br/>Internet falso .1]
        VMBR2 --- FLARE[FLARE-VM<br/>.10]
        VMBR2 --- SBX[Sandbox Linux<br/>.11]
    end

    style VMBR2 fill:#3b0d0d,stroke:#ff4d4d,color:#fff
    style OPN fill:#2b2b2b,stroke:#ff8c00,color:#fff
    style V50 fill:#0d2b3b,stroke:#4db8ff,color:#fff
```

### 4.2 Tres bridges, tres niveles de confianza

La red de Proxmox se basa en **bridges de Linux**: switches software dentro del kernel. El truco para segmentar un host con una sola NIC es que un bridge *no necesita* un puerto físico:

| Bridge | Puerto físico | Propósito | Confianza |
|---|---|---|---|
| `vmbr0` | ✅ la NIC | LAN doméstica; lado WAN del firewall | De confianza |
| `vmbr1` | ❌ ninguno | Trunk VLAN interno tras OPNsense (Ataque, DMZ) | Controlada |
| `vmbr2` | ❌ ninguno | Isla de detonación de malware | **Hostil** |

Un bridge sin puerto físico es como un switch desenchufado en una habitación cerrada con llave: las máquinas conectadas pueden hablar entre sí y **con nada más**, a menos que una VM con una pata en otra red enrute deliberadamente por ellas. En `vmbr1` ese router es OPNsense, que aplica la política. En `vmbr2` *no hay* router alguno.

### 4.3 Bridging VLAN-aware, explicado

En lugar de crear un bridge por segmento, `vmbr1` es **VLAN-aware**. Cada NIC de VM recibe una *etiqueta* (p. ej. `tag=20`) y el bridge mantiene separadas las tramas de etiquetas distintas, exactamente igual que los puertos de acceso de un switch gestionable. OPNsense se conecta al mismo bridge como **trunk** y ve cada VLAN como una interfaz propia.

```text
# /etc/network/interfaces (extracto)
auto vmbr1
iface vmbr1 inet manual
        bridge-ports none          # sin uplink físico
        bridge-stp off
        bridge-fd 0
        bridge-vlan-aware yes      # etiquetado 802.1Q dentro del bridge
        bridge-vids 2-4094
        post-up echo 1 > /proc/sys/net/ipv6/conf/vmbr1/disable_ipv6

auto vmbr2
iface vmbr2 inet manual
        bridge-ports none
        bridge-stp off
        bridge-fd 0
        post-up echo 1 > /proc/sys/net/ipv6/conf/vmbr2/disable_ipv6
#MALWARE aislada
```

> 💡 **La trampa de IPv6.** Aunque no haya dirección IPv4 configurada, Linux asigna encantado una dirección **link-local** IPv6 (`fe80::/64`) a cada interfaz, bridges incluidos. Eso significaba que el hipervisor era, en silencio, *alcanzable desde la red de malware*. Las líneas `post-up` desactivan IPv6 en los bridges internos para que el host no tenga presencia real ahí. Verifica siempre el aislamiento con `ip a`, no con suposiciones.

### 4.4 Matriz de política de tráfico

| Desde ↓ / Hacia → | Internet | LAN doméstica | DMZ | Ataque | Malware |
|---|:-:|:-:|:-:|:-:|:-:|
| **Internet** | — | ❌ | ⚠️ solo puertos publicados | ❌ | ❌ |
| **Casa / VPN** | ✅ | ✅ | ✅ | ✅ | ❌ |
| **DMZ** | ✅ | ❌ | — | ❌ | ❌ |
| **Ataque** | ✅ (incl. VPN de HTB) | ❌ | ❌ | — | ❌ |
| **Malware** | 🚫 *físicamente imposible* | 🚫 | 🚫 | 🚫 | — |

Léela fila por fila y emerge un patrón: **la confianza solo fluye cuesta abajo.** La red doméstica puede alcanzar las zonas que administra; nada en esas zonas puede devolver la llamada.

---

## 5. El borde: OPNsense como firewall virtual

[OPNsense](https://opnsense.org/) es un firewall/router basado en FreeBSD (pf por debajo). Ejecutarlo como VM me da segmentación de nivel empresarial sobre hardware convencional.

### 5.1 Diseño de la VM

| Ajuste | Valor | Por qué |
|---|---|---|
| vCPU / RAM / disco | 2 / 2 GB / 20 GB | De sobra para un borde doméstico |
| `net0` → `vmbr1` (trunk) | Lado LAN | Transporta las VLANs internas |
| `net1` → `vmbr0` | Lado WAN, estática `192.168.1.100` | "Internet" es mi LAN doméstica |
| Orden de arranque | **1.º** | Todo lo que hay detrás depende de ella |
| Consola serie | habilitada | Gestión sin pantalla y scripting |

### 5.2 Doble NAT, WAN privada — y dos casillas que muerden

Como la WAN de OPNsense vive dentro de mi LAN doméstica, su "upstream" es una red privada. Por defecto OPNsense **bloquea orígenes RFC1918 y bogon en la WAN**: sensato en un borde real de Internet, fatal aquí. Ambas opciones están desactivadas en la WAN, y el acceso de gestión se acota con una regla explícita:

```text
WAN  pass  tcp  from 192.168.1.0/24  to (self) port 443   # GUI accesible solo desde la LAN doméstica
```

### 5.3 Reglas del segmento ATAQUE

El orden importa: pf en OPNsense evalúa las reglas de interfaz de arriba abajo, *gana la primera coincidencia*:

| # | Acción | Origen | Destino | Propósito |
|---|---|---|---|---|
| 10 | ✅ pass | red ATAQUE | firewall :53 | DNS vía resolver local |
| 11 | ✅ pass | red ATAQUE | red ATAQUE (ICMP) | Diagnóstico local |
| 20 | ⛔ **block + log** | red ATAQUE | alias `PRIVATE_NETWORKS` | Sin movimiento lateral hacia casa, DMZ u otras zonas |
| 30 | ✅ pass | red ATAQUE | cualquiera | Internet + VPN de HTB |

`PRIVATE_NETWORKS` es un alias de `10/8, 172.16/12, 192.168/16`. La regla 20 es la importante: la máquina de ataque puede llegar a Internet (y entrar por VPN a plataformas de CTF) pero **no puede tocar nada de lo que poseo**.

> 🔐 **Regla anti-lockout.** OPNsense trae una regla automática que permite a la LAN llegar a la GUI web, así que la VM de ataque podría abrir el panel de administración del firewall. Desactivé la regla anti-lockout (¡tras confirmar que el acceso por WAN funcionaba!) y verifiqué que la GUI es inalcanzable desde el laboratorio.

### 5.4 Cadena DNS

```mermaid
flowchart LR
    P[Hosts Ataque / DMZ] -->|53| U[Unbound<br/>en OPNsense]
    U -->|reenvío| A[AdGuard Home<br/>LAN doméstica]
    V[Clientes VPN] -->|53 por el túnel| A
    A -->|upstream DoH/DoT| I((Internet))
```

Los hosts del laboratorio y la DMZ solo hablan con el resolver del firewall. AdGuard ve un único cliente (el firewall), y ninguna zona necesita ruta hacia la LAN doméstica solo para resolver nombres.

### 5.5 Gestionado como código

En lugar de hacer clic en la GUI, la mayor parte de la configuración pasó por la **API REST de OPNsense** (reglas de firewall, alias, reservas DHCP, port forwards, NAT de origen, instancias y peers de WireGuard) con un par clave/secreto de API, más un pequeño helper en Python que maneja la **consola serie** para las tareas del primer arranque. El resultado es repetible y auditable, y cada conjunto de cambios empieza con una copia de seguridad de `config.xml` dentro del firewall.

```bash
# Ejemplo: listar reglas de firewall mediante la API
curl -sk -u "$APIKEY:$APISECRET" \
  https://192.168.1.100/api/firewall/filter/search_rule | jq '.rows[] | {sequence, description, action}'
```

---

## 6. Acceso remoto con WireGuard

La regla desde el día uno: **nada administrativo se publica en Internet.** La UI de Proxmox, la GUI del firewall, el DNS y los laboratorios son accesibles solo desde casa. Entonces, ¿cómo llego a ellos desde el móvil con datos? Con una VPN que me deja *dentro* de la red doméstica, terminada en el propio firewall.

[WireGuard](https://www.wireguard.com/) es un protocolo VPN moderno: unas pocas miles de líneas de código (frente a cientos de miles de las pilas OpenVPN/IPsec), criptografía de última generación (Curve25519, ChaCha20-Poly1305, BLAKE2s) y un diseño fácil de razonar. Viene integrado en el núcleo de OPNsense, sin plugins.

### 6.1 Cómo encaja todo

```mermaid
sequenceDiagram
    participant P as 📱 Móvil (datos móviles)
    participant R as Router doméstico
    participant O as OPNsense (wg0 10.99.0.1)
    participant H as LAN doméstica (Proxmox, AdGuard)
    P->>R: UDP 51820 → my-home.duckdns.org
    R->>O: port-forward → 192.168.1.100:51820
    O-->>P: handshake (Noise IK, autenticación mutua por clave)
    P->>O: paquete cifrado para 192.168.1.95:8006
    O->>H: descifrado, NAT de origen a 192.168.1.100
    H-->>O: respuesta
    O-->>P: respuesta cifrada
```

### 6.2 Configuración de un vistazo

| Elemento | Valor | Por qué |
|---|---|---|
| Instancia | `wg0`, túnel `10.99.0.1/24`, **UDP 51820** | Subred dedicada y sin solapamientos |
| Peers | `phone` → `10.99.0.2/32`, `laptop` → `10.99.0.3/32` | Un par de claves **por dispositivo**: se revoca uno sin tocar el otro |
| Claves pre-compartidas | Únicas por peer | Capa simétrica extra sobre Curve25519 (cobertura post-cuántica) |
| Generación de claves | En el hipervisor, offline | El firewall solo almacena las claves *públicas* de los clientes |
| Endpoint | Hostname de DNS dinámico | La IP residencial cambia; el DDNS mantiene a los clientes apuntando a casa |
| Keepalive | 25 s | Mantiene vivos los mapeos NAT del operador móvil |

**Reglas de firewall añadidas:**

```text
WAN        pass  udp  from any            to (self) port 51820   # el único puerto relacionado con administración en Internet
WireGuard  pass  any  from 10.99.0.0/24   to any                 # mismos derechos que estar en casa
```

WireGuard es silencioso por diseño: **nunca responde** a un paquete que no esté autenticado con una clave conocida. Para un escáner de Internet, el puerto 51820 parece cerrado. Exponerlo es un riesgo muy distinto a exponer una página de login.

### 6.3 El problema de enrutado que nadie menciona: el NAT de origen

Los dispositivos de mi LAN doméstica usan el router del ISP como gateway, y el router no ha oído hablar de `10.99.0.0/24`. Un cliente VPN podría enviar un paquete a Proxmox, pero la respuesta iría al router y moriría.

Hay dos formas de arreglarlo: añadir una ruta estática en el router (si es que la admite) o **hacer NAT del tráfico VPN al entrar en la LAN doméstica** para que parezca venir de la propia dirección del firewall. Elegí lo segundo: funciona con cualquier router y mantiene el cambio dentro de OPNsense:

```text
Firewall ▸ NAT ▸ Source NAT   modo: Hybrid (reglas automáticas + mi regla manual)
WAN  origen 10.99.0.0/24  →  traducir a la dirección WAN (192.168.1.100)
```

La contrapartida: los dispositivos de casa ven las conexiones VPN como procedentes de `.100`, no del móvil concreto. Para un homelab, es un precio asumible por no depender del router en absoluto.

### 6.4 Split tunnel y DNS

La configuración del cliente solo enruta lo que necesita ir a casa:

```ini
[Interface]
PrivateKey = <redacted>
Address    = 10.99.0.2/32
DNS        = 192.168.1.120          # AdGuard Home — el bloqueo de anuncios me sigue a todas partes

[Peer]
PublicKey    = <clave pública del firewall>
PresharedKey = <redacted>
Endpoint     = my-home.duckdns.org:51820
AllowedIPs   = 192.168.1.0/24, 10.20.0.0/24, 10.99.0.0/24   # solo casa + laboratorio de ataque + VPN
PersistentKeepalive = 25
```

`AllowedIPs` hace doble trabajo en WireGuard: en el cliente es la **tabla de rutas** (qué entra en el túnel); en el servidor es una **lista de acceso** (qué IPs de origen puede usar un peer). Todo lo demás —la navegación normal— sale por la red en la que esté el móvil, así que mi subida doméstica no es un cuello de botella. La subred de malware no aparece en la lista, y aunque apareciera, nada enruta hacia ella.

Los móviles se dan de alta escaneando un código QR generado con `qrencode`; los portátiles importan el fichero `.conf`.

### 6.5 Verificarlo bien

1. **Primero, un peer desechable.** Antes de tocar ningún dispositivo real, creé un peer temporal, levanté el túnel desde la VM Parrot (que normalmente está *bloqueada* respecto a la LAN doméstica) y comprobé AdGuard, el DNS, la UI de Proxmox y la GUI del firewall a través de él. El éxito era significativo precisamente porque esos destinos son inalcanzables sin el túnel. Después se eliminaron el peer, la regla temporal y los paquetes de prueba.
2. **Dispositivo real, red exterior real.** Luego el móvil, con datos móviles, confirmado en el firewall con `wg show` (handshake reciente, bytes transferidos, endpoint desde una IP de operador).

---

## 7. La DMZ: una subred apantallada para servicios públicos

Algunas cosas de un homelab *tienen* que ser accesibles para gente fuera de mi casa: ese es el sentido de autoalojarlas. La pregunta es qué pasa **cuando** (no si) una de ellas se vea comprometida.

### 7.1 Qué es una DMZ y por qué importa

Una **DMZ** (zona desmilitarizada, o *subred apantallada*) es un segmento de red entre la Internet no confiable y la red interna de confianza. Los servicios que deben aceptar conexiones entrantes viven ahí, y el firewall trata la zona como **semi-confiable**:

- Internet puede alcanzarla, pero solo en los puertos concretos publicados;
- ella puede alcanzar Internet, para actualizaciones, APIs y certificados;
- **nunca** puede iniciar conexiones hacia la LAN doméstica ni los laboratorios.

Sin DMZ, un servicio público comparte red plana con portátiles, móviles, recursos de un NAS y el panel de administración del hipervisor. Una sola vulnerabilidad sin parchear y un atacante tiene un punto de apoyo *dentro* de tu casa. Con DMZ, el mismo compromiso aterriza en una caja sin puertas hacia dentro.

```mermaid
flowchart LR
    I((Internet)) -->|"solo puertos publicados"| FW{{OPNsense}}
    FW --> D["🌐 DMZ<br/>VLAN 50 · 10.50.0.0/24"]
    D -->|"actualizaciones, APIs"| FW
    FW -->|"✅"| I
    D -. "⛔ bloqueado" .-> H["🏠 LAN doméstica"]
    D -. "⛔ bloqueado" .-> L["⚔️ Ataque / ☣️ Malware"]
    H -->|"✅ administrar"| D
    style D fill:#0d2b3b,stroke:#4db8ff,color:#fff
```

### 7.2 Cómo está construida

| Capa | Implementación |
|---|---|
| **Segmento** | VLAN 50 en el bridge `vmbr1` VLAN-aware — `10.50.0.0/24`, gateway en OPNsense |
| **Entrada** | El router doméstico reenvía solo los puertos publicados a la WAN del firewall; OPNsense hace **port-forward** de cada uno a exactamente un host de la DMZ |
| **Salida** | Permitida a Internet; **bloqueada** hacia `PRIVATE_NETWORKS` (LAN doméstica, Ataque, VPN) |
| **DNS** | Unbound en OPNsense: los hosts de la DMZ nunca hablan directamente con el servidor DNS doméstico |
| **Acceso de administración** | Solo desde la LAN doméstica o la VPN, nunca desde Internet |
| **Tipo de carga** | **Contenedores LXC** sin privilegios ejecutando Docker: ligeros, pero igualmente separados por el firewall |

El conjunto de reglas sigue la misma lógica de arriba abajo que el segmento de ataque:

| # | Acción | Origen | Destino | Propósito |
|---|---|---|---|---|
| 10 | ✅ pass | red DMZ | firewall :53 | DNS vía resolver local |
| 20 | ⛔ **block + log** | red DMZ | `PRIVATE_NETWORKS` | Sin pivotar hacia dentro, y cada intento queda registrado |
| 30 | ✅ pass | red DMZ | cualquiera | Salida a Internet |

> 💡 **¿Por qué registrar la regla de bloqueo?** Un servicio público legítimo no tiene motivo para tocar jamás una dirección privada. Un acierto en esa regla es, por tanto, un indicador de alta señal de que algo en la DMZ se está comportando mal.

### 7.3 La contrapartida que acepté

Poner servicios públicos tras un firewall virtual convierte a OPNsense en un **punto único de fallo**: si la VM del firewall cae, cae todo lo de la DMZ. Lo acepté conscientemente: el firewall arranca el primero, es pequeño y estable, y su configuración se respalda antes de cada cambio. Seguridad por encima de unos minutos de disponibilidad teórica.

---

## 8. Estación ofensiva: Parrot Security

| Ajuste | Valor |
|---|---|
| Imagen | qcow2 oficial de Parrot Security 7.5 (SHA-256 verificado) |
| Firmware | UEFI (OVMF), máquina q35 |
| Recursos | 4 vCPU · 6 GB (balloon hasta 2 GB) · 64 GB |
| Red | `vmbr1`, VLAN 20, reserva DHCP `10.20.0.10` |
| Acceso remoto | **xRDP** mediante port-forward del firewall (solo LAN doméstica / VPN) |
| Extras | Escáner de vulnerabilidades **Nessus Essentials** |

¿Por qué una VM completa en vez de un contenedor? Las herramientas ofensivas suelen querer sockets raw, módulos de kernel, túneles VPN y escritorio: todo mucho más limpio en una VM real, y **una VM es una frontera de aislamiento fuerte**, mientras que un contenedor comparte el kernel del host.

Los objetivos viven en **HackTheBox**: la máquina de ataque se conecta a la plataforma por su VPN, así que no hay máquinas intencionadamente vulnerables en mi hardware.

**Verificación del aislamiento** (ejecutada desde dentro de Parrot):

```text
router doméstico  192.168.1.1     ✗ bloqueado
hipervisor        192.168.1.95    ✗ bloqueado
servidor DNS      192.168.1.120   ✗ bloqueado
GUI del firewall  10.20.0.1:443   ✗ bloqueado
Internet + DNS                    ✓ funciona
```

---

## 9. El laboratorio de malware

Este es el corazón del proyecto.

### 9.1 Arquitectura

```mermaid
flowchart LR
    subgraph ISLAND["vmbr2 — 10.66.0.0/24 (sin uplink)"]
        F["FLARE-VM<br/>Windows 10 22H2<br/>10.66.0.10"]
        S["Sandbox Linux<br/>Ubuntu 24.04<br/>10.66.0.11"]
        R["REMnux<br/>10.66.0.1<br/>gateway + DNS + INetSim"]
        F -- "cualquier IP / dominio" --> R
        S -- "cualquier IP / dominio" --> R
    end
    X((Internet real)) -. "no existe camino" .- ISLAND
    style ISLAND fill:#1a0505,stroke:#ff4d4d,color:#fff
```

### 9.2 REMnux — el Internet falso

[REMnux](https://remnux.org/) es una distribución Linux para ingeniería inversa y análisis de malware. En este laboratorio cumple un segundo papel: **es todo Internet** en lo que a las muestras respecta.

| Función | Cómo |
|---|---|
| **Gateway por defecto** | `10.66.0.1/24` estática: los clientes apuntan su gateway aquí |
| **DNS falso** | El DNS de INetSim responde a *toda* consulta con `10.66.0.1` |
| **Servicios falsos** | INetSim emula HTTP/HTTPS, SMTP, POP3, FTP, IRC, NTP… y lo registra todo |
| **Atrapa-todo para IPs hardcodeadas** | Un `REDIRECT` de `iptables` en la interfaz del laboratorio envía el tráfico hacia *cualquier* destino a los listeners locales de INetSim |
| **Captura de tráfico** | tcpdump / Wireshark en la misma máquina |

¿Por qué el truco de iptables? Mucho malware se salta el DNS y conecta directamente a una IP de C2 hardcodeada. Sin la redirección, esas conexiones simplemente caducarían y la muestra podría quedarse dormida. Con ella, el malware cree haber llegado a su servidor y **tú ves lo que dice**.

Todo va envuelto en una unidad systemd para que el Internet falso se levante solo en el arranque. También tuve que desactivar el stub listener de `systemd-resolved` para que INetSim pudiera adueñarse del puerto 53, y fijar la configuración de red sin gateway, sin IPv6 y sin direccionamiento link-local.

### 9.3 FLARE-VM — estación Windows de ingeniería inversa

[FLARE-VM](https://github.com/mandiant/flare-vm) es la colección de scripts de instalación de Mandiant que convierte una VM Windows limpia en una estación de análisis de malware (basada en Chocolatey, más de 200 paquetes).

**Pipeline de construcción: completamente desatendido:**

```mermaid
flowchart LR
    A[ISO de Win10 22H2] --> B[autounattend.xml<br/>en ISO auxiliar]
    B --> C[Instalación silenciosa<br/>admin local, sin OOBE]
    C --> D[Drivers VirtIO +<br/>agente QEMU]
    D --> E[Defender desactivado<br/>vía directiva de grupo]
    E --> F[📸 snapshot<br/>pre-flare]
    F --> G[Instalador FLARE<br/>tarea programada, ~3 h]
    G --> H[Desactivar Windows Update<br/>eliminar restos de instalación]
    H --> I[Mover NIC a vmbr2<br/>estática 10.66.0.10]
    I --> J[📸 snapshot<br/>clean]
```

Algunos detalles interesantes:

- **Windows desatendido.** Un `autounattend.xml` en un pequeño ISO secundario gestiona particionado, configuración regional, la cuenta de administrador local y los comandos del primer inicio de sesión: sin un solo clic.
- **El agente invitado como canal de control.** Una vez dentro el agente invitado de QEMU, pude ejecutar PowerShell dentro del invitado desde el hipervisor (`qm guest exec`) por un canal **virtio-serial**, sin necesitar red. Así se lanzó también el instalador de FLARE, como tarea programada en la sesión interactiva del usuario.
- **Defender debe estar completamente apagado.** De lo contrario pone en cuarentena la mitad del toolkit (y tus muestras). Primero hay que desactivar Tamper Protection; después, las claves de directiva desactivan la protección en tiempo real y el envío de muestras.
- **Windows Update desactivado** (`wuauserv`, `UsoSvc`, `WaaSMedicSvc`) para que la base "limpia" nunca derive.
- **NIC VirtIO** tras la instalación: paravirtualizada, más rápida y con una identidad de adaptador distinta a la de la NIC de construcción.
- **Higiene de credenciales.** El ISO auxiliar y los scripts que contenían la contraseña de instalación se eliminaron al terminar la construcción.

**Qué contiene:** 215 paquetes del perfil por defecto de FLARE-VM: desensambladores y decompiladores (Ghidra), depuradores (x64dbg), inspectores de PE (PE-bear, Detect It Easy), herramientas Sysinternals, análisis de red (Wireshark, FakeNet-NG), extracción de capacidades y cadenas (capa, FLOSS), YARA, Dependency Walker y muchos más.

### 9.4 Sandbox Linux — para malware ELF y muestras IoT

| Ajuste | Valor |
|---|---|
| Base | Imagen cloud de Ubuntu 24.04, aprovisionada con **cloud-init** |
| Recursos | 2 vCPU · 2 GB · 30 GB |
| Dirección | `10.66.0.11`, gateway/DNS = REMnux |
| Herramientas | `strace`, `ltrace`, **gdb + GEF**, `auditd`, `sysdig`, `tcpdump`/`tshark`, radare2, binwalk, YARA, UPX, `qemu-user-static` |

`qemu-user-static` merece una mención: mucho malware de Linux (Mirai y compañía) apunta a **routers y dispositivos IoT ARM/MIPS**. Con emulación en modo usuario, esos binarios pueden ejecutarse y trazarse directamente en un sandbox x86.

Toda la VM se define con un snippet YAML de cloud-init (usuario, paquetes, instalación de GEF, unattended-upgrades desactivado), así que reconstruirla desde cero es una operación de un solo comando.

### 9.5 Demostrar el aislamiento

Confía, pero verifica. Con REMnux y FLARE en marcha, desde dentro de FLARE:

```text
Resolve-DnsName evil-malware-c2.com           → 10.66.0.1   (DNS falso ✓)
Invoke-WebRequest http://update.microsoft.com → 200 OK      (página de INetSim ✓)
http://192.168.1.1  (router doméstico)        → misma página de INetSim — redirigido, nunca salió de la isla ✓
Tabla ARP/vecinos                             → solo la MAC de REMnux ✓
Puertos del bridge vmbr2 (desde el host)      → solo REMnux + FLARE ✓
```

La tercera línea es la satisfactoria: la muestra *cree* haber llegado a mi router, pero en realidad habló con REMnux.

### 9.6 Meter muestras (y sacar resultados) sin red

Un laboratorio aislado plantea una pregunta obvia: *¿cómo entran las muestras?* Por la red no: no hay red.

| Dirección | Mecanismo | Por qué |
|---|---|---|
| **Entrada** | La muestra se empaqueta en un pequeño ISO en el hipervisor y se conecta como un **CD-ROM virtual de solo lectura** | Solo lectura, sin camino de red, se desconecta y se borra tras la sesión |
| **Salida** | Notas y pcaps se extraen mediante el **agente invitado de QEMU** (virtio-serial), o con un disco virtual puntual inspeccionado desde el host | Nunca por red, nunca con carpetas compartidas ni portapapeles |

Las muestras viajan siempre como **ZIP protegidos con contraseña** (contraseña `infected`, la convención del sector), de modo que ningún antivirus por el camino las toca y nadie puede ejecutarlas con un doble clic. Solo se extraen *dentro* de la VM de análisis.

### 9.7 Reglas de operación

| Regla | Motivo |
|---|---|
| Snapshot → detonar → **revertir** | Cada análisis parte de un estado limpio conocido |
| Arrancar primero REMnux y luego la VM de análisis | El Internet falso debe estar arriba antes de que la muestra lo busque |
| Para actualizar herramientas: **revertir primero**, mover a un bridge con red, actualizar, devolver y re-snapshot | Una máquina que ha ejecutado malware *nunca* se conecta a una red real |
| Nunca se detona nada en REMnux | Es infraestructura, no una víctima |

### 9.8 Un flujo de análisis típico

```mermaid
sequenceDiagram
    participant Me as Analista
    participant PVE as Host Proxmox
    participant REM as REMnux
    participant FL as FLARE-VM
    Me->>PVE: Sube sample.zip, lo empaqueta en ISO
    Me->>REM: Arranca (Internet falso activo)
    Me->>FL: Arranca desde el snapshot "clean"
    PVE->>FL: Conecta el ISO como CD-ROM
    Me->>FL: Análisis estático (DIE, PE-bear, capa, FLOSS)
    Me->>FL: Inicia Procmon / Wireshark, detona
    FL->>REM: DNS + tráfico C2 → capturado por INetSim
    Me->>FL: Depura / desempaqueta (x64dbg), escribe regla YARA
    PVE-->>Me: Exporta notas y pcaps vía agente invitado
    Me->>FL: Revierte a "clean"
```

---

## 10. Hardening del hipervisor

Cada zona anterior depende de una sola cosa: que **Proxmox en sí** no se vea comprometido. Quien controla el hipervisor controla cada VM, cada disco y cada red. Merece su propia capa de protección.

### 10.1 Firewall del host — activado sin quedarme fuera

El firewall de Proxmox funciona en dos niveles independientes: el **host** (tráfico hacia el propio Proxmox) y cada **invitado** (opt-in por VM/contenedor). Lo activé a nivel de host con política de entrada por defecto DROP:

```ini
# /etc/pve/firewall/cluster.fw
[OPTIONS]
enable: 1
policy_in: DROP
policy_out: ACCEPT

[RULES]
IN ACCEPT -source 192.168.1.0/24 -p tcp -dport 8006   # UI web (LAN doméstica; la VPN llega con NAT como .100)
IN ACCEPT -source 192.168.1.0/24 -p tcp -dport 22     # SSH
IN ACCEPT -source 192.168.1.0/24 -p tcp -dport 3128   # proxy de consola SPICE
IN ACCEPT -source 192.168.1.0/24 -p icmp              # ping
```

Activar un firewall con denegación por defecto en la máquina desde la que la gestionas es la forma clásica de quedarte fuera. La red de seguridad fue un **dead man's switch**: antes de accionar el interruptor, se armó un temporizador que desactivaba el firewall automáticamente a los cinco minutos.

```bash
# Armado ANTES de activar el firewall — cancelado solo cuando todo estuvo verificado
systemd-run --unit=fw-rollback --on-active=300 /bin/sh -c \
  "sed -i 's/^enable: 1/enable: 0/' /etc/pve/firewall/cluster.fw; pve-firewall stop"
```

Después, desde un cliente de la LAN (el mismo camino que sigue el tráfico VPN):

| Comprobación | Resultado |
|---|---|
| UI web (8006), SSH (22), SPICE (3128) | ✅ abiertos |
| `rpcbind` (111) — antes accesible para toda la LAN | ⛔ bloqueado |
| Servicios públicos, DNS | ✅ sin afectar (los firewalls de invitado son otra capa) |
| La sesión de administración usada para el cambio | ✅ sobrevivió (stateful: las conexiones establecidas se mantienen) |

Solo cuando todo eso pasó se canceló el temporizador de rollback.

### 10.2 El resto de la línea base

| Control | Estado |
|---|---|
| **Administrador dedicado sin root** (realm `@pve`, rol *Administrator*) para el día a día, protegido con **TOTP** | ✅ |
| `root` reservado para tareas que lo requieren (shell del host, actualizaciones, passthrough de hardware) | ✅ |
| Plano de gestión accesible solo desde LAN doméstica / VPN | ✅ |
| Repositorio no-subscription; repos enterprise desactivados; actualización interrumpida reparada y verificada | ✅ |
| IPv6 desactivado en bridges internos (host invisible para Ataque/DMZ/Malware en capa 3) | ✅ |
| Volúmenes huérfanos e ISOs sin usar eliminados (~29 GB de datos obsoletos en el thin pool) | ✅ |

---

## 11. Automatización y operaciones

Unas pocas herramientas pequeñas hicieron la construcción mucho más fiable que ir clicando por consolas:

| Herramienta | Qué hace |
|---|---|
| `vmserial.py` | Maneja la consola serie de una VM por su socket UNIX: envía pulsaciones, espera una regex, registra con secretos ocultos |
| `vmshot.py` | Captura la pantalla de una VM vía el monitor de QEMU (`screendump`) y la convierte a PNG: "ojos" para instalaciones sin pantalla |
| `vmtype.py` | Teclea texto arbitrario en una VM con `qm sendkey`, mapeado para **teclado español** (sí, `\` es `AltGr+º`) |
| `opnapi.py` | Pequeño cliente de la API REST de OPNsense para reglas, NAT, instancias y peers de WireGuard |
| Snippets cloud-init | Aprovisionamiento declarativo de VMs Linux |
| Unidades `systemd-run` | Las tareas largas (descompresión de imágenes, instalaciones, watchers) se ejecutan desacopladas para que una consola web caída no las mate, y también los trabajos temporizados como el rollback del firewall |
| Watcher de instalación | Consulta el agente invitado cada 10 min durante las 3 horas de instalación de FLARE, registrando el progreso *y* los contadores de errores ECC del host |

Higiene operativa:

- Solo imágenes oficiales, **checksums verificados** en cada descarga.
- Secretos en ficheros con permisos `600`, nunca en scripts; todo lo que incrustó una credencial se borra tras su uso.
- Snapshots en cada hito relevante (`base`, `pre-flare`, `clean`).
- Copia de seguridad de la configuración del firewall dentro de OPNsense antes de cada conjunto de cambios.
- Todo artefacto de prueba temporal (peers, reglas, paquetes) se elimina, y la eliminación se verifica.

---

## 12. Lecciones aprendidas (por las malas)

### 🧠 La memoria ECC se ganó el sueldo

A mitad de una actualización puntual de Proxmox, el host **se cayó en seco mientras regeneraba el initramfs**, dejando el sistema de paquetes a medio configurar y GRUB en mal estado. Revisando el log del kernel apareció una **tormenta CMCI**: más de 1.700 errores ECC *corregidos* en un solo DIMM segundos antes del fallo.

- **EDAC** (`/sys/devices/system/edac/mc/*/ce_count`) expone contadores de errores corregidos por DIMM. Son el canario de la mina: ahora los reviso antes y durante cada operación pesada.
- Los módulos estaban certificados para una velocidad inferior a la que funcionaban. RAM de servidor llevada más allá de su especificación bajo carga sostenida es receta para exactamente esto.
- La recuperación fue metódica: reparar el bootloader, `dpkg --configure -a`, verificar con `dpkg --audit` y `pveversion -v`, y seguir. **Lee los logs antes de adivinar.**

### 🌐 "Sin dirección IPv4" ≠ "no alcanzable"

La sorpresa de la link-local IPv6 (§4.3). El aislamiento debe **probarse desde el lado no confiable**, siempre.

### 🔓 Los valores por defecto están pensados para la red de otro

La regla anti-lockout y el bloqueo de redes privadas de OPNsense son valores por defecto perfectos para un firewall de borde normal, y erróneos para un laboratorio anidado. Entiende contra qué protege cada valor por defecto antes de conservarlo o quitarlo.

### 🪂 Ten siempre una vía de vuelta

Cambiar un firewall por el que estás conectado, actualizar un hipervisor, reescribir la red de una VM: cada uno puede cortar la rama en la que estás sentado. Un rollback automático de cinco minutos, una copia de la configuración o un snapshot convierten el "ojalá funcione" en "en el peor caso, espero cinco minutos".

### 📶 "¡Funciona!" — desde la red equivocada

La primera prueba de la VPN salió como éxito… mientras el firewall mostraba **cero handshakes**. El móvil seguía en el Wi-Fi de casa, así que la UI de Proxmox cargaba *sin* el túnel. Una prueba que no puede fallar no demuestra nada: prueba siempre el acceso remoto desde una red genuinamente remota y confirma en el lado servidor (hora del handshake, contadores de bytes), no solo "la página cargó".

### 📱 Una VPN a la vez

En iOS (y Android) solo puede estar activa **una VPN**. Una app de VPN comercial con kill switch o reglas bajo demanda impide en silencio que se cree el túnel WireGuard. Desactivarla arregló al instante el error "unable to create tunnel". Conoce las restricciones de la plataforma de tu cliente.

### 🧾 El uso de disco miente (un poco)

LVM-thin reportaba algunos volúmenes al ~99 % de uso cuando el uso real del sistema de ficheros era alrededor de un tercio. Los thin pools no recuperan bloques liberados hasta que se ejecuta `fstrim`. Comprueba dentro del invitado antes de entrar en pánico.

### 🪟 Windows desatendido es delicado

Los comandos del primer inicio de sesión no se dispararon como se esperaba y aun así saltó una página de clave de producto. Tener ayudantes de captura de pantalla e inyección de teclado convirtió un callejón sin salida en un arreglo de dos minutos. **Construye observabilidad dentro de tu automatización.**

---

## 13. Decisiones de alcance y roadmap

El buen diseño también consiste en lo que **no** construyes. Dos segmentos del plan original se descartaron tras reevaluar las necesidades reales:

| Descartado | Por qué |
|---|---|
| **VLAN VICTIMS** (VMs vulnerables locales de VulnHub y similares) | Practico en **HackTheBox**, cuyos objetivos viven en la nube y se alcanzan por VPN desde la máquina de ataque. Alojar víctimas locales duplicaría eso a costa de RAM y disco. Fácil de recuperar más adelante (p. ej. para laboratorios de Active Directory como GOAD). |
| **VLAN DEFENCE** (SIEM Wazuh) | Su función principal era vigilar las víctimas locales durante los ataques. Sin ellas, el coste (≈4 GB de RAM en un host de 32 GB) superaba el beneficio por ahora. |

| Estado | Elemento |
|:-:|---|
| ✅ | Repos de Proxmox y actualización interrumpida reparados |
| ✅ | Firewall de borde OPNsense con VLANs de ATAQUE y DMZ |
| ✅ | VM Parrot Security con xRDP y Nessus, preparada para HackTheBox |
| ✅ | Isla de malware aislada: REMnux, FLARE-VM, sandbox Linux |
| ✅ | Acceso remoto **WireGuard** (split tunnel, claves por dispositivo, NAT de origen) |
| ✅ | Hardening del hipervisor: firewall del host, admin sin root con TOTP, limpieza |
| ⏳ | Backups nocturnos al HDD de 1 TB (retención 7 diarios / 4 semanales) — *cuando llegue el cable* |
| 💡 | Ideas: un script de ingesta de muestras de un solo comando para el laboratorio de malware; ocultación opcional del hipervisor en FLARE-VM para burlar comprobaciones anti-VM |

---

## 14. Conclusiones clave

- **Segmentar no requiere hardware extra.** Bridges de Linux sin puerto + etiquetado VLAN + un firewall virtual dan una red multizona sobre una sola NIC.
- **El aislamiento más fuerte es topológico.** Una red sin uplink ni router no puede acabar mal configurada hasta filtrar.
- **Los servicios públicos pertenecen a una DMZ.** Asume que algún día serán comprometidos y haz que ese día termine en el firewall.
- **Falsea Internet, no lo conectes.** REMnux + INetSim + una redirección de iptables dejan que el malware revele su comportamiento de red sin tocar jamás el mundo real.
- **No publiques paneles de administración: publica una VPN.** Un único puerto UDP silencioso sustituye a cada página de login expuesta.
- **Protege el hipervisor como las joyas de la corona**, porque lo es.
- **Verifica desde el punto de vista del atacante.** Cada afirmación de aislamiento de este post se probó desde dentro de la máquina no confiable.
- **Ten siempre una vía de vuelta.** Snapshots, copias de configuración y dead man's switches hacen seguros los cambios audaces.
- **Monitoriza tu hardware.** Los contadores ECC me contaron la historia real tras un fallo que parecía un bug de software.

---

*¡Gracias por leer! Si estás montando algo parecido o tienes ideas para la siguiente fase, no dudes en escribirme.*

> ⚠️ **Aviso:** El análisis de malware conlleva riesgo real. Manipula muestras solo en entornos correctamente aislados, respeta la legislación local y nunca analices malware en una red que no sea tuya.
