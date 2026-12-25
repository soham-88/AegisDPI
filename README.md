<div align="center">

<img src="docs/images/banner.svg" alt="AegisDPI" width="100%">

<br>

**Deep packet inspection that doesn't just watch an attack. It stops it.**
Live capture, TLS SNI inspection, ML anomaly detection, kernel-level blocking and an instant alert on your phone, all on one Linux machine.

<br>

![C++17](https://img.shields.io/badge/C%2B%2B-17-00599C?style=flat-square&logo=cplusplus&logoColor=white)
![Node.js](https://img.shields.io/badge/Node.js-API-339933?style=flat-square&logo=nodedotjs&logoColor=white)
![React](https://img.shields.io/badge/React-18-61DAFB?style=flat-square&logo=react&logoColor=black)
![Python](https://img.shields.io/badge/Python-FastAPI-3776AB?style=flat-square&logo=python&logoColor=white)
![Redis](https://img.shields.io/badge/Redis-streams%20%2B%20pub%2Fsub-DC382D?style=flat-square&logo=redis&logoColor=white)
![nftables](https://img.shields.io/badge/enforcement-nftables-ff5a2b?style=flat-square)

[Why](#why-aegisdpi) · [How it works](#how-it-works) · [Features](#features) · [Results](#results) · [Quick start](#quick-start) · [Security](#security-model) · [Limitations](#limitations)

<br>

<img src="docs/images/dashboard-stats.png" alt="AegisDPI SOC console: live telemetry" width="92%">

</div>

<br>

## Why AegisDPI

Free network-security tools are good at *observing* traffic and weak at *acting* on it. A packet analyser records an attack. An IDS raises an alert. Then someone has to read it, decide, and write a firewall rule by hand, which is far too slow against an automated flood.

AegisDPI closes that loop automatically:

- **Sees inside encrypted traffic metadata.** It extracts the TLS Server Name Indication (SNI) from ClientHello messages, so HTTPS destinations are identified without decrypting anything.
- **Detects without attack signatures.** An Isolation Forest plus hard per-feature limits (the EnvelopeGuard) learn what normal looks like and flag departures from it.
- **Enforces in the kernel.** A blocked address goes into an nftables set and the kernel drops its packets before they reach any application.
- **Tells you the truth.** Every dashboard figure comes from a real counter, and the session report cross-checks the counters against each other.

<br>

## How it works

Four layers, connected through Redis:

```mermaid
flowchart LR
    NIC["Network interface<br/>libpcap tap"] --> LB["Layer 1 · C++17 engine<br/>2 load-balancer threads<br/>symmetric 5-tuple hash"]
    LB --> FP["4 fast-path threads<br/>classify payload · extract TLS SNI"]
    FP -->|"XADD dpi:logs"| R[("Redis<br/>streams · hashes · pub/sub")]
    R -->|"XREAD"| ML["Layer 4 · Python ML service<br/>IsolationForest + EnvelopeGuard"]
    ML -->|"POST /api/rules"| API["Layer 2 · Node.js API<br/>JWT · audit log · Socket.io"]
    API -->|"PUBLISH blocklist:updates"| R
    R -->|"ADD IP / DEL IP"| RS["Rule subscriber<br/>nftables enforcer"]
    RS --> K["Linux kernel<br/>nftables drop set"]
    ML -->|"alert"| TG["Telegram"]
    API <-->|"REST + WebSocket"| UI["Layer 3 · React dashboard"]
```

### Life of a flood

1. The engine inspects *copies* of packets and writes one event per packet to a Redis stream.
2. Every second, the ML service scores each remote source over a 5-second window.
3. An `ANOMALOUS` verdict calls the middleware's rule API, so ML blocks get the same validation and audit logging as manual blocks.
4. The middleware stores the rule and publishes `ADD IP`. The engine adds the address to the nftables set and the kernel drops everything further from it, in the prerouting hook at priority −300, before connection tracking.
5. The dashboard updates live over Socket.io and Telegram alerts the administrator (once per source every 10 minutes).

> **Detect-then-block, by design.** The engine never sits in the packet path, so it cannot slow the network down, and if it crashes traffic keeps flowing while the kernel keeps enforcing existing blocks. The trade-off is honest and measured: the first burst of an attack, before the next evaluation cycle, gets through.

<br>

## Features

**Inspection engine (C++17)**
- Live capture with libpcap, spread across 2 load-balancer and 4 fast-path threads through bounded queues
- Symmetric 5-tuple hashing, so both directions of a flow land on the same worker with no shared per-flow state
- Bounds-checked parsing of Ethernet, ARP, IPv4, TCP, UDP and ICMP (IPv6 recognised and counted)
- Payload classification (TLS, HTTP, TCP control, other) and TLS SNI extraction
- Kernel drops and back-pressure are counted and shown, so overload is visible instead of hidden

**Detection (Python, model v3)**
- Ten behavioural features per remote source over a 5-second window: packets/s, SYN rate, SYN ratio, RST rate, ICMP echo rate, UDP rate, distinct destination ports, distinct source ports, packets per flow and distinct destination IPs
- Isolation Forest trained on 3,156 samples of benign traffic recorded in the lab, plus an **EnvelopeGuard** that applies hard limits (`max(3× normal max, normal max + 10)`) to six rate and count features
- Each verdict shows which signal fired, the feature values against their baselines and a per-feature share of the deviation
- **Direction-aware flow tracking:** only inbound traffic on flows a *remote* host started is scored, so a server replying to your own requests never looks like an attacker

**Enforcement and safety**
- Runtime add/remove of rules with no restart, in a dedicated nftables table that never touches your own firewall rules
- The API refuses to block any address that belongs to the host itself
- Every address is validated with a strict regular expression before it reaches `nft`

**SOC console (React + TypeScript)**
- Stats and telemetry, packet flow logs with a virtualised live table, blocklist management, ML verdicts with explanations, per-thread performance, audit log and an architecture view
- Rates are computed from counter differences, never estimated
- Exportable session report with built-in consistency checks

<br>

## Screenshots

<table>
  <tr>
    <td width="50%"><img src="docs/images/ml-guard-alert.png" alt="ML verdict with EnvelopeGuard checks"><br><sub><b>ML verdict</b> with feature attribution and guard checks</sub></td>
    <td width="50%"><img src="docs/images/blocklist.png" alt="Kernel blocklist rules"><br><sub><b>Blocklist</b> backed by the kernel nftables set</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/images/telegram-alert.png" alt="Telegram alert"><br><sub><b>Telegram alert</b> on a confirmed anomaly</sub></td>
    <td width="50%"><img src="docs/images/audit.png" alt="Audit log"><br><sub><b>Audit log</b> of logins, rule changes and engine control</sub></td>
  </tr>
</table>

<br>

## Results

Measured on a single machine (Ubuntu under WSL2). Attacks come from an isolated network namespace on the same host, so they are repeatable and never touch another network.

| Metric | Result | Setup |
|---|---|---|
| Flood detection | **5 / 5** | 3,000-packet ICMP echo flood, `evaluate.sh flood 5` |
| Attack start → kernel block | **0.53 – 0.96 s** (mean 0.67 s) | detection loop runs once per second |
| Traffic after the block | **100% loss** | ping from the attacker namespace |
| False positives | **0** | 300 s of normal browsing and streaming on a live interface, about 153,000 packets |
| Replay throughput | **about 258,000 packets/s** | 4 fast-path threads, 500,500-packet offline replay, Redis disabled, mean of 3 runs |

**Read these numbers for what they are.** The flood finishes in about 25 ms, so the whole first burst passes before the first evaluation, which is the detect-then-block cost described above. Attacks tested are volumetric floods, normal traffic is one user on one machine, and throughput is offline replay of small packets, not a guaranteed line rate. The false-positive result is one 5-minute window, not a large-scale measurement.

<br>

## Quick start

**Requirements:** Linux with nftables (developed and tested on Ubuntu under WSL2), a C++17 compiler, CMake, libpcap and hiredis development packages, Redis, Node.js and Python 3.

```bash
git clone https://github.com/soham-88/AegisDPI.git
cd AegisDPI

scripts/setup.sh          # guided setup: builds the engine, generates local credentials, optional Telegram bot
scripts/aegis.sh start    # Redis, middleware, ML service
scripts/lab.sh up         # isolated attacker namespace (10.10.0.2 -> host 10.10.0.1)
```

Open **http://localhost:4000**, sign in, choose the `veth_lab` interface and start capture. Then launch the lab flood:

```bash
scripts/lab.sh attack
```

Watch the verdict appear and the address land in **Blocklist Rules**. Confirm the kernel is dropping it:

```bash
sudo ip netns exec ns_attacker ping -c 5 10.10.0.1     # expect 100% packet loss
```

Stop the stack with `scripts/aegis.sh stop`. Secrets live only in local `.env` files, which are never committed.

**Reproduce the evaluation**

```bash
scripts/evaluate.sh flood 5       # detection and attack-to-block time over 5 trials
scripts/evaluate.sh normal 300    # false-positive check on live traffic for 300 s
scripts/evaluate.sh bench         # offline replay throughput by thread count
```

**Run the ML tests**

```bash
cd ml-service && venv/bin/python -m unittest discover -s tests -v
```

The engine's GoogleTest suite lives under `engine/` (see [engine/README.md](engine/README.md)).

<br>

## Security model

- **Authentication:** bcrypt-hashed passwords, 8-hour JWTs required for every API call and for the live Socket.io channel, and a limit of five failed logins per minute per client
- **Least privilege:** the dashboard starts capture through a sudo rule restricted to the exact engine binary; the interface name is checked against real interfaces before anything is spawned
- **Self-block protection:** requests to block the host's own addresses are rejected and audited
- **Input validation:** IPv4 addresses are matched against a strict pattern before reaching `nft`
- **Audit trail:** logins, rule changes, rejections and engine start/stop are recorded with user and timestamp
- **Secrets:** passwords, the JWT secret and the Telegram token live in `.env` files excluded from version control

More detail in [docs/security.md](docs/security.md) and [docs/safe-blocking.md](docs/safe-blocking.md).

<br>

## Repository layout

```text
AegisDPI/
├── engine/       C++17 capture and inspection engine, nftables enforcer, unit tests
├── middleware/   Node.js API (JWT, audit log), Socket.io relay, engine manager
├── frontend/     React + TypeScript SOC console
├── ml-service/   FastAPI detector: Isolation Forest + EnvelopeGuard (v3), Telegram alerts
├── datasets/     Dataset recorder and manifests (raw captures are not committed)
├── bench/        Benchmark tooling
├── scripts/      Setup, start/stop, attack lab, evaluation
└── docs/         Guides and screenshots
```

**Docs:** [Local development](docs/local%20dev%20run.md) · [Docker deployment](docs/deployment%20docker.md) · [Security](docs/security.md) · [Safe blocking](docs/safe-blocking.md)

<br>

## Limitations

- **First burst passes.** Detect-then-block cannot stop packets that arrive before the decision.
- **IPv4 enforcement only.** IPv6 frames are recognised and counted, not blocked.
- **SNI is displayed, not enforced.** SNI can be spoofed and Encrypted Client Hello hides it, so blocking is by behaviour and address, not by domain.
- **No TCP stream reassembly and no QUIC SNI**, so a ClientHello split across segments is missed.
- **Trained on lab-recorded benign traffic** and evaluated on volumetric attacks. Low-rate and application-layer attacks are out of scope.
- **Single interface, single-machine evaluation.** It is a prototype for lab and edge networks, not a replacement for mature IDS/IPS products.

## Roadmap

- Optional inline mode through NFQUEUE to stop attacks from the first packet
- Bandwidth throttling with nftables meters or `tc`
- Domain enforcement by resetting TLS connections that match a blocked SNI
- IPv6 inspection, QUIC SNI and JA3/JA4 fingerprints
- More attack classes, retraining on real captures and SHAP-style explanations

<br>

## Acknowledgements

The packet parser, PCAP reader and the first version of the SNI extractor were adapted from [perryvegehan/Packet_analyzer](https://github.com/perryvegehan/Packet_analyzer), an offline analyser. Live capture, the multi-threaded pipeline, kernel enforcement, the middleware, the ML service and the dashboard were built on top of it.

<br>

<div align="center">

Built by [Soham Pawar](https://github.com/soham-88)

</div>
