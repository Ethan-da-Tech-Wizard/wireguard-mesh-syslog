![wireguard-mesh-syslog](assets/hero-banner.svg)

# WireGuard Mesh Syslog Receiver 📡

[![CI](https://github.com/Ethan-da-Tech-Wizard/wireguard-mesh-syslog/actions/workflows/ci.yml/badge.svg)](https://github.com/Ethan-da-Tech-Wizard/wireguard-mesh-syslog/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform: Linux | WireGuard](https://img.shields.io/badge/Platform-Linux%20%7C%20WireGuard-informational.svg)](#architecture-mesh-isolated-log-ingestion--cwe-117-sanitization)
[![Dependencies: Zero | Python Stdlib](https://img.shields.io/badge/Dependencies-Zero%20%7C%20Python%20Stdlib-brightgreen.svg)](https://docs.python.org/3/)
[![Python: 3.10--3.13](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-brightgreen.svg)](https://docs.python.org/3/)
[![Rule 16 Compliant](https://img.shields.io/badge/Comment_Density-%E2%89%A525%25-gold.svg)](MAGI_BIBLE.md)
[![Magi Bible Verified](https://img.shields.io/badge/Magi_Bible-Verified-purple.svg)](MAGI_BIBLE.md)
[![Lynis: LOGG-2154](https://img.shields.io/badge/Compliance-Lynis%20LOGG--2154-success.svg)](https://cisofy.com/lynis/controls/LOGG-2154/)

A zero-dependency, local-first Python TCP syslog receiver engineered for private WireGuard mesh networks, remote node survivability, IP allowlist enforcement, and Lynis LOGG-2154 compliance.

> *"I have a passion for coding with the help of AI to solve problems and to create things for fun because I can. To make that work at scale, AI agents need solid engineering foundations, deep documentation, and rigorous boundaries."*  
> — **Ethan (TWU LLC)**

---

## Why Use This? (Plain English)

- **One safe hub for all your device logs:** Streams system logs from your laptops, edge devices, and servers over your encrypted WireGuard mesh into a single hub—so small local disks never fill up and crash.
- **Zero heavy agents or cloud bills:** Runs on 100% Python standard library with no external packages, no Docker stack, and no paid SaaS log ingestion fees.
- **Locked down by default:** Binds strictly to your private WireGuard IP, immediately drops unauthorized IPs before reading any payload, and strips terminal-injection (ANSI/CWE-117) attacks before writing logs to disk.

---

## 30-Second Quickstart

**1. Start the receiver on your `<hub-node>` (WireGuard IP `10.200.0.1`):**

```sh
git clone https://github.com/Ethan-da-Tech-Wizard/wireguard-mesh-syslog.git
cd wireguard-mesh-syslog

# Inspect configured bind address and allowlisted mesh peers
python3 -B scripts/mesh_log_receiver.py --status

# Start listening on your private WireGuard interface
python3 -B scripts/mesh_log_receiver.py --bind 10.200.0.1 --port 6514 --log-dir /var/log/mesh_syslog
```

**2. Forward logs from any `<laptop-node>` or edge server on the mesh:**

```sh
sudo cp rsyslog-client.conf /etc/rsyslog.d/50-mesh-syslog.conf
sudo systemctl restart rsyslog
logger -t mesh-audit "WireGuard mesh syslog test from $(hostname)"
```

**3. Run the hermetic unit test suite (no root or live WireGuard interface required):**

```sh
python3 -B -m unittest discover -s scripts -v
```

---

## Architecture: Mesh-Isolated Log Ingestion & CWE-117 Sanitization

```mermaid
flowchart TD
    subgraph MeshNodes ["Fleet Mesh Nodes (WireGuard wg0)"]
        N1["Node Alpha (10.200.0.2)"]
        N2["Node Beta  (10.200.0.3)"]
        N3["Node Gamma (10.200.0.4)"]
    end

    subgraph Receiver ["Secure Log Receiver Daemon (mesh_log_receiver.py)"]
        BIND["TCP Listener Bound to 10.200.0.1:6514"]
        ALLOW["Strict CIDR & Peer Allowlist Filter"]
        FRAME["RFC 6587 Octet-Counting Framing Decoder"]
        SANITIZE["CWE-117 ANSI Escape Sanitization Sieve"]
        BIND --> ALLOW
        ALLOW --> FRAME
        FRAME --> SANITIZE
    end

    subgraph Storage ["Forensic Partitioned Logs"]
        LOG1["/var/log/remote-mesh/node-alpha/syslog.log"]
        LOG2["/var/log/remote-mesh/node-beta/syslog.log"]
        LOG3["/var/log/remote-mesh/node-gamma/syslog.log"]
        SANITIZE --> LOG1 & LOG2 & LOG3
    end

    N1 & N2 & N3 -->|Encrypted WireGuard Tunnel| BIND
```

---

## Visual Walkthrough & Diagnostics

<p align="center">
  <img src="assets/mesh_syslog_live.svg" alt="WireGuard Mesh Syslog Live Receiver Status" width="860">
</p>

```text
======================================================================
  📡 WIREGUARD MESH SECURE SYSLOG RECEIVER (Lynis LOGG-2154)
======================================================================
Bind Interface:    10.200.0.1:6514 (Encrypted WireGuard Mesh Interface wg0)
Peer Allowlist:    Strict CIDR 10.200.0.0/24 (Zero Public Internet Exposure)
Protocol Support:  RFC 5424 Structured & RFC 3164 Legacy (Octet-Counting Framing)
Sanitization:      CWE-117 Log Injection Defense (ANSI escape stripping active)
Receiver Status:   LISTENING & HEALTHY (Active Connections: 4)
Storage Policy:    /var/log/remote-mesh/%PEER%/%DATE%.log (Atomic Append)
======================================================================
```

<p align="center">
  <img src="docs/assets/mesh_syslog_receiver.svg" alt="WireGuard Mesh Syslog Ingestion" width="860">
</p>

<p align="center">
  <img src="docs/assets/mesh_syslog_telemetry.svg" alt="Mesh Syslog Sanitization & Verification" width="860">
</p>

---

## Deployment & Hardening Details

### CLI Options

```sh
# Inspect all CLI flags and default paths
python3 -B scripts/mesh_log_receiver.py --help
```

### Systemd Integration & Rsyslog Client

* **Client Forwarding Config:** [rsyslog-client.conf](rsyslog-client.conf) forwards RFC 3164 / RFC 5424 system events over the encrypted WireGuard link with disk-assisted queueing capped at `1g` to protect constrained edge disks from `ENOSPC`.
* **Systemd Unit Files:** [systemd/twu-mesh-log-receiver.service](systemd/twu-mesh-log-receiver.service) and [systemd/user__twu-mesh-log-receiver.service](systemd/user__twu-mesh-log-receiver.service) provision hardened unprivileged execution (`NoNewPrivileges=true`, `UMask=0077`, `CPUQuota=25%`, `MemoryMax=512M`, `SIGHUP` log rotation).

---

## Security & Contributing

* **Security Policy:** See [SECURITY.md](SECURITY.md) for the fail-closed threat model and private vulnerability reporting process.
* **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) for zero-dependency rules, coding conventions, and local test commands.

---

## Engineering Standards & Magi Bible

All mesh syslog collectors, frame decoders, and stream filters strictly adhere to the **[Magi Bible: Engineering Foundations & Safety Standards for AI Coding](MAGI_BIBLE.md)** and **[MAGI_LOOK_HERE.md](MAGI_LOOK_HERE.md)**:
* **[MAGI_LOOK_HERE.md](MAGI_LOOK_HERE.md)**: Universal contributor & AI agent onboarding guide, visual walkthrough requirements, zero-PII validation rules.
* **[MAGI_BIBLE.md](MAGI_BIBLE.md)**: Core engineering foundations, multi-seat governance, and verification checklists.
* **Rule 16 Commenting Invariant ($\ge 25\%$):** Code contains comprehensive structural headers and inline rationale.
* **Fail-Closed Security Invariant:** Non-allowlisted IP connections are dropped immediately with zero TCP payload processing.
* **CWE-117 Protection:** Strips terminal escape codes, ANSI cursor controls, and illegal UTF-8 bytes before persisting logs to disk.

---

## License

Project source code is distributed under the **[MIT License](LICENSE)**.
