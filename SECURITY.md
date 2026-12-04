# Security Policy

## Supported Versions

Security fixes are applied to the latest commit on the `main` branch.

| Version | Supported |
| :--- | :--- |
| `main` (latest) | Yes |
| Older commits | No |

## Security Model & Scope

`wireguard-mesh-syslog` is designed to run **fail-closed** exclusively on a private, encrypted WireGuard overlay interface (default `10.200.0.1:6514` within `10.200.0.0/24`). Key security invariants include:

- **No `0.0.0.0` binding:** The receiver must never be exposed directly to untrusted LAN/WAN interfaces.
- **Transport-layer peer allowlisting:** Unmapped source IPs are dropped in `ThreadedMeshSyslogServer.verify_request()` prior to handler execution.
- **Terminal-escape sanitization (CWE-117):** Control characters, ANSI escape sequences, and NUL bytes are stripped before persisting log lines to disk.
- **Least privilege:** Deployed as an unprivileged systemd service with `NoNewPrivileges=true`, `UMask=0077`, and cgroup v2 resource limits (`CPUQuota=25%`, `MemoryMax=512M`).

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report suspected vulnerabilities privately using **GitHub Private Vulnerability Reporting** via the repository's **Security → Advisories → Report a vulnerability** page.

Please include:
1. A clear description of the vulnerability and the affected file/component.
2. Minimal steps to reproduce or a proof of concept.
3. Potential impact and any suggested remediation.

We aim to acknowledge reports promptly and coordinate a fix and disclosure timeline with the reporter.
