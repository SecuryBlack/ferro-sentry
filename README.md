# FerroSentry

Open source Rust agent for host security auditing, findings and explicitly requested remediation. Reports to SecuryBlack Cloud through the supported transport configuration.

## Use with SecuryBlack

SecuryBlack is a hosted panel for server metrics, security findings and alerts. This repository contains the native agent; the hosted panel is a separate part of the product.

[Watch the 42-second product demo](https://securyblack.com/en?utm_source=github&utm_medium=referral&utm_campaign=agent_readme&utm_content=ferro-sentry#how-it-works) · [Open the hosted panel](https://app.securyblack.com) · [Installation documentation](https://securyblack.com/en/docs/installation)

[![SecuryBlack product demo](https://securyblack.com/videos/securyblack-launch-en.png)](https://securyblack.com/en?utm_source=github&utm_medium=referral&utm_campaign=agent_readme&utm_content=ferro-sentry#how-it-works)

Follow the agent-specific installation and configuration instructions below. Use the hosted panel to obtain connection settings for your server.

[![Website](https://img.shields.io/badge/Website-securyblack.com-F43F5E?style=flat-square)](https://securyblack.com/en/agents/ferrosentry)
[![Ecosystem](https://img.shields.io/badge/Ecosystem-SecuryBlack-33E1BF?style=flat-square)](https://securyblack.com)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/built%20with-Rust-orange.svg)](https://www.rust-lang.org/)

> **Part of the SecuryBlack ecosystem:**
> [OxiPulse (Metrics)](https://github.com/securyblack/oxi-pulse) · **FerroSentry (Security)** · [CromoForge (Docker/PostgreSQL)](https://github.com/securyblack/cromo-forge) · [TitanVault (Backups)](https://github.com/securyblack/titan-vault) · [SecuryBlack Cloud](https://securyblack.com)

> **Scope:** this README lists what the code does today. Audits run hourly, except file integrity and new-address logins, which are checked every 10 seconds, and decoy files, which are watched by the kernel. Remediation only runs when you ask for it from the panel.

---

## What it does

- **Hourly host audit.** Fifteen modules check the server and report findings. Firewall, intrusion prevention, permission, process, secrets and update findings close on their own once the condition is gone.
- **Remediation on request.** From the SecuryBlack panel you can harden SSH, enable unattended upgrades, install and manage fail2ban, manage UFW rules and CrowdSec. Critical actions require Sudo Mode (passkey) in the panel.
- **Incident response on request.** A compromise review, a forensic snapshot, server quarantine and decoy files (see [Incident response commands](#incident-response-commands)).
- **Signed self-updates** through `sb-agent-core`: daily check, ed25519-signed releases.

## Audit modules

All modules run on Linux. The Windows build only runs the port scanner and file integrity checks.

| Module | What it checks | Rules |
|---|---|---|
| **SSH Auditor** | The settings sshd actually applies (`sshd -T`; without root, `sshd_config` with its `Include`s read in sshd's order, first value wins, `Match` blocks skipped): root login, password authentication, port 22, X11 forwarding, `MaxAuthTries`. Each finding says which file sets the value (`details.file_path`), e.g. cloud-init's `50-cloud-init.conf`. Also the same SSH key in root's `authorized_keys` and in another user who can become root (sudo, wheel, admin or docker) | SSH-001 … SSH-005, KEY-001 |
| **Firewall Auditor** | UFW inactive, iptables `INPUT` policy `ACCEPT`, Docker publishing ports that bypass UFW | FW-001 … FW-003 |
| **Intrusion Prevention** | Neither fail2ban nor CrowdSec running, fail2ban `sshd` jail not covering the real SSH port, CrowdSec without a bouncer | IPS-001 … IPS-003 |
| **DB Exposure** | Redis, Memcached, MongoDB, Elasticsearch, PostgreSQL and MySQL/MariaDB listening on the server (found by process or default port, Docker-published included) that accept a local connection **without credentials** (`PING`, `stats`, `listDatabases`, `GET /`, `postgres` with `trust` over loopback, an invented user with an empty password so no real account is locked out). Raw TCP, no client libraries; no data is read. Critical if it listens beyond localhost | DB-001 |
| **Data Hygiene** | Dumps and backups (`*.sql`, `*.sql.gz`, `*.dump`, `*.bak`, `*.tar.gz`, `*.zip`) over 1 MB in `/var/www`, `/srv`, `/home`, `/root`, `/opt` and `/tmp`, untouched for 30 days or inside a web root. Name, size and date only | HYG-001 |
| **Port Scanner** | Listening sockets (`/proc/net` on Linux): sensitive or often-unauthenticated services exposed on all interfaces, Telnet/FTP | — |
| **Vulnerability Scanner** | Pending package updates (and how many are security updates), pending reboot, `unattended-upgrades` missing or off (apt) | VULN-001 |
| **Permission Auditor** | SUID/SGID binaries in `/tmp`, `/var/tmp`, `/dev/shm`; world-writable critical files in `/etc`; sudo commands not logged | PERM-001 … PERM-003 |
| **Persistence Hunter** | Entries in `/etc/crontab` and `/etc/cron.d` that run from temporary directories or download payloads | PERSIST-001 |
| **Process Sentinel** | Processes running from temporary directories; processes whose binary was deleted (stale after an upgrade, or suspicious) | PROC-001, PROC-002 |
| **File Integrity** | Every 10 seconds, SHA-256 changes in `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, `sshd_config`, `/etc/crontab`, `/etc/hosts` and every user's `~/.ssh/authorized_keys`; a new `authorized_keys` file is reported too. An added SSH key is `critical`, a removed one `low` | FIM-001 |
| **Auth Monitor** | Failed logins in `/var/log/auth.log` since the previous scan; successful SSH logins (checked every 10 seconds) from an address never seen for that user, or, from a CI runner, with a key never seen there for that user (known addresses and keys are kept in `/var/lib/ferro-sentry/known_logins.json`, learned from the existing log on first run); root, or a user who can become root, logging in with a key from a CI runner address (GitHub Actions ranges built into the binary from `rules/ci_ranges.json`, replaceable with `/etc/ferro-sentry/rules/ci_ranges.json`) | AUTH-001, AUTH-002, KEY-002 |
| **Secrets Auditor** | Credentials stored in plaintext: `~/.aws/credentials`, npm/PyPI/Docker/GitHub CLI/Kubernetes tokens, `.git-credentials`, `.netrc`, SSH private keys without a passphrase, and `.env` files any user can read. Only the path and type are reported, never the content | SECRETS-001 |
| **Canary** | Decoy files deployed from the panel (`canary_deploy`). Opening one raises a critical finding with the process and user. Uses fanotify (with the PID) or, where it is not available, inotify; the list is kept in `/var/lib/ferro-sentry/canaries.json` | CAN-FILE |
| **SSL Auditor** | Lists certificates in `/etc/letsencrypt/live` (informational; expiry is checked externally by SecuryBlack uptime monitoring) | SSL-001 |

## Incident response commands

Sent from the panel like the other remediation commands. Only `compromise_review`, `forensic_snapshot` and `canary_list` are read-only.

| Command | What it does |
|---|---|
| `compromise_review` | One report of what an incident responder checks first: users with a shell or UID 0, `authorized_keys` (fingerprints and comments), cron and timers, services not owned by a package, processes from `/tmp`/`/dev/shm` or with a deleted binary, listening ports, `/etc/ld.so.preload`, system binaries that differ from their package (`dpkg --verify`/`rpm -Va`) and recent logins. |
| `forensic_snapshot` | A bounded (≤ 1 MB) snapshot: processes with command line (secret-looking arguments masked) and executable SHA-256, TCP connections, `who`, `last`, the last 500 auth log lines, and hashes of key binaries and `authorized_keys`. |
| `quarantine_enable` | Blocks all incoming traffic except Tailscale, SSH from `allow_ssh_from` and `keep_ports`; established connections and outgoing traffic keep working. Refuses if neither Tailscale nor `allow_ssh_from` would leave a way in. Uses ufw when installed (its files are backed up and restored), otherwise its own nftables table or iptables chain. |
| `quarantine_disable` | Restores the firewall as it was. |
| `canary_deploy` / `canary_list` / `canary_remove` | Writes decoy data files (never over an existing file, only data-looking files in data folders), lists them with their access count, and removes them (only if unchanged). |

## Output modes

Set `mode` in `/etc/ferro-sentry/config.toml`:

| Mode | Where events go |
|---|---|
| `agent` | Nexus Agent on `127.0.0.1:4317` (gRPC), which tunnels them to SecuryBlack. This is how the SecuryBlack panel installs it. |
| `direct` | HTTPS `POST {api_url}/agents/me/security-events` with the agent token. |
| `local_file` | JSON lines in `local_file_path`. The default when there is no config. |

---

## Installation

### With SecuryBlack

Use the install command from the panel. It installs Nexus Agent, which runs this installer with `--mode agent`.

### Standalone

```bash
curl -fsSL https://install.securyblack.com/ferrosentry | sudo bash
```

Windows (PowerShell as Administrator):

```powershell
irm https://install.securyblack.com/ferrosentry | iex
```

Check it with `journalctl -u ferro-sentry -f`.

---

## Built with

`tokio`, `tonic`/`prost` (gRPC to Nexus), `reqwest` with rustls (direct mode), `serde`, `sha2` (file integrity), `libc` (fanotify/inotify for decoy files), `tracing`, and `sb-agent-core` (signed updater, command intake). Database probes and SSH key fingerprints use no extra libraries.

---

## 🌐 SecuryBlack Open Source Ecosystem

FerroSentry is the security pillar of the SecuryBlack modular agent suite:

| Agent | Core Focus | Official Website | Repository |
| :--- | :--- | :--- | :--- |
| **OxiPulse** | Server telemetry and OTLP metrics | [securyblack.com](https://securyblack.com/en/agents/oxipulse) | [securyblack/oxi-pulse](https://github.com/securyblack/oxi-pulse) |
| **FerroSentry** | Security audits, firewall and fail2ban/CrowdSec management | [securyblack.com](https://securyblack.com/en/agents/ferrosentry) | [securyblack/ferro-sentry](https://github.com/securyblack/ferro-sentry) |
| **CromoForge** | Docker containers, logs & PostgreSQL management | [securyblack.com](https://securyblack.com/en/agents/cromoforge) | [securyblack/cromo-forge](https://github.com/securyblack/cromo-forge) |
| **TitanVault** | Streaming backups (restore workflow not verified) | [securyblack.com](https://securyblack.com/en/agents/titanvault) | [securyblack/titan-vault](https://github.com/securyblack/titan-vault) |

All agents can be centrally managed with unified observability by connecting them to [SecuryBlack Cloud](https://securyblack.com).

---

## License

FerroSentry is licensed under the [Apache License, Version 2.0](LICENSE).
