# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.6] - 2027-01-01

### Changed
- **SSH key changes (FIM-001)**: FerroSentry now compares the keys in each `authorized_keys`, not just the file hash, and reports which ones changed (fingerprint and comment). An added key is `critical`; a change that only removes keys is `low`. Anything else, such as different options on a known key or a line it cannot read, stays `high`. Each kind of change has its own finding, so removing a key does not overwrite an open finding about an added one.

### Fixed
- **File integrity**: a second change to the same file within the same hour was discarded as a duplicate. It is now reported.

## [0.3.5] - 2026-12-27

### Changed
- **New login address (AUTH-002)**: SSH logins with a key from a CI runner (GitHub Actions) are now remembered by user and key instead of by address. Runners get a new address on every run, so every deployment raised a finding. Now only the first login of each key from CI does; the same key from any other address, or another key from CI, is still reported. After updating, expect one last finding per key already in use. A stolen CI key used from another runner is not reported by this rule.

## [0.3.4] - 2026-12-22

### Security
- **Dependencies**: all dependencies updated to their latest compatible versions, which picks up every published security fix available for FerroSentry. No behaviour changes.

## [0.3.3] - 2026-12-22

### Fixed
- **Linux compatibility**: Linux binaries need glibc 2.17 or later (built with cargo-zigbuild, as OxiPulse and Nexus already are). They previously needed the glibc of the build machine, so FerroSentry did not start on Debian 12 (`GLIBC_2.38 not found`).

## [0.3.2] - 2026-12-19

### Security
- **Release signing keys rotated**: sb-agent-core 0.4.4. The agent now only accepts updates signed with the new SecuryBlack release keys; the previous private keys were lost (not leaked). Versions up to 0.3.0 cannot update themselves to this one: reinstall once with the install script, and automatic updates work again from here. 0.3.0 was published unsigned and 0.3.1 was never published; its fix ships here.

## [0.3.1] - 2026-12-19

### Fixed
- **System updates**: Updating the system from the panel (`os_upgrade`) no longer gets stuck on a package whose configuration file was edited on the server. dpkg asked which version to keep, nobody could answer, and it aborted, leaving the package unpacked and its service stopped; from then on every update on that server failed, including Ubuntu's own automatic ones. The agent now keeps the server's file (`--force-confdef --force-confold`), which also finishes packages already left half-configured. When an update does fail, the error shown in the panel names the package and the reason given by dpkg, instead of only `E: Sub-process /usr/bin/dpkg returned an error code (1)`.

## [0.3.0] - 2026-12-19

### Added
- **Databases without a password (DB-001)**: Redis, Memcached, MongoDB, Elasticsearch, PostgreSQL and MySQL/MariaDB on the server are tried locally without credentials. If one lets you in, the finding is critical when it listens beyond localhost and high otherwise. Nothing is read from the database.
- **Forgotten dumps and backups (HYG-001)**: `.sql`, `.dump`, `.bak`, `.tar.gz`, `.zip` and similar files over 1 MB left in web roots or untouched for 30 days in `/var/www`, `/srv`, `/home`, `/root`, `/opt` and `/tmp`. Only name, size and date are checked.
- **Shared root key (KEY-001)**: The same SSH key logs in as root and as another user who can become root, so one stolen key opens both.
- **Root login from CI (KEY-002)**: Root, or a user who can become root, logs in with a key from a GitHub Actions runner address. The ranges are built into the agent (`rules/ci_ranges.json`) and can be replaced with `/etc/ferro-sentry/rules/ci_ranges.json`; the agent never downloads them.
- **Decoy files (CAN-FILE)**: The panel can place decoy files (`canary_deploy`, `canary_list`, `canary_remove`). Opening one raises a critical finding within a second, with the process and user when the kernel provides them (fanotify, or inotify as a fallback).
- **Incident response commands**: `compromise_review` (one report of users, keys, cron, services, processes, ports, `ld.so.preload`, changed system binaries and recent logins), `forensic_snapshot` (a snapshot of up to 1 MB with secret-looking arguments masked) and `quarantine_enable`/`quarantine_disable` (block incoming traffic except Tailscale, SSH from allowed addresses and chosen ports; refuses if it would leave the server unreachable, and restores the previous firewall).

### Security
- **Decoy files**: Decoys are created and removed through file descriptors (the folder is opened without following symlinks, the file is created with `O_EXCL|O_NOFOLLOW` and its owner set with `fchown`), so the owner of the folder cannot redirect the root-run write or `chown` to another file. A decoy is matched by device and inode, so opening it through a hard link or after a rename is still reported.
- **Agent state**: `/var/lib/ferro-sentry` is now `0700` (also when an earlier version created it `0755`) and its files are written `0600` atomically, so other users cannot read which files are decoys or the saved firewall.
- **Forensic snapshot**: More secrets are masked: `sshpass -p`, `redis-cli -a`, `mysql -p9…`, `curl -u user:pass`, `curl -H "Authorization: …"` and other credential headers, and `key=value` arguments with secret-looking keys.
- **Quarantine**: Two activations at the same time can no longer overwrite the saved firewall; the second one answers that the quarantine is already active. With ufw, a temporary barrier keeps the server closed while ufw is reset. With the iptables fallback and no `ip6tables`, it refuses when the server has public IPv6 addresses.
- **Databases without a password**: MySQL/MariaDB is tried with an invented user instead of `root`, so a failed try never counts towards locking out a real account, and PostgreSQL is tried as `postgres` only over loopback.

### Fixed
- **SSH audit**: Without root, the files are now read the way sshd reads them: each `Include` in its place and `Match` blocks not taken as global. Every SSH finding now says whether the value is effective (`sshd -T`) or read from files, and which file sets it, so a `50-cloud-init.conf` that turns password login back on is named in the finding.

## [0.2.33] - 2026-11-27

### Added
- **Real-time detection**: File integrity (including every `authorized_keys`) and new-address logins (AUTH-002) are now checked every 10 seconds instead of every hour, so a key added by an intruder or a login with stolen credentials is reported within seconds. It needs no extra dependency and adds almost no load: it hashes a dozen small files and reads only the new lines of `auth.log`. Failed-login counts (AUTH-001) are still reported hourly, with the same thresholds.

## [0.2.32] - 2026-11-26

### Added
- **Secrets audit (SECRETS-001)**: Reports credentials stored in plaintext on the server: `~/.aws/credentials`, npm, PyPI, Docker, GitHub CLI and Kubernetes tokens, `.git-credentials`, `.netrc`, SSH private keys without a passphrase, and `.env` files that any user can read. These are the first things an intruder with stolen credentials, or a malicious npm package, collects. Only the path and the type are sent, never the content.
- **New login address (AUTH-002)**: A successful SSH login from an address never seen for that user raises a finding (high if it used a password). Stolen credentials produce successful logins, which the failed-login check cannot see. Known addresses are learned from the existing `auth.log` on first run and kept in `/var/lib/ferro-sentry/known_logins.json`, so restarts and updates do not repeat them.
- **SSH keys integrity**: File integrity now also watches every user's `~/.ssh/authorized_keys` (and `administrators_authorized_keys` on Windows), and reports when one appears, the usual way to keep access after stealing a key.

## [0.2.31] - 2026-11-14

### Security
- **Dependencies**: sb-agent-core 0.4.3 (`zip` 9.x and `self_update` 1.3.3), and `rustls` 0.23.46. This closes the Dependabot alerts for `zip` (critical) and `rustls`.

### Fixed
- **SSH hardening**: The fix now closes password login on cloud images too (Ubuntu with cloud-init and `ssh_pwauth`). Its file was `99-securyblack-hardening.conf`, read after `50-cloud-init.conf`, and sshd keeps the first value it reads, so `PasswordAuthentication yes` stayed on while the panel reported success. The file is now `00-securyblack-hardening.conf` (the old one is removed), and after writing it the agent checks with `sshd -T` that every setting took effect; if one did not, it rolls everything back and says which.
- **SSH audit**: Findings use the settings sshd actually applies (`sshd -T`), not a guess from the files, which picked up whichever value came last. Without root it reads the files in sshd's order. The fail2ban port check uses the same value.
- **Fail2ban**: Installing fail2ban from the panel now applies its configuration. The package starts fail2ban with its defaults, and the agent wrote `jail.local` afterwards without restarting the service, so the 1-hour ban and the SSH port were never loaded (bans lasted 10 minutes, and with SSH on a port other than 22 the jail watched the wrong one) while the panel reported success. The agent now restarts fail2ban after writing the file, reports an error if the file cannot be written, and checks with `fail2ban-client` that the sshd jail watches the SSH port and uses the 1-hour ban.
- **Firewall**: Adding a `deny` or `reject` rule now refuses to close the SSH port to everyone (the port SSH actually listens on, including ranges like `1:65535` and the `ssh`/`OpenSSH` names), so the owner cannot lock themselves out from the panel. Blocking one source IP, `limit` and UDP-only rules are still allowed.

## [0.2.30] - 2026-10-29

### Security
- **Fail2ban**: The whitelist only accepts IP addresses and CIDR ranges, and `bantime`/`findtime` only accept a number with an optional unit (`10m`, `1h`, `1w`, `-1`). Before, a value with line breaks could add new sections or actions to `jail.local`, which fail2ban runs as root. If any entry is invalid, the whole change is rejected and nothing is written.

## [0.2.29] - 2026-10-23

### Added
- **Signed commands (S4)**: Before running each order, the agent reports whether its signature checks out (`sig:ok` or the reason it does not) (sb-agent-core 0.4.2). Unsigned orders are still accepted: this only measures the fleet before signatures become mandatory.

### Fixed
- **Logs**: Old log files are deleted again; only the last 7 days are kept (sb-agent-core 0.4.1). Rotated files (`ferro-sentry.log.YYYY-MM-DD`) were never removed.

## [0.2.28] - 2026-10-16

### Security
- **Commands**: Verify S4 signed commands (ed25519 signature, expiry, replay protection) via `sb-agent-core` `command_intake`. During the transition any verification failure (unsigned, invalid or expired) is accepted with a warning.

## [0.2.27] - 2026-10-15

### Changed
- No functional changes. First release that agents on 0.2.26 install through the signature-verifying updater.

## [0.2.26] - 2026-10-14

### Security
- **Auto-update**: Only installs ed25519-signed releases (`sb-agent-core` 0.3).

## [0.2.25] - 2026-09-16

### Added
- **CrowdSec**: Implement CrowdSec management commands (decisions, bouncers status, security scenarios).

## [0.2.24] - 2026-09-16

### Added
- **Fail2ban**: Add `get_logs`, `get_config`, `set_config` commands and attack ranking insights.

## [0.2.23] - 2026-09-16

### Fixed
- **Fail2ban**: Prevent byte offset panic during jail status regex parsing.

## [0.2.22] - 2026-09-16

### Added
- **Fail2ban**: Implement remote command intake for ban/unban IP operations and jail status reporting.

## [0.2.21] - 2026-09-16

### Fixed
- **Windows**: Incorporate `sb-agent-core` Windows Server 2019 compatibility and UTF-8 installer fixes.

## [0.2.20] - 2026-09-15

### Added
- **Remediations**: Implement 1-click automated security remediations for SSH hardening, unattended updates, and fail2ban setup.

## [0.2.19] - 2026-09-13

### Added
- **Firewall**: Automated detection and alerting for Docker UFW bypass.

## [0.2.18] - 2026-09-13

### Fixed
- **Firewall**: Emit resolved finding event automatically once UFW firewall is active.

## [0.2.17] - 2026-09-13

### Added
- **Firewall**: Remote unattended UFW installation command.

## [0.2.16] - 2026-09-13

### Added
- **Firewall**: Remote UFW rule management with anti-lockout protection.

## [0.2.15] - 2026-09-13

### Added
- **Process Sentinel**: Consolidate findings by executable path and add scan cache reset.

[Unreleased]: https://github.com/SecuryBlack/ferro-sentry/compare/v0.2.26...HEAD
[0.2.26]: https://github.com/SecuryBlack/ferro-sentry/compare/v0.2.25...v0.2.26
[0.2.25]: https://github.com/SecuryBlack/ferro-sentry/compare/v0.2.24...v0.2.25
[0.2.24]: https://github.com/SecuryBlack/ferro-sentry/compare/v0.2.23...v0.2.24
[0.2.23]: https://github.com/SecuryBlack/ferro-sentry/compare/v0.2.22...v0.2.23
[0.2.22]: https://github.com/SecuryBlack/ferro-sentry/compare/v0.2.21...v0.2.22
[0.2.21]: https://github.com/SecuryBlack/ferro-sentry/compare/v0.2.20...v0.2.21
[0.2.20]: https://github.com/SecuryBlack/ferro-sentry/compare/v0.2.19...v0.2.20
[0.2.19]: https://github.com/SecuryBlack/ferro-sentry/compare/v0.2.18...v0.2.19
[0.2.18]: https://github.com/SecuryBlack/ferro-sentry/compare/v0.2.17...v0.2.18
[0.2.17]: https://github.com/SecuryBlack/ferro-sentry/compare/v0.2.16...v0.2.17
[0.2.16]: https://github.com/SecuryBlack/ferro-sentry/compare/v0.2.15...v0.2.16
[0.2.15]: https://github.com/SecuryBlack/ferro-sentry/releases/tag/v0.2.15
