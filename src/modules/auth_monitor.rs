use crate::engine::{EventEngine, SecurityEvent};
use anyhow::Result;

#[cfg(target_os = "linux")]
use crate::engine::Severity;
#[cfg(target_os = "linux")]
use serde_json::json;
#[cfg(target_os = "linux")]
use std::sync::Mutex;

/// Offset en bytes hasta donde ya se ha leído `/var/log/auth.log`. Igual que
/// el patrón de baseline de `fim`: vive en memoria del proceso, no en disco —
/// en un reinicio del agente se relee desde 0 y el primer escaneo solo
/// establece el offset sin generar hallazgo, para no reportar de golpe todo
/// el histórico del fichero como si hubiera pasado en la última hora.
#[cfg(target_os = "linux")]
static AUTH_LOG_OFFSET: Mutex<Option<u64>> = Mutex::new(None);

#[cfg(target_os = "linux")]
const AUTH_LOG_PATH: &str = "/var/log/auth.log";

/// Fallidos acumulados desde el último escaneo horario. La lectura en vivo
/// (cada pocos segundos) solo suma; AUTH-001 se emite cada hora con el total,
/// así los umbrales de 20 y 100 siguen significando «por hora».
#[cfg(target_os = "linux")]
#[derive(Default)]
struct FailedTally {
    failed_password: u32,
    invalid_user: u32,
    bytes: usize,
    sample_ips: Vec<String>,
}

#[cfg(target_os = "linux")]
static FAILED: Mutex<FailedTally> = Mutex::new(FailedTally {
    failed_password: 0,
    invalid_user: 0,
    bytes: 0,
    sample_ips: Vec::new(),
});

/// La pasada en vivo y la horaria no se pisan: comparten offset y el fichero
/// de accesos conocidos.
#[cfg(target_os = "linux")]
static RUN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Escaneo horario: lo nuevo del log (como `scan_live`) más AUTH-001 con los
/// fallidos de toda la hora.
pub async fn scan(engine: &EventEngine) -> Result<Vec<SecurityEvent>> {
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut findings = scan_live(engine).await?;

    #[cfg(target_os = "linux")]
    {
        let FailedTally {
            failed_password,
            invalid_user,
            bytes,
            sample_ips,
        } = std::mem::take(&mut *FAILED.lock().unwrap());

        let total_failed = failed_password + invalid_user;

        if total_failed > 0 {
            let severity = if total_failed >= 100 {
                Severity::Critical
            } else if total_failed >= 20 {
                Severity::High
            } else {
                Severity::Low
            };

            let details = json!({
                "rule_id": "AUTH-001",
                "title": "Failed Login Attempts Detected",
                "failed_password_count": failed_password,
                "invalid_user_count": invalid_user,
                "total_failed": total_failed,
                "window_bytes_scanned": bytes,
                "sample_source_ips": sample_ips,
                "summary": format!(
                    "{} failed login attempts detected since the last scan ({} failed password, {} invalid user) — possible brute-force activity.",
                    total_failed, failed_password, invalid_user
                ),
                "remediation": "Verify fail2ban/CrowdSec are banning the source IPs above; consider key-only auth if not already enforced."
            });

            findings.push(
                engine
                    .build_event(
                        "finding",
                        "posture",
                        severity,
                        "auth_monitor",
                        details,
                        Some("failed_login_attempts"),
                    )
                    .await,
            );
        }
    }

    let _ = engine;

    Ok(findings)
}

/// Lo nuevo de `auth.log` desde la última lectura: AUTH-002 al momento.
/// Se llama cada pocos segundos; solo lee los bytes añadidos.
pub async fn scan_live(engine: &EventEngine) -> Result<Vec<SecurityEvent>> {
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut findings = Vec::new();

    #[cfg(target_os = "linux")]
    {
        use std::io::{Read, Seek, SeekFrom};
        let _run = RUN.lock().await;

        let Ok(mut file) = std::fs::File::open(AUTH_LOG_PATH) else {
            // Sin auth.log (p.ej. distro que solo usa journald sin
            // persistencia a fichero) — no es un fallo, simplemente no hay
            // nada que auditar con este mecanismo todavía.
            return Ok(findings);
        };

        let current_len = file.metadata().map(|m| m.len()).unwrap_or(0);

        let mut known = load_known_logins();
        // Primera vez en este servidor: aprender las IPs del auth.log entero
        // sin avisar, para no dar por nuevas las de siempre.
        let learn_only = known.is_none();

        // Lock breve: nunca debe llegar a los .await de más abajo.
        let previous = AUTH_LOG_OFFSET.lock().unwrap().replace(current_len);
        let start_offset = match previous {
            None if learn_only => 0,
            None => {
                // Primer escaneo: establecer baseline sin contar histórico.
                tracing::info!(offset = current_len, "auth_monitor baseline establecido");
                return Ok(findings);
            }
            // Log rotado/truncado (offset guardado ya no cabe en el fichero actual) — releer desde el principio.
            Some(prev) if prev > current_len => 0,
            Some(prev) => prev,
        };

        let mut content = String::new();
        if file.seek(SeekFrom::Start(start_offset)).is_ok() {
            let _ = file.read_to_string(&mut content);
        }

        // ─── AUTH-002: inicio de sesión correcto desde un sitio nunca visto ───
        // Con credenciales robadas el acceso es *correcto*; los fallidos de
        // AUTH-001 no lo ven.
        let known_set = known.get_or_insert_with(Default::default);
        let mut new_logins = Vec::new();
        let mut ci_logins = Vec::new();
        for login in content.lines().filter_map(parse_accepted) {
            // KEY-002 mira todos los accesos, no solo los de IP nueva: el
            // runner cambia de IP pero también repite.
            let provider = (login.method == "publickey")
                .then(|| super::ci_ranges::lookup(&login.ip))
                .flatten();
            if let Some(provider) = &provider {
                ci_logins.push((login.clone(), provider.clone()));
            }
            if known_set.insert(login.place(provider.as_deref())) {
                new_logins.push((login, provider));
            }
        }
        if learn_only || !new_logins.is_empty() {
            save_known_logins(known_set);
        }
        if learn_only {
            tracing::info!(
                count = known_set.len(),
                "auth_monitor: accesos conocidos aprendidos"
            );
            return Ok(findings);
        }

        if new_logins.len() > MAX_NEW_LOGIN_FINDINGS {
            tracing::warn!(
                total = new_logins.len(),
                "auth_monitor: demasiados accesos nuevos, se avisa solo de los primeros"
            );
        }
        for (login, provider) in new_logins.into_iter().take(MAX_NEW_LOGIN_FINDINGS) {
            // Con contraseña es peor: es lo que se roba y se reutiliza.
            let severity = if login.method == "password" {
                Severity::High
            } else {
                Severity::Medium
            };
            let summary = match &provider {
                Some(p) => format!(
                    "User '{}' logged in successfully via {} from {}, a {} runner address: first time this key is used from there on this server. Further logins with this key from {} will not be reported.",
                    login.user, login.method, login.ip, p, p
                ),
                None => format!(
                    "User '{}' logged in successfully via {} from {}, an address never seen for this user on this server.",
                    login.user, login.method, login.ip
                ),
            };
            let details = json!({
                "rule_id": "AUTH-002",
                "title": "Successful Login From A New Address",
                "user": login.user,
                "source_ip": login.ip,
                "method": login.method,
                "key_fingerprint": login.key_fingerprint,
                "ci_provider": provider,
                "summary": summary,
                "remediation": "If this was not you or your team, the credentials or SSH key may be stolen: kill the session, remove the key or change the password, and review what was done (last, auth.log, shell history)."
            });
            findings.push(
                engine
                    .build_event(
                        "finding",
                        "access",
                        severity,
                        "auth_monitor",
                        details,
                        Some(&format!("new_login_ip:{}", login.key())),
                    )
                    .await,
            );
        }

        // ─── KEY-002: root (o alguien con poder de root) entra por clave
        // desde un runner de CI. Una clave de root guardada como secreto de
        // CI es justo lo que robaron Megalodon y los gusanos de workflows.
        if !ci_logins.is_empty() {
            let privileged = super::accounts::privileged_users();
            if let Some((login, provider)) = ci_logins
                .into_iter()
                .find(|(l, _)| is_root_like(&l.user, &privileged))
            {
                let details = json!({
                    "rule_id": "KEY-002",
                    "title": "Root-Level SSH Login From A CI Runner",
                    "user": login.user,
                    "ip": login.ip,
                    "provider": provider,
                    "fingerprint": login.key_fingerprint,
                    "summary": format!(
                        "'{}' (root or able to become root) logged in with an SSH key from {}, a {} runner address. If that key is stored as a CI secret, anyone who compromises the pipeline owns this server.",
                        login.user, login.ip, provider
                    ),
                    "remediation": "Deploy with a dedicated user without sudo or docker, restricted in authorized_keys (from=, command=, no-pty), or use short-lived certificates or OIDC. Remove the key from root."
                });
                findings.push(
                    engine
                        .build_event(
                            "finding",
                            "access",
                            Severity::High,
                            "auth_monitor",
                            details,
                            Some("root_login_from_ci"),
                        )
                        .await,
                );
            }
        }

        // AUTH-001: solo se acumula; lo emite `scan` cada hora.
        let mut tally = FAILED.lock().unwrap();
        tally.bytes += content.len();
        for line in content.lines() {
            if line.contains("Failed password") || line.contains("authentication failure") {
                tally.failed_password += 1;
                if let Some(ip) = extract_ip(line) {
                    if !tally.sample_ips.contains(&ip) && tally.sample_ips.len() < 10 {
                        tally.sample_ips.push(ip);
                    }
                }
            }
            if line.contains("Invalid user") {
                tally.invalid_user += 1;
            }
        }
    }

    let _ = engine;
    Ok(findings)
}

/// Sitios (`AcceptedLogin::place`: `usuario@ip`, o usuario, CI y clave) desde
/// los que ya se ha entrado alguna vez. En disco, no en memoria:
/// si no, cada reinicio o autoactualización del agente daría todas las IPs
/// por nuevas. `None` = fichero ausente (primera vez en este servidor).
#[cfg(target_os = "linux")]
const KNOWN_LOGINS_PATH: &str = "/var/lib/ferro-sentry/known_logins.json";

/// Tope de avisos AUTH-002 por escaneo: un CI que entra por SSH desde IPs
/// variables no debe llenar el panel. El resto se aprende igualmente.
#[cfg(target_os = "linux")]
const MAX_NEW_LOGIN_FINDINGS: usize = 20;

#[cfg(target_os = "linux")]
fn load_known_logins() -> Option<std::collections::BTreeSet<String>> {
    let raw = std::fs::read_to_string(KNOWN_LOGINS_PATH).ok()?;
    // Corrupto = vacío pero ya inicializado: mejor algún aviso de más que
    // volver a aprender en silencio lo que haya pasado.
    Some(serde_json::from_str(&raw).unwrap_or_default())
}

#[cfg(target_os = "linux")]
fn save_known_logins(known: &std::collections::BTreeSet<String>) {
    let path = std::path::Path::new(KNOWN_LOGINS_PATH);
    let result =
        crate::management::sys::write_atomic(path, &serde_json::to_vec(known).unwrap_or_default());
    if let Err(e) = result {
        tracing::warn!(error = %e, "auth_monitor: no se pudo guardar {}", KNOWN_LOGINS_PATH);
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Clone, PartialEq)]
struct AcceptedLogin {
    user: String,
    ip: String,
    method: String,
    key_fingerprint: Option<String>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl AcceptedLogin {
    fn key(&self) -> String {
        format!("{}@{}", self.user, self.ip)
    }

    /// Con qué se compara para saber si el acceso es nuevo. Normalmente la IP;
    /// los runners de CI estrenan IP en cada ejecución, así que ahí cuenta la
    /// clave: avisa la primera vez que entra desde ese proveedor y no más. Esa
    /// clave desde otra parte, u otra clave desde el mismo CI, sigue avisando.
    /// A cambio, una clave de CI robada y usada desde otro runner no avisa.
    fn place(&self, ci_provider: Option<&str>) -> String {
        match (ci_provider, &self.key_fingerprint) {
            (Some(provider), Some(key)) => format!("{}@ci:{}:{}", self.user, provider, key),
            _ => self.key(),
        }
    }
}

/// root o un usuario que puede serlo (sudo, wheel, admin, docker, sudoers).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn is_root_like(user: &str, privileged: &std::collections::BTreeSet<String>) -> bool {
    user == "root" || privileged.contains(user)
}

/// Línea de sshd `Accepted <método> for <usuario> from <ip> port <n> ssh2[: <clave>]`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_accepted(line: &str) -> Option<AcceptedLogin> {
    let rest = &line[line.find("Accepted ")? + "Accepted ".len()..];
    let mut words = rest.split_whitespace();
    let method = words.next()?;
    if words.next()? != "for" {
        return None;
    }
    let user = words.next()?;
    if words.next()? != "from" {
        return None;
    }
    let ip = words.next()?;
    Some(AcceptedLogin {
        user: user.to_string(),
        ip: ip.to_string(),
        method: method.to_string(),
        key_fingerprint: rest.split_once("ssh2: ").map(|(_, k)| k.trim().to_string()),
    })
}

#[cfg(target_os = "linux")]
fn extract_ip(line: &str) -> Option<String> {
    let idx = line.find("from ")?;
    let rest = &line[idx + 5..];
    let ip = rest.split_whitespace().next()?;
    Some(ip.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_accepted_clave_y_contrasena() {
        let l = "2026-11-26T12:00:01.123+00:00 srv sshd[42]: Accepted publickey for root from 100.101.1.2 port 51234 ssh2: ED25519 SHA256:abcDEF";
        let a = parse_accepted(l).unwrap();
        assert_eq!(a.user, "root");
        assert_eq!(a.ip, "100.101.1.2");
        assert_eq!(a.method, "publickey");
        assert_eq!(a.key_fingerprint.as_deref(), Some("ED25519 SHA256:abcDEF"));
        assert_eq!(a.key(), "root@100.101.1.2");

        let p = parse_accepted("Nov 26 12:00:01 srv sshd[42]: Accepted password for mikel from 2001:db8::1 port 22 ssh2").unwrap();
        assert_eq!(
            (p.user.as_str(), p.ip.as_str(), p.method.as_str()),
            ("mikel", "2001:db8::1", "password")
        );
        assert_eq!(p.key_fingerprint, None);

        assert!(
            parse_accepted("sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2").is_none()
        );
        assert!(parse_accepted("sudo: Accepted something weird").is_none());
    }

    #[test]
    fn el_ci_avisa_solo_la_primera_vez_por_clave() {
        let login = |user: &str, ip: &str, key: Option<&str>| AcceptedLogin {
            user: user.into(),
            ip: ip.into(),
            method: if key.is_some() {
                "publickey"
            } else {
                "password"
            }
            .into(),
            key_fingerprint: key.map(Into::into),
        };
        let gh = Some("github_actions");
        let (a, b) = (Some("ED25519 SHA256:aaa"), Some("ED25519 SHA256:bbb"));
        let mut known = std::collections::BTreeSet::new();
        let mut is_new = |l: AcceptedLogin, ci: Option<&str>| known.insert(l.place(ci));

        // Cada despliegue llega desde otra IP: solo cuenta el primero.
        assert!(is_new(login("deployer", "4.148.0.1", a), gh));
        assert!(!is_new(login("deployer", "20.1.2.3", a), gh));
        assert!(!is_new(login("deployer", "4.148.0.1", a), gh));
        // Otra clave, otro usuario u otro proveedor desde CI.
        assert!(is_new(login("deployer", "20.1.2.3", b), gh));
        assert!(is_new(login("root", "20.1.2.3", a), gh));
        assert!(is_new(login("deployer", "20.1.2.3", a), Some("otro")));
        // La clave de CI desde fuera, y una contraseña desde un runner ya visto.
        assert!(is_new(login("deployer", "203.0.113.7", a), None));
        assert!(!is_new(login("deployer", "203.0.113.7", a), None));
        assert!(is_new(login("deployer", "4.148.0.1", None), None));
        // Sin huella en el log no hay clave que recordar: manda la IP.
        assert_eq!(
            login("deployer", "4.148.0.1", None).place(gh),
            "deployer@4.148.0.1"
        );
    }

    #[test]
    fn root_o_privilegiado() {
        let p: std::collections::BTreeSet<String> = ["deploy".to_string()].into();
        assert!(is_root_like("root", &p));
        assert!(is_root_like("deploy", &p));
        assert!(!is_root_like("www-data", &p));
    }
}
