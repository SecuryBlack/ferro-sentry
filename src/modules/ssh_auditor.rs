use crate::engine::{EventEngine, SecurityEvent, Severity};
use anyhow::Result;
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Un ajuste de sshd y el fichero del que sale (si se sabe).
#[derive(Debug, Clone, PartialEq)]
pub struct Setting {
    pub value: String,
    /// El fichero que manda: el primero que fija el ajuste, siguiendo los
    /// `Include` en su sitio. `None` si es el valor por defecto de sshd.
    pub file: Option<String>,
}

/// La configuración que se audita y de dónde sale.
#[derive(Debug, Clone)]
pub struct SshdView {
    /// `effective` si viene de `sshd -T`; `files` si se han leído los
    /// ficheros (sin root o sin binario de sshd).
    pub source: &'static str,
    pub settings: HashMap<String, Setting>,
}

impl SshdView {
    fn value(&self, key: &str) -> Option<&str> {
        self.settings.get(key).map(|s| s.value.as_str())
    }

    fn file(&self, key: &str) -> Option<&str> {
        self.settings.get(key).and_then(|s| s.file.as_deref())
    }
}

pub async fn scan(engine: &EventEngine) -> Result<Vec<SecurityEvent>> {
    let mut findings = Vec::new();

    let Some(view) = load_view() else {
        tracing::debug!("No sshd_config found on host");
        return Ok(findings);
    };

    // Todos los hallazgos llevan de dónde sale el valor: en una imagen de
    // nube suele ser `50-cloud-init.conf`, no `sshd_config`.
    let origin = |key: &str| {
        json!({
            "source": view.source,
            "file_path": view.file(key),
        })
    };
    let where_to_fix = |key: &str| -> String {
        match view.file(key) {
            Some(f) if f != MAIN_CONFIG => {
                format!("{f} (it is read before /etc/ssh/sshd_config, so the value there wins)")
            }
            Some(f) => f.to_string(),
            None => MAIN_CONFIG.to_string(),
        }
    };

    // Rule 1: PermitRootLogin
    if let Some(val) = view.value("permitrootlogin") {
        if val.eq_ignore_ascii_case("yes") {
            let mut details = json!({
                "rule_id": "SSH-001",
                "title": "SSH Root Login Enabled",
                "setting": "PermitRootLogin",
                "current_value": val,
                "recommended_value": "prohibit-password or no",
                "summary": "Root user is allowed to log in directly via SSH, exposing the server to privilege escalation brute-force attacks.",
                "remediation": format!("Set 'PermitRootLogin prohibit-password' or 'PermitRootLogin no' in {}, then restart sshd service.", where_to_fix("permitrootlogin"))
            });
            merge(&mut details, origin("permitrootlogin"));
            findings.push(
                engine
                    .build_event(
                        "finding",
                        "posture",
                        Severity::High,
                        "ssh_auditor",
                        details,
                        Some("ssh_root_login_enabled"),
                    )
                    .await,
            );
        }
    }

    // Rule 2: PasswordAuthentication
    if let Some(val) = view.value("passwordauthentication") {
        if val.eq_ignore_ascii_case("yes") {
            let mut details = json!({
                "rule_id": "SSH-002",
                "title": "SSH Password Authentication Enabled",
                "setting": "PasswordAuthentication",
                "current_value": val,
                "recommended_value": "no",
                "summary": "Password-based authentication is enabled for SSH. Key-based authentication is strongly recommended to eliminate credential stuffing risks.",
                "remediation": format!("Ensure SSH public keys are configured, then set 'PasswordAuthentication no' in {}.", where_to_fix("passwordauthentication"))
            });
            merge(&mut details, origin("passwordauthentication"));
            findings.push(
                engine
                    .build_event(
                        "finding",
                        "posture",
                        Severity::Medium,
                        "ssh_auditor",
                        details,
                        Some("ssh_password_auth_enabled"),
                    )
                    .await,
            );
        }
    }

    // Rule 3: SSH Standard Port 22
    if view.value("port").unwrap_or("22") == "22" {
        let mut details = json!({
            "rule_id": "SSH-003",
            "title": "SSH Running on Standard Port 22",
            "setting": "Port",
            "current_value": "22",
            "recommended_value": "Custom high port (e.g. 2222)",
            "summary": "SSH daemon is listening on standard port 22, making it an easy target for automated botnet scanners.",
            "remediation": format!("Consider changing 'Port 22' to a custom non-standard port in {}.", where_to_fix("port"))
        });
        merge(&mut details, origin("port"));
        findings.push(
            engine
                .build_event(
                    "finding",
                    "posture",
                    Severity::Low,
                    "ssh_auditor",
                    details,
                    Some("ssh_standard_port"),
                )
                .await,
        );
    }

    // Rule 4: X11Forwarding Enabled
    if let Some(val) = view.value("x11forwarding") {
        if val.eq_ignore_ascii_case("yes") {
            let mut details = json!({
                "rule_id": "SSH-004",
                "title": "SSH X11 Forwarding Enabled",
                "setting": "X11Forwarding",
                "current_value": val,
                "recommended_value": "no",
                "summary": "X11 forwarding allows remote SSH clients to interact with local X displays, posing risk if a session is compromised.",
                "remediation": format!("Set 'X11Forwarding no' in {} unless explicitly required for GUI applications.", where_to_fix("x11forwarding"))
            });
            merge(&mut details, origin("x11forwarding"));
            findings.push(
                engine
                    .build_event(
                        "finding",
                        "posture",
                        Severity::Low,
                        "ssh_auditor",
                        details,
                        Some("ssh_x11_forwarding_enabled"),
                    )
                    .await,
            );
        }
    }

    // Rule 5: MaxAuthTries
    let max_tries: Option<u32> = view.value("maxauthtries").and_then(|v| v.parse().ok());
    if max_tries.unwrap_or(6) > 4 {
        let current_str = max_tries
            .map(|v| v.to_string())
            .unwrap_or_else(|| "Default (6)".to_string());
        let mut details = json!({
            "rule_id": "SSH-005",
            "title": "SSH Max Authentication Tries Excessive",
            "setting": "MaxAuthTries",
            "current_value": current_str,
            "recommended_value": "3 or 4",
            "summary": "High MaxAuthTries setting allows more password or key attempts per connection before dropping, increasing brute-force efficiency.",
            "remediation": format!("Set 'MaxAuthTries 3' in {}.", where_to_fix("maxauthtries"))
        });
        merge(&mut details, origin("maxauthtries"));
        findings.push(
            engine
                .build_event(
                    "finding",
                    "posture",
                    Severity::Low,
                    "ssh_auditor",
                    details,
                    Some("ssh_max_auth_tries_high"),
                )
                .await,
        );
    }

    // KEY-001: la misma clave entra como root y como otro usuario con poder
    // de root. Si se filtra la del usuario, se filtra root.
    #[cfg(target_os = "linux")]
    {
        let shared = tokio::task::spawn_blocking(find_shared_root_keys).await?;
        if shared.is_empty() {
            findings.push(
                engine
                    .build_resolved_event("ssh_auditor", "shared_root_key")
                    .await,
            );
        } else {
            let users: std::collections::BTreeSet<&str> = shared
                .iter()
                .flat_map(|k| k.users.iter().map(String::as_str))
                .collect();
            let keys: Vec<_> = shared
                .iter()
                .map(|k| json!({ "fingerprint": k.fingerprint, "key_type": k.key_type, "users": k.users }))
                .collect();
            let details = json!({
                "rule_id": "KEY-001",
                "title": "Root SSH Key Shared With Another Admin User",
                "fingerprint": shared[0].fingerprint,
                "users": users,
                "keys": keys,
                "summary": format!(
                    "{} SSH key(s) in root's authorized_keys also log in as {}, who can become root too. One stolen key opens both doors and you cannot tell who did what.",
                    shared.len(),
                    users.iter().copied().collect::<Vec<_>>().join(", ")
                ),
                "remediation": "Give each person and each CI job its own key, keep root's authorized_keys for emergencies only (or empty, using sudo), and remove the shared key from one of the two files."
            });
            findings.push(
                engine
                    .build_event(
                        "finding",
                        "access",
                        Severity::High,
                        "ssh_auditor",
                        details,
                        Some("shared_root_key"),
                    )
                    .await,
            );
        }
    }

    Ok(findings)
}

fn merge(details: &mut serde_json::Value, extra: serde_json::Value) {
    if let (Some(d), serde_json::Value::Object(e)) = (details.as_object_mut(), extra) {
        d.extend(e);
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn detect_ssh_port() -> u16 {
    load_view()
        .and_then(|v| v.value("port").and_then(|p| p.parse::<u16>().ok()))
        .unwrap_or(22)
}

const MAIN_CONFIG: &str = "/etc/ssh/sshd_config";

fn find_main_config() -> Option<PathBuf> {
    [
        MAIN_CONFIG,
        r"C:\ProgramData\ssh\sshd_config",
        r"C:\Program Files\OpenSSH\sshd_config",
    ]
    .iter()
    .map(PathBuf::from)
    .find(|p| p.exists())
}

/// Lo que se audita: `sshd -T` si se puede (es lo que sshd aplica de
/// verdad) y, si no, los ficheros en el orden en que los lee sshd. En los dos
/// casos se apunta qué fichero fija cada valor.
pub fn load_view() -> Option<SshdView> {
    let main = find_main_config();
    let from_files = main
        .as_deref()
        .map(|m| {
            let base = m.parent().unwrap_or(Path::new("/etc/ssh"));
            parse_config_tree(m, base)
        })
        .unwrap_or_default();

    if let Some(effective) = effective_sshd_config() {
        return Some(SshdView {
            source: "effective",
            settings: merge_effective(effective, &from_files),
        });
    }
    main.map(|_| SshdView {
        source: "files",
        settings: from_files,
    })
}

/// Cada valor de `sshd -T` con el fichero que lo fija, si el valor de ese
/// fichero coincide (si no, viene de un `Match` o es el de por defecto).
fn merge_effective(
    effective: HashMap<String, String>,
    from_files: &HashMap<String, Setting>,
) -> HashMap<String, Setting> {
    let norm = |v: &str| match v.to_lowercase().as_str() {
        "without-password" => "prohibit-password".to_string(),
        other => other.to_string(),
    };
    effective
        .into_iter()
        .map(|(k, value)| {
            let file = from_files
                .get(&k)
                .filter(|s| norm(&s.value) == norm(&value))
                .and_then(|s| s.file.clone());
            (k, Setting { value, file })
        })
        .collect()
}

/// Effective settings as reported by `sshd -T` (needs root). `None` if sshd
/// is missing or refuses the config.
pub fn effective_sshd_config() -> Option<HashMap<String, String>> {
    ["sshd", "/usr/sbin/sshd", "/sbin/sshd"]
        .iter()
        .find_map(|bin| {
            let out = std::process::Command::new(bin).arg("-T").output().ok()?;
            out.status.success().then(|| {
                let mut map = HashMap::new();
                parse_directives(&String::from_utf8_lossy(&out.stdout), &mut map);
                map
            })
        })
}

/// Salida de `sshd -T`: `clave valor`, claves en minúscula, el primero gana.
fn parse_directives(content: &str, map: &mut HashMap<String, String>) {
    for line in content.lines() {
        if let Some((k, v)) = split_directive(line) {
            map.entry(k).or_insert(v);
        }
    }
}

/// `Clave valor`, `Clave=valor` o `Clave = valor`; clave en minúscula y
/// comillas del valor quitadas. `None` para vacías y comentarios.
fn split_directive(line: &str) -> Option<(String, String)> {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') {
        return None;
    }
    let end = t.find(|c: char| c.is_whitespace() || c == '=')?;
    let key = t[..end].to_lowercase();
    let rest = t[end..].trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim();
    if rest.is_empty() {
        return None;
    }
    let value = rest
        .strip_prefix('"')
        .and_then(|r| r.strip_suffix('"'))
        .unwrap_or(rest);
    Some((key, value.to_string()))
}

/// Profundidad máxima de `Include`, como sshd (`SERVCONF_MAX_DEPTH`).
const MAX_INCLUDE_DEPTH: usize = 16;

/// Lee `main` como sshd: en orden, metiendo cada `Include` en su sitio
/// (rutas relativas a `base`, comodines en orden alfabético) y quedándose con
/// el primer valor de cada clave. Lo que va tras un `Match` no es global
/// (hasta el final de ese fichero, como hace sshd con los incluidos).
pub fn parse_config_tree(main: &Path, base: &Path) -> HashMap<String, Setting> {
    let mut map = HashMap::new();
    parse_file(main, base, 0, &mut map);
    map
}

fn parse_file(path: &Path, base: &Path, depth: usize, map: &mut HashMap<String, Setting>) {
    if depth > MAX_INCLUDE_DEPTH {
        return;
    }
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    let file = path.to_string_lossy().to_string();
    let mut in_match = false;
    for line in content.lines() {
        let Some((key, value)) = split_directive(line) else {
            continue;
        };
        if key == "match" {
            in_match = true;
            continue;
        }
        if in_match {
            continue;
        }
        if key == "include" {
            for pattern in value.split_whitespace() {
                let pattern = if Path::new(pattern).is_absolute() {
                    PathBuf::from(pattern)
                } else {
                    base.join(pattern)
                };
                for inc in expand_glob(&pattern) {
                    parse_file(&inc, base, depth + 1, map);
                }
            }
            continue;
        }
        map.entry(key).or_insert_with(|| Setting {
            value,
            file: Some(file.clone()),
        });
    }
}

/// Comodines `*` y `?` en el último tramo de la ruta (lo que usan las
/// distros: `sshd_config.d/*.conf`), en orden alfabético como `glob(3)`.
fn expand_glob(pattern: &Path) -> Vec<PathBuf> {
    let name = pattern
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    if !name.contains(['*', '?']) {
        return if pattern.is_file() {
            vec![pattern.to_path_buf()]
        } else {
            Vec::new()
        };
    }
    let Some(dir) = pattern.parent() else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .flatten()
        .filter(|e| {
            let n = e.file_name().to_string_lossy().to_string();
            // Como glob(3): los ocultos solo si el patrón empieza por punto.
            (!n.starts_with('.') || name.starts_with('.')) && wildcard_match(&name, &n)
        })
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    out.sort();
    out
}

fn wildcard_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    let (mut pi, mut ni) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ni;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, PartialEq)]
struct SharedKey {
    fingerprint: String,
    key_type: String,
    /// root y el resto de usuarios que entran con ella.
    users: Vec<String>,
}

#[cfg(target_os = "linux")]
fn find_shared_root_keys() -> Vec<SharedKey> {
    let privileged = super::accounts::privileged_users();
    let mut per_user: Vec<(String, Vec<super::sshkeys::AuthorizedKey>)> = Vec::new();
    for u in super::accounts::read_passwd() {
        if u.name != "root" && !privileged.contains(&u.name) {
            continue;
        }
        let mut keys = Vec::new();
        for name in ["authorized_keys", "authorized_keys2"] {
            let path = Path::new(&u.home).join(".ssh").join(name);
            if let Ok(c) = fs::read_to_string(&path) {
                keys.extend(super::sshkeys::parse_authorized_keys(&c));
            }
        }
        if !keys.is_empty() && !per_user.iter().any(|(n, _)| n == &u.name) {
            per_user.push((u.name, keys));
        }
    }
    shared_root_keys(&per_user)
}

/// Claves de root que también están en otro usuario de la lista.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn shared_root_keys(per_user: &[(String, Vec<super::sshkeys::AuthorizedKey>)]) -> Vec<SharedKey> {
    let Some((_, root_keys)) = per_user.iter().find(|(n, _)| n == "root") else {
        return Vec::new();
    };
    let mut out: Vec<SharedKey> = Vec::new();
    for rk in root_keys {
        if out.iter().any(|s| s.fingerprint == rk.fingerprint) {
            continue;
        }
        let others: Vec<String> = per_user
            .iter()
            .filter(|(n, keys)| n != "root" && keys.iter().any(|k| k.fingerprint == rk.fingerprint))
            .map(|(n, _)| n.clone())
            .collect();
        if !others.is_empty() {
            let mut users = vec!["root".to_string()];
            users.extend(others);
            out.push(SharedKey {
                fingerprint: rk.fingerprint.clone(),
                key_type: rk.key_type.clone(),
                users,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("fs-ssh-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("sshd_config.d")).unwrap();
        d
    }

    #[test]
    fn sshd_t_primer_valor_gana() {
        let mut m = HashMap::new();
        parse_directives(
            "port 22\nport 2222\npasswordauthentication yes\npermitrootlogin without-password\n",
            &mut m,
        );
        assert_eq!(m["port"], "22");
        assert_eq!(m["passwordauthentication"], "yes");
        assert_eq!(m["permitrootlogin"], "without-password");
    }

    #[test]
    fn directivas_con_igual_y_comillas() {
        assert_eq!(
            split_directive("  PasswordAuthentication=no"),
            Some(("passwordauthentication".into(), "no".into()))
        );
        assert_eq!(
            split_directive("Banner = \"/etc/issue net\""),
            Some(("banner".into(), "/etc/issue net".into()))
        );
        assert_eq!(split_directive("# Port 22"), None);
        assert_eq!(split_directive("Port"), None);
    }

    /// El caso que lo motivó: cloud-init vuelve a abrir la contraseña en su
    /// drop-in, que sshd lee antes que el `PasswordAuthentication no` de
    /// sshd_config.
    // Rutas Unix: en Windows `/var/www` no es absoluta y las rutas llevan `\\`.
    #[cfg(unix)]
    #[test]
    fn drop_in_de_cloud_init_gana_a_sshd_config() {
        let d = tmpdir("cloudinit");
        fs::write(
            d.join("sshd_config"),
            "Include /nonexistent/x\nInclude sshd_config.d/*.conf\n\
             PasswordAuthentication no\nPermitRootLogin no\n\
             Match User backup\n  PasswordAuthentication yes\n",
        )
        .unwrap();
        fs::write(
            d.join("sshd_config.d/50-cloud-init.conf"),
            "PasswordAuthentication yes\n",
        )
        .unwrap();
        fs::write(
            d.join("sshd_config.d/00-securyblack.conf"),
            "MaxAuthTries 3\n",
        )
        .unwrap();
        fs::write(d.join("sshd_config.d/99-ignored.txt"), "Port 1\n").unwrap();

        let m = parse_config_tree(&d.join("sshd_config"), &d);
        let cloud = d.join("sshd_config.d/50-cloud-init.conf");
        assert_eq!(m["passwordauthentication"].value, "yes");
        assert_eq!(
            m["passwordauthentication"].file.as_deref(),
            Some(cloud.to_str().unwrap())
        );
        assert_eq!(m["maxauthtries"].value, "3");
        assert_eq!(m["permitrootlogin"].value, "no");
        assert!(!m.contains_key("port"));
        let _ = fs::remove_dir_all(&d);
    }

    /// Un `Include` al final no gana a lo que va antes, y un `Match` dentro de
    /// un incluido acaba con ese fichero.
    // Rutas Unix: en Windows `/var/www` no es absoluta y las rutas llevan `\\`.
    #[cfg(unix)]
    #[test]
    fn include_al_final_y_match_en_incluido() {
        let d = tmpdir("tail");
        fs::write(
            d.join("sshd_config"),
            "PasswordAuthentication no\nInclude sshd_config.d/*.conf\n",
        )
        .unwrap();
        fs::write(
            d.join("sshd_config.d/10-a.conf"),
            "PasswordAuthentication yes\nMatch Address 10.0.0.0/8\nPermitRootLogin yes\n",
        )
        .unwrap();
        fs::write(d.join("sshd_config.d/20-b.conf"), "PermitRootLogin no\n").unwrap();

        let m = parse_config_tree(&d.join("sshd_config"), &d);
        assert_eq!(m["passwordauthentication"].value, "no");
        assert!(m["passwordauthentication"]
            .file
            .as_deref()
            .unwrap()
            .ends_with("/sshd_config"));
        assert_eq!(m["permitrootlogin"].value, "no");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn efectiva_con_fichero_que_manda() {
        let mut files = HashMap::new();
        files.insert(
            "passwordauthentication".to_string(),
            Setting {
                value: "yes".into(),
                file: Some("/etc/ssh/sshd_config.d/50-cloud-init.conf".into()),
            },
        );
        files.insert(
            "permitrootlogin".to_string(),
            Setting {
                value: "prohibit-password".into(),
                file: Some("/etc/ssh/sshd_config".into()),
            },
        );
        files.insert(
            "x11forwarding".to_string(),
            Setting {
                value: "yes".into(),
                file: Some("/etc/ssh/sshd_config".into()),
            },
        );
        let eff: HashMap<String, String> = [
            ("passwordauthentication", "yes"),
            ("permitrootlogin", "without-password"),
            ("x11forwarding", "no"),
            ("port", "22"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let m = merge_effective(eff, &files);
        assert_eq!(
            m["passwordauthentication"].file.as_deref(),
            Some("/etc/ssh/sshd_config.d/50-cloud-init.conf")
        );
        // Alias de sshd -T: sigue siendo el mismo valor.
        assert_eq!(
            m["permitrootlogin"].file.as_deref(),
            Some("/etc/ssh/sshd_config")
        );
        // El fichero dice otra cosa: no es él quien manda.
        assert_eq!(m["x11forwarding"].file, None);
        assert_eq!(m["port"].file, None);
    }

    #[test]
    fn comodines() {
        assert!(wildcard_match("*.conf", "50-cloud-init.conf"));
        assert!(wildcard_match("?0-*.conf", "50-cloud-init.conf"));
        assert!(!wildcard_match("*.conf", "50-cloud-init.conf.bak"));
        assert!(wildcard_match("*", "x"));
    }

    #[test]
    fn clave_de_root_compartida() {
        use crate::modules::sshkeys::AuthorizedKey;
        let k = |fp: &str| AuthorizedKey {
            key_type: "ssh-ed25519".into(),
            fingerprint: fp.into(),
            comment: String::new(),
        };
        let per_user = vec![
            ("root".to_string(), vec![k("A"), k("B")]),
            ("deploy".to_string(), vec![k("A")]),
            ("mikel".to_string(), vec![k("C")]),
        ];
        let s = shared_root_keys(&per_user);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].fingerprint, "A");
        assert_eq!(s[0].users, vec!["root", "deploy"]);
        assert!(shared_root_keys(&per_user[1..]).is_empty());
    }
}
