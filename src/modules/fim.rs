use super::sshkeys::{parse_authorized_keys, AuthorizedKey};
use crate::engine::{EventEngine, SecurityEvent, Severity};
use anyhow::Result;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::Mutex;

#[derive(Clone)]
struct FileState {
    hash: String,
    /// Contenido, solo de los ficheros de claves: hace falta para saber si se
    /// ha añadido o quitado alguna.
    keys: Option<String>,
}

impl FileState {
    fn new(path: &str, bytes: &[u8]) -> Self {
        Self {
            hash: format!("{:x}", Sha256::digest(bytes)),
            keys: path
                .contains("authorized_keys")
                .then(|| String::from_utf8_lossy(bytes).into_owned()),
        }
    }
}

static FIM_BASELINE: Mutex<Option<HashMap<String, FileState>>> = Mutex::new(None);

/// La pasada en vivo (cada pocos segundos) y la horaria no se pisan la base.
static RUN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Se llama cada pocos segundos desde `main::live_watch` y también cada hora.
/// Son una docena de ficheros pequeños: hashearlos cuesta menos que vigilar
/// con inotify, que pierde el watch cuando un editor reemplaza el fichero.
pub async fn scan(engine: &EventEngine) -> Result<Vec<SecurityEvent>> {
    let _run = RUN.lock().await;
    let mut findings = Vec::new();
    let targets = get_target_files();

    let mut current = HashMap::new();
    for target in &targets {
        if let Ok(state) = read_state(target) {
            current.insert(target.to_string(), state);
        }
    }

    let baseline = {
        let mut lock = FIM_BASELINE.lock().unwrap();
        if lock.is_none() {
            // First run: Establish baseline
            tracing::info!(file_count = current.len(), "FIM baseline established");
            *lock = Some(current);
            return Ok(findings);
        }
        lock.clone().unwrap()
    };

    for (file_path, state) in &current {
        let previous = baseline.get(file_path);
        if previous.is_some_and(|p| p.hash == state.hash) {
            continue;
        }
        let change = describe(file_path, previous, state);
        findings.push(
            engine
                .build_event(
                    "finding",
                    "integrity",
                    change.severity,
                    "fim",
                    change.details,
                    Some(&change.rule),
                )
                .await,
        );
    }

    // Update baseline to prevent alert storm on single modification
    *FIM_BASELINE.lock().unwrap() = Some(current);

    Ok(findings)
}

struct Change {
    severity: Severity,
    rule: String,
    details: Value,
}

fn describe(file_path: &str, previous: Option<&FileState>, state: &FileState) -> Change {
    // Un fichero que no estaba en la base es nuevo: en `authorized_keys`
    // es justo la persistencia que deja quien entra con una clave robada.
    let created = previous.is_none();
    let diff = state.keys.as_deref().map(|new| {
        let old = previous.and_then(|p| p.keys.as_deref()).unwrap_or("");
        diff_keys(old, new)
    });

    let mut severity = Severity::High;
    let mut rule = if created { "created" } else { "modified" };
    let review = format!("Check every key in '{file_path}'. If you did not add it, remove it, rotate credentials and review recent logins.");
    let (title, summary, remediation) = match &diff {
        Some(d) if !d.added.is_empty() => {
            severity = Severity::Critical;
            rule = "keys_added";
            (
                if created { "New SSH Authorized Keys File" } else { "SSH Key Added" },
                format!(
                    "New SSH key in '{}': {}. Whoever holds it can now log in without a password.",
                    file_path,
                    list_keys(&d.added)
                ),
                review,
            )
        }
        Some(d) if d.only_removed => {
            severity = Severity::Low;
            rule = "keys_removed";
            (
                "SSH Key Removed",
                format!(
                    "SSH key removed from '{}': {}. It can no longer log in through this file, and no key was added.",
                    file_path,
                    list_keys(&d.removed)
                ),
                format!("If you did not remove it, check who changed '{file_path}' and review recent logins."),
            )
        }
        Some(_) if created => (
            "New SSH Authorized Keys File",
            format!("A new SSH authorized keys file appeared at '{file_path}', with no key FerroSentry can read."),
            review,
        ),
        Some(_) => (
            "SSH Authorized Keys Modified",
            format!("The SSH authorized keys at '{file_path}' changed without a new key being recognised: options, comments, order or a line FerroSentry cannot read."),
            format!("Check every line in '{file_path}', including restrictions such as from= and command=. If the change was not yours, rotate credentials and review recent logins."),
        ),
        None if created => (
            "Critical File Created",
            format!("Critical system file '{file_path}' appeared since the last scan."),
            format!("Verify recent administrator changes to '{file_path}'. If unexpected, audit system logs."),
        ),
        None => (
            "Critical File Content Modified",
            format!("The integrity of critical system file '{file_path}' has been compromised or modified."),
            format!("Verify recent administrator changes to '{file_path}'. If unexpected, audit system logs and restore from a verified backup."),
        ),
    };

    let mut details = json!({
        "rule_id": "FIM-001",
        "title": title,
        "change": if created { "created" } else { "modified" },
        "file_path": file_path,
        "expected_hash": previous.map(|p| &p.hash),
        "actual_hash": state.hash,
        "summary": summary,
        "remediation": remediation
    });
    if let Some(d) = &diff {
        details["keys_added"] = keys_json(&d.added);
        details["keys_removed"] = keys_json(&d.removed);
    }

    Change {
        severity,
        // Regla propia para cada tipo de cambio: el backend sobrescribe el
        // hallazgo abierto de la misma regla, y quitar una clave (low) no debe
        // tapar una añadida (critical) que nadie ha revisado todavía.
        rule: format!("fim_{}_{}", rule, file_path.replace(['/', '\\', ':'], "_")),
        details,
    }
}

struct KeyDiff {
    added: Vec<AuthorizedKey>,
    removed: Vec<AuthorizedKey>,
    /// Se ha quitado alguna clave y no hay ninguna línea nueva.
    only_removed: bool,
}

/// Compara por huella. Una línea nueva que no se entiende, o una clave
/// conocida con otras opciones, no cuenta como añadida, pero impide que el
/// cambio pase por una simple retirada.
fn diff_keys(old: &str, new: &str) -> KeyDiff {
    let added = missing_from(new, old);
    let removed = missing_from(old, new);
    let old_lines: HashSet<&str> = key_lines(old).collect();
    let only_removed = !removed.is_empty() && key_lines(new).all(|l| old_lines.contains(l));
    KeyDiff {
        added,
        removed,
        only_removed,
    }
}

/// Claves de `a` cuya huella no está en `b`, sin repetir.
fn missing_from(a: &str, b: &str) -> Vec<AuthorizedKey> {
    let mut seen: HashSet<String> = parse_authorized_keys(b)
        .into_iter()
        .map(|k| k.fingerprint)
        .collect();
    parse_authorized_keys(a)
        .into_iter()
        .filter(|k| seen.insert(k.fingerprint.clone()))
        .collect()
}

fn key_lines(content: &str) -> impl Iterator<Item = &str> {
    content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
}

const MAX_KEYS: usize = 5;

fn list_keys(keys: &[AuthorizedKey]) -> String {
    let mut out: Vec<String> = keys
        .iter()
        .take(MAX_KEYS)
        .map(|k| match short_comment(k) {
            c if c.is_empty() => k.fingerprint.clone(),
            c => format!("{} ({})", k.fingerprint, c),
        })
        .collect();
    if keys.len() > MAX_KEYS {
        out.push(format!("and {} more", keys.len() - MAX_KEYS));
    }
    out.join(", ")
}

fn keys_json(keys: &[AuthorizedKey]) -> Value {
    keys.iter()
        .take(50)
        .map(|k| json!({ "type": k.key_type, "fingerprint": k.fingerprint, "comment": short_comment(k) }))
        .collect()
}

/// El comentario lo escribe quien añade la clave: sin controles y acotado.
fn short_comment(k: &AuthorizedKey) -> String {
    k.comment
        .chars()
        .filter(|c| !c.is_control())
        .take(80)
        .collect()
}

fn get_target_files() -> Vec<String> {
    let mut files = Vec::new();
    let linux_targets = [
        "/etc/passwd",
        "/etc/shadow",
        "/etc/sudoers",
        "/etc/ssh/sshd_config",
        "/etc/crontab",
        "/etc/hosts",
    ];

    let windows_targets = [
        r"C:\Windows\System32\drivers\etc\hosts",
        r"C:\ProgramData\ssh\sshd_config",
        r"C:\ProgramData\ssh\administrators_authorized_keys",
    ];

    // ponytail: solo la ruta por defecto; un `AuthorizedKeysFile` propio en
    // sshd_config no se vigila. Leerlo de `sshd -T` si algún cliente lo usa.
    for home in super::home_dirs() {
        for name in ["authorized_keys", "authorized_keys2"] {
            let path = home.join(".ssh").join(name);
            if path.is_file() {
                files.push(path.to_string_lossy().to_string());
            }
        }
    }

    for path in linux_targets {
        if Path::new(path).exists() {
            files.push(path.to_string());
        }
    }

    for path in windows_targets {
        if Path::new(path).exists() {
            files.push(path.to_string());
        }
    }

    files
}

/// Hash y claves salen de la misma lectura.
fn read_state(path: &str) -> Result<FileState> {
    let bytes = fs::read(path)?;
    Ok(FileState::new(path, &bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::sshkeys::base64_encode_nopad;

    const PATH: &str = "/root/.ssh/authorized_keys";

    /// Línea con una clave inventada, distinta para cada `n`.
    fn key(n: u8) -> String {
        format!("ssh-ed25519 {} k{n}", base64_encode_nopad(&[n; 51]))
    }

    fn change(old: Option<&str>, new: &str) -> Change {
        let old = old.map(|o| FileState::new(PATH, o.as_bytes()));
        describe(PATH, old.as_ref(), &FileState::new(PATH, new.as_bytes()))
    }

    #[test]
    fn clave_anadida_es_critica() {
        let (a, b) = (key(1), key(2));
        let c = change(Some(&a), &format!("{a}\n{b}\n"));
        assert_eq!(c.severity, Severity::Critical);
        assert_eq!(c.rule, "fim_keys_added__root_.ssh_authorized_keys");
        assert_eq!(c.details["keys_added"][0]["comment"], "k2");
        assert_eq!(c.details["keys_removed"], json!([]));
        // Cambiar una por otra también es añadir.
        assert_eq!(change(Some(&a), &b).severity, Severity::Critical);
        // Y un fichero nuevo con una clave.
        assert_eq!(change(None, &a).severity, Severity::Critical);
    }

    #[test]
    fn solo_retirada_es_baja() {
        let (a, b) = (key(1), key(2));
        let both = format!("{a}\n{b}\n");
        let c = change(Some(&both), &format!("{b}\n"));
        assert_eq!(c.severity, Severity::Low);
        assert_eq!(c.rule, "fim_keys_removed__root_.ssh_authorized_keys");
        assert_eq!(c.details["keys_removed"][0]["comment"], "k1");
        assert_eq!(change(Some(&both), "").severity, Severity::Low);
        // Comentar la línea es retirarla.
        let commented = format!("#{a}\n{b}\n");
        assert_eq!(change(Some(&both), &commented).severity, Severity::Low);
    }

    #[test]
    fn lo_dudoso_sigue_siendo_alto() {
        let (a, b) = (key(1), key(2));
        let limited = format!("command=\"backup\" {a}");
        // Quitar la restricción de una clave que ya estaba le da más acceso.
        assert_eq!(change(Some(&limited), &a).severity, Severity::High);
        // Retirar una no tapa una línea que no se entiende.
        let odd = format!("{b}\nlinea rara");
        let both = format!("{a}\n{b}");
        assert_eq!(change(Some(&both), &odd).severity, Severity::High);
        // Si queda la misma clave en otra línea, no se ha retirado.
        let twice = format!("{limited}\n{a}");
        assert_eq!(change(Some(&twice), &a).severity, Severity::High);
        assert_eq!(change(None, "").severity, Severity::High);
    }

    #[test]
    fn otros_ficheros_siguen_en_alto() {
        let p = "/etc/passwd";
        let c = describe(p, Some(&FileState::new(p, b"a")), &FileState::new(p, b"b"));
        assert_eq!(c.severity, Severity::High);
        assert_eq!(c.rule, "fim_modified__etc_passwd");
        assert!(c.details.get("keys_added").is_none());
    }

    #[tokio::test]
    async fn dos_claves_en_la_misma_hora_salen_las_dos() {
        let engine = EventEngine::new();
        let (one, two) = (key(1), format!("{}\n{}", key(1), key(2)));
        for c in [change(Some(""), &one), change(Some(&one), &two)] {
            let e = engine
                .build_event(
                    "finding",
                    "integrity",
                    c.severity,
                    "fim",
                    c.details,
                    Some(&c.rule),
                )
                .await;
            assert!(engine.process(e).await.is_some());
        }
    }
}
