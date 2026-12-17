//! HYG-001: volcados y copias olvidados.
//!
//! Un `backup.sql` en la raíz web se descarga con una URL; uno en `/home`
//! de hace un año es lo primero que se lleva quien entra. Solo se miran nombre,
//! tamaño y fecha: **el contenido no se lee nunca**.

#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use crate::engine::{EventEngine, SecurityEvent};
use anyhow::Result;

#[cfg(target_os = "linux")]
use crate::engine::Severity;
#[cfg(target_os = "linux")]
use serde_json::json;

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const ROOTS: &[&str] = &["/var/www", "/srv", "/home", "/root", "/opt", "/tmp"];
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const EXTENSIONS: &[&str] = &[".sql", ".sql.gz", ".dump", ".bak", ".tar.gz", ".zip"];
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const MIN_SIZE: u64 = 1024 * 1024;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const STALE_DAYS: u64 = 30;
#[cfg(target_os = "linux")]
const MAX_DEPTH: usize = 6;
/// ponytail: mismo tope que secrets_auditor para no alargar la pasada.
#[cfg(target_os = "linux")]
const MAX_WALK_ENTRIES: usize = 50_000;
#[cfg(target_os = "linux")]
const MAX_REPORTED_FILES: usize = 50;
#[cfg(target_os = "linux")]
const SKIP_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    ".cache",
    "target",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
    ".npm",
    ".cargo",
    ".rustup",
    // Copias de SB (TitanVault) y de los gestores de copias: ahí se esperan.
    "titan-vault",
    ".local",
];

#[derive(Debug, Clone, PartialEq)]
pub struct Dump {
    pub path: String,
    pub size: u64,
    /// Segundos Unix.
    pub mtime: i64,
    pub in_web_root: bool,
}

/// ¿Es un volcado o copia por el nombre?
pub fn is_dump_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    EXTENSIONS.iter().any(|e| n.ends_with(e))
}

/// Carpeta que un servidor web suele publicar.
pub fn in_web_root(path: &str) -> bool {
    path.starts_with("/var/www/")
        || path.starts_with("/srv/www/")
        || path.starts_with("/usr/share/nginx/html/")
        || ["/public_html/", "/htdocs/", "/httpdocs/", "/wwwroot/"]
            .iter()
            .any(|w| path.contains(w))
}

/// Decide si se avisa: más de 1 MB y, o sin tocar en 30 días, o publicable.
pub fn classify(path: &str, name: &str, size: u64, mtime: i64, now: i64) -> Option<Dump> {
    if size <= MIN_SIZE || !is_dump_name(name) {
        return None;
    }
    let web = in_web_root(path);
    let stale = now.saturating_sub(mtime) >= (STALE_DAYS * 86_400) as i64;
    (web || stale).then(|| Dump {
        path: path.to_string(),
        size,
        mtime,
        in_web_root: web,
    })
}

pub async fn scan(engine: &EventEngine) -> Result<Vec<SecurityEvent>> {
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut findings = Vec::new();

    #[cfg(target_os = "linux")]
    {
        let mut found = tokio::task::spawn_blocking(find_dumps).await?;
        if found.is_empty() {
            findings.push(
                engine
                    .build_resolved_event("data_hygiene", "stale_data_dump")
                    .await,
            );
            return Ok(findings);
        }
        // Lo publicable primero, después lo más grande.
        found.sort_by(|a, b| b.in_web_root.cmp(&a.in_web_root).then(b.size.cmp(&a.size)));
        let any_web = found.iter().any(|d| d.in_web_root);
        let total = found.len();
        let total_bytes: u64 = found.iter().map(|d| d.size).sum();
        let iso = |t: i64| {
            chrono::DateTime::from_timestamp(t, 0)
                .map(|d| d.to_rfc3339())
                .unwrap_or_default()
        };
        let files: Vec<_> = found
            .iter()
            .take(MAX_REPORTED_FILES)
            .map(|d| json!({ "path": d.path, "size": d.size, "mtime": iso(d.mtime), "in_web_root": d.in_web_root }))
            .collect();
        let first = &found[0];
        let details = json!({
            "rule_id": "HYG-001",
            "title": "Forgotten Data Dumps And Backups",
            // El más grave arriba, como pide el contrato; la lista entera en `files`.
            "path": first.path,
            "size": first.size,
            "mtime": iso(first.mtime),
            "in_web_root": first.in_web_root,
            "count": total,
            "total_bytes": total_bytes,
            "truncated": total > MAX_REPORTED_FILES,
            "files": files,
            "summary": if any_web {
                format!("{total} dump or backup file(s) over 1 MB, some inside a web root: anyone who guesses the name can download them.")
            } else {
                format!("{total} dump or backup file(s) over 1 MB untouched for {STALE_DAYS}+ days. They are the first thing an intruder takes.")
            },
            "remediation": "Delete the ones you no longer need. Move the rest out of the web root to encrypted, off-server backups (for example TitanVault), and keep them readable only by their owner."
        });
        findings.push(
            engine
                .build_event(
                    "finding",
                    "hygiene",
                    // Contrato: medium. Dentro de la raíz web sube a high: se
                    // descarga con una URL sin entrar en el servidor.
                    if any_web {
                        Severity::High
                    } else {
                        Severity::Medium
                    },
                    "data_hygiene",
                    details,
                    Some("stale_data_dump"),
                )
                .await,
        );
    }

    let _ = engine;
    Ok(findings)
}

#[cfg(target_os = "linux")]
fn find_dumps() -> Vec<Dump> {
    use std::os::unix::fs::MetadataExt;
    use std::path::PathBuf;

    let now = chrono::Utc::now().timestamp();
    let mut out = Vec::new();
    let mut walked = 0usize;
    let mut stack: Vec<(PathBuf, usize)> = ROOTS.iter().map(|r| (PathBuf::from(r), 0)).collect();
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            walked += 1;
            if walked > MAX_WALK_ENTRIES {
                tracing::warn!("data_hygiene: tope de entradas alcanzado");
                return out;
            }
            // symlink_metadata: no seguir enlaces (bucles, montajes ajenos).
            let Ok(md) = e.path().symlink_metadata() else {
                continue;
            };
            let name = e.file_name().to_string_lossy().to_string();
            if md.is_dir() {
                if depth < MAX_DEPTH && !SKIP_DIRS.contains(&name.as_str()) {
                    stack.push((e.path(), depth + 1));
                }
            } else if md.is_file() {
                let path = e.path().to_string_lossy().to_string();
                if let Some(d) = classify(&path, &name, md.len(), md.mtime(), now) {
                    out.push(d);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;
    const MB: u64 = 1024 * 1024;

    #[test]
    fn nombres() {
        assert!(is_dump_name("backup.SQL"));
        assert!(is_dump_name("db-2025.sql.gz"));
        assert!(is_dump_name("site.tar.gz"));
        assert!(is_dump_name("wp.zip"));
        assert!(is_dump_name("pg.dump"));
        assert!(is_dump_name("config.php.bak"));
        assert!(!is_dump_name("app.gz"));
        assert!(!is_dump_name("photo.jpg"));
    }

    #[test]
    fn decide_por_tamano_fecha_y_raiz_web() {
        let old = NOW - 31 * 86_400;
        let fresh = NOW - 86_400;
        // Viejo fuera de la web: sí.
        assert!(classify("/home/a/db.sql", "db.sql", 2 * MB, old, NOW).is_some());
        // Reciente fuera de la web: no.
        assert!(classify("/home/a/db.sql", "db.sql", 2 * MB, fresh, NOW).is_none());
        // Reciente dentro de la web: sí, y marcado.
        let d = classify("/var/www/html/backup.sql", "backup.sql", 2 * MB, fresh, NOW).unwrap();
        assert!(d.in_web_root);
        assert!(classify("/home/u/public_html/x.zip", "x.zip", 2 * MB, fresh, NOW).is_some());
        // Pequeño: no.
        assert!(classify("/var/www/html/backup.sql", "backup.sql", MB, old, NOW).is_none());
        // Otra extensión: no.
        assert!(classify("/home/a/video.mp4", "video.mp4", 100 * MB, old, NOW).is_none());
    }
}
