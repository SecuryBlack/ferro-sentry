//! `forensic_snapshot`: foto acotada (≤ 1 MB) del servidor para guardarla
//! antes de tocar nada: procesos con su línea de órdenes y el hash del
//! ejecutable, conexiones, usuarios conectados, `last`, las últimas 500
//! líneas de auth y hashes de binarios clave y de `authorized_keys`.
//!
//! Los argumentos que parecen secretos (`--password=…`, `TOKEN=…`,
//! `https://user:pass@…`) se tapan antes de salir del servidor.

#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use sb_agent_core::command_intake::CommandOutcome;
use serde_json::{json, Value};

pub const MAX_BYTES: usize = 1024 * 1024;
const MAX_CMDLINE: usize = 300;
const MAX_EXE_HASH_BYTES: u64 = 100 * 1024 * 1024;
const HASH_BUDGET_BYTES: u64 = 512 * 1024 * 1024;

const KEY_BINARIES: &[&str] = &[
    "/usr/sbin/sshd",
    "/usr/bin/ssh",
    "/usr/bin/sudo",
    "/usr/bin/su",
    "/bin/login",
    "/usr/bin/login",
    "/usr/bin/passwd",
    "/usr/bin/ps",
    "/bin/ps",
    "/usr/bin/ls",
    "/bin/ls",
    "/usr/bin/netstat",
    "/usr/bin/ss",
    "/usr/bin/top",
    "/usr/bin/bash",
    "/bin/bash",
    "/usr/bin/sh",
    "/usr/bin/crontab",
    "/usr/bin/systemctl",
    "/usr/bin/curl",
    "/usr/bin/wget",
];

pub async fn handle() -> CommandOutcome {
    #[cfg(target_os = "linux")]
    {
        tokio::task::spawn_blocking(|| {
            let snap = fit(take_snapshot(), MAX_BYTES);
            CommandOutcome::ok(snap.to_string())
        })
        .await
        .unwrap_or_else(|e| CommandOutcome::failed(format!("task panicked: {e}")))
    }
    #[cfg(not(target_os = "linux"))]
    {
        CommandOutcome::failed("La foto forense solo funciona en Linux.".to_string())
    }
}

/// Palabras que, en el nombre de una opción o variable, delatan un secreto.
const SECRET_WORDS: &[&str] = &[
    "pass",
    "pwd",
    "secret",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "auth",
    "credential",
    "private",
    "access_key",
    "access-key",
    "bearer",
    "cookie",
];

fn secret_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    SECRET_WORDS.iter().any(|w| n.contains(w))
}

/// Cabecera HTTP con credenciales (`Authorization: Bearer …`,
/// `X-Api-Key: …`, `Cookie: …`).
fn secret_header(h: &str) -> bool {
    let n = h.to_ascii_lowercase();
    [
        "authorization",
        "bearer",
        "basic",
        "token",
        "api-key",
        "apikey",
        "api_key",
        "cookie",
        "secret",
        "pass",
    ]
    .iter()
    .any(|w| n.contains(w))
}

fn redact_header(h: &str) -> String {
    if !secret_header(h) {
        return h.to_string();
    }
    match h.split_once(':') {
        Some((name, _)) => format!("{name}: ***"),
        None => "***".to_string(),
    }
}

/// `usuario:contraseña` (curl `-u`) pierde la contraseña.
fn redact_userpass(v: &str) -> String {
    match v.split_once(':') {
        Some((user, _)) => format!("{user}:***"),
        None => v.to_string(),
    }
}

/// Un puerto (`ssh -p 2222`, `-p5432`) no es un secreto.
fn is_port(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 5
        && v.bytes().all(|b| b.is_ascii_digit())
        && v.parse::<u32>().is_ok_and(|n| n <= 65535)
}

/// Qué hacer con el argumento que sigue a una opción.
#[derive(Clone, Copy, PartialEq)]
enum Next {
    Keep,
    /// Entero (`--password X`).
    Hide,
    /// Valor de `-p`/`-a` suelto: se tapa salvo que sea un puerto, otra
    /// opción o una ruta absoluta (`ssh -p 22`, `mkdir -p /x`, `nginx -p /`).
    HideShort,
    /// `-u usuario:contraseña`.
    UserPass,
    /// `-H "Authorization: …"`.
    Header,
}

/// Tapa los valores secretos de una línea de órdenes (argumentos ya
/// separados): `--password=x`, `PGPASSWORD=x`, `--token x`, `sshpass -p x`,
/// `redis-cli -a x`, `mysql -px`, `curl -u user:pass`, `curl -H
/// "Authorization: Bearer x"` y `scheme://user:pass@host`.
pub fn redact_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut next = Next::Keep;
    for a in args {
        let pending = std::mem::replace(&mut next, Next::Keep);
        match pending {
            Next::Hide => {
                out.push("***".to_string());
                continue;
            }
            Next::HideShort => {
                if is_port(a) || a.starts_with('-') || a.starts_with('/') {
                    // No era un valor secreto: se trata como un argumento más.
                } else {
                    out.push("***".to_string());
                    continue;
                }
            }
            Next::UserPass => {
                out.push(redact_url_password(&redact_userpass(a)));
                continue;
            }
            Next::Header => {
                out.push(redact_header(a));
                continue;
            }
            Next::Keep => {}
        }
        let a = redact_url_password(a);
        out.push(redact_one(&a, &mut next));
    }
    out
}

fn redact_one(a: &str, next: &mut Next) -> String {
    match a {
        "-p" | "-a" => {
            *next = Next::HideShort;
            return a.to_string();
        }
        "-u" | "--user" => {
            *next = Next::UserPass;
            return a.to_string();
        }
        "-H" | "--header" | "--proxy-header" => {
            *next = Next::Header;
            return a.to_string();
        }
        _ => {}
    }
    if let Some(v) = a.strip_prefix("-H") {
        // `-HAuthorization: Bearer x`
        return format!("-H{}", redact_header(v));
    }
    if a.starts_with("--") {
        if let Some((k, v)) = a.split_once('=') {
            return match k {
                "--header" | "--proxy-header" => format!("{k}={}", redact_header(v)),
                "--user" => format!("{k}={}", redact_userpass(v)),
                _ if secret_name(k) => format!("{k}=***"),
                _ => a.to_string(),
            };
        }
        if secret_name(a.trim_start_matches('-')) {
            *next = Next::Hide;
        }
        return a.to_string();
    }
    if let Some(v) = a.strip_prefix("-u").filter(|v| v.contains(':')) {
        // `curl -uuser:pass`; `mysql -uroot` se deja.
        return format!("-u{}", redact_userpass(v));
    }
    if let Some(v) = a.strip_prefix("-p").filter(|v| !v.is_empty()) {
        // `mysql -pSECRETO` o `-p9Secret`; `-p5432` (un puerto) se deja.
        return if is_port(v) {
            a.to_string()
        } else {
            "-p***".to_string()
        };
    }
    if let Some((k, _)) = a.split_once('=') {
        // `PGPASSWORD=x`, `-Dpassword=x`, `api_token=x`.
        if secret_name(k) {
            return format!("{k}=***");
        }
    } else if a.starts_with('-') && secret_name(a.trim_start_matches('-')) {
        *next = Next::Hide;
    }
    a.to_string()
}

fn redact_url_password(a: &str) -> String {
    let Some(scheme_end) = a.find("://") else {
        return a.to_string();
    };
    let rest = &a[scheme_end + 3..];
    let Some(at) = rest.find('@') else {
        return a.to_string();
    };
    let userinfo = &rest[..at];
    if userinfo.contains('/') {
        return a.to_string();
    }
    match userinfo.split_once(':') {
        Some((user, _)) => format!("{}{user}:***{}", &a[..scheme_end + 3], &rest[at..]),
        None => a.to_string(),
    }
}

/// Recorta la foto hasta que quepa en `max` bytes: parte por la mitad la
/// lista más grande una y otra vez y apunta en `truncated` qué se recortó.
pub fn fit(mut snap: Value, max: usize) -> Value {
    for _ in 0..64 {
        let size = snap.to_string().len();
        if size <= max {
            break;
        }
        let Some(obj) = snap.as_object_mut() else {
            break;
        };
        let biggest = obj
            .iter()
            .filter_map(|(k, v)| {
                v.as_array()
                    .filter(|a| a.len() > 1)
                    .map(|_| (k.clone(), v.to_string().len()))
            })
            .max_by_key(|(_, l)| *l)
            .map(|(k, _)| k);
        let Some(key) = biggest else {
            break;
        };
        if let Some(arr) = obj.get_mut(&key).and_then(Value::as_array_mut) {
            let keep = arr.len() / 2;
            // Del log interesa lo último; del resto, lo primero.
            if key == "auth_log" {
                arr.drain(..arr.len() - keep);
            } else {
                arr.truncate(keep);
            }
        }
        if let Some(t) = obj
            .entry("truncated")
            .or_insert_with(|| json!([]))
            .as_array_mut()
        {
            if !t.iter().any(|v| v == &json!(key)) {
                t.push(json!(key));
            }
        }
    }
    snap
}

#[cfg(target_os = "linux")]
fn take_snapshot() -> Value {
    use super::sys::{run, sha256_file, tail_lines};
    use std::collections::HashMap;
    use std::time::Duration;

    let users: HashMap<u32, String> = crate::modules::accounts::read_passwd()
        .into_iter()
        .map(|u| (u.uid, u.name))
        .collect();

    // Procesos.
    let mut hashes: HashMap<String, Option<String>> = HashMap::new();
    let mut hashed: u64 = 0;
    let mut processes = Vec::new();
    for (pid, exe) in super::compromise::proc_exes() {
        let base = format!("/proc/{pid}");
        let status = std::fs::read_to_string(format!("{base}/status")).unwrap_or_default();
        let field = |name: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(name))
                .map(|v| v.split_whitespace().next().unwrap_or("").to_string())
        };
        let uid = field("Uid:").and_then(|u| u.parse::<u32>().ok());
        let ppid = field("PPid:").and_then(|p| p.parse::<u32>().ok());
        let args: Vec<String> = std::fs::read(format!("{base}/cmdline"))
            .unwrap_or_default()
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).to_string())
            .collect();
        let cmdline: String = redact_args(&args)
            .join(" ")
            .chars()
            .take(MAX_CMDLINE)
            .collect();
        // Se hashea por /proc/<pid>/exe: vale aunque el binario esté borrado.
        let sha = hashes
            .entry(exe.clone())
            .or_insert_with(|| {
                let p = std::path::PathBuf::from(format!("{base}/exe"));
                let len = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(u64::MAX);
                if len > MAX_EXE_HASH_BYTES || hashed + len > HASH_BUDGET_BYTES {
                    return None;
                }
                hashed += len;
                sha256_file(&p, MAX_EXE_HASH_BYTES)
            })
            .clone();
        processes.push(json!({
            "pid": pid,
            "ppid": ppid,
            "uid": uid,
            "user": uid.and_then(|u| users.get(&u).cloned()),
            "comm": std::fs::read_to_string(format!("{base}/comm")).map(|c| c.trim().to_string()).unwrap_or_default(),
            "exe": exe,
            "exe_sha256": sha,
            "cmdline": cmdline,
        }));
    }

    // Conexiones.
    let owners = crate::modules::procnet::socket_owners();
    let connections: Vec<Value> = crate::modules::procnet::tcp_sockets()
        .into_iter()
        .filter(|s| s.state != "TIME_WAIT")
        .map(|s| {
            let o = owners.get(&s.inode);
            json!({
                "state": s.state,
                "local": format!("{}:{}", s.local, s.local_port),
                "remote": format!("{}:{}", s.remote, s.remote_port),
                "user": users.get(&s.uid),
                "pid": o.map(|o| o.pid),
                "process": o.map(|o| o.comm.clone()),
            })
        })
        .collect();

    let lines_of = |cmd: &str, args: &[&str]| -> Vec<String> {
        run(cmd, args, Duration::from_secs(10))
            .map(|r| r.stdout.lines().map(str::to_string).collect())
            .unwrap_or_default()
    };

    let key_binaries: Vec<Value> = KEY_BINARIES
        .iter()
        .filter(|p| std::path::Path::new(p).is_file())
        .map(|p| {
            json!({ "path": p, "sha256": sha256_file(std::path::Path::new(p), MAX_EXE_HASH_BYTES) })
        })
        .collect();

    let mut authorized_keys = Vec::new();
    for home in crate::modules::home_dirs() {
        for name in ["authorized_keys", "authorized_keys2"] {
            let path = home.join(".ssh").join(name);
            let Ok(content) = std::fs::read_to_string(&path) else {
                continue;
            };
            let keys: Vec<Value> = crate::modules::sshkeys::parse_authorized_keys(&content)
                .into_iter()
                .map(|k| json!({ "fingerprint": k.fingerprint, "type": k.key_type, "comment": k.comment }))
                .collect();
            authorized_keys.push(json!({
                "path": path.to_string_lossy(),
                "sha256": sha256_file(&path, 1 << 20),
                "keys": keys,
            }));
        }
    }

    let auth_log = ["/var/log/auth.log", "/var/log/secure"]
        .iter()
        .map(|p| tail_lines(p, 500, 1 << 20, 300))
        .find(|l| !l.is_empty())
        .unwrap_or_default();

    json!({
        "generated_at": super::sys::now_iso(),
        "hostname": hostname::get().map(|h| h.to_string_lossy().to_string()).unwrap_or_default(),
        "kernel": std::fs::read_to_string("/proc/sys/kernel/osrelease").map(|s| s.trim().to_string()).unwrap_or_default(),
        "uptime_seconds": std::fs::read_to_string("/proc/uptime").ok().and_then(|s| s.split_whitespace().next().and_then(|v| v.parse::<f64>().ok())).map(|v| v as u64),
        "processes": processes,
        "connections": connections,
        "logged_in": lines_of("who", &[]),
        "last": lines_of("last", &["-i", "-w", "-n", "50"]),
        "auth_log": auth_log,
        "key_binaries": key_binaries,
        "authorized_keys": authorized_keys,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn tapa_secretos() {
        assert_eq!(
            redact_args(&v(&["app", "--password=hunter2", "--port=80"])),
            v(&["app", "--password=***", "--port=80"])
        );
        assert_eq!(
            redact_args(&v(&["cli", "--token", "abc", "--verbose"])),
            v(&["cli", "--token", "***", "--verbose"])
        );
        assert_eq!(
            redact_args(&v(&[
                "env",
                "PGPASSWORD=x",
                "AWS_SECRET_ACCESS_KEY=y",
                "HOME=/root"
            ])),
            v(&[
                "env",
                "PGPASSWORD=***",
                "AWS_SECRET_ACCESS_KEY=***",
                "HOME=/root"
            ])
        );
        assert_eq!(
            redact_args(&v(&["mysql", "-uroot", "-pS3cret", "-p5432"])),
            v(&["mysql", "-uroot", "-p***", "-p5432"])
        );
        assert_eq!(
            redact_args(&v(&[
                "psql",
                "postgres://app:s3cr3t@db:5432/x",
                "https://example.com/a@b"
            ])),
            v(&[
                "psql",
                "postgres://app:***@db:5432/x",
                "https://example.com/a@b"
            ])
        );
    }

    #[test]
    fn tapa_secretos_de_clientes() {
        // sshpass y redis-cli.
        assert_eq!(
            redact_args(&v(&[
                "sshpass", "-p", "Hunter2", "ssh", "-p", "2222", "a@b"
            ])),
            v(&["sshpass", "-p", "***", "ssh", "-p", "2222", "a@b"])
        );
        assert_eq!(
            redact_args(&v(&["redis-cli", "-a", "s3cr3t", "-h", "127.0.0.1"])),
            v(&["redis-cli", "-a", "***", "-h", "127.0.0.1"])
        );
        // mysql con la contraseña pegada aunque empiece por cifra.
        assert_eq!(
            redact_args(&v(&["mysql", "-p9Secret", "-p70000", "-p3306"])),
            v(&["mysql", "-p***", "-p***", "-p3306"])
        );
        // curl -u.
        assert_eq!(
            redact_args(&v(&["curl", "-u", "admin:pa:ss", "https://x"])),
            v(&["curl", "-u", "admin:***", "https://x"])
        );
        assert_eq!(
            redact_args(&v(&["curl", "--user=admin:pw", "-uadmin:pw", "-uroot"])),
            v(&["curl", "--user=admin:***", "-uadmin:***", "-uroot"])
        );
        assert_eq!(
            redact_args(&v(&["mysql", "-u", "root"])),
            v(&["mysql", "-u", "root"])
        );
        // curl -H.
        assert_eq!(
            redact_args(&v(&[
                "curl",
                "-H",
                "Authorization: Bearer eyJabc",
                "-H",
                "Accept: application/json",
                "--header",
                "X-Api-Key: k",
                "-HCookie: sid=1",
                "--header=Authorization: Basic Zm9v",
            ])),
            v(&[
                "curl",
                "-H",
                "Authorization: ***",
                "-H",
                "Accept: application/json",
                "--header",
                "X-Api-Key: ***",
                "-HCookie: ***",
                "--header=Authorization: ***",
            ])
        );
        // Clave=valor genéricos.
        assert_eq!(
            redact_args(&v(&[
                "java",
                "-Dspring.datasource.password=x",
                "api_token=y",
                "--oauth2-bearer",
                "z",
                "-Dserver.port=8080",
            ])),
            v(&[
                "java",
                "-Dspring.datasource.password=***",
                "api_token=***",
                "--oauth2-bearer",
                "***",
                "-Dserver.port=8080",
            ])
        );
        // Lo que no es secreto sigue igual.
        assert_eq!(
            redact_args(&v(&[
                "mkdir",
                "-p",
                "/var/www",
                "nginx",
                "-p",
                "/usr/share/nginx",
                "ls",
                "-a",
                "-l"
            ])),
            v(&[
                "mkdir",
                "-p",
                "/var/www",
                "nginx",
                "-p",
                "/usr/share/nginx",
                "ls",
                "-a",
                "-l"
            ])
        );
    }

    #[test]
    fn recorta_hasta_que_cabe() {
        let big: Vec<Value> = (0..5000)
            .map(|i| json!({ "pid": i, "cmdline": "x".repeat(200) }))
            .collect();
        let log: Vec<Value> = (0..500).map(|i| json!(format!("linea {i}"))).collect();
        let snap = json!({ "generated_at": "t", "processes": big, "auth_log": log });
        let out = fit(snap, 200_000);
        assert!(out.to_string().len() <= 200_000);
        assert_eq!(out["truncated"], json!(["processes"]));
        // El log no se ha tocado; si se tocara, quedaría lo último.
        assert_eq!(out["auth_log"].as_array().unwrap().len(), 500);
        let out = fit(
            json!({ "auth_log": (0..1000).map(|i| json!(format!("linea {i:04}"))).collect::<Vec<_>>() }),
            2_000,
        );
        assert!(out["auth_log"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()
            .as_str()
            .unwrap()
            .ends_with("0999"));
        // Lo que ya cabe no cambia.
        let small = json!({ "a": [1, 2, 3] });
        assert_eq!(fit(small.clone(), MAX_BYTES), small);
    }
}
