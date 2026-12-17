//! Utilidades de sistema para los comandos del ángel de la guarda: ejecutar
//! con tiempo máximo, leer el final de un log, hashear un fichero con tope.

#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Salida de un comando que terminó a tiempo.
pub struct Ran {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Ejecuta `cmd args` y lo mata si pasa de `timeout`. `None` si no existe o
/// no acabó a tiempo. stdout y stderr se leen en hilos para que un comando
/// que escribe mucho no se quede bloqueado.
pub fn run(cmd: &str, args: &[&str], timeout: Duration) -> Option<Ran> {
    run_with_stdin(cmd, args, None, timeout)
}

pub fn run_with_stdin(
    cmd: &str,
    args: &[&str],
    stdin: Option<&str>,
    timeout: Duration,
) -> Option<Ran> {
    let mut child = Command::new(cmd)
        .args(args)
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
        use std::io::Write;
        let _ = pipe.write_all(input.as_bytes());
    }
    let mut out = child.stdout.take()?;
    let mut err = child.stderr.take()?;
    let t_out = std::thread::spawn(move || {
        let mut s = Vec::new();
        let _ = out.read_to_end(&mut s);
        s
    });
    let t_err = std::thread::spawn(move || {
        let mut s = Vec::new();
        let _ = err.read_to_end(&mut s);
        s
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if start.elapsed() < timeout => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                tracing::warn!(cmd, "comando sin terminar a tiempo, se corta");
                return None;
            }
        }
    };
    Some(Ran {
        success: status.success(),
        stdout: String::from_utf8_lossy(&t_out.join().unwrap_or_default()).to_string(),
        stderr: String::from_utf8_lossy(&t_err.join().unwrap_or_default()).to_string(),
    })
}

/// ¿Está `name` en el PATH?
pub fn which(name: &str) -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join(name).is_file()))
        .unwrap_or(false)
        || ["/usr/sbin", "/sbin", "/usr/bin", "/bin"]
            .iter()
            .any(|d| std::path::Path::new(d).join(name).is_file())
}

/// Últimas `n` líneas de un fichero, leyendo como mucho `max_bytes` del
/// final. Cada línea se corta a `max_line` caracteres.
pub fn tail_lines(path: &str, n: usize, max_bytes: u64, max_line: usize) -> Vec<String> {
    let Ok(mut f) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(max_bytes);
    if f.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    let _ = f.take(max_bytes).read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<&str> = text.lines().collect();
    // La primera puede estar cortada a medias.
    if start > 0 && !lines.is_empty() {
        lines.remove(0);
    }
    let skip = lines.len().saturating_sub(n);
    lines[skip..]
        .iter()
        .map(|l| l.chars().take(max_line).collect())
        .collect()
}

/// SHA-256 en hexadecimal; `None` si no se puede leer o pasa de `max_bytes`.
pub fn sha256_file(path: &std::path::Path, max_bytes: u64) -> Option<String> {
    let f = std::fs::File::open(path).ok()?;
    if f.metadata().ok()?.len() > max_bytes {
        return None;
    }
    let mut hasher = Sha256::new();
    let mut reader = std::io::BufReader::new(f);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(format!("{:x}", hasher.finalize()))
}

pub fn now_iso() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// Directorio de estado del agente (el mismo que `known_logins.json`).
pub const STATE_DIR: &str = "/var/lib/ferro-sentry";

/// Escribe en un temporal y renombra, para no dejar un JSON a medias.
pub fn write_atomic(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tail_y_timeout() {
        let p = std::env::temp_dir().join(format!("fs-tail-{}", std::process::id()));
        let content: String = (0..100).map(|i| format!("linea {i}\n")).collect();
        std::fs::write(&p, &content).unwrap();
        let t = tail_lines(p.to_str().unwrap(), 3, 1 << 20, 100);
        assert_eq!(t, vec!["linea 97", "linea 98", "linea 99"]);
        // Leyendo pocos bytes se descarta la primera línea cortada.
        let t = tail_lines(p.to_str().unwrap(), 50, 15, 100);
        assert_eq!(t, vec!["linea 99"]);
        let _ = std::fs::remove_file(&p);

        let r = run("sh", &["-c", "echo hola"], Duration::from_secs(5)).unwrap();
        assert!(r.success);
        assert_eq!(r.stdout.trim(), "hola");
        assert!(run("sleep", &["5"], Duration::from_millis(200)).is_none());
        assert!(run("no-existe-este-binario", &[], Duration::from_secs(1)).is_none());
    }
}
