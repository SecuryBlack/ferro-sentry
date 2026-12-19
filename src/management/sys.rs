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
    sha256_of(std::fs::File::open(path).ok()?, max_bytes)
}

/// Igual que [`sha256_file`] pero de un fichero ya abierto (sin volver a
/// resolver la ruta).
pub fn sha256_of(f: std::fs::File, max_bytes: u64) -> Option<String> {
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

/// Crea `dir` (y lo que falte) con permisos 0700 y, si es el directorio de
/// estado o está dentro, deja 0700 también el que ya existía: ahí está qué
/// ficheros son señuelos y la copia del firewall, y nada de eso lo tiene
/// que poder leer `www-data`.
pub fn ensure_private_dir(dir: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        if dir.starts_with(STATE_DIR) {
            let mut d = Some(dir);
            while let Some(cur) = d.filter(|c| c.starts_with(STATE_DIR)) {
                let md = std::fs::symlink_metadata(cur)?;
                if md.is_dir() && md.permissions().mode() & 0o077 != 0 {
                    std::fs::set_permissions(cur, std::fs::Permissions::from_mode(0o700))?;
                }
                d = cur.parent();
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

/// Al arrancar: el directorio de estado a 0700 aunque una versión anterior
/// lo creara 0755.
pub fn secure_state_dir() {
    let dir = std::path::Path::new(STATE_DIR);
    if dir.exists() {
        if let Err(e) = ensure_private_dir(dir) {
            tracing::warn!(error = %e, "no se pudo dejar {STATE_DIR} en 0700");
        }
    }
}

/// Escribe en un temporal (0600, sin seguir enlaces) y renombra, para no
/// dejar un JSON a medias ni legible por otros usuarios.
pub fn write_atomic(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        ensure_private_dir(dir)?;
    }
    let tmp = path.with_extension("tmp");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(nofollow());
    }
    let mut f = opts.open(&tmp)?;
    #[cfg(unix)]
    {
        // Si el temporal ya existía, `mode` no se aplica.
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)
}

#[cfg(target_os = "linux")]
fn nofollow() -> i32 {
    libc::O_NOFOLLOW
}

#[cfg(all(unix, not(target_os = "linux")))]
fn nofollow() -> i32 {
    0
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

    #[cfg(unix)]
    #[test]
    fn escritura_atomica_privada() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("fs-atomic-{}", std::process::id()));
        let p = dir.join("sub").join("estado.json");
        // Un temporal previo legible por todos no se hereda.
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p.with_extension("tmp"), "viejo").unwrap();
        std::fs::set_permissions(
            p.with_extension("tmp"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        write_atomic(&p, b"{}").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"{}");
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // Un directorio nuevo sale 0700.
        let q = dir.join("nuevo").join("x.json");
        write_atomic(&q, b"1").unwrap();
        let dmode = std::fs::metadata(q.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dmode, 0o700);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
