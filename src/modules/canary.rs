//! CAN-FILE: ficheros señuelo. Si alguien abre uno, está mirando donde no
//! debe.
//!
//! SecuryBlack despliega con `canary_deploy` un `.env` o un `backup.sql`
//! falso (con una URL y una clave trampa dentro) y el agente vigila cuándo
//! se **abre**. El resto de la vigilancia en tiempo real del agente es por
//! sondeo cada 10 s (hash de ficheros), pero una lectura no cambia nada que
//! se pueda sondear (y `atime` no sirve con `noatime`/`relatime`), así que
//! aquí se usa el kernel:
//!
//! - **fanotify** (`FAN_OPEN` sobre cada fichero) cuando se puede (root con
//!   `CAP_SYS_ADMIN`, lo normal en el servicio): da el PID de quien abre.
//! - **inotify** (`IN_OPEN`) si fanotify no está disponible (contenedores,
//!   kernels recortados): avisa igual, y el proceso se busca después en
//!   `/proc/*/fd` (puede haber cerrado ya).
//!
//! Un hilo propio, sin dependencias más allá de `libc`. La lista de señuelos
//! vive en [`STORE_PATH`] y sobrevive a reinicios y actualizaciones.
//!
//! Falsos positivos posibles: herramientas de copia (rsync, restic, borg) o
//! antivirus que lean el directorio. El hallazgo dice qué proceso fue.

#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Mutex;

pub const STORE_PATH: &str = "/var/lib/ferro-sentry/canaries.json";
pub const MAX_CONTENT: usize = 1024 * 1024;
const MAX_CANARIES: usize = 50;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Canary {
    pub path: String,
    pub deployed_at: String,
    /// Hash de lo que se escribió: `canary_remove` no borra un fichero que
    /// alguien haya cambiado (podría ya no ser nuestro).
    pub sha256: String,
    #[serde(default)]
    pub last_access_at: Option<String>,
    #[serde(default)]
    pub access_count: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StoreFile {
    #[serde(default)]
    files: Vec<Canary>,
}

/// Lista en memoria (cargada del disco la primera vez).
static STORE: Mutex<Option<Vec<Canary>>> = Mutex::new(None);
/// Sube con cada cambio de la lista: el hilo vigilante rehace sus marcas.
static VERSION: AtomicU64 = AtomicU64::new(1);
/// 0 = sin vigilar, 1 = fanotify, 2 = inotify.
static WATCH_MODE: AtomicU8 = AtomicU8::new(0);

pub fn watch_mode() -> &'static str {
    match WATCH_MODE.load(Ordering::Relaxed) {
        1 => "fanotify",
        2 => "inotify",
        _ => "none",
    }
}

fn with_store<R>(f: impl FnOnce(&mut Vec<Canary>) -> R) -> R {
    let mut guard = STORE.lock().unwrap();
    let list = guard.get_or_insert_with(|| {
        std::fs::read_to_string(STORE_PATH)
            .ok()
            .and_then(|c| serde_json::from_str::<StoreFile>(&c).ok())
            .map(|s| s.files)
            .unwrap_or_default()
    });
    f(list)
}

fn persist(list: &[Canary]) {
    let data = serde_json::to_vec_pretty(&StoreFile {
        files: list.to_vec(),
    })
    .unwrap_or_default();
    let path = Path::new(STORE_PATH);
    let result = path
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|_| {
            let tmp = path.with_extension("tmp");
            std::fs::write(&tmp, &data).and_then(|_| std::fs::rename(&tmp, path))
        });
    if let Err(e) = result {
        tracing::warn!(error = %e, "canary: no se pudo guardar {}", STORE_PATH);
    }
}

pub fn list() -> Vec<Canary> {
    with_store(|l| l.clone())
}

fn is_watched(path: &str) -> bool {
    with_store(|l| l.iter().any(|c| c.path == path))
}

/// Apunta un acceso y devuelve el total.
fn record_access(path: &str) -> u64 {
    with_store(|l| {
        let Some(c) = l.iter_mut().find(|c| c.path == path) else {
            return 0;
        };
        c.access_count += 1;
        c.last_access_at =
            Some(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
        let n = c.access_count;
        persist(l);
        n
    })
}

/// Carpetas donde se aceptan señuelos: donde viven los datos y las apps.
const ALLOWED_ROOTS: &[&str] = &[
    "/var/www",
    "/srv",
    "/home",
    "/root",
    "/opt",
    "/var/backups",
    "/tmp",
];
/// Extensiones de fichero que parecen datos o credenciales. Nada que se
/// ejecute (`.php`, `.sh`, `.js`…): un señuelo en la raíz web no puede ser
/// código.
const ALLOWED_EXTENSIONS: &[&str] = &[
    "env", "sql", "gz", "bak", "dump", "txt", "json", "yml", "yaml", "ini", "csv", "xml", "key",
    "pem", "cfg", "old", "zip", "tar", "db", "sqlite",
];
/// Nombres sin extensión que guardan credenciales.
const ALLOWED_NAMES: &[&str] = &[
    "credentials",
    ".git-credentials",
    ".netrc",
    ".pgpass",
    ".my.cnf",
    ".npmrc",
    ".pypirc",
];

/// Ruta aceptable para un señuelo. Como `canary_deploy` escribe como root,
/// se limita a ficheros de datos en carpetas de datos: nunca algo que el
/// sistema o una shell lea y ejecute (cron, systemd, `authorized_keys`,
/// `.bashrc`, `ld.so.preload`…).
pub fn validate_path(path: &str) -> Result<PathBuf, String> {
    let p = Path::new(path);
    if !p.is_absolute() {
        return Err("la ruta tiene que ser absoluta".to_string());
    }
    if p.components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err("la ruta no puede llevar «..»".to_string());
    }
    if path.contains('\0') || path.ends_with('/') {
        return Err("la ruta no es un fichero".to_string());
    }
    if !ALLOWED_ROOTS.iter().any(|r| p.starts_with(r)) || p.parent() == Some(Path::new("/")) {
        return Err(
            "solo se ponen señuelos en /var/www, /srv, /home, /root, /opt, /var/backups o /tmp"
                .to_string(),
        );
    }
    let dangerous_dir = p.components().any(|c| {
        let c = c.as_os_str().to_string_lossy();
        matches!(
            c.as_ref(),
            ".ssh" | ".gnupg" | "systemd" | "autostart" | "cron.d" | ".config"
        )
    });
    let name = p
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let lower = name.to_ascii_lowercase();
    let ext = lower.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    let looks_like_data = lower.starts_with(".env")
        || ALLOWED_NAMES.contains(&lower.as_str())
        || (lower.contains('.') && !lower.starts_with('.') && ALLOWED_EXTENSIONS.contains(&ext));
    if dangerous_dir || lower.starts_with("authorized_keys") || !looks_like_data {
        return Err("ese tipo de fichero no puede ser un señuelo".to_string());
    }
    Ok(p.to_path_buf())
}

/// ¿Es un señuelo desplegado? Los auditores que leen ficheros lo saltan.
pub fn is_canary(path: &Path) -> bool {
    let p = path.to_string_lossy();
    with_store(|l| l.iter().any(|c| c.path == p))
}

#[derive(Debug, Deserialize)]
pub struct DeployFile {
    pub path: String,
    pub content: String,
}

#[derive(Debug, Serialize, Default)]
pub struct DeployResult {
    pub deployed: Vec<String>,
    pub skipped: Vec<Skipped>,
}

#[derive(Debug, Serialize)]
pub struct Skipped {
    pub path: String,
    pub reason: String,
}

/// Escribe los señuelos (nunca encima de un fichero que exista) y los pone
/// en vigilancia.
#[cfg(target_os = "linux")]
pub fn deploy(files: Vec<DeployFile>) -> DeployResult {
    use sha2::{Digest, Sha256};
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let mut res = DeployResult::default();
    for f in files {
        let skip = |reason: &str| Skipped {
            path: f.path.clone(),
            reason: reason.to_string(),
        };
        let path = match validate_path(&f.path) {
            Ok(p) => p,
            Err(e) => {
                res.skipped.push(skip(&e));
                continue;
            }
        };
        if f.content.len() > MAX_CONTENT {
            res.skipped.push(skip("el contenido pasa de 1 MB"));
            continue;
        }
        if with_store(|l| l.len()) >= MAX_CANARIES {
            res.skipped
                .push(skip("ya hay 50 señuelos en este servidor"));
            continue;
        }
        let Some(parent) = path.parent().filter(|d| d.is_dir()) else {
            res.skipped.push(skip("la carpeta no existe"));
            continue;
        };
        // create_new: si existe (o es un enlace), no se toca.
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path);
        let mut file = match file {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                res.skipped
                    .push(skip("ya existe un fichero con ese nombre"));
                continue;
            }
            Err(e) => {
                res.skipped
                    .push(skip(&format!("no se ha podido crear: {e}")));
                continue;
            }
        };
        if let Err(e) = file.write_all(f.content.as_bytes()) {
            drop(file);
            let _ = std::fs::remove_file(&path);
            res.skipped
                .push(skip(&format!("no se ha podido escribir: {e}")));
            continue;
        }
        drop(file);
        // Del mismo dueño que la carpeta, para que parezca de la aplicación.
        if let Ok(md) = parent.metadata() {
            let _ = std::os::unix::fs::chown(&path, Some(md.uid()), Some(md.gid()));
        }
        let path_s = path.to_string_lossy().to_string();
        let sha = format!("{:x}", Sha256::digest(f.content.as_bytes()));
        with_store(|l| {
            l.retain(|c| c.path != path_s);
            l.push(Canary {
                path: path_s.clone(),
                deployed_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                sha256: sha,
                last_access_at: None,
                access_count: 0,
            });
            persist(l);
        });
        res.deployed.push(path_s);
    }
    if !res.deployed.is_empty() {
        VERSION.fetch_add(1, Ordering::SeqCst);
    }
    res
}

#[derive(Debug, Serialize, Default)]
pub struct RemoveResult {
    pub removed: Vec<String>,
    /// Dejados de vigilar pero no borrados: alguien los cambió.
    pub kept_modified: Vec<String>,
    pub not_found: Vec<String>,
}

/// Deja de vigilar y borra. Solo toca rutas de la lista, y no borra un
/// fichero cuyo contenido ya no es el que se escribió.
#[cfg(target_os = "linux")]
pub fn remove(paths: &[String]) -> RemoveResult {
    let mut res = RemoveResult::default();
    // Primero fuera de la lista: así la lectura para comprobar el hash no
    // cuenta como acceso.
    let removed: Vec<Canary> = with_store(|l| {
        let (out, keep): (Vec<Canary>, Vec<Canary>) =
            l.drain(..).partition(|c| paths.contains(&c.path));
        *l = keep;
        persist(l);
        out
    });
    VERSION.fetch_add(1, Ordering::SeqCst);
    for p in paths {
        let Some(c) = removed.iter().find(|c| &c.path == p) else {
            res.not_found.push(p.clone());
            continue;
        };
        let path = Path::new(&c.path);
        let is_regular = path.symlink_metadata().is_ok_and(|m| m.is_file());
        if !is_regular {
            // Ya no está: nada que borrar.
            res.removed.push(c.path.clone());
            continue;
        }
        let same = crate::management::sys::sha256_file(path, MAX_CONTENT as u64)
            .is_some_and(|h| h == c.sha256);
        if same && std::fs::remove_file(path).is_ok() {
            res.removed.push(c.path.clone());
        } else {
            res.kept_modified.push(c.path.clone());
        }
    }
    res
}

/// Un acceso detectado por el hilo vigilante.
#[derive(Debug, Clone)]
pub struct Access {
    pub path: String,
    pub pid: Option<i32>,
}

/// Arranca la vigilancia: un hilo con fanotify o inotify y una tarea que
/// convierte cada acceso en un hallazgo crítico. Los hallazgos van directos a
/// la salida, sin la deduplicación del motor: cada apertura cuenta (con un
/// mínimo de 60 s entre avisos por fichero para no inundar).
#[cfg(target_os = "linux")]
pub fn spawn(
    engine: std::sync::Arc<crate::engine::EventEngine>,
    output: std::sync::Arc<dyn crate::output::Output>,
) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Access>();
    let spawned = std::thread::Builder::new()
        .name("canary-watch".into())
        .spawn(move || watch_thread(tx));
    if let Err(e) = spawned {
        tracing::error!(error = %e, "canary: no se pudo arrancar el vigilante");
        return;
    }
    tokio::spawn(async move {
        let mut last_alert: std::collections::HashMap<String, std::time::Instant> =
            Default::default();
        while let Some(a) = rx.recv().await {
            if !is_watched(&a.path) {
                continue;
            }
            let count = record_access(&a.path);
            let now = std::time::Instant::now();
            if last_alert
                .get(&a.path)
                .is_some_and(|t| now.duration_since(*t).as_secs() < 60)
            {
                continue;
            }
            last_alert.insert(a.path.clone(), now);
            let event = build_event(&engine, &a, count).await;
            tracing::warn!(path = %a.path, pid = ?a.pid, "Fichero señuelo abierto");
            if let Err(e) = output.send(event).await {
                tracing::error!(error = %e, "Error enviando evento de canario");
            }
        }
    });
}

#[cfg(target_os = "linux")]
async fn build_event(
    engine: &crate::engine::EventEngine,
    a: &Access,
    count: u64,
) -> crate::engine::SecurityEvent {
    let pid = a.pid.or_else(|| find_opener(&a.path));
    let proc_info = pid.map(process_info);
    let (process, uid, exe, cmd) = proc_info.unwrap_or_default();
    let user = uid.and_then(super::accounts::user_name);
    let details = serde_json::json!({
        "rule_id": "CAN-FILE",
        "title": "Decoy File Opened",
        "path": a.path,
        "pid": pid,
        "process": process,
        "exe": exe,
        "cmdline": cmd,
        "user": user,
        "uid": uid,
        "watch_mode": watch_mode(),
        "access_count": count,
        "summary": format!(
            "Someone opened the decoy file {}{}. Nobody has a reason to: it usually means an intruder or a malicious package is collecting secrets on this server.",
            a.path,
            match (&process, &user) {
                (Some(p), Some(u)) => format!(" with '{p}' as {u}"),
                (Some(p), None) => format!(" with '{p}'"),
                _ => String::new(),
            }
        ),
        "remediation": "Run a compromise review now. If it was not a backup or antivirus job you know, isolate the server (quarantine), rotate the credentials stored on it and review recent logins."
    });
    engine
        .build_event(
            "finding",
            "intrusion",
            crate::engine::Severity::Critical,
            "canary",
            details,
            Some("canary_file_accessed"),
        )
        .await
}

/// `(comm, uid, exe, cmdline)` de un proceso, lo que se pueda leer.
#[cfg(target_os = "linux")]
fn process_info(pid: i32) -> (Option<String>, Option<u32>, Option<String>, Option<String>) {
    let base = format!("/proc/{pid}");
    let comm = std::fs::read_to_string(format!("{base}/comm"))
        .ok()
        .map(|s| s.trim().to_string());
    let uid = std::fs::read_to_string(format!("{base}/status"))
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("Uid:"))
                .and_then(|v| v.split_whitespace().next())
                .and_then(|v| v.parse().ok())
        });
    let exe = std::fs::read_link(format!("{base}/exe"))
        .ok()
        .map(|p| p.to_string_lossy().to_string());
    let cmd = std::fs::read(format!("{base}/cmdline")).ok().map(|raw| {
        let args: Vec<String> = raw
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).to_string())
            .collect();
        crate::management::forensic::redact_args(&args)
            .join(" ")
            .chars()
            .take(300)
            .collect()
    });
    (comm, uid, exe, cmd)
}

/// Sin fanotify: quién tiene el fichero abierto ahora mismo, si alguien.
#[cfg(target_os = "linux")]
fn find_opener(path: &str) -> Option<i32> {
    let me = std::process::id() as i32;
    for p in std::fs::read_dir("/proc").ok()?.flatten() {
        let Some(pid) = p.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        if pid == me {
            continue;
        }
        let Ok(fds) = std::fs::read_dir(p.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if std::fs::read_link(fd.path()).is_ok_and(|t| t.as_os_str() == path) {
                return Some(pid);
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn watch_thread(tx: tokio::sync::mpsc::UnboundedSender<Access>) {
    let mut backend = match Backend::open() {
        Some(b) => b,
        None => {
            tracing::error!(
                "canary: ni fanotify ni inotify disponibles, los señuelos no se vigilan"
            );
            return;
        }
    };
    WATCH_MODE.store(
        match backend {
            Backend::Fanotify(_) => 1,
            Backend::Inotify { .. } => 2,
        },
        Ordering::Relaxed,
    );
    tracing::info!(mode = watch_mode(), "canary: vigilancia de señuelos lista");
    let mut seen_version = 0;
    loop {
        let v = VERSION.load(Ordering::SeqCst);
        if v != seen_version {
            seen_version = v;
            let paths: Vec<String> = list().into_iter().map(|c| c.path).collect();
            backend.rewatch(&paths);
        }
        for a in backend.wait(1000) {
            if tx.send(a).is_err() {
                return;
            }
        }
    }
}

#[cfg(target_os = "linux")]
enum Backend {
    Fanotify(i32),
    Inotify {
        fd: i32,
        wds: std::collections::HashMap<i32, String>,
    },
}

#[cfg(target_os = "linux")]
impl Backend {
    fn open() -> Option<Self> {
        // SAFETY: llamadas al sistema sin punteros; se comprueba el resultado.
        let fan = unsafe {
            libc::fanotify_init(
                libc::FAN_CLASS_NOTIF | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK,
                (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as u32,
            )
        };
        if fan >= 0 {
            return Some(Backend::Fanotify(fan));
        }
        tracing::info!(
            error = %std::io::Error::last_os_error(),
            "canary: fanotify no disponible, uso inotify (sin PID)"
        );
        // SAFETY: igual que arriba.
        let ino = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        (ino >= 0).then(|| Backend::Inotify {
            fd: ino,
            wds: Default::default(),
        })
    }

    fn rewatch(&mut self, paths: &[String]) {
        match self {
            Backend::Fanotify(fd) => {
                // SAFETY: FLUSH no usa la ruta.
                unsafe {
                    libc::fanotify_mark(
                        *fd,
                        libc::FAN_MARK_FLUSH,
                        0,
                        libc::AT_FDCWD,
                        std::ptr::null(),
                    )
                };
                for p in paths {
                    let Ok(c) = std::ffi::CString::new(p.as_str()) else {
                        continue;
                    };
                    // SAFETY: `c` vive durante la llamada.
                    let r = unsafe {
                        libc::fanotify_mark(
                            *fd,
                            libc::FAN_MARK_ADD,
                            libc::FAN_OPEN,
                            libc::AT_FDCWD,
                            c.as_ptr(),
                        )
                    };
                    if r < 0 {
                        tracing::warn!(path = %p, error = %std::io::Error::last_os_error(), "canary: no se puede vigilar");
                    }
                }
            }
            Backend::Inotify { fd, wds } => {
                for wd in wds.keys() {
                    // SAFETY: descriptor propio.
                    unsafe { libc::inotify_rm_watch(*fd, *wd) };
                }
                wds.clear();
                for p in paths {
                    let Ok(c) = std::ffi::CString::new(p.as_str()) else {
                        continue;
                    };
                    // SAFETY: `c` vive durante la llamada.
                    let wd = unsafe { libc::inotify_add_watch(*fd, c.as_ptr(), libc::IN_OPEN) };
                    if wd >= 0 {
                        wds.insert(wd, p.clone());
                    } else {
                        tracing::warn!(path = %p, error = %std::io::Error::last_os_error(), "canary: no se puede vigilar");
                    }
                }
            }
        }
    }

    /// Espera hasta `timeout_ms` y devuelve los accesos leídos.
    fn wait(&mut self, timeout_ms: i32) -> Vec<Access> {
        let fd = match self {
            Backend::Fanotify(fd) => *fd,
            Backend::Inotify { fd, .. } => *fd,
        };
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: un pollfd válido.
        let n = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if n <= 0 {
            return Vec::new();
        }
        // Alineado para leer las cabeceras de los eventos en su sitio.
        #[repr(C, align(8))]
        struct Buf([u8; 8192]);
        let mut buf = Buf([0; 8192]);
        // SAFETY: lectura en un buffer propio de su tamaño.
        let len = unsafe { libc::read(fd, buf.0.as_mut_ptr().cast(), buf.0.len()) };
        if len <= 0 {
            return Vec::new();
        }
        let data = &buf.0[..len as usize];
        match self {
            Backend::Fanotify(_) => parse_fanotify(data),
            Backend::Inotify { wds, .. } => parse_inotify(data, wds),
        }
    }
}

#[cfg(target_os = "linux")]
fn parse_fanotify(data: &[u8]) -> Vec<Access> {
    let me = std::process::id() as i32;
    let meta_len = std::mem::size_of::<libc::fanotify_event_metadata>();
    let mut out = Vec::new();
    let mut off = 0;
    while off + meta_len <= data.len() {
        // SAFETY: hay `meta_len` bytes; read_unaligned no exige alineación.
        let m: libc::fanotify_event_metadata =
            unsafe { std::ptr::read_unaligned(data[off..].as_ptr().cast()) };
        if (m.event_len as usize) < meta_len || m.vers != libc::FANOTIFY_METADATA_VERSION {
            break;
        }
        if m.fd >= 0 {
            let path = std::fs::read_link(format!("/proc/self/fd/{}", m.fd))
                .map(|p| p.to_string_lossy().to_string())
                .ok();
            // SAFETY: el descriptor es nuestro y hay que cerrarlo.
            unsafe { libc::close(m.fd) };
            if let Some(path) = path {
                if m.pid != me && m.mask & libc::FAN_OPEN != 0 {
                    out.push(Access {
                        path,
                        pid: Some(m.pid),
                    });
                }
            }
        }
        off += m.event_len as usize;
    }
    out
}

#[cfg(target_os = "linux")]
fn parse_inotify(data: &[u8], wds: &std::collections::HashMap<i32, String>) -> Vec<Access> {
    let head = std::mem::size_of::<libc::inotify_event>();
    let mut out = Vec::new();
    let mut off = 0;
    while off + head <= data.len() {
        // SAFETY: hay `head` bytes; read_unaligned no exige alineación.
        let e: libc::inotify_event =
            unsafe { std::ptr::read_unaligned(data[off..].as_ptr().cast()) };
        if e.mask & libc::IN_OPEN != 0 {
            if let Some(path) = wds.get(&e.wd) {
                out.push(Access {
                    path: path.clone(),
                    pid: None,
                });
            }
        }
        off += head + e.len as usize;
    }
    out
}

/// Respuesta de `canary_list` (contrato con la app):
/// `{"files":[{path, deployed_at, last_access_at, access_count}]}` y, de
/// propina, si el fichero sigue ahí y cómo se vigila.
pub fn list_json(list: &[Canary]) -> serde_json::Value {
    let files: Vec<_> = list
        .iter()
        .map(|c| {
            serde_json::json!({
                "path": c.path,
                "deployed_at": c.deployed_at,
                "last_access_at": c.last_access_at,
                "access_count": c.access_count,
                "exists": Path::new(&c.path).is_file(),
            })
        })
        .collect();
    serde_json::json!({ "files": files, "watch_mode": watch_mode() })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Rutas Unix: en Windows `/var/www` no es absoluta y las rutas llevan `\\`.
    #[cfg(unix)]
    #[test]
    fn rutas_validas() {
        assert!(validate_path("/var/www/app/.env").is_ok());
        assert!(validate_path("/var/www/app/.env.production").is_ok());
        assert!(validate_path("/root/backup.sql").is_ok());
        assert!(validate_path("/home/deploy/.aws/credentials").is_ok());
        assert!(validate_path("/srv/app/config.json").is_ok());
        assert!(validate_path("relativo/.env").is_err());
        assert!(validate_path("/var/www/../../etc/shadow").is_err());
        assert!(validate_path("/proc/self/mem").is_err());
        assert!(validate_path("/usr/bin/ls").is_err());
        assert!(validate_path("/etc/cron.d/x.txt").is_err());
        assert!(validate_path("/etc/ld.so.preload").is_err());
        assert!(validate_path("/var/www/app/").is_err());
        // Nada que se ejecute o que lea una shell o sshd.
        assert!(validate_path("/var/www/html/shell.php").is_err());
        assert!(validate_path("/root/.ssh/authorized_keys").is_err());
        assert!(validate_path("/root/.ssh/id_rsa.pem").is_err());
        assert!(validate_path("/root/.bashrc").is_err());
        assert!(validate_path("/home/a/.config/systemd/user/x.json").is_err());
        assert!(validate_path("/opt/run.sh").is_err());
        assert!(validate_path("/tmp/x").is_err());
    }

    /// Vigilancia de verdad sobre un fichero temporal: sin root sale por
    /// inotify (con root, fanotify). Abrir el fichero da un acceso; mirarlo
    /// con `stat` no.
    #[cfg(target_os = "linux")]
    #[test]
    fn detecta_la_apertura() {
        let dir = std::env::temp_dir().join(format!("fs-canary-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("backup.sql");
        std::fs::write(&path, "-- señuelo").unwrap();
        let p = path.to_string_lossy().to_string();
        let Some(mut b) = Backend::open() else {
            return;
        };
        b.rewatch(std::slice::from_ref(&p));
        let _ = std::fs::metadata(&path).unwrap();
        assert!(b.wait(200).is_empty(), "stat no es una apertura");
        // Otro proceso, para que fanotify no lo descarte por ser el propio.
        let st = std::process::Command::new("cat")
            .arg(&path)
            .output()
            .unwrap();
        assert!(st.status.success());
        let got = b.wait(2000);
        assert!(got.iter().any(|a| a.path == p), "sin acceso: {got:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn json_de_canary_list() {
        let c = Canary {
            path: "/var/www/app/.env".into(),
            deployed_at: "2026-12-17T22:00:00Z".into(),
            sha256: "x".into(),
            last_access_at: None,
            access_count: 0,
        };
        let j = list_json(&[c]);
        assert_eq!(j["files"][0]["path"], "/var/www/app/.env");
        assert_eq!(j["files"][0]["deployed_at"], "2026-12-17T22:00:00Z");
        assert!(j["files"][0]["last_access_at"].is_null());
        assert_eq!(j["files"][0]["access_count"], 0);
        // El hash no sale del servidor.
        assert!(j["files"][0].get("sha256").is_none());
    }
}
