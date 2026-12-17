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
    /// Dispositivo e inodo del fichero escrito: fanotify da el fichero
    /// abierto, y si alguien lo renombra o le hace un enlace duro la ruta ya
    /// no coincide. Las entradas de versiones anteriores no los tienen y se
    /// rellenan al arrancar la vigilancia.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dev: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ino: Option<u64>,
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
    // 0600 en un directorio 0700: qué ficheros son señuelo no lo puede
    // saber nadie más que root.
    let result = crate::management::sys::write_atomic(Path::new(STORE_PATH), &data);
    if let Err(e) = result {
        tracing::warn!(error = %e, "canary: no se pudo guardar {}", STORE_PATH);
    }
}

pub fn list() -> Vec<Canary> {
    with_store(|l| l.clone())
}

/// Ruta registrada del señuelo al que corresponde un acceso: por
/// dispositivo e inodo si se saben, si no por la ruta.
fn resolve(path: &str, id: Option<(u64, u64)>) -> Option<String> {
    with_store(|l| {
        id.and_then(|(dev, ino)| l.iter().find(|c| c.dev == Some(dev) && c.ino == Some(ino)))
            .or_else(|| l.iter().find(|c| c.path == path))
            .map(|c| c.path.clone())
    })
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

/// Entradas guardadas por versiones sin dispositivo/inodo: se completan con
/// lo que hay ahora en la ruta (si es un fichero normal).
#[cfg(target_os = "linux")]
fn fill_missing_ids() {
    use std::os::unix::fs::MetadataExt;
    with_store(|l| {
        let mut changed = false;
        for c in l.iter_mut().filter(|c| c.ino.is_none()) {
            if let Ok(md) = std::fs::symlink_metadata(&c.path) {
                if md.is_file() {
                    c.dev = Some(md.dev());
                    c.ino = Some(md.ino());
                    changed = true;
                }
            }
        }
        if changed {
            persist(l);
        }
    });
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
///
/// La carpeta puede ser de otro usuario (`/home/x`, `/var/www` de
/// `www-data`), que podría cambiar un componente por un enlace simbólico o
/// el fichero recién creado por un enlace a `/etc/shadow`. Por eso todo se
/// hace sobre descriptores: la carpeta se abre componente a componente sin
/// seguir enlaces, el fichero se crea con `openat(O_EXCL|O_NOFOLLOW)` y el
/// dueño se cambia con `fchown` sobre el descriptor del fichero creado.
#[cfg(target_os = "linux")]
pub fn deploy(files: Vec<DeployFile>) -> DeployResult {
    use sha2::{Digest, Sha256};
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::PermissionsExt;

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
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            res.skipped.push(skip("la ruta no es un fichero"));
            continue;
        };
        let dir = match fsx::open_dir_nofollow(parent) {
            Ok(d) => d,
            Err(e) => {
                res.skipped.push(skip(&fsx::dir_error(&e)));
                continue;
            }
        };
        let dir_st = match fsx::fstat(dir.as_raw_fd()) {
            Ok(st) => st,
            Err(e) => {
                res.skipped
                    .push(skip(&format!("no se ha podido leer la carpeta: {e}")));
                continue;
            }
        };
        // O_EXCL + O_NOFOLLOW: si existe (o es un enlace), no se toca.
        let mut file = match fsx::create_excl(&dir, name, 0o644) {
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
        let st = match fsx::fstat(file.as_raw_fd()) {
            Ok(st) => st,
            Err(e) => {
                res.skipped
                    .push(skip(&format!("no se ha podido crear: {e}")));
                continue;
            }
        };
        // Del mismo dueño que la carpeta, para que parezca de la aplicación;
        // sobre el descriptor, nunca sobre la ruta. 0644 explícito: la umask
        // del servicio puede ser más estricta.
        let written = file
            .write_all(f.content.as_bytes())
            .and_then(|_| file.set_permissions(std::fs::Permissions::from_mode(0o644)))
            .and_then(|_| {
                std::os::unix::fs::fchown(&file, Some(dir_st.st_uid), Some(dir_st.st_gid))
            });
        drop(file);
        if let Err(e) = written {
            fsx::unlink_if_same(&dir, name, &st);
            res.skipped
                .push(skip(&format!("no se ha podido escribir: {e}")));
            continue;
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
                dev: Some(st.st_dev),
                ino: Some(st.st_ino),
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
/// fichero cuyo contenido (o inodo) ya no es el que se escribió. Igual que
/// al desplegar, todo va por descriptores: se hashea el fichero abierto y se
/// borra con `unlinkat` solo si el nombre sigue apuntando a ese inodo.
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
        match remove_one(c) {
            RemoveOutcome::Removed | RemoveOutcome::Gone => res.removed.push(c.path.clone()),
            RemoveOutcome::Kept => res.kept_modified.push(c.path.clone()),
        }
    }
    res
}

#[cfg(target_os = "linux")]
enum RemoveOutcome {
    Removed,
    /// Ya no está (o ya no es un fichero normal): nada que borrar.
    Gone,
    Kept,
}

#[cfg(target_os = "linux")]
fn remove_one(c: &Canary) -> RemoveOutcome {
    use std::os::fd::AsRawFd;
    let path = Path::new(&c.path);
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return RemoveOutcome::Gone;
    };
    let dir = match fsx::open_dir_nofollow(parent) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return RemoveOutcome::Gone,
        // Un enlace simbólico en el camino: no se sigue ni se borra nada.
        Err(_) => return RemoveOutcome::Kept,
    };
    match fsx::fstatat_nofollow(&dir, name) {
        Err(_) => return RemoveOutcome::Gone,
        Ok(st) if st.st_mode & libc::S_IFMT != libc::S_IFREG => return RemoveOutcome::Gone,
        Ok(_) => {}
    }
    let Ok(file) = fsx::open_read(&dir, name) else {
        return RemoveOutcome::Kept;
    };
    let Ok(st) = fsx::fstat(file.as_raw_fd()) else {
        return RemoveOutcome::Kept;
    };
    let same_inode = match (c.dev, c.ino) {
        (Some(dev), Some(ino)) => st.st_dev == dev && st.st_ino == ino,
        _ => true,
    };
    if st.st_mode & libc::S_IFMT != libc::S_IFREG || !same_inode {
        return RemoveOutcome::Kept;
    }
    let same =
        crate::management::sys::sha256_of(file, MAX_CONTENT as u64).is_some_and(|h| h == c.sha256);
    if same && fsx::unlink_if_same(&dir, name, &st) {
        RemoveOutcome::Removed
    } else {
        RemoveOutcome::Kept
    }
}

/// Operaciones de fichero sobre descriptores, sin seguir enlaces.
#[cfg(target_os = "linux")]
mod fsx {
    use std::ffi::{CString, OsStr};
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Component, Path};

    fn last() -> io::Error {
        io::Error::last_os_error()
    }

    fn cstr(n: &OsStr) -> io::Result<CString> {
        CString::new(n.as_bytes()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
    }

    fn owned(fd: RawFd) -> io::Result<OwnedFd> {
        if fd < 0 {
            return Err(last());
        }
        // SAFETY: descriptor recién abierto y solo nuestro.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// Abre una carpeta desde `/` componente a componente con `O_NOFOLLOW`:
    /// si cualquier componente es un enlace simbólico, falla (ELOOP/ENOTDIR)
    /// en vez de seguirlo. Sin carreras entre comprobar y abrir.
    pub fn open_dir_nofollow(dir: &Path) -> io::Result<OwnedFd> {
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: cadena literal terminada en NUL.
        let mut cur = owned(unsafe { libc::open(c"/".as_ptr(), flags) })?;
        for comp in dir.components() {
            match comp {
                Component::RootDir => {}
                Component::Normal(n) => {
                    let name = cstr(n)?;
                    // SAFETY: `cur` es una carpeta abierta; `name` vive.
                    cur = owned(unsafe { libc::openat(cur.as_raw_fd(), name.as_ptr(), flags) })?;
                }
                _ => return Err(io::Error::from(io::ErrorKind::InvalidInput)),
            }
        }
        Ok(cur)
    }

    /// Frase para el usuario cuando no se puede abrir la carpeta.
    pub fn dir_error(e: &io::Error) -> String {
        match e.raw_os_error() {
            Some(libc::ENOENT) => "la carpeta no existe".to_string(),
            Some(libc::ELOOP) | Some(libc::ENOTDIR) => {
                "la carpeta pasa por un enlace simbólico".to_string()
            }
            _ => format!("no se ha podido abrir la carpeta: {e}"),
        }
    }

    pub fn fstat(fd: RawFd) -> io::Result<libc::stat> {
        // SAFETY: `st` se rellena entero si el resultado es 0.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } < 0 {
            return Err(last());
        }
        Ok(st)
    }

    pub fn fstatat_nofollow(dir: &OwnedFd, name: &OsStr) -> io::Result<libc::stat> {
        let name = cstr(name)?;
        // SAFETY: igual que `fstat`; `name` vive durante la llamada.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let r = unsafe {
            libc::fstatat(
                dir.as_raw_fd(),
                name.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if r < 0 {
            return Err(last());
        }
        Ok(st)
    }

    /// Crea `name` dentro de `dir`; falla si ya existe (o es un enlace).
    pub fn create_excl(dir: &OwnedFd, name: &OsStr, mode: u32) -> io::Result<std::fs::File> {
        let name = cstr(name)?;
        let flags =
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `dir` es una carpeta abierta; `name` vive.
        let fd = owned(unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags, mode) })?;
        Ok(std::fs::File::from(fd))
    }

    /// Abre para leer sin seguir enlaces ni bloquearse en un FIFO.
    pub fn open_read(dir: &OwnedFd, name: &OsStr) -> io::Result<std::fs::File> {
        let name = cstr(name)?;
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
        // SAFETY: como arriba.
        let fd = owned(unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) })?;
        Ok(std::fs::File::from(fd))
    }

    /// Borra `name` solo si sigue siendo el inodo de `st`.
    pub fn unlink_if_same(dir: &OwnedFd, name: &OsStr, st: &libc::stat) -> bool {
        let Ok(now) = fstatat_nofollow(dir, name) else {
            return false;
        };
        if now.st_dev != st.st_dev || now.st_ino != st.st_ino {
            return false;
        }
        let Ok(name) = cstr(name) else {
            return false;
        };
        // SAFETY: como arriba.
        unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) == 0 }
    }
}

/// Un acceso detectado por el hilo vigilante.
#[derive(Debug, Clone)]
pub struct Access {
    pub path: String,
    pub pid: Option<i32>,
    /// `(dev, ino)` del fichero abierto (fanotify).
    pub id: Option<(u64, u64)>,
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
            // Por inodo: un señuelo renombrado o con un enlace duro se abre
            // con otra ruta, pero es el mismo fichero.
            let Some(path) = resolve(&a.path, a.id) else {
                continue;
            };
            let opened = a.path.clone();
            let a = Access { path, ..a };
            let count = record_access(&a.path);
            let now = std::time::Instant::now();
            if last_alert
                .get(&a.path)
                .is_some_and(|t| now.duration_since(*t).as_secs() < 60)
            {
                continue;
            }
            last_alert.insert(a.path.clone(), now);
            let event = build_event(&engine, &a, &opened, count).await;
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
    opened: &str,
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
        "opened_path": (opened != a.path).then_some(opened),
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
            fill_missing_ids();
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
                            // Si alguien cambió el señuelo por un enlace, no se
                            // vigila (ni se avisa por) el fichero de destino.
                            libc::FAN_MARK_ADD | libc::FAN_MARK_DONT_FOLLOW,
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
                    let wd = unsafe {
                        libc::inotify_add_watch(
                            *fd,
                            c.as_ptr(),
                            libc::IN_OPEN | libc::IN_DONT_FOLLOW,
                        )
                    };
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
            let id = fsx::fstat(m.fd).ok().map(|st| (st.st_dev, st.st_ino));
            // SAFETY: el descriptor es nuestro y hay que cerrarlo.
            unsafe { libc::close(m.fd) };
            if let Some(path) = path {
                if m.pid != me && m.mask & libc::FAN_OPEN != 0 {
                    out.push(Access {
                        path,
                        pid: Some(m.pid),
                        id,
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
                    id: None,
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

    #[cfg(target_os = "linux")]
    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("fs-canary-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[cfg(target_os = "linux")]
    fn deploy_one(path: &Path, content: &str) -> DeployResult {
        deploy(vec![DeployFile {
            path: path.to_string_lossy().to_string(),
            content: content.to_string(),
        }])
    }

    /// Despliegue y retirada normales; el inodo queda apuntado y un acceso
    /// por otra ruta (enlace duro) se reconoce.
    #[cfg(target_os = "linux")]
    #[test]
    fn despliega_y_retira() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let d = tmpdir("ok");
        let p = d.join("backup.sql");
        let res = deploy_one(&p, "-- señuelo");
        assert_eq!(res.deployed.len(), 1, "{:?}", res.skipped);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "-- señuelo");
        let md = std::fs::metadata(&p).unwrap();
        assert_eq!(md.permissions().mode() & 0o777, 0o644);
        let ps = p.to_string_lossy().to_string();
        let c = list().into_iter().find(|c| c.path == ps).unwrap();
        assert_eq!((c.dev, c.ino), (Some(md.dev()), Some(md.ino())));
        // Un enlace duro con otro nombre es el mismo señuelo.
        let hard = d.join("otro.sql");
        std::fs::hard_link(&p, &hard).unwrap();
        assert_eq!(
            resolve(&hard.to_string_lossy(), Some((md.dev(), md.ino()))),
            Some(ps.clone())
        );
        assert_eq!(
            resolve("/tmp/nada.sql", Some((md.dev(), md.ino() + 1))),
            None
        );
        let _ = std::fs::remove_file(&hard);
        let r = remove(std::slice::from_ref(&ps));
        assert_eq!(r.removed, vec![ps]);
        assert!(!p.exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// H2: ni una carpeta que pasa por un enlace simbólico ni un enlace en
    /// el nombre del fichero se siguen.
    #[cfg(target_os = "linux")]
    #[test]
    fn no_sigue_enlaces() {
        let d = tmpdir("link");
        let real = d.join("real");
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, d.join("enlace")).unwrap();
        let res = deploy_one(&d.join("enlace").join("backup.sql"), "x");
        assert!(res.deployed.is_empty());
        assert_eq!(
            res.skipped[0].reason,
            "la carpeta pasa por un enlace simbólico"
        );
        assert!(!real.join("backup.sql").exists());

        let victim = d.join("victima.txt");
        std::fs::write(&victim, "no tocar").unwrap();
        std::os::unix::fs::symlink(&victim, real.join(".env")).unwrap();
        let res = deploy_one(&real.join(".env"), "x");
        assert!(res.deployed.is_empty());
        assert_eq!(res.skipped[0].reason, "ya existe un fichero con ese nombre");
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "no tocar");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Un señuelo cambiado por otro fichero (aunque tenga el mismo
    /// contenido) o por un enlace no se borra.
    #[cfg(target_os = "linux")]
    #[test]
    fn no_borra_lo_que_no_es_suyo() {
        let d = tmpdir("swap");
        let p = d.join("dump.sql");
        let ps = p.to_string_lossy().to_string();
        assert_eq!(deploy_one(&p, "abc").deployed.len(), 1);
        // El original sigue vivo con otro nombre para que el sistema de
        // ficheros no reutilice su inodo en el nuevo.
        std::fs::rename(&p, d.join("original.sql")).unwrap();
        std::fs::write(&p, "abc").unwrap();
        let r = remove(std::slice::from_ref(&ps));
        assert_eq!(r.kept_modified, vec![ps.clone()]);
        assert!(p.exists());

        std::fs::remove_file(&p).unwrap();
        assert_eq!(deploy_one(&p, "abc").deployed.len(), 1);
        let victim = d.join("victima.txt");
        std::fs::write(&victim, "abc").unwrap();
        std::fs::remove_file(&p).unwrap();
        std::os::unix::fs::symlink(&victim, &p).unwrap();
        let r = remove(std::slice::from_ref(&ps));
        assert_eq!(r.removed, vec![ps]);
        assert!(victim.exists());
        assert!(p.symlink_metadata().is_ok(), "el enlace no se toca");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn json_de_canary_list() {
        let c = Canary {
            path: "/var/www/app/.env".into(),
            deployed_at: "2026-12-17T22:00:00Z".into(),
            sha256: "x".into(),
            last_access_at: None,
            access_count: 0,
            dev: Some(1),
            ino: Some(2),
        };
        let j = list_json(&[c]);
        assert_eq!(j["files"][0]["path"], "/var/www/app/.env");
        assert_eq!(j["files"][0]["deployed_at"], "2026-12-17T22:00:00Z");
        assert!(j["files"][0]["last_access_at"].is_null());
        assert_eq!(j["files"][0]["access_count"], 0);
        // El hash no sale del servidor.
        assert!(j["files"][0].get("sha256").is_none());
        assert!(j["files"][0].get("ino").is_none());
    }
}
