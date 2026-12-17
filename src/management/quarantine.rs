//! `quarantine_enable` / `quarantine_disable`: aislar el servidor.
//!
//! Cierra todo lo entrante salvo Tailscale, SSH desde `allow_ssh_from` y los
//! puertos de `keep_ports`. Lo ya establecido (la sesión de quien lo pide, el
//! túnel saliente de Nexus) sigue vivo, y la salida no se toca: el agente
//! tiene que seguir hablando con SecuryBlack.
//!
//! **Nunca deja el servidor sin acceso:** sin Tailscale levantado ni
//! `allow_ssh_from`, se niega.
//!
//! Con ufw (lo preferido, como el resto de comandos de firewall) se copian
//! sus ficheros, se hace `ufw --force reset` con las reglas de cuarentena y
//! al desactivar se devuelven los ficheros tal cual. Mientras ufw se
//! reinicia, una barrera temporal con las mismas reglas evita que el
//! servidor quede abierto (ver [`apply_ufw`]).
//!
//! Activar y desactivar van de uno en uno (un mutex del proceso) y la
//! activación se reserva con un fichero creado con `create_new`: una segunda
//! activación no puede pisar la copia del firewall original. Sin ufw se usa una tabla
//! propia de nftables (`inet sb_quarantine`) o una cadena de iptables
//! (`SB_QUARANTINE`) que se añaden y se quitan sin tocar las reglas que
//! hubiera; estas no sobreviven a un reinicio (salida de emergencia).

#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use crate::modules::ci_ranges::Cidr;
use sb_agent_core::command_intake::CommandOutcome;
use serde::{Deserialize, Serialize};

const STATE_FILE: &str = "/var/lib/ferro-sentry/quarantine/state.json";
/// Se crea con `create_new` al empezar a activar: dos activaciones a la vez
/// (o dos agentes) no pueden pasar las dos, y la segunda no pisa la copia
/// del firewall original con las reglas de cuarentena.
const CLAIM_FILE: &str = "/var/lib/ferro-sentry/quarantine/active.lock";
const UFW_BACKUP_DIR: &str = "/var/lib/ferro-sentry/quarantine/ufw";
const NFT_TABLE: &str = "sb_quarantine";
const IPT_CHAIN: &str = "SB_QUARANTINE";
/// Barrera temporal mientras ufw se reinicia (ver [`apply_ufw`]).
const NFT_GUARD_TABLE: &str = "sb_quarantine_guard";
const IPT_GUARD_CHAIN: &str = "SB_QUARANTINE_GUARD";
const ALREADY_ACTIVE: &str = "La cuarentena ya está activa.";

/// Activar y desactivar no se solapan nunca dentro del agente.
static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const TAILSCALE_IF: &str = "tailscale0";
const COMMENT: &str = "SecuryBlack cuarentena";

#[derive(Debug, Deserialize, Default)]
pub struct EnablePayload {
    #[serde(default)]
    pub allow_ssh_from: Vec<String>,
    #[serde(default)]
    pub keep_ports: Vec<i64>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Method {
    Ufw,
    Nftables,
    Iptables,
}

#[derive(Debug, Serialize, Deserialize)]
struct State {
    method: Method,
    enabled_at: String,
    ssh_port: u16,
    allow_ssh_from: Vec<String>,
    keep_ports: Vec<u16>,
    tailscale: bool,
    #[serde(default)]
    ufw_was_active: bool,
    #[serde(default)]
    ip6tables: bool,
}

/// Plan validado: lo que se va a dejar abierto.
#[derive(Debug, PartialEq)]
pub struct Plan {
    pub allow_ssh_from: Vec<Cidr>,
    pub allow_ssh_raw: Vec<String>,
    pub keep_ports: Vec<u16>,
    pub tailscale: bool,
    pub ssh_port: u16,
}

/// Valida el payload y la regla de oro: tiene que quedar una puerta.
/// Los errores son frases cortas en español: la app las enseña tal cual.
pub fn plan(p: &EnablePayload, tailscale: bool, ssh_port: u16) -> Result<Plan, String> {
    let mut cidrs = Vec::new();
    let mut raw = Vec::new();
    for c in &p.allow_ssh_from {
        let c = c.trim();
        match Cidr::parse(c) {
            Some(cidr) => {
                cidrs.push(cidr);
                raw.push(c.to_string());
            }
            None => return Err(format!("«{c}» no es una IP ni un rango válido.")),
        }
    }
    let mut ports = Vec::new();
    for &port in &p.keep_ports {
        match u16::try_from(port) {
            Ok(v) if v > 0 => {
                if !ports.contains(&v) {
                    ports.push(v);
                }
            }
            _ => return Err(format!("El puerto {port} no es válido.")),
        }
    }
    if !tailscale && cidrs.is_empty() {
        return Err(
            "No hay Tailscale ni IP permitidas: el servidor se quedaría sin acceso.".to_string(),
        );
    }
    Ok(Plan {
        allow_ssh_from: cidrs,
        allow_ssh_raw: raw,
        keep_ports: ports,
        tailscale,
        ssh_port,
    })
}

/// Reglas de nftables para la tabla propia. `inet` cubre v4 y v6; la
/// prioridad -10 va antes que la de ufw/iptables-nft, y un `drop` aquí es
/// definitivo aunque otra tabla acepte.
pub fn nft_ruleset(plan: &Plan) -> String {
    nft_rules(plan, NFT_TABLE, -10, true)
}

/// La barrera temporal: lo mismo que la cuarentena en la entrada (sin tocar
/// el reenvío), en su propia tabla y antes que todo.
pub fn nft_guard_ruleset(plan: &Plan) -> String {
    nft_rules(plan, NFT_GUARD_TABLE, -20, false)
}

fn nft_rules(plan: &Plan, table: &str, prio: i32, forward: bool) -> String {
    let mut r = format!(
        "table inet {table} {{\n  chain input {{\n    type filter hook input priority {prio}; policy drop;\n    iif \"lo\" accept\n    ct state established,related accept\n    meta l4proto {{ icmp, ipv6-icmp }} accept\n"
    );
    if plan.tailscale {
        r.push_str(&format!("    iifname \"{TAILSCALE_IF}\" accept\n"));
    }
    let (v4, v6): (Vec<&String>, Vec<&String>) =
        plan.allow_ssh_raw.iter().partition(|c| !c.contains(':'));
    if !v4.is_empty() {
        r.push_str(&format!(
            "    ip saddr {{ {} }} tcp dport {} accept\n",
            join(&v4),
            plan.ssh_port
        ));
    }
    if !v6.is_empty() {
        r.push_str(&format!(
            "    ip6 saddr {{ {} }} tcp dport {} accept\n",
            join(&v6),
            plan.ssh_port
        ));
    }
    if !plan.keep_ports.is_empty() {
        let ports = plan
            .keep_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        r.push_str(&format!("    tcp dport {{ {ports} }} accept\n"));
        r.push_str(&format!("    udp dport {{ {ports} }} accept\n"));
    }
    r.push_str("  }\n");
    if !forward {
        r.push_str("}\n");
        return r;
    }
    // Docker publica puertos por FORWARD (DNAT), no por INPUT: también se
    // cierran salvo `keep_ports`. El tráfico saliente de los contenedores
    // no lleva DNAT y no se toca.
    r.push_str("  chain forward {\n    type filter hook forward priority -10; policy accept;\n    ct state established,related accept\n");
    if plan.tailscale {
        r.push_str(&format!("    iifname \"{TAILSCALE_IF}\" accept\n"));
    }
    if !plan.keep_ports.is_empty() {
        let ports = plan
            .keep_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        r.push_str(&format!(
            "    ct status dnat ct original proto-dst {{ {ports} }} accept\n"
        ));
    }
    r.push_str("    ct status dnat ct state new drop\n  }\n}\n");
    r
}

fn join(v: &[&String]) -> String {
    v.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
}

/// Órdenes de iptables (o ip6tables con `v6`) para montar la cadena propia.
pub fn ipt_commands(plan: &Plan, v6: bool) -> Vec<Vec<String>> {
    ipt_chain_commands(plan, v6, IPT_CHAIN)
}

fn ipt_chain_commands(plan: &Plan, v6: bool, chain: &str) -> Vec<Vec<String>> {
    let mut cmds: Vec<Vec<&str>> = vec![
        vec!["-N", chain],
        vec!["-A", chain, "-i", "lo", "-j", "ACCEPT"],
        vec![
            "-A",
            chain,
            "-m",
            "conntrack",
            "--ctstate",
            "ESTABLISHED,RELATED",
            "-j",
            "ACCEPT",
        ],
        vec![
            "-A",
            chain,
            "-p",
            if v6 { "ipv6-icmp" } else { "icmp" },
            "-j",
            "ACCEPT",
        ],
    ];
    if plan.tailscale {
        cmds.push(vec!["-A", chain, "-i", TAILSCALE_IF, "-j", "ACCEPT"]);
    }
    let mut out: Vec<Vec<String>> = cmds
        .into_iter()
        .map(|c| c.into_iter().map(String::from).collect())
        .collect();
    let ssh = plan.ssh_port.to_string();
    for c in plan.allow_ssh_raw.iter().filter(|c| c.contains(':') == v6) {
        out.push(
            [
                "-A", chain, "-s", c, "-p", "tcp", "--dport", &ssh, "-j", "ACCEPT",
            ]
            .map(String::from)
            .to_vec(),
        );
    }
    for p in &plan.keep_ports {
        for proto in ["tcp", "udp"] {
            out.push(
                [
                    "-A",
                    chain,
                    "-p",
                    proto,
                    "--dport",
                    &p.to_string(),
                    "-j",
                    "ACCEPT",
                ]
                .map(String::from)
                .to_vec(),
            );
        }
    }
    out.push(["-A", chain, "-j", "DROP"].map(String::from).to_vec());
    out.push(["-I", "INPUT", "1", "-j", chain].map(String::from).to_vec());
    out
}

/// Órdenes de ufw después del `reset`.
pub fn ufw_commands(plan: &Plan) -> Vec<Vec<String>> {
    let mut out: Vec<Vec<String>> = vec![
        vec!["default".into(), "deny".into(), "incoming".into()],
        vec!["default".into(), "allow".into(), "outgoing".into()],
    ];
    if plan.tailscale {
        out.push(
            ["allow", "in", "on", TAILSCALE_IF, "comment", COMMENT]
                .map(String::from)
                .to_vec(),
        );
    }
    for c in &plan.allow_ssh_raw {
        out.push(
            [
                "allow",
                "from",
                c,
                "to",
                "any",
                "port",
                &plan.ssh_port.to_string(),
                "proto",
                "tcp",
                "comment",
                COMMENT,
            ]
            .map(String::from)
            .to_vec(),
        );
    }
    for p in &plan.keep_ports {
        out.push(
            ["allow", &p.to_string(), "comment", COMMENT]
                .map(String::from)
                .to_vec(),
        );
    }
    out
}

pub async fn handle_enable(payload: serde_json::Value) -> CommandOutcome {
    #[cfg(target_os = "linux")]
    {
        let _serial = LOCK.lock().await;
        tokio::task::spawn_blocking(move || enable_linux(payload))
            .await
            .unwrap_or_else(|e| CommandOutcome::failed(format!("task panicked: {e}")))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = payload;
        CommandOutcome::failed("La cuarentena solo funciona en Linux.".to_string())
    }
}

pub async fn handle_disable() -> CommandOutcome {
    #[cfg(target_os = "linux")]
    {
        let _serial = LOCK.lock().await;
        tokio::task::spawn_blocking(disable_linux)
            .await
            .unwrap_or_else(|e| CommandOutcome::failed(format!("task panicked: {e}")))
    }
    #[cfg(not(target_os = "linux"))]
    {
        CommandOutcome::failed("La cuarentena solo funciona en Linux.".to_string())
    }
}

#[cfg(target_os = "linux")]
fn tailscale_up() -> bool {
    let dir = std::path::Path::new("/sys/class/net").join(TAILSCALE_IF);
    dir.exists()
        && std::fs::read_to_string(dir.join("operstate"))
            .map(|s| s.trim() != "down")
            .unwrap_or(false)
}

/// Interfaces con una dirección IPv6 alcanzable desde fuera (ámbito global,
/// lo que incluye ULA), sin contar loopback ni Tailscale. `content` es
/// `/proc/net/if_inet6`.
pub fn global_ipv6_ifaces(content: &str) -> Vec<String> {
    let mut out: Vec<String> = content
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            // dirección, índice, prefijo, ámbito, flags, interfaz.
            (f.len() >= 6 && f[3] == "00" && f[5] != "lo" && f[5] != TAILSCALE_IF)
                .then(|| f[5].to_string())
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Reserva la cuarentena: falla con `AlreadyExists` si otra activación la
/// tiene.
#[cfg(target_os = "linux")]
fn claim() -> std::io::Result<()> {
    claim_at(std::path::Path::new(CLAIM_FILE))
}

#[cfg(target_os = "linux")]
fn claim_at(path: &std::path::Path) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(dir) = path.parent() {
        super::sys::ensure_private_dir(dir)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let _ = writeln!(f, "{} {}", std::process::id(), super::sys::now_iso());
    Ok(())
}

#[cfg(target_os = "linux")]
fn release() {
    let _ = std::fs::remove_file(STATE_FILE);
    let _ = std::fs::remove_file(CLAIM_FILE);
}

#[cfg(target_os = "linux")]
fn enable_linux(payload: serde_json::Value) -> CommandOutcome {
    use super::sys::which;

    if std::path::Path::new(STATE_FILE).exists() {
        return CommandOutcome::failed(ALREADY_ACTIVE.to_string());
    }
    let req: EnablePayload = match serde_json::from_value(payload) {
        Ok(p) => p,
        Err(_) => return CommandOutcome::failed("Datos de cuarentena no válidos.".to_string()),
    };
    let tailscale = tailscale_up();
    let ssh_port = crate::modules::ssh_auditor::detect_ssh_port();
    let plan = match plan(&req, tailscale, ssh_port) {
        Ok(p) => p,
        Err(msg) => return CommandOutcome::failed(msg),
    };

    let method = if which("ufw") {
        Method::Ufw
    } else if which("nft") {
        Method::Nftables
    } else if which("iptables") {
        Method::Iptables
    } else {
        return CommandOutcome::failed(
            "No hay ufw, nftables ni iptables: no se puede aislar el servidor.".to_string(),
        );
    };

    let mut warnings = Vec::new();
    let ip6tables = method == Method::Iptables && which("ip6tables");
    if method == Method::Iptables && !ip6tables {
        // Sin ip6tables la cuarentena solo cubriría IPv4.
        let v6 =
            global_ipv6_ifaces(&std::fs::read_to_string("/proc/net/if_inet6").unwrap_or_default());
        if !v6.is_empty() {
            return CommandOutcome::failed(format!(
                "Este servidor tiene IPv6 ({}) y no hay ip6tables: no se puede aislar por IPv6. Instala ip6tables o nftables.",
                v6.join(", ")
            ));
        }
        warnings.push(
            "No hay ip6tables: IPv6 no queda filtrado, aunque ahora el servidor no tiene direcciones IPv6 públicas."
                .to_string(),
        );
    }

    match claim() {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return CommandOutcome::failed(ALREADY_ACTIVE.to_string());
        }
        Err(e) => {
            return CommandOutcome::failed(format!("No se ha podido preparar la cuarentena: {e}"));
        }
    }

    let mut state = State {
        method,
        enabled_at: super::sys::now_iso(),
        ssh_port,
        allow_ssh_from: plan.allow_ssh_raw.clone(),
        keep_ports: plan.keep_ports.clone(),
        tailscale,
        ufw_was_active: false,
        ip6tables,
    };

    // El estado se guarda antes de tocar nada: si el agente muere a medias,
    // `quarantine_disable` sabe qué deshacer.
    let applied = match method {
        Method::Ufw => {
            state.ufw_was_active = ufw_active();
            if let Err(e) = backup_ufw() {
                release();
                return CommandOutcome::failed(format!(
                    "No se ha podido guardar el firewall actual: {e}"
                ));
            }
            save_state(&state).and_then(|_| apply_ufw(&plan, &mut warnings))
        }
        Method::Nftables => save_state(&state).and_then(|_| apply_nft(&plan)),
        Method::Iptables => save_state(&state).and_then(|_| apply_ipt(&plan, state.ip6tables)),
    };
    if let Err(e) = applied {
        tracing::error!(error = %e, "quarantine_enable falló, deshaciendo");
        let undo = undo(&state);
        release();
        return CommandOutcome::failed(match undo {
            Ok(()) => format!("No se ha podido aislar el servidor y se ha dejado como estaba: {e}"),
            Err(u) => format!("No se ha podido aislar el servidor ({e}) ni dejarlo como estaba ({u}). Revisa el firewall."),
        });
    }
    let uncovered = uncovered_ssh_clients(&plan);
    if !uncovered.is_empty() {
        warnings.push(format!(
            "Las sesiones SSH abiertas desde {} siguen vivas, pero una conexión nueva desde ahí no entrará.",
            uncovered.join(", ")
        ));
    }
    if matches!(method, Method::Ufw | Method::Iptables)
        && std::path::Path::new("/run/docker.sock").exists()
    {
        warnings.push(
            "Los puertos que publica Docker no pasan por este firewall y siguen abiertos."
                .to_string(),
        );
    }
    tracing::warn!(?method, tailscale, "Cuarentena activada");
    CommandOutcome::ok(
        serde_json::json!({
            "enabled": true,
            "method": method,
            "ssh_port": ssh_port,
            "tailscale": tailscale,
            "allow_ssh_from": plan.allow_ssh_raw,
            "keep_ports": plan.keep_ports,
            "warnings": warnings,
        })
        .to_string(),
    )
}

#[cfg(target_os = "linux")]
fn disable_linux() -> CommandOutcome {
    let state: State = match std::fs::read_to_string(STATE_FILE)
        .ok()
        .and_then(|c| serde_json::from_str(&c).ok())
    {
        Some(s) => s,
        None => {
            // Una reserva sin estado es de una activación que murió antes de
            // tocar el firewall: se libera.
            release();
            return CommandOutcome::failed("La cuarentena no está activa.".to_string());
        }
    };
    match undo(&state) {
        Ok(()) => {
            release();
            tracing::warn!(method = ?state.method, "Cuarentena desactivada");
            CommandOutcome::ok(
                serde_json::json!({
                    "enabled": false,
                    "method": state.method,
                    "restored": true,
                    "enabled_at": state.enabled_at,
                })
                .to_string(),
            )
        }
        Err(e) => CommandOutcome::failed(format!("No se ha podido quitar la cuarentena: {e}")),
    }
}

#[cfg(target_os = "linux")]
fn save_state(state: &State) -> Result<(), String> {
    let data = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
    super::sys::write_atomic(std::path::Path::new(STATE_FILE), &data).map_err(|e| e.to_string())
}

#[cfg(target_os = "linux")]
fn run_ok(cmd: &str, args: &[&str]) -> Result<(), String> {
    match super::sys::run(cmd, args, std::time::Duration::from_secs(60)) {
        Some(r) if r.success => Ok(()),
        Some(r) => Err(format!(
            "{cmd} {}: {}",
            args.join(" "),
            r.stderr.trim().chars().take(300).collect::<String>()
        )),
        None => Err(format!("{cmd} no responde")),
    }
}

#[cfg(target_os = "linux")]
fn ufw_active() -> bool {
    super::sys::run("ufw", &["status"], std::time::Duration::from_secs(20))
        .is_some_and(|r| r.stdout.contains("Status: active"))
}

/// Ficheros de ufw que se guardan y se devuelven: los de reglas y su
/// configuración, no las copias con fecha que deja `ufw reset`.
#[cfg(target_os = "linux")]
fn ufw_files() -> Vec<(std::path::PathBuf, String)> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/etc/ufw") {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let keep = [".rules", ".conf", ".init"]
                .iter()
                .any(|x| name.ends_with(x));
            if keep && e.path().is_file() {
                out.push((e.path(), name));
            }
        }
    }
    if std::path::Path::new("/etc/default/ufw").is_file() {
        out.push(("/etc/default/ufw".into(), "default_ufw".into()));
    }
    out
}

#[cfg(target_os = "linux")]
fn backup_ufw() -> Result<(), String> {
    let dir = std::path::Path::new(UFW_BACKUP_DIR);
    let _ = std::fs::remove_dir_all(dir);
    super::sys::ensure_private_dir(dir).map_err(|e| e.to_string())?;
    let files = ufw_files();
    if files.is_empty() {
        return Err("no hay ficheros en /etc/ufw".to_string());
    }
    for (src, name) in files {
        std::fs::copy(&src, dir.join(&name)).map_err(|e| format!("{}: {e}", src.display()))?;
    }
    Ok(())
}

/// `ufw --force reset` desactiva ufw: entre el reset y el `enable` el
/// servidor quedaría abierto del todo unos segundos. Antes se pone una
/// barrera con las mismas reglas que la cuarentena en una tabla propia de
/// nftables (que ufw no toca, use iptables-nft o legacy) o, sin `nft`, en
/// una cadena propia de iptables al principio de INPUT (ufw, con
/// `MANAGE_BUILTINS=no`, que es lo normal, no vacía INPUT). Se quita cuando
/// ufw ya está activo con las reglas de cuarentena; si algo falla, la quita
/// `undo` después de devolver el firewall original.
#[cfg(target_os = "linux")]
fn apply_ufw(plan: &Plan, warnings: &mut Vec<String>) -> Result<(), String> {
    if let Err(e) = install_guard(plan) {
        tracing::warn!(error = %e, "cuarentena: sin barrera temporal");
        remove_guard();
        warnings.push(
            "No se ha podido poner la barrera temporal: el servidor ha estado abierto unos segundos mientras se reiniciaba ufw."
                .to_string(),
        );
    }
    run_ok("ufw", &["--force", "reset"])?;
    for c in ufw_commands(plan) {
        let args: Vec<&str> = c.iter().map(String::as_str).collect();
        run_ok("ufw", &args)?;
    }
    run_ok("ufw", &["--force", "enable"])?;
    remove_guard();
    Ok(())
}

#[cfg(target_os = "linux")]
fn install_guard(plan: &Plan) -> Result<(), String> {
    use super::sys::which;
    remove_guard();
    if which("nft") {
        let rules = nft_guard_ruleset(plan);
        match super::sys::run_with_stdin(
            "nft",
            &["-f", "-"],
            Some(&rules),
            std::time::Duration::from_secs(30),
        ) {
            Some(r) if r.success => return Ok(()),
            Some(r) => {
                tracing::warn!(error = %r.stderr.trim(), "cuarentena: nft no pone la barrera")
            }
            None => tracing::warn!("cuarentena: nft no responde"),
        }
    }
    if !which("iptables") {
        return Err("no hay nft ni iptables".to_string());
    }
    let mut fams = vec![("iptables", false)];
    if which("ip6tables") {
        fams.push(("ip6tables", true));
    }
    for (bin, v6) in fams {
        for c in ipt_chain_commands(plan, v6, IPT_GUARD_CHAIN) {
            let args: Vec<&str> = c.iter().map(String::as_str).collect();
            run_ok(bin, &args)?;
        }
    }
    Ok(())
}

/// Quita la barrera temporal si está. Idempotente.
#[cfg(target_os = "linux")]
fn remove_guard() {
    use super::sys::which;
    if which("nft")
        && super::sys::run(
            "nft",
            &["list", "table", "inet", NFT_GUARD_TABLE],
            std::time::Duration::from_secs(10),
        )
        .is_some_and(|r| r.success)
    {
        if let Err(e) = run_ok("nft", &["delete", "table", "inet", NFT_GUARD_TABLE]) {
            tracing::warn!(error = %e, "cuarentena: no se pudo quitar la barrera");
        }
    }
    for bin in ["iptables", "ip6tables"] {
        if !which(bin) {
            continue;
        }
        while run_ok(bin, &["-D", "INPUT", "-j", IPT_GUARD_CHAIN]).is_ok() {}
        let _ = super::sys::run(
            bin,
            &["-F", IPT_GUARD_CHAIN],
            std::time::Duration::from_secs(10),
        );
        let _ = super::sys::run(
            bin,
            &["-X", IPT_GUARD_CHAIN],
            std::time::Duration::from_secs(10),
        );
    }
}

#[cfg(target_os = "linux")]
fn apply_nft(plan: &Plan) -> Result<(), String> {
    let rules = nft_ruleset(plan);
    match super::sys::run_with_stdin(
        "nft",
        &["-f", "-"],
        Some(&rules),
        std::time::Duration::from_secs(30),
    ) {
        Some(r) if r.success => Ok(()),
        Some(r) => Err(format!("nft: {}", r.stderr.trim())),
        None => Err("nft no responde".to_string()),
    }
}

#[cfg(target_os = "linux")]
fn apply_ipt(plan: &Plan, v6: bool) -> Result<(), String> {
    let mut fams = vec![("iptables", false)];
    if v6 {
        fams.push(("ip6tables", true));
    }
    for (bin, is_v6) in fams {
        for c in ipt_commands(plan, is_v6) {
            let args: Vec<&str> = c.iter().map(String::as_str).collect();
            run_ok(bin, &args)?;
        }
    }
    Ok(())
}

/// Deshace lo que diga el estado. Idempotente: se puede llamar tras un
/// fallo a medias.
#[cfg(target_os = "linux")]
fn undo(state: &State) -> Result<(), String> {
    match state.method {
        Method::Ufw => {
            // La barrera temporal (si quedó de una activación a medias) sale
            // siempre, se haya podido devolver ufw o no.
            let r = undo_ufw(state);
            remove_guard();
            r
        }
        Method::Nftables => {
            let exists = super::sys::run(
                "nft",
                &["list", "table", "inet", NFT_TABLE],
                std::time::Duration::from_secs(10),
            )
            .is_some_and(|r| r.success);
            if exists {
                run_ok("nft", &["delete", "table", "inet", NFT_TABLE])?;
            }
            Ok(())
        }
        Method::Iptables => {
            let mut fams = vec!["iptables"];
            if state.ip6tables {
                fams.push("ip6tables");
            }
            for bin in fams {
                // Puede haber quedado a medias: cada paso se intenta igual.
                while run_ok(bin, &["-D", "INPUT", "-j", IPT_CHAIN]).is_ok() {}
                let _ = run_ok(bin, &["-F", IPT_CHAIN]);
                let _ = run_ok(bin, &["-X", IPT_CHAIN]);
            }
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
fn undo_ufw(state: &State) -> Result<(), String> {
    let dir = std::path::Path::new(UFW_BACKUP_DIR);
    let backup: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| format!("no está la copia del firewall: {e}"))?
        .flatten()
        .collect();
    if backup.is_empty() {
        return Err("la copia del firewall está vacía".to_string());
    }
    run_ok("ufw", &["--force", "disable"])?;
    for e in backup {
        let name = e.file_name().to_string_lossy().to_string();
        let dst = if name == "default_ufw" {
            std::path::PathBuf::from("/etc/default/ufw")
        } else {
            std::path::Path::new("/etc/ufw").join(&name)
        };
        std::fs::copy(e.path(), &dst).map_err(|e| format!("{}: {e}", dst.display()))?;
    }
    if state.ufw_was_active {
        run_ok("ufw", &["--force", "enable"])?;
    }
    Ok(())
}

/// IPs con sesión SSH abierta que no podrían volver a entrar.
#[cfg(target_os = "linux")]
fn uncovered_ssh_clients(plan: &Plan) -> Vec<String> {
    let mut out: Vec<String> = crate::modules::procnet::tcp_sockets()
        .into_iter()
        .filter(|s| s.state == "ESTABLISHED" && s.local_port == plan.ssh_port)
        .filter(|s| !s.remote.is_loopback())
        .filter(|s| !covered(plan, &s.remote))
        .map(|s| s.remote.to_string())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// ¿Podrá volver a entrar por SSH una conexión desde `ip`? Las IPs de
/// Tailscale (100.64.0.0/10, fd7a:115c:a1e0::/48) entran por su interfaz.
pub fn covered(plan: &Plan, ip: &std::net::IpAddr) -> bool {
    let tailnet = ["100.64.0.0/10", "fd7a:115c:a1e0::/48"]
        .iter()
        .filter_map(|c| Cidr::parse(c))
        .any(|c| c.contains(ip));
    (plan.tailscale && tailnet) || plan.allow_ssh_from.iter().any(|c| c.contains(ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(cidrs: &[&str], ports: &[i64]) -> EnablePayload {
        EnablePayload {
            allow_ssh_from: cidrs.iter().map(|s| s.to_string()).collect(),
            keep_ports: ports.to_vec(),
        }
    }

    #[test]
    fn se_niega_si_se_quedaria_sin_acceso() {
        let e = plan(&payload(&[], &[443]), false, 22).unwrap_err();
        assert_eq!(
            e,
            "No hay Tailscale ni IP permitidas: el servidor se quedaría sin acceso."
        );
        // Con Tailscale basta.
        assert!(plan(&payload(&[], &[]), true, 22).is_ok());
        // Con una IP permitida, también.
        assert!(plan(&payload(&["203.0.113.7"], &[]), false, 22).is_ok());
    }

    #[test]
    fn valida_rangos_y_puertos() {
        assert_eq!(
            plan(&payload(&["1.2.3.4/40"], &[]), true, 22).unwrap_err(),
            "«1.2.3.4/40» no es una IP ni un rango válido."
        );
        assert_eq!(
            plan(&payload(&["1.2.3.4; rm -rf /"], &[]), true, 22).unwrap_err(),
            "«1.2.3.4; rm -rf /» no es una IP ni un rango válido."
        );
        assert_eq!(
            plan(&payload(&[], &[70000]), true, 22).unwrap_err(),
            "El puerto 70000 no es válido."
        );
        assert!(plan(&payload(&[], &[0]), true, 22).is_err());
        let p = plan(&payload(&[], &[443, 443, 80]), true, 22).unwrap();
        assert_eq!(p.keep_ports, vec![443, 80]);
    }

    #[test]
    fn reglas_nft() {
        let p = plan(
            &payload(&["203.0.113.0/24", "2001:db8::/32"], &[443]),
            true,
            2222,
        )
        .unwrap();
        let r = nft_ruleset(&p);
        assert!(r.contains("policy drop;"));
        assert!(r.contains("iifname \"tailscale0\" accept"));
        assert!(r.contains("ip saddr { 203.0.113.0/24 } tcp dport 2222 accept"));
        assert!(r.contains("ip6 saddr { 2001:db8::/32 } tcp dport 2222 accept"));
        assert!(r.contains("tcp dport { 443 } accept"));
        assert!(r.contains("ct state established,related accept"));
        assert!(r.contains("ct status dnat ct state new drop"));
        // Sin Tailscale no aparece su interfaz.
        let p = plan(&payload(&["203.0.113.7"], &[]), false, 22).unwrap();
        assert!(!nft_ruleset(&p).contains("tailscale0"));
    }

    #[test]
    fn ordenes_iptables_y_ufw() {
        let p = plan(&payload(&["203.0.113.7", "2001:db8::1"], &[443]), false, 22).unwrap();
        let v4 = ipt_commands(&p, false);
        assert_eq!(
            v4.first().unwrap(),
            &vec!["-N".to_string(), IPT_CHAIN.to_string()]
        );
        assert!(v4.iter().any(|c| c.contains(&"203.0.113.7".to_string())));
        assert!(!v4.iter().any(|c| c.contains(&"2001:db8::1".to_string())));
        // La DROP va al final de la cadena y el salto, lo último.
        assert_eq!(v4[v4.len() - 2].last().unwrap(), "DROP");
        assert_eq!(v4.last().unwrap()[..3], ["-I", "INPUT", "1"]);
        let v6 = ipt_commands(&p, true);
        assert!(v6.iter().any(|c| c.contains(&"2001:db8::1".to_string())));

        let u = ufw_commands(&p);
        assert_eq!(u[0], vec!["default", "deny", "incoming"]);
        assert!(u.iter().any(|c| c[..3] == ["allow", "from", "203.0.113.7"]));
        assert!(u.iter().any(|c| c[..2] == ["allow", "443"]));
    }

    #[test]
    fn barrera_temporal() {
        let p = plan(&payload(&["203.0.113.7"], &[443]), true, 22).unwrap();
        let g = nft_guard_ruleset(&p);
        assert!(g.starts_with("table inet sb_quarantine_guard {"));
        assert!(g.contains("priority -20; policy drop;"));
        assert!(g.contains("iifname \"tailscale0\" accept"));
        assert!(g.contains("ip saddr { 203.0.113.7 } tcp dport 22 accept"));
        assert!(g.contains("tcp dport { 443 } accept"));
        // Solo la entrada: el reenvío (Docker) no se toca.
        assert!(!g.contains("forward"));
        assert_eq!(g.matches('{').count(), g.matches('}').count());
        let q = nft_ruleset(&p);
        assert!(q.contains("chain forward"));
        assert_eq!(q.matches('{').count(), q.matches('}').count());
        let i = ipt_chain_commands(&p, false, IPT_GUARD_CHAIN);
        assert_eq!(i[0], vec!["-N", IPT_GUARD_CHAIN]);
        assert_eq!(
            i.last().unwrap(),
            &vec!["-I", "INPUT", "1", "-j", IPT_GUARD_CHAIN]
        );
        assert!(!i.iter().flatten().any(|a| a == IPT_CHAIN));
    }

    #[test]
    fn ipv6_global() {
        let c = "\
00000000000000000000000000000001 01 80 10 80       lo
fe800000000000000000000000000001 02 40 20 80     eth0
fd7a115ca1e0000000000000000000aa 05 80 00 80 tailscale0
";
        assert!(global_ipv6_ifaces(c).is_empty());
        let c = format!("{c}2a0100000000000000000000000000aa 02 40 00 00     eth0\n");
        assert_eq!(global_ipv6_ifaces(&c), vec!["eth0"]);
        assert!(global_ipv6_ifaces("").is_empty());
    }

    /// M3: la segunda reserva falla mientras la primera siga.
    #[cfg(target_os = "linux")]
    #[test]
    fn reserva_atomica() {
        let d = std::env::temp_dir().join(format!("fs-quar-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let f = d.join("q").join("active.lock");
        let hilos: Vec<_> = (0..8)
            .map(|_| {
                let f = f.clone();
                std::thread::spawn(move || claim_at(&f).is_ok())
            })
            .collect();
        let ganadas = hilos
            .into_iter()
            .filter_map(|h| h.join().ok())
            .filter(|&ok| ok)
            .count();
        assert_eq!(ganadas, 1, "solo una activación puede reservar");
        let e = claim_at(&f).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists);
        std::fs::remove_file(&f).unwrap();
        assert!(claim_at(&f).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// L1: la barrera de verdad, en un espacio de red aislado. Se lanza con
    /// `unshare -rn <binario de tests> --ignored barrera_en_netns`; nunca
    /// toca el firewall de la máquina.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore]
    fn barrera_en_netns() {
        let own_ns = std::fs::read_link("/proc/self/ns/net").unwrap();
        let init_ns = std::fs::read_link("/proc/1/ns/net").ok();
        assert_ne!(Some(own_ns), init_ns, "solo dentro de unshare -rn");
        let p = plan(&payload(&["203.0.113.7"], &[443]), true, 22).unwrap();
        install_guard(&p).unwrap();
        let listed = super::super::sys::run(
            "nft",
            &["list", "table", "inet", NFT_GUARD_TABLE],
            std::time::Duration::from_secs(5),
        )
        .unwrap();
        assert!(listed.success, "{}", listed.stderr);
        assert!(listed.stdout.contains("policy drop"));
        // Lo que hace `ufw reset`/`disable` con iptables no la toca.
        let _ = super::super::sys::run("iptables", &["-F"], std::time::Duration::from_secs(5));
        let _ = super::super::sys::run(
            "iptables",
            &["-P", "INPUT", "ACCEPT"],
            std::time::Duration::from_secs(5),
        );
        assert!(
            super::super::sys::run(
                "nft",
                &["list", "table", "inet", NFT_GUARD_TABLE],
                std::time::Duration::from_secs(5),
            )
            .unwrap()
            .success
        );
        remove_guard();
        assert!(
            !super::super::sys::run(
                "nft",
                &["list", "table", "inet", NFT_GUARD_TABLE],
                std::time::Duration::from_secs(5),
            )
            .unwrap()
            .success
        );
    }

    #[test]
    fn quien_puede_volver_a_entrar() {
        let p = plan(&payload(&["203.0.113.0/24"], &[]), true, 22).unwrap();
        assert!(covered(&p, &"203.0.113.9".parse().unwrap()));
        assert!(covered(&p, &"100.101.1.2".parse().unwrap()));
        assert!(!covered(&p, &"198.51.100.1".parse().unwrap()));
        let p = plan(&payload(&["203.0.113.0/24"], &[]), false, 22).unwrap();
        assert!(!covered(&p, &"100.101.1.2".parse().unwrap()));
    }
}
