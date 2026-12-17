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
//! al desactivar se devuelven los ficheros tal cual. Sin ufw se usa una tabla
//! propia de nftables (`inet sb_quarantine`) o una cadena de iptables
//! (`SB_QUARANTINE`) que se añaden y se quitan sin tocar las reglas que
//! hubiera; estas no sobreviven a un reinicio (salida de emergencia).

#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use crate::modules::ci_ranges::Cidr;
use sb_agent_core::command_intake::CommandOutcome;
use serde::{Deserialize, Serialize};

const STATE_FILE: &str = "/var/lib/ferro-sentry/quarantine/state.json";
const UFW_BACKUP_DIR: &str = "/var/lib/ferro-sentry/quarantine/ufw";
const NFT_TABLE: &str = "sb_quarantine";
const IPT_CHAIN: &str = "SB_QUARANTINE";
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
    let mut r = format!(
        "table inet {NFT_TABLE} {{\n  chain input {{\n    type filter hook input priority -10; policy drop;\n    iif \"lo\" accept\n    ct state established,related accept\n    meta l4proto {{ icmp, ipv6-icmp }} accept\n"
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
    let mut cmds: Vec<Vec<&str>> = vec![
        vec!["-N", IPT_CHAIN],
        vec!["-A", IPT_CHAIN, "-i", "lo", "-j", "ACCEPT"],
        vec![
            "-A",
            IPT_CHAIN,
            "-m",
            "conntrack",
            "--ctstate",
            "ESTABLISHED,RELATED",
            "-j",
            "ACCEPT",
        ],
        vec![
            "-A",
            IPT_CHAIN,
            "-p",
            if v6 { "ipv6-icmp" } else { "icmp" },
            "-j",
            "ACCEPT",
        ],
    ];
    if plan.tailscale {
        cmds.push(vec!["-A", IPT_CHAIN, "-i", TAILSCALE_IF, "-j", "ACCEPT"]);
    }
    let mut out: Vec<Vec<String>> = cmds
        .into_iter()
        .map(|c| c.into_iter().map(String::from).collect())
        .collect();
    let ssh = plan.ssh_port.to_string();
    for c in plan.allow_ssh_raw.iter().filter(|c| c.contains(':') == v6) {
        out.push(
            [
                "-A", IPT_CHAIN, "-s", c, "-p", "tcp", "--dport", &ssh, "-j", "ACCEPT",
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
                    IPT_CHAIN,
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
    out.push(["-A", IPT_CHAIN, "-j", "DROP"].map(String::from).to_vec());
    out.push(
        ["-I", "INPUT", "1", "-j", IPT_CHAIN]
            .map(String::from)
            .to_vec(),
    );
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

#[cfg(target_os = "linux")]
fn enable_linux(payload: serde_json::Value) -> CommandOutcome {
    use super::sys::which;

    if std::path::Path::new(STATE_FILE).exists() {
        return CommandOutcome::failed(
            "La cuarentena ya está activa: desactívala antes de volver a activarla.".to_string(),
        );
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

    let mut state = State {
        method,
        enabled_at: super::sys::now_iso(),
        ssh_port,
        allow_ssh_from: plan.allow_ssh_raw.clone(),
        keep_ports: plan.keep_ports.clone(),
        tailscale,
        ufw_was_active: false,
        ip6tables: false,
    };

    // El estado se guarda antes de tocar nada: si el agente muere a medias,
    // `quarantine_disable` sabe qué deshacer.
    let applied = match method {
        Method::Ufw => {
            state.ufw_was_active = ufw_active();
            if let Err(e) = backup_ufw() {
                return CommandOutcome::failed(format!(
                    "No se ha podido guardar el firewall actual: {e}"
                ));
            }
            save_state(&state).and_then(|_| apply_ufw(&plan))
        }
        Method::Nftables => save_state(&state).and_then(|_| apply_nft(&plan)),
        Method::Iptables => {
            state.ip6tables = which("ip6tables");
            save_state(&state).and_then(|_| apply_ipt(&plan, state.ip6tables))
        }
    };
    if let Err(e) = applied {
        tracing::error!(error = %e, "quarantine_enable falló, deshaciendo");
        let undo = undo(&state);
        let _ = std::fs::remove_file(STATE_FILE);
        return CommandOutcome::failed(match undo {
            Ok(()) => format!("No se ha podido aislar el servidor y se ha dejado como estaba: {e}"),
            Err(u) => format!("No se ha podido aislar el servidor ({e}) ni dejarlo como estaba ({u}). Revisa el firewall."),
        });
    }
    let mut warnings = Vec::new();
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
        None => return CommandOutcome::failed("La cuarentena no está activa.".to_string()),
    };
    match undo(&state) {
        Ok(()) => {
            let _ = std::fs::remove_file(STATE_FILE);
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
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let files = ufw_files();
    if files.is_empty() {
        return Err("no hay ficheros en /etc/ufw".to_string());
    }
    for (src, name) in files {
        std::fs::copy(&src, dir.join(&name)).map_err(|e| format!("{}: {e}", src.display()))?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn apply_ufw(plan: &Plan) -> Result<(), String> {
    run_ok("ufw", &["--force", "reset"])?;
    for c in ufw_commands(plan) {
        let args: Vec<&str> = c.iter().map(String::as_str).collect();
        run_ok("ufw", &args)?;
    }
    run_ok("ufw", &["--force", "enable"])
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
    fn quien_puede_volver_a_entrar() {
        let p = plan(&payload(&["203.0.113.0/24"], &[]), true, 22).unwrap();
        assert!(covered(&p, &"203.0.113.9".parse().unwrap()));
        assert!(covered(&p, &"100.101.1.2".parse().unwrap()));
        assert!(!covered(&p, &"198.51.100.1".parse().unwrap()));
        let p = plan(&payload(&["203.0.113.0/24"], &[]), false, 22).unwrap();
        assert!(!covered(&p, &"100.101.1.2".parse().unwrap()));
    }
}
