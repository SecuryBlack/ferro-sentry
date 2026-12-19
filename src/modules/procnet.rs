//! Sockets TCP de `/proc/net/tcp{,6}` y qué proceso tiene cada uno. Lo usan
//! DB-001, `compromise_review` y `forensic_snapshot`.

#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpSocket {
    pub local: IpAddr,
    pub local_port: u16,
    pub remote: IpAddr,
    pub remote_port: u16,
    /// Estado del kernel en texto (`LISTEN`, `ESTABLISHED`…).
    pub state: &'static str,
    pub uid: u32,
    pub inode: u64,
}

/// Todos los sockets TCP (v4 y v6). Vacío fuera de Linux.
pub fn tcp_sockets() -> Vec<TcpSocket> {
    let mut out = Vec::new();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(c) = std::fs::read_to_string(path) {
            out.extend(c.lines().skip(1).filter_map(parse_line));
        }
    }
    out
}

pub fn listening() -> Vec<TcpSocket> {
    tcp_sockets()
        .into_iter()
        .filter(|s| s.state == "LISTEN")
        .collect()
}

fn parse_line(line: &str) -> Option<TcpSocket> {
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() < 10 {
        return None;
    }
    let (local, local_port) = parse_addr(f[1])?;
    let (remote, remote_port) = parse_addr(f[2])?;
    Some(TcpSocket {
        local,
        local_port,
        remote,
        remote_port,
        state: state_name(f[3]),
        uid: f[7].parse().ok()?,
        inode: f[9].parse().ok()?,
    })
}

fn state_name(hex: &str) -> &'static str {
    match hex {
        "01" => "ESTABLISHED",
        "02" => "SYN_SENT",
        "03" => "SYN_RECV",
        "04" => "FIN_WAIT1",
        "05" => "FIN_WAIT2",
        "06" => "TIME_WAIT",
        "07" => "CLOSE",
        "08" => "CLOSE_WAIT",
        "09" => "LAST_ACK",
        "0A" => "LISTEN",
        "0B" => "CLOSING",
        _ => "UNKNOWN",
    }
}

/// `0100007F:1F90` → 127.0.0.1:8080. El kernel imprime cada palabra de 32
/// bits en el orden de bytes de la máquina.
fn parse_addr(s: &str) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = s.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let word = |h: &str| u32::from_str_radix(h, 16).ok().map(u32::to_ne_bytes);
    let ip = match ip_hex.len() {
        8 => IpAddr::V4(Ipv4Addr::from(word(ip_hex)?)),
        32 => {
            let mut b = [0u8; 16];
            for i in 0..4 {
                b[i * 4..i * 4 + 4].copy_from_slice(&word(&ip_hex[i * 8..i * 8 + 8])?);
            }
            let v6 = Ipv6Addr::from(b);
            // ::ffff:a.b.c.d es IPv4 por dentro.
            v6.to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6))
        }
        _ => return None,
    };
    Some((ip, port))
}

#[derive(Debug, Clone)]
pub struct SocketOwner {
    pub pid: u32,
    pub comm: String,
}

/// inode del socket → proceso que lo tiene abierto (el primero que se
/// encuentra). Recorre `/proc/*/fd`; sin root solo ve los procesos propios.
pub fn socket_owners() -> HashMap<u64, SocketOwner> {
    let mut map = HashMap::new();
    let Ok(procs) = std::fs::read_dir("/proc") else {
        return map;
    };
    for p in procs.flatten() {
        let Some(pid) = p.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(p.path().join("fd")) else {
            continue;
        };
        let mut comm: Option<String> = None;
        for fd in fds.flatten() {
            let Ok(target) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let t = target.to_string_lossy();
            let Some(inode) = t
                .strip_prefix("socket:[")
                .and_then(|r| r.strip_suffix(']'))
                .and_then(|n| n.parse::<u64>().ok())
            else {
                continue;
            };
            let comm = comm
                .get_or_insert_with(|| {
                    std::fs::read_to_string(p.path().join("comm"))
                        .map(|c| c.trim().to_string())
                        .unwrap_or_default()
                })
                .clone();
            map.entry(inode).or_insert(SocketOwner { pid, comm });
        }
    }
    map
}

/// Dónde escucha un puerto, juntando sus sockets v4 y v6: en todas las
/// interfaces, en una dirección concreta o solo en loopback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenScope {
    All,
    Specific(IpAddr),
    Loopback,
}

impl ListenScope {
    /// Lo que va en `details.listen`.
    pub fn label(&self) -> String {
        match self {
            ListenScope::All => "0.0.0.0".to_string(),
            ListenScope::Specific(ip) => ip.to_string(),
            ListenScope::Loopback => "127.0.0.1".to_string(),
        }
    }

    pub fn is_exposed(&self) -> bool {
        !matches!(self, ListenScope::Loopback)
    }
}

pub fn listen_scope<'a>(addrs: impl IntoIterator<Item = &'a IpAddr>) -> ListenScope {
    let mut scope = ListenScope::Loopback;
    for a in addrs {
        if a.is_unspecified() {
            return ListenScope::All;
        }
        if !a.is_loopback() {
            scope = ListenScope::Specific(*a);
        }
    }
    scope
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direcciones_de_proc_net() {
        // Estas cadenas están en el orden de una máquina little-endian.
        if cfg!(target_endian = "little") {
            assert_eq!(
                parse_addr("0100007F:18EB"),
                Some(("127.0.0.1".parse().unwrap(), 6379))
            );
            assert_eq!(
                parse_addr("00000000000000000000000001000000:0CEA"),
                Some(("::1".parse().unwrap(), 3306))
            );
            assert_eq!(
                parse_addr("0000000000000000FFFF00000100007F:1538"),
                Some(("127.0.0.1".parse().unwrap(), 5432))
            );
        }
        assert_eq!(
            parse_addr("00000000:0050"),
            Some(("0.0.0.0".parse().unwrap(), 80))
        );
        assert!(parse_addr("xyz").is_none());
    }

    #[test]
    fn linea_completa() {
        let l = "   0: 00000000:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 123456 1 0000000000000000 100 0 0 10 0";
        let s = parse_line(l).unwrap();
        assert_eq!(s.local_port, 6379);
        assert_eq!(s.state, "LISTEN");
        assert_eq!(s.uid, 999);
        assert_eq!(s.inode, 123456);
    }

    #[test]
    fn alcance_de_escucha() {
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let lo6: IpAddr = "::1".parse().unwrap();
        let any6: IpAddr = "::".parse().unwrap();
        let priv_: IpAddr = "10.0.0.5".parse().unwrap();
        assert_eq!(listen_scope([&lo, &lo6]), ListenScope::Loopback);
        assert_eq!(listen_scope([&lo, &any6]), ListenScope::All);
        assert_eq!(listen_scope([&lo, &priv_]), ListenScope::Specific(priv_));
        assert_eq!(ListenScope::All.label(), "0.0.0.0");
        assert!(!ListenScope::Loopback.is_exposed());
    }
}
