//! DB-001: bases de datos que aceptan conexión sin credenciales.
//!
//! Para cada motor que escucha en este servidor (por puerto por defecto o por
//! el nombre del proceso dueño del socket) se intenta una conexión local
//! **sin contraseña**, con el protocolo mínimo de cada uno en TCP crudo (sin
//! dependencias): Redis (`PING`), Memcached (`stats`), MongoDB
//! (`listDatabases` por `OP_MSG`), Elasticsearch (`GET /`), PostgreSQL
//! (arranque buscando `AuthenticationOk`) y MySQL/MariaDB (usuario
//! inventado con contraseña vacía). No se lee ni se envía ningún dato de las
//! bases; como mucho la versión.
//!
//! Los intentos fallidos no deben bloquear cuentas reales
//! (`FAILED_LOGIN_ATTEMPTS` de MySQL) ni hacer saltar fail2ban: MySQL se
//! prueba con un usuario que no existe (solo entra si hay usuarios anónimos
//! sin contraseña o `skip-grant-tables`, y solo cuenta como abierto con el
//! `OK` del servidor); PostgreSQL se prueba como `postgres` solo por
//! loopback y, si la base solo escucha en otra dirección, con un usuario
//! inventado (`trust` responde `AuthenticationOk` antes de mirar si el rol
//! existe). Siempre se prefiere loopback cuando escucha en todas.
//!
//! Es lo que tumbó las bases de datos con 3.600 M de credenciales de
//! noviembre de 2026: abiertas a internet y sin contraseña.

#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use crate::engine::{EventEngine, SecurityEvent};
use anyhow::Result;

#[cfg(target_os = "linux")]
use crate::engine::Severity;
#[cfg(target_os = "linux")]
use serde_json::json;
#[cfg(target_os = "linux")]
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::Duration;

/// Reglas abiertas en la pasada anterior, para cerrar las que ya no salen
/// aunque el puerto haya dejado de escuchar.
#[cfg(target_os = "linux")]
static REPORTED: std::sync::Mutex<BTreeSet<String>> = std::sync::Mutex::new(BTreeSet::new());

const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const IO_TIMEOUT: Duration = Duration::from_secs(3);
/// Tope de lo que se lee de una respuesta: basta para la cabecera o el
/// saludo; nunca se lee el contenido de la base.
const MAX_READ: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Engine {
    Redis,
    Memcached,
    MongoDb,
    Elasticsearch,
    PostgreSql,
    MySql,
}

impl Engine {
    pub fn name(self) -> &'static str {
        match self {
            Engine::Redis => "redis",
            Engine::Memcached => "memcached",
            Engine::MongoDb => "mongodb",
            Engine::Elasticsearch => "elasticsearch",
            Engine::PostgreSql => "postgresql",
            Engine::MySql => "mysql",
        }
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn remediation(self) -> &'static str {
        match self {
            Engine::Redis => "Set 'requirepass' (or ACL users) in redis.conf, keep 'bind 127.0.0.1 -::1' and 'protected-mode yes', and restart Redis.",
            Engine::Memcached => "Bind memcached to 127.0.0.1 ('-l 127.0.0.1' in /etc/memcached.conf) and close its port in the firewall; it has no password in text mode.",
            Engine::MongoDb => "Enable 'security.authorization: enabled' in mongod.conf, create an admin user, and keep 'net.bindIp: 127.0.0.1'.",
            Engine::Elasticsearch => "Enable 'xpack.security.enabled: true' (or the OpenSearch security plugin), set passwords, and bind 'network.host' to 127.0.0.1.",
            Engine::PostgreSql => "Replace 'trust' with 'scram-sha-256' in pg_hba.conf for TCP connections, set a password for postgres, and reload PostgreSQL.",
            Engine::MySql => "Remove anonymous users (DROP USER ''@'localhost', ''@'%'; or run mysql_secure_installation), make sure 'skip-grant-tables' is not set, and give every account a password or auth_socket.",
        }
    }
}

/// Qué motor es un puerto en escucha: por el proceso dueño o, si no se sabe
/// (docker-proxy, sin root), por el puerto por defecto.
pub fn detect_engine(port: u16, comm: Option<&str>) -> Option<Engine> {
    let by_comm = comm.and_then(|c| match c {
        "redis-server" | "valkey-server" | "keydb-server" => Some(Engine::Redis),
        "memcached" => Some(Engine::Memcached),
        "mongod" => Some(Engine::MongoDb),
        "postgres" | "postmaster" => Some(Engine::PostgreSql),
        // 33060 es el protocolo X de MySQL, no el clásico.
        "mysqld" | "mariadbd" if port != 33060 => Some(Engine::MySql),
        _ => None,
    });
    by_comm.or(match port {
        6379 => Some(Engine::Redis),
        11211 => Some(Engine::Memcached),
        27017 => Some(Engine::MongoDb),
        9200 => Some(Engine::Elasticsearch),
        5432 => Some(Engine::PostgreSql),
        3306 => Some(Engine::MySql),
        _ => None,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    /// Entra sin credenciales.
    Open { version: Option<String> },
    /// Pide credenciales (o rechaza la conexión anónima).
    Protected,
    /// No se ha podido saber (TLS, protocolo antiguo, sin respuesta).
    Unknown,
}

pub async fn scan(engine: &EventEngine) -> Result<Vec<SecurityEvent>> {
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut findings = Vec::new();

    #[cfg(target_os = "linux")]
    {
        let results = tokio::task::spawn_blocking(probe_all).await?;
        let mut current = BTreeSet::new();
        for r in results {
            let rule = format!("db_noauth:{}:{}", r.engine.name(), r.port);
            match &r.probe {
                Probe::Open { version } => {
                    current.insert(rule.clone());
                    let exposed = r.scope.is_exposed();
                    let details = json!({
                        "rule_id": "DB-001",
                        "title": "Database Accepts Connections Without Credentials",
                        "engine": r.engine.name(),
                        "port": r.port,
                        "listen": r.scope.label(),
                        "probe_address": r.probe_addr.to_string(),
                        "process": r.process,
                        "version": version,
                        "summary": if exposed {
                            format!("{} on port {} answers without a password and listens on {}: anyone who reaches that address can read or delete the data.", r.engine.name(), r.port, r.scope.label())
                        } else {
                            format!("{} on port {} answers without a password. It only listens on localhost, but any process on the server (a web shell, a malicious package) can read or delete the data.", r.engine.name(), r.port)
                        },
                        "remediation": r.engine.remediation(),
                    });
                    findings.push(
                        engine
                            .build_event(
                                "finding",
                                "exposure",
                                if exposed {
                                    Severity::Critical
                                } else {
                                    Severity::High
                                },
                                "db_exposure",
                                details,
                                Some(&rule),
                            )
                            .await,
                    );
                }
                // Pide contraseña: si había un hallazgo abierto (también de
                // antes de un reinicio del agente), se cierra.
                Probe::Protected => {
                    findings.push(engine.build_resolved_event("db_exposure", &rule).await);
                }
                Probe::Unknown => {
                    // Sin saberlo, se mantiene lo que hubiera.
                    if REPORTED.lock().unwrap().contains(&rule) {
                        current.insert(rule);
                    }
                }
            }
        }
        let gone: Vec<String> = {
            let mut prev = REPORTED.lock().unwrap();
            let gone = prev.difference(&current).cloned().collect();
            *prev = current;
            gone
        };
        for rule in gone {
            findings.push(engine.build_resolved_event("db_exposure", &rule).await);
        }
    }

    let _ = engine;
    Ok(findings)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct ProbeResult {
    engine: Engine,
    port: u16,
    scope: crate::modules::procnet::ListenScope,
    probe_addr: SocketAddr,
    process: Option<String>,
    probe: Probe,
}

#[cfg(target_os = "linux")]
fn probe_all() -> Vec<ProbeResult> {
    use crate::modules::procnet;
    use std::collections::BTreeMap;

    let owners = procnet::socket_owners();
    // Puerto → (motor, direcciones, proceso).
    let mut ports: BTreeMap<u16, (Engine, Vec<IpAddr>, Option<String>)> = BTreeMap::new();
    for s in procnet::listening() {
        let comm = owners.get(&s.inode).map(|o| o.comm.clone());
        let Some(engine) = detect_engine(s.local_port, comm.as_deref()) else {
            continue;
        };
        let e = ports
            .entry(s.local_port)
            .or_insert_with(|| (engine, Vec::new(), comm.clone()));
        e.1.push(s.local);
        if e.2.is_none() {
            e.2 = comm;
        }
    }

    let mut out = Vec::new();
    for (port, (engine, addrs, process)) in ports {
        let scope = procnet::listen_scope(&addrs);
        // Se prueba desde dentro: loopback si escucha ahí o en todas; si solo
        // escucha en una dirección concreta, esa.
        let candidates: Vec<IpAddr> = match &scope {
            procnet::ListenScope::Specific(ip) => vec![*ip],
            _ => vec![
                IpAddr::from([127, 0, 0, 1]),
                IpAddr::from(std::net::Ipv6Addr::LOCALHOST),
            ],
        };
        let mut probe = Probe::Unknown;
        let mut probe_addr = SocketAddr::new(candidates[0], port);
        for ip in candidates {
            let addr = SocketAddr::new(ip, port);
            let Ok(stream) = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) else {
                continue;
            };
            let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
            let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
            probe_addr = addr;
            probe = probe_engine_at(engine, stream, ip.is_loopback()).unwrap_or(Probe::Unknown);
            break;
        }
        tracing::debug!(engine = engine.name(), port, ?probe, "db_exposure: sondeo");
        out.push(ProbeResult {
            engine,
            port,
            scope,
            probe_addr,
            process,
            probe,
        });
    }
    out
}

/// Usuario que no existe para los sondeos de autenticación:
/// `sb_` y 8 cifras hexadecimales al azar (cabe en los 16 caracteres de las
/// versiones antiguas de MySQL).
pub fn probe_user() -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default(),
    );
    format!("sb_{:08x}", h.finish() as u32)
}

#[cfg(test)]
fn probe_engine(engine: Engine, s: TcpStream) -> std::io::Result<Probe> {
    let loopback = s.peer_addr().is_ok_and(|a| a.ip().is_loopback());
    probe_engine_at(engine, s, loopback)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn probe_engine_at(engine: Engine, mut s: TcpStream, loopback: bool) -> std::io::Result<Probe> {
    Ok(match engine {
        Engine::Redis => {
            s.write_all(b"PING\r\n")?;
            let resp = read_some(&mut s)?;
            let mut p = classify_redis(&resp);
            if let Probe::Open { version } = &mut p {
                s.write_all(b"INFO server\r\n")?;
                *version = read_some(&mut s)
                    .ok()
                    .and_then(|r| field_after(&r, "redis_version:"));
            }
            p
        }
        Engine::Memcached => {
            s.write_all(b"stats\r\n")?;
            let resp = read_some(&mut s)?;
            let _ = s.write_all(b"quit\r\n");
            classify_memcached(&resp)
        }
        Engine::Elasticsearch => {
            s.write_all(
                b"GET / HTTP/1.0\r\nHost: localhost\r\nUser-Agent: ferro-sentry\r\nAccept: application/json\r\n\r\n",
            )?;
            let mut resp = Vec::new();
            let _ = (&mut s).take(MAX_READ as u64).read_to_end(&mut resp);
            classify_http(&resp)
        }
        Engine::MongoDb => {
            s.write_all(&mongo_list_databases(1))?;
            let mut header = [0u8; 4];
            s.read_exact(&mut header)?;
            let len = i32::from_le_bytes(header) as usize;
            if !(21..=MAX_READ * 16).contains(&len) {
                return Ok(Probe::Unknown);
            }
            let mut rest = vec![0u8; len - 4];
            s.read_exact(&mut rest)?;
            let mut msg = header.to_vec();
            msg.extend(rest);
            match mongo_reply_ok(&msg) {
                Some(true) => Probe::Open { version: None },
                Some(false) => Probe::Protected,
                None => Probe::Unknown,
            }
        }
        Engine::PostgreSql => {
            // `postgres` solo por loopback (fail2ban suele ignorarlo); por
            // otra dirección, un rol inventado.
            let user = if loopback {
                "postgres".to_string()
            } else {
                probe_user()
            };
            s.write_all(&pg_startup(&user))?;
            let mut buf = [0u8; 9];
            let r = s.read_exact(&mut buf).map(|_| classify_pg(&buf));
            // Terminate.
            let _ = s.write_all(&[b'X', 0, 0, 0, 4]);
            r.unwrap_or(Probe::Unknown)
        }
        Engine::MySql => {
            let (seq, payload) = read_mysql_packet(&mut s)?;
            let Some(hs) = parse_mysql_handshake(&payload) else {
                // 0xff: el servidor no deja entrar desde aquí (host bloqueado).
                return Ok(if payload.first() == Some(&0xff) {
                    Probe::Protected
                } else {
                    Probe::Unknown
                });
            };
            // Nunca `root`: un fallo cuenta para su bloqueo por intentos.
            write_mysql_packet(
                &mut s,
                seq.wrapping_add(1),
                &mysql_login(&hs, &probe_user()),
            )?;
            let version = Some(hs.version.clone());
            // Hasta tres idas y vueltas: cambio de plugin y `fast auth`.
            for _ in 0..3 {
                let (seq, reply) = read_mysql_packet(&mut s)?;
                match classify_mysql_reply(&reply) {
                    MysqlStep::Ok => return Ok(Probe::Open { version }),
                    MysqlStep::Denied => return Ok(Probe::Protected),
                    MysqlStep::SendEmpty => {
                        write_mysql_packet(&mut s, seq.wrapping_add(1), &[])?;
                    }
                    MysqlStep::ReadAgain => {}
                }
            }
            Probe::Unknown
        }
    })
}

fn read_some(s: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; 4096];
    let n = s.read(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

/// Valor de `clave:valor` en una respuesta de texto (`redis_version:7.2.4`).
fn field_after(resp: &[u8], key: &str) -> Option<String> {
    let text = String::from_utf8_lossy(resp);
    let rest = &text[text.find(key)? + key.len()..];
    let v: String = rest
        .chars()
        .take_while(|c| !c.is_whitespace() && *c != '"' && *c != ',')
        .collect();
    (!v.is_empty()).then_some(v)
}

pub fn classify_redis(resp: &[u8]) -> Probe {
    if resp.starts_with(b"+PONG") {
        Probe::Open { version: None }
    } else if resp.starts_with(b"-") {
        // -NOAUTH, -WRONGPASS, -DENIED (modo protegido)…
        Probe::Protected
    } else {
        Probe::Unknown
    }
}

pub fn classify_memcached(resp: &[u8]) -> Probe {
    if resp.starts_with(b"STAT ") {
        Probe::Open {
            version: field_after(resp, "STAT version "),
        }
    } else if resp.starts_with(b"CLIENT_ERROR") || resp.starts_with(b"ERROR") {
        Probe::Protected
    } else {
        Probe::Unknown
    }
}

/// `GET /` de Elasticsearch/OpenSearch: 200 con `cluster_name` es abierto;
/// 401/403, protegido.
pub fn classify_http(resp: &[u8]) -> Probe {
    let text = String::from_utf8_lossy(resp);
    let Some(status) = text
        .lines()
        .next()
        .filter(|l| l.starts_with("HTTP/"))
        .and_then(|l| l.split_whitespace().nth(1))
    else {
        return Probe::Unknown;
    };
    match status {
        "200" if text.contains("\"cluster_name\"") => Probe::Open {
            version: field_after(resp, "\"number\" : \"")
                .or_else(|| field_after(resp, "\"number\":\"")),
        },
        "401" | "403" => Probe::Protected,
        _ => Probe::Unknown,
    }
}

/// `OP_MSG` con `{listDatabases: 1, nameOnly: true, $db: "admin"}`. `hello`
/// no vale: responde también con la autenticación activada.
pub fn mongo_list_databases(request_id: i32) -> Vec<u8> {
    let mut doc = Vec::new();
    doc.push(0x10);
    doc.extend(b"listDatabases\0");
    doc.extend(1i32.to_le_bytes());
    doc.push(0x08);
    doc.extend(b"nameOnly\0");
    doc.push(1);
    doc.push(0x02);
    doc.extend(b"$db\0");
    doc.extend(6i32.to_le_bytes());
    doc.extend(b"admin\0");
    doc.push(0);
    let mut bson = ((doc.len() + 4) as i32).to_le_bytes().to_vec();
    bson.extend(doc);

    let body_len = 16 + 4 + 1 + bson.len();
    let mut msg = Vec::with_capacity(body_len);
    msg.extend((body_len as i32).to_le_bytes());
    msg.extend(request_id.to_le_bytes());
    msg.extend(0i32.to_le_bytes());
    msg.extend(2013i32.to_le_bytes()); // OP_MSG
    msg.extend(0u32.to_le_bytes()); // flagBits
    msg.push(0); // sección de cuerpo
    msg.extend(bson);
    msg
}

/// `ok` de una respuesta `OP_MSG`: `Some(true)` si es 1.
pub fn mongo_reply_ok(msg: &[u8]) -> Option<bool> {
    if msg.len() < 21 || i32::from_le_bytes(msg[12..16].try_into().ok()?) != 2013 || msg[20] != 0 {
        return None;
    }
    let doc = &msg[21..];
    let doc_len = i32::from_le_bytes(doc.get(..4)?.try_into().ok()?) as usize;
    let doc = doc.get(..doc_len)?;
    let mut i = 4;
    while i < doc.len() {
        let ty = doc[i];
        if ty == 0 {
            break;
        }
        let name_end = i + 1 + doc[i + 1..].iter().position(|&b| b == 0)?;
        let name = &doc[i + 1..name_end];
        let v = name_end + 1;
        let i32_at = |p: usize| -> Option<usize> {
            Some(i32::from_le_bytes(doc.get(p..p + 4)?.try_into().ok()?) as usize)
        };
        let size = match ty {
            0x01 | 0x09 | 0x11 | 0x12 => 8,
            0x02 | 0x0D | 0x0E => 4 + i32_at(v)?,
            0x03 | 0x04 => i32_at(v)?,
            0x05 => 5 + i32_at(v)?,
            0x06 | 0x0A | 0x7F | 0xFF => 0,
            0x07 => 12,
            0x08 => 1,
            0x10 => 4,
            0x13 => 16,
            _ => return None,
        };
        if name == b"ok" {
            let raw = doc.get(v..v + size)?;
            return Some(match ty {
                0x01 => f64::from_le_bytes(raw.try_into().ok()?) == 1.0,
                0x10 => i32::from_le_bytes(raw.try_into().ok()?) == 1,
                0x12 => i64::from_le_bytes(raw.try_into().ok()?) == 1,
                0x08 => raw[0] == 1,
                _ => false,
            });
        }
        i = v + size;
    }
    None
}

/// StartupMessage v3 como `user` a la base `postgres`, sin contraseña.
pub fn pg_startup(user: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(196608i32.to_be_bytes()); // 3.0
    for kv in [
        "user",
        user,
        "database",
        "postgres",
        "application_name",
        "ferro-sentry",
    ] {
        body.extend(kv.as_bytes());
        body.push(0);
    }
    body.push(0);
    let mut msg = ((body.len() + 4) as i32).to_be_bytes().to_vec();
    msg.extend(body);
    msg
}

/// Primer mensaje del servidor: `R` con código 0 es `AuthenticationOk`
/// (método `trust`); cualquier otro `R` pide contraseña.
pub fn classify_pg(buf: &[u8]) -> Probe {
    match buf.first() {
        Some(b'R') if buf.len() >= 9 => {
            if i32::from_be_bytes(buf[5..9].try_into().unwrap_or([0xff; 4])) == 0 {
                Probe::Open { version: None }
            } else {
                Probe::Protected
            }
        }
        // FATAL: no pg_hba.conf entry…
        Some(b'E') => Probe::Protected,
        _ => Probe::Unknown,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MysqlHandshake {
    pub version: String,
    pub capabilities: u32,
    pub plugin: Option<String>,
}

const CLIENT_LONG_PASSWORD: u32 = 0x1;
const CLIENT_PROTOCOL_41: u32 = 0x200;
const CLIENT_SECURE_CONNECTION: u32 = 0x8000;
const CLIENT_PLUGIN_AUTH: u32 = 0x80000;

pub fn parse_mysql_handshake(p: &[u8]) -> Option<MysqlHandshake> {
    if p.first() != Some(&10) {
        return None;
    }
    let vend = 1 + p[1..].iter().position(|&b| b == 0)?;
    let version = String::from_utf8_lossy(&p[1..vend]).to_string();
    // id de conexión (4), auth-data-1 (8), relleno (1).
    let mut i = vend + 1 + 4 + 8 + 1;
    let cap_lo = u16::from_le_bytes(p.get(i..i + 2)?.try_into().ok()?) as u32;
    i += 2;
    let mut caps = cap_lo;
    let mut plugin = None;
    if p.len() >= i + 1 + 2 + 2 + 1 + 10 {
        i += 1 + 2; // charset, status
        let cap_hi = u16::from_le_bytes(p[i..i + 2].try_into().ok()?) as u32;
        caps |= cap_hi << 16;
        i += 2;
        let auth_len = p[i] as usize;
        i += 1 + 10;
        if caps & CLIENT_SECURE_CONNECTION != 0 {
            i += std::cmp::max(13, auth_len.saturating_sub(8));
        }
        if caps & CLIENT_PLUGIN_AUTH != 0 && i < p.len() {
            let end = p[i..]
                .iter()
                .position(|&b| b == 0)
                .map_or(p.len(), |e| i + e);
            plugin = Some(String::from_utf8_lossy(&p[i..end]).to_string());
        }
    }
    Some(MysqlHandshake {
        version,
        capabilities: caps,
        plugin,
    })
}

/// HandshakeResponse41 como `user` con la contraseña vacía.
pub fn mysql_login(hs: &MysqlHandshake, user: &str) -> Vec<u8> {
    let plugin_auth = hs.capabilities & CLIENT_PLUGIN_AUTH != 0 && hs.plugin.is_some();
    let mut caps = CLIENT_LONG_PASSWORD | CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION;
    if plugin_auth {
        caps |= CLIENT_PLUGIN_AUTH;
    }
    let mut p = Vec::new();
    p.extend(caps.to_le_bytes());
    p.extend(16_777_216u32.to_le_bytes());
    p.push(0x21); // utf8_general_ci
    p.extend([0u8; 23]);
    p.extend(user.as_bytes());
    p.push(0);
    p.push(0); // respuesta de autenticación vacía
    if plugin_auth {
        p.extend(hs.plugin.as_deref().unwrap_or_default().as_bytes());
        p.push(0);
    }
    p
}

#[derive(Debug, PartialEq, Eq)]
pub enum MysqlStep {
    Ok,
    Denied,
    /// Cambio de plugin: se contesta con la contraseña vacía otra vez.
    SendEmpty,
    /// `caching_sha2` con `fast auth` correcta: viene un OK detrás.
    ReadAgain,
}

pub fn classify_mysql_reply(p: &[u8]) -> MysqlStep {
    match p {
        [0x00, ..] => MysqlStep::Ok,
        [0xfe, ..] => MysqlStep::SendEmpty,
        [0x01, 0x03, ..] => MysqlStep::ReadAgain,
        // 0xff (acceso denegado) o 0x01 0x04 (pide la contraseña entera).
        _ => MysqlStep::Denied,
    }
}

fn read_mysql_packet(s: &mut TcpStream) -> std::io::Result<(u8, Vec<u8>)> {
    let mut h = [0u8; 4];
    s.read_exact(&mut h)?;
    let len = u32::from_le_bytes([h[0], h[1], h[2], 0]) as usize;
    if len > MAX_READ {
        return Err(std::io::Error::other("paquete demasiado grande"));
    }
    let mut p = vec![0u8; len];
    s.read_exact(&mut p)?;
    Ok((h[3], p))
}

fn write_mysql_packet(s: &mut TcpStream, seq: u8, payload: &[u8]) -> std::io::Result<()> {
    let len = payload.len() as u32;
    let mut buf = len.to_le_bytes()[..3].to_vec();
    buf.push(seq);
    buf.extend(payload);
    s.write_all(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn motor_por_proceso_o_puerto() {
        assert_eq!(detect_engine(6379, None), Some(Engine::Redis));
        assert_eq!(
            detect_engine(6380, Some("redis-server")),
            Some(Engine::Redis)
        );
        assert_eq!(
            detect_engine(5433, Some("postgres")),
            Some(Engine::PostgreSql)
        );
        assert_eq!(detect_engine(33060, Some("mysqld")), None);
        assert_eq!(
            detect_engine(3306, Some("docker-proxy")),
            Some(Engine::MySql)
        );
        assert_eq!(detect_engine(8080, Some("nginx")), None);
    }

    #[test]
    fn redis_y_memcached() {
        assert_eq!(classify_redis(b"+PONG\r\n"), Probe::Open { version: None });
        assert_eq!(
            classify_redis(b"-NOAUTH Authentication required.\r\n"),
            Probe::Protected
        );
        assert_eq!(classify_redis(b""), Probe::Unknown);
        assert_eq!(
            field_after(
                b"$100\r\n# Server\r\nredis_version:7.2.4\r\n",
                "redis_version:"
            ),
            Some("7.2.4".into())
        );
        assert_eq!(
            classify_memcached(b"STAT pid 1\r\nSTAT version 1.6.21\r\nEND\r\n"),
            Probe::Open {
                version: Some("1.6.21".into())
            }
        );
    }

    #[test]
    fn elasticsearch() {
        let open = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\r\n{\n  \"name\" : \"n1\",\n  \"cluster_name\" : \"es\",\n  \"version\" : {\n    \"number\" : \"7.17.9\"\n  }\n}";
        assert_eq!(
            classify_http(open),
            Probe::Open {
                version: Some("7.17.9".into())
            }
        );
        assert_eq!(
            classify_http(b"HTTP/1.1 401 Unauthorized\r\n\r\n"),
            Probe::Protected
        );
        assert_eq!(classify_http(b"\x15\x03\x01"), Probe::Unknown);
    }

    fn mongo_reply(ok: f64) -> Vec<u8> {
        let mut doc = Vec::new();
        // Un array antes de `ok`, como en la respuesta real.
        doc.push(0x04);
        doc.extend(b"databases\0");
        doc.extend(5i32.to_le_bytes());
        doc.push(0);
        doc.push(0x01);
        doc.extend(b"ok\0");
        doc.extend(ok.to_le_bytes());
        doc.push(0);
        let mut bson = ((doc.len() + 4) as i32).to_le_bytes().to_vec();
        bson.extend(doc);
        let mut msg = Vec::new();
        msg.extend(((21 + bson.len()) as i32).to_le_bytes());
        msg.extend(7i32.to_le_bytes());
        msg.extend(1i32.to_le_bytes());
        msg.extend(2013i32.to_le_bytes());
        msg.extend(0u32.to_le_bytes());
        msg.push(0);
        msg.extend(bson);
        msg
    }

    #[test]
    fn mongodb() {
        let req = mongo_list_databases(1);
        assert_eq!(
            i32::from_le_bytes(req[..4].try_into().unwrap()) as usize,
            req.len()
        );
        assert_eq!(&req[12..16], &2013i32.to_le_bytes());
        assert_eq!(mongo_reply_ok(&mongo_reply(1.0)), Some(true));
        assert_eq!(mongo_reply_ok(&mongo_reply(0.0)), Some(false));
        assert_eq!(mongo_reply_ok(&[0u8; 10]), None);
    }

    #[test]
    fn postgresql() {
        let m = pg_startup("postgres");
        assert_eq!(
            i32::from_be_bytes(m[..4].try_into().unwrap()) as usize,
            m.len()
        );
        assert_eq!(&m[4..8], &196608i32.to_be_bytes());
        assert!(m.windows(9).any(|w| w == b"postgres\0"));
        let m = pg_startup("sb_0000abcd");
        assert!(m.windows(12).any(|w| w == b"sb_0000abcd\0"));
        assert_eq!(
            classify_pg(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0]),
            Probe::Open { version: None }
        );
        // SASL (scram-sha-256).
        assert_eq!(
            classify_pg(&[b'R', 0, 0, 0, 23, 0, 0, 0, 10]),
            Probe::Protected
        );
        assert_eq!(
            classify_pg(&[b'E', 0, 0, 0, 80, b'S', 0, 0, 0]),
            Probe::Protected
        );
        assert_eq!(classify_pg(&[b'N', 0, 0, 0, 0, 0, 0, 0, 0]), Probe::Unknown);
    }

    #[test]
    fn mysql() {
        // Saludo de MySQL 8 con caching_sha2_password.
        let mut hs = vec![10];
        hs.extend(b"8.0.36\0");
        hs.extend(9u32.to_le_bytes());
        hs.extend([1u8; 8]);
        hs.push(0);
        let caps: u32 = 0xffff_f7ff;
        hs.extend((caps as u16).to_le_bytes());
        hs.push(0xff);
        hs.extend(2u16.to_le_bytes());
        hs.extend(((caps >> 16) as u16).to_le_bytes());
        hs.push(21);
        hs.extend([0u8; 10]);
        hs.extend([2u8; 12]);
        hs.push(0);
        hs.extend(b"caching_sha2_password\0");
        let h = parse_mysql_handshake(&hs).unwrap();
        assert_eq!(h.version, "8.0.36");
        assert_eq!(h.plugin.as_deref(), Some("caching_sha2_password"));
        let user = probe_user();
        assert!(user.starts_with("sb_") && user.len() == 11);
        let login = mysql_login(&h, &user);
        let mut z = user.clone().into_bytes();
        z.push(0);
        assert!(login.windows(z.len()).any(|w| w == z.as_slice()));
        assert!(!login.windows(5).any(|w| w == b"root\0"));
        assert!(login.ends_with(b"caching_sha2_password\0"));

        assert_eq!(classify_mysql_reply(&[0x00, 0, 0]), MysqlStep::Ok);
        assert_eq!(classify_mysql_reply(&[0xff, 0x15, 0x04]), MysqlStep::Denied);
        assert_eq!(classify_mysql_reply(&[0xfe, b'm']), MysqlStep::SendEmpty);
        assert_eq!(classify_mysql_reply(&[0x01, 0x03]), MysqlStep::ReadAgain);
        assert_eq!(classify_mysql_reply(&[0x01, 0x04]), MysqlStep::Denied);
        assert!(parse_mysql_handshake(&[0xff, 0x6a, 0x04]).is_none());
    }

    /// Sondeo contra un servidor de verdad:
    /// `FS_DB_PROBE=postgresql:127.0.0.1:55432 cargo test sondeo_real -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn sondeo_real() {
        let spec = std::env::var("FS_DB_PROBE").expect("FS_DB_PROBE=motor:ip:puerto");
        let (name, addr) = spec.split_once(':').unwrap();
        let engine = [
            Engine::Redis,
            Engine::Memcached,
            Engine::MongoDb,
            Engine::Elasticsearch,
            Engine::PostgreSql,
            Engine::MySql,
        ]
        .into_iter()
        .find(|e| e.name() == name)
        .unwrap();
        let addr: SocketAddr = addr.parse().unwrap();
        let s = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).unwrap();
        s.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
        println!("{name} {addr}: {:?}", probe_engine(engine, s));
    }
}
