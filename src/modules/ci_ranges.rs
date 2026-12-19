//! Rangos de IP de los runners de CI (hoy, GitHub Actions) para KEY-002.
//!
//! La lista va compilada en el binario (`rules/ci_ranges.json`, regenerada con
//! `scripts/update-ci-ranges.sh` antes de cada release) y se puede sustituir
//! en el servidor dejando un fichero con el mismo formato en
//! [`OVERRIDE_PATH`]. El agente no va a la red a por ella.
//!
//! Formato:
//! ```json
//! { "updated_at": "2026-12-17T21:31:08Z",
//!   "providers": { "github_actions": ["4.148.0.0/16", "2a01:111::/32"] } }
//! ```

#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use serde::Deserialize;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::SystemTime;

pub const OVERRIDE_PATH: &str = "/etc/ferro-sentry/rules/ci_ranges.json";
const EMBEDDED: &str = include_str!("../../rules/ci_ranges.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    net: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let (ip, prefix) = match s.split_once('/') {
            Some((ip, p)) => (ip.parse::<IpAddr>().ok()?, p.parse::<u8>().ok()?),
            None => {
                let ip = s.parse::<IpAddr>().ok()?;
                (ip, if ip.is_ipv4() { 32 } else { 128 })
            }
        };
        let max = if ip.is_ipv4() { 32 } else { 128 };
        (prefix <= max).then_some(Cidr { net: ip, prefix })
    }

    pub fn contains(&self, ip: &IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(*ip),
            v4 => *v4,
        };
        match (self.net, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(n) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(n) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }
}

#[derive(Deserialize)]
struct RangesFile {
    #[serde(default)]
    providers: BTreeMap<String, Vec<String>>,
}

/// `(proveedor, rango)`. Las entradas que no se entienden se saltan.
pub fn parse(json: &str) -> Option<Vec<(String, Cidr)>> {
    let f: RangesFile = serde_json::from_str(json).ok()?;
    Some(
        f.providers
            .into_iter()
            .flat_map(|(name, list)| {
                list.into_iter()
                    .filter_map(move |c| Cidr::parse(&c).map(|c| (name.clone(), c)))
            })
            .collect(),
    )
}

/// Proveedor de CI al que pertenece `ip`, si alguno.
pub fn provider_of(ranges: &[(String, Cidr)], ip: &IpAddr) -> Option<String> {
    ranges
        .iter()
        .find(|(_, c)| c.contains(ip))
        .map(|(p, _)| p.clone())
}

/// Lista cargada y fecha del fichero de sustitución que la dio (para
/// recargar si cambia sin reiniciar el agente).
type Loaded = (Option<SystemTime>, Vec<(String, Cidr)>);
static CACHE: Mutex<Option<Loaded>> = Mutex::new(None);

/// Proveedor de CI de `ip` con la lista vigente (sustitución o compilada).
pub fn lookup(ip: &str) -> Option<String> {
    let ip: IpAddr = ip.parse().ok()?;
    let mtime = std::fs::metadata(OVERRIDE_PATH)
        .and_then(|m| m.modified())
        .ok();
    let mut cache = CACHE.lock().unwrap();
    if cache.as_ref().map(|(m, _)| *m) != Some(mtime) {
        let from_override = mtime
            .and_then(|_| std::fs::read_to_string(OVERRIDE_PATH).ok())
            .and_then(|c| {
                let r = parse(&c);
                if r.is_none() {
                    tracing::warn!(
                        "ci_ranges: {} no es válido, uso la lista compilada",
                        OVERRIDE_PATH
                    );
                }
                r
            });
        let ranges = from_override.unwrap_or_else(|| parse(EMBEDDED).unwrap_or_default());
        *cache = Some((mtime, ranges));
    }
    provider_of(&cache.as_ref()?.1, &ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_v4_v6_y_mapeadas() {
        let c = Cidr::parse("4.148.0.0/16").unwrap();
        assert!(c.contains(&"4.148.200.1".parse().unwrap()));
        assert!(!c.contains(&"4.149.0.1".parse().unwrap()));
        assert!(c.contains(&"::ffff:4.148.0.9".parse().unwrap()));
        let c6 = Cidr::parse("2a01:111::/32").unwrap();
        assert!(c6.contains(&"2a01:111:f00::1".parse().unwrap()));
        assert!(!c6.contains(&"2a01:112::1".parse().unwrap()));
        assert!(Cidr::parse("1.2.3.4")
            .unwrap()
            .contains(&"1.2.3.4".parse().unwrap()));
        assert!(Cidr::parse("0.0.0.0/0")
            .unwrap()
            .contains(&"9.9.9.9".parse().unwrap()));
        assert!(Cidr::parse("1.2.3.4/33").is_none());
        assert!(Cidr::parse("nope").is_none());
    }

    #[test]
    fn fichero_y_busqueda() {
        let r = parse(
            r#"{"updated_at":null,"providers":{"github_actions":["4.148.0.0/16","basura"],"otro":["10.0.0.0/8"]}}"#,
        )
        .unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!(
            provider_of(&r, &"4.148.1.1".parse().unwrap()).as_deref(),
            Some("github_actions")
        );
        assert_eq!(provider_of(&r, &"8.8.8.8".parse().unwrap()), None);
        assert!(parse("no es json").is_none());
    }

    #[test]
    fn la_lista_compilada_se_entiende() {
        let r = parse(EMBEDDED).expect("rules/ci_ranges.json válido");
        assert!(r.iter().all(|(p, _)| p == "github_actions"));
    }
}
