//! Claves públicas de `authorized_keys`: tipo, huella SHA256 (la misma que
//! enseña `ssh-keygen -lf`) y comentario. Sin dependencias: el base64 es
//! una docena de líneas.

#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedKey {
    pub key_type: String,
    /// `SHA256:<base64 sin relleno>`, como `ssh-keygen -lf`.
    pub fingerprint: String,
    pub comment: String,
}

/// Líneas válidas de un `authorized_keys`. Las opciones del principio
/// (`from="…"`, `command="…"`, con espacios entre comillas) se saltan; las
/// líneas que no se entienden se ignoran.
pub fn parse_authorized_keys(content: &str) -> Vec<AuthorizedKey> {
    content.lines().filter_map(parse_line).collect()
}

fn parse_line(line: &str) -> Option<AuthorizedKey> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let tokens = split_respecting_quotes(line);
    let idx = tokens.iter().position(|t| is_key_type(t))?;
    let blob = tokens.get(idx + 1)?;
    let fingerprint = fingerprint(blob)?;
    Some(AuthorizedKey {
        key_type: tokens[idx].clone(),
        fingerprint,
        comment: tokens[idx + 2..].join(" "),
    })
}

fn is_key_type(t: &str) -> bool {
    t.starts_with("ssh-")
        || t.starts_with("ecdsa-sha2-")
        || t.starts_with("sk-ssh-")
        || t.starts_with("sk-ecdsa-")
}

fn split_respecting_quotes(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut escaped = false;
    for c in line.chars() {
        // Como sshd: `\"` dentro de las comillas no las cierra.
        if escaped {
            escaped = false;
            cur.push(c);
            continue;
        }
        match c {
            '\\' if quoted => {
                escaped = true;
                cur.push(c);
            }
            '"' => {
                quoted = !quoted;
                cur.push(c);
            }
            c if c.is_whitespace() && !quoted => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

/// Huella OpenSSH de un blob en base64. `None` si no es base64.
pub fn fingerprint(blob_b64: &str) -> Option<String> {
    let raw = base64_decode(blob_b64)?;
    if raw.len() < 8 {
        return None;
    }
    let digest = Sha256::digest(&raw);
    Some(format!("SHA256:{}", base64_encode_nopad(&digest)))
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode_nopad(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let chars = chunk.len() + 1;
        for i in 0..chars {
            out.push(B64[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=');
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0;
    for c in s.bytes() {
        let v = B64.iter().position(|&b| b == c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Clave de prueba generada para este test (no es de nadie).
    const ED: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIMAi0dkKUxQGSmpfY7jWzouuqc09N/7yUc3WzA1/mu5U";

    #[test]
    fn base64_ida_y_vuelta() {
        for s in ["", "f", "fo", "foo", "foob", "fooba", "foobar"] {
            let enc = base64_encode_nopad(s.as_bytes());
            assert_eq!(base64_decode(&enc).unwrap(), s.as_bytes());
        }
        assert_eq!(base64_encode_nopad(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode_nopad(b"fo"), "Zm8");
        assert!(base64_decode("no*valido").is_none());
    }

    #[test]
    fn parsea_opciones_comentario_y_huella() {
        let content = format!(
            "# comentario\n\
             ssh-ed25519 {ED} mikel@portatil\n\
             from=\"10.0.0.0/8\",command=\"echo hola mundo\" ssh-ed25519 {ED} ci deploy\n\
             basura sin clave\n"
        );
        // Unas comillas escapadas no cuelan otra clave como si fuera la buena.
        let tricky = format!("command=\"\\\" ssh-rsa AAAA \\\"\" ssh-ed25519 {ED} x");
        assert_eq!(parse_authorized_keys(&tricky)[0].comment, "x");
        let keys = parse_authorized_keys(&content);
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].key_type, "ssh-ed25519");
        assert_eq!(keys[0].comment, "mikel@portatil");
        assert_eq!(keys[1].comment, "ci deploy");
        assert_eq!(keys[0].fingerprint, keys[1].fingerprint);
        // Lo mismo que da `ssh-keygen -lf` para esta clave.
        assert_eq!(
            keys[0].fingerprint,
            "SHA256:hFfoAmryWhzPTwnq6GoKxTwhP/VlswNq+gybdQIsgJY"
        );
    }
}
