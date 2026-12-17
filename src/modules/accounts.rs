//! Usuarios del sistema y quién tiene poder de root (sudo, wheel, admin o
//! docker, que es root con otro nombre). Lo comparten KEY-001, KEY-002 y
//! `compromise_review`.

#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswdEntry {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
}

/// Grupos que equivalen a root: sudo/wheel/admin por sudoers, docker porque
/// `docker run -v /:/host` lo es.
pub const PRIVILEGED_GROUPS: &[&str] = &["sudo", "wheel", "admin", "docker"];

pub fn parse_passwd(passwd: &str) -> Vec<PasswdEntry> {
    passwd
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() < 7 {
                return None;
            }
            Some(PasswdEntry {
                name: f[0].to_string(),
                uid: f[2].parse().ok()?,
                gid: f[3].parse().ok()?,
                home: f[5].to_string(),
                shell: f[6].to_string(),
            })
        })
        .collect()
}

pub fn read_passwd() -> Vec<PasswdEntry> {
    parse_passwd(&std::fs::read_to_string("/etc/passwd").unwrap_or_default())
}

/// Shell con la que se puede entrar (no `nologin`, `false`, `sync`…).
pub fn has_login_shell(shell: &str) -> bool {
    !shell.is_empty()
        && !shell.ends_with("nologin")
        && !shell.ends_with("/false")
        && !shell.ends_with("/sync")
        && !shell.ends_with("/shutdown")
        && !shell.ends_with("/halt")
}

/// Usuarios con poder de root, sin contar a root: miembros (explícitos o por
/// grupo primario) de [`PRIVILEGED_GROUPS`] y usuarios con línea propia en
/// sudoers.
pub fn privileged_users_from(passwd: &str, group: &str, sudoers: &[String]) -> BTreeSet<String> {
    let users = parse_passwd(passwd);
    let mut out = BTreeSet::new();
    for line in group.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 4 || !PRIVILEGED_GROUPS.contains(&f[0]) {
            continue;
        }
        out.extend(
            f[3].split(',')
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .map(str::to_string),
        );
        if let Ok(gid) = f[2].parse::<u32>() {
            out.extend(
                users
                    .iter()
                    .filter(|u| u.gid == gid)
                    .map(|u| u.name.clone()),
            );
        }
    }
    for content in sudoers {
        out.extend(sudoers_users(content));
    }
    out.remove("root");
    out
}

/// Usuarios con regla propia en sudoers (`deploy ALL=(ALL) NOPASSWD: ALL`).
/// Se saltan `Defaults`, alias, `%grupo`, `#include` y comentarios.
fn sudoers_users(content: &str) -> Vec<String> {
    content
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            let first = line.split_whitespace().next()?;
            if line.starts_with('#')
                || first.starts_with('%')
                || first.starts_with('@')
                || first.starts_with("Defaults")
                || first.ends_with("_Alias")
                || !line.contains('=')
            {
                return None;
            }
            // `a,b ALL=…` vale para los dos.
            Some(first.split(',').map(str::to_string).collect::<Vec<_>>())
        })
        .flatten()
        .filter(|u| {
            !u.is_empty()
                && u.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
        })
        .collect()
}

/// [`privileged_users_from`] con los ficheros del sistema.
pub fn privileged_users() -> BTreeSet<String> {
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    let mut sudoers = vec![read("/etc/sudoers")];
    if let Ok(entries) = std::fs::read_dir("/etc/sudoers.d") {
        for e in entries.flatten() {
            if let Ok(c) = std::fs::read_to_string(e.path()) {
                sudoers.push(c);
            }
        }
    }
    privileged_users_from(&read("/etc/passwd"), &read("/etc/group"), &sudoers)
}

/// Nombre de usuario de un UID (`None` si no está en `/etc/passwd`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn user_name(uid: u32) -> Option<String> {
    read_passwd()
        .into_iter()
        .find(|u| u.uid == uid)
        .map(|u| u.name)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
        mikel:x:1000:1000::/home/mikel:/bin/bash\n\
        deploy:x:1001:1001::/home/deploy:/bin/bash\n\
        dockerino:x:1002:999::/home/dockerino:/bin/sh\n\
        www-data:x:33:33::/var/www:/usr/sbin/nologin\n\
        ana:x:1003:1003::/home/ana:/bin/bash\n";

    #[test]
    fn privilegiados_por_grupo_primario_miembro_y_sudoers() {
        let group = "root:x:0:\nsudo:x:27:mikel\ndocker:x:999:\nwww-data:x:33:\n";
        let sudoers = vec![
            "Defaults env_reset\n%admin ALL=(ALL) ALL\nroot ALL=(ALL:ALL) ALL\n\
             deploy ALL=(ALL) NOPASSWD: ALL\n# ana ALL=(ALL) ALL\n@includedir /etc/sudoers.d\n"
                .to_string(),
        ];
        let p = privileged_users_from(PASSWD, group, &sudoers);
        assert_eq!(
            p.into_iter().collect::<Vec<_>>(),
            vec!["deploy", "dockerino", "mikel"]
        );
    }

    #[test]
    fn shells_de_entrada() {
        assert!(has_login_shell("/bin/bash"));
        assert!(!has_login_shell("/usr/sbin/nologin"));
        assert!(!has_login_shell("/bin/false"));
        assert!(!has_login_shell(""));
    }
}
