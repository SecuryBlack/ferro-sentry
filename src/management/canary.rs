//! `canary_deploy`, `canary_list` y `canary_remove`: los ficheros señuelo
//! de CAN-FILE (la vigilancia está en `modules::canary`).

#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use crate::modules::canary;
use sb_agent_core::command_intake::CommandOutcome;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct DeployPayload {
    #[serde(default)]
    files: Vec<canary::DeployFile>,
}

#[derive(Debug, Deserialize)]
struct RemovePayload {
    #[serde(default)]
    paths: Vec<String>,
}

pub async fn handle_deploy(payload: serde_json::Value) -> CommandOutcome {
    #[cfg(target_os = "linux")]
    {
        let req: DeployPayload = match serde_json::from_value(payload) {
            Ok(p) => p,
            Err(_) => return CommandOutcome::failed("Datos de señuelos no válidos.".to_string()),
        };
        if req.files.is_empty() {
            return CommandOutcome::failed("No hay señuelos que desplegar.".to_string());
        }
        tokio::task::spawn_blocking(move || {
            let res = canary::deploy(req.files);
            if res.deployed.is_empty() {
                let why = res
                    .skipped
                    .iter()
                    .map(|s| format!("{}: {}", s.path, s.reason))
                    .collect::<Vec<_>>()
                    .join("; ");
                return CommandOutcome::failed(format!(
                    "No se ha desplegado ningún señuelo. {why}"
                ));
            }
            CommandOutcome::ok(serde_json::to_string(&res).unwrap_or_default())
        })
        .await
        .unwrap_or_else(|e| CommandOutcome::failed(format!("task panicked: {e}")))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = payload;
        CommandOutcome::failed("Los señuelos solo funcionan en Linux.".to_string())
    }
}

pub async fn handle_list() -> CommandOutcome {
    let list = canary::list();
    CommandOutcome::ok(canary::list_json(&list).to_string())
}

pub async fn handle_remove(payload: serde_json::Value) -> CommandOutcome {
    #[cfg(target_os = "linux")]
    {
        let req: RemovePayload = match serde_json::from_value(payload) {
            Ok(p) => p,
            Err(_) => return CommandOutcome::failed("Datos de señuelos no válidos.".to_string()),
        };
        if req.paths.is_empty() {
            return CommandOutcome::failed("No hay señuelos que quitar.".to_string());
        }
        tokio::task::spawn_blocking(move || {
            let res = canary::remove(&req.paths);
            CommandOutcome::ok(serde_json::to_string(&res).unwrap_or_default())
        })
        .await
        .unwrap_or_else(|e| CommandOutcome::failed(format!("task panicked: {e}")))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = payload;
        CommandOutcome::failed("Los señuelos solo funcionan en Linux.".to_string())
    }
}
