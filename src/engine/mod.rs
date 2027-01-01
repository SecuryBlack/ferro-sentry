use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use tokio::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub event_type: String,
    pub category: String,
    pub severity: Severity,
    pub timestamp: DateTime<Utc>,
    pub host: String,
    pub agent: String,
    pub module: String,
    pub details: serde_json::Value,
    pub rule_triggered: Option<String>,
}

impl SecurityEvent {
    pub fn signature(&self) -> String {
        // Firma simple para deduplicación. Para reglas donde el conteo en
        // `details` es el dato relevante (no solo si el hallazgo existe),
        // se incluye en la firma — si no, un cambio de 3 a 30 paquetes
        // pendientes se descartaría como duplicado del primer reporte.
        let extra = match self.rule_triggered.as_deref() {
            Some("pending_os_updates") | Some("reboot_required") => format!(
                ":{}:{}:{}",
                self.details
                    .get("total_updates")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0),
                self.details
                    .get("security_updates")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0),
                self.details
                    .get("reboot_required")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
            ),
            // Cada cambio de un fichero es un suceso distinto: sin el hash, una
            // segunda clave añadida en la misma hora se descartaría.
            _ if self.module == "fim" => format!(
                ":{}",
                self.details
                    .get("actual_hash")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
            ),
            _ => String::new(),
        };

        format!(
            "{}:{}:{}:{}{}",
            self.event_type,
            self.module,
            self.host,
            self.rule_triggered.as_deref().unwrap_or("none"),
            extra
        )
    }
}

pub struct EventEngine {
    seen: Mutex<HashSet<String>>,
    hostname: String,
}

impl EventEngine {
    pub fn new() -> Self {
        let hostname = hostname::get()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();

        Self {
            seen: Mutex::new(HashSet::new()),
            hostname,
        }
    }

    pub async fn process(&self, mut event: SecurityEvent) -> Option<SecurityEvent> {
        // Enriquecer
        event.host = self.hostname.clone();
        event.agent = "ferro-sentry".to_string();
        event.timestamp = Utc::now();

        let sig = event.signature();
        let mut seen = self.seen.lock().await;

        if seen.contains(&sig) {
            tracing::debug!(signature = %sig, "Evento duplicado descartado");
            return None;
        }

        // Si es un evento de resolución, desalojar la firma de hallazgo previa
        // para que si la anomalía vuelve a ocurrir en el futuro se vuelva a reportar.
        // Y viceversa: si es un nuevo hallazgo, desalojar la firma de resolución.
        let rule_name = event.rule_triggered.as_deref().unwrap_or("none");
        if event.event_type == "resolved" {
            let finding_prefix = format!("finding:{}:{}:{}", event.module, event.host, rule_name);
            seen.retain(|s| !s.starts_with(&finding_prefix));
        } else if event.event_type == "finding" {
            let resolved_prefix = format!("resolved:{}:{}:{}", event.module, event.host, rule_name);
            seen.retain(|s| !s.starts_with(&resolved_prefix));
        }

        seen.insert(sig);

        // TODO: throttling, scoring más avanzado
        Some(event)
    }

    /// Reinicia el caché de deduplicación de escaneo periódico para auditorías de postura
    /// (puertos, firewall, SSH, etc.), preservando solo eventos basados en logs continuos (auth_monitor).
    /// Esto permite que cada ciclo horario refresque el estado activo hacia el backend.
    pub async fn reset_scan_cache(&self) {
        let mut seen = self.seen.lock().await;
        seen.retain(|s| s.contains(":auth_monitor:"));
    }

    pub async fn build_event(
        &self,
        event_type: &str,
        category: &str,
        severity: Severity,
        module: &str,
        details: serde_json::Value,
        rule: Option<&str>,
    ) -> SecurityEvent {
        SecurityEvent {
            event_type: event_type.to_string(),
            category: category.to_string(),
            severity,
            timestamp: Utc::now(),
            host: self.hostname.clone(),
            agent: "ferro-sentry".to_string(),
            module: module.to_string(),
            details,
            rule_triggered: rule.map(|s| s.to_string()),
        }
    }

    /// Señala que una regla que antes disparaba un hallazgo ya no aplica
    /// (p.ej. `pending_os_updates` cuando `total_updates` vuelve a 0).
    ///
    /// Sin esto, un módulo nunca vuelve a mandar nada para esa regla en
    /// cuanto la condición desaparece — no hay ningún evento que decirle a
    /// `api-internal` "esto ya no está pasando", así que el hallazgo activo
    /// se queda huérfano en la base de datos para siempre, mostrando datos
    /// de hace semanas aunque el estado real ya haya cambiado. `event_type:
    /// "resolved"` le dice al backend que cierre el hallazgo abierto para
    /// (module, rule) en vez de crear/actualizar uno.
    #[allow(dead_code)]
    pub async fn build_resolved_event(&self, module: &str, rule: &str) -> SecurityEvent {
        self.build_event(
            "resolved",
            "posture",
            Severity::Info,
            module,
            serde_json::json!({}),
            Some(rule),
        )
        .await
    }
}
