#![allow(clippy::result_large_err)]

mod config;
mod engine;
mod management;
mod modules;
mod output;

use engine::EventEngine;
use output::{direct::DirectOutput, local_file::LocalFileOutput, sb_agent::SbAgentOutput, Output};
use std::sync::Arc;

async fn run(mut shutdown: tokio::sync::oneshot::Receiver<()>) {
    // Config se carga antes que logging (al revés que antes) porque
    // cfg.log_level ahora sí se usa de verdad como nivel por defecto —
    // previamente init_logging("info") se llamaba primero con un nivel fijo
    // y log_level se cargaba después sin aplicarse nunca a nada.
    let cfg = match config::Config::load() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[ferro-sentry] Fallo al cargar la configuración: {}", e);
            std::process::exit(1);
        }
    };

    let log_dir = sb_agent_core::config::default_config_path("ferro-sentry")
        .parent()
        .expect("config path always has a parent")
        .to_path_buf();
    sb_agent_core::logging::init("ferro-sentry", &log_dir, &cfg.log_level);

    tracing::info!(mode = %cfg.mode, version = %cfg.version, log_level = %cfg.log_level, "Ferro-Sentry iniciando");

    let status_handle =
        sb_agent_core::status::StatusHandle::new("ferro-sentry", env!("CARGO_PKG_VERSION"));
    sb_agent_core::status::spawn_server(
        status_handle.clone(),
        sb_agent_core::status::default_socket_path("ferro-sentry"),
    );
    status_handle.set_state("running");

    // Compartido con `management::commands`: `allow_remote_os_upgrade` deja
    // de ser un valor capturado una sola vez al arrancar — `os_upgrade` lo
    // relee en cada ejecución, así que el comando
    // `set_allow_remote_os_upgrade` puede cambiarlo en caliente sin
    // necesitar reiniciar el proceso. `last_scan_unix` viaja igual para que
    // ambos puntos que tocan el status socket puedan republicar el JSON
    // completo (`set_details` reemplaza, no hace merge) sin pisarse el uno
    // al otro.
    let allow_remote_os_upgrade = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(
        cfg.allow_remote_os_upgrade,
    ));
    let last_scan_unix = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    management::commands::publish_status_details(
        &status_handle,
        &allow_remote_os_upgrade,
        &last_scan_unix,
    );

    let command_registry = sb_agent_core::command_intake::CommandRegistry::new();
    management::commands::register(
        &command_registry,
        allow_remote_os_upgrade.clone(),
        status_handle.clone(),
        last_scan_unix.clone(),
    );
    sb_agent_core::command_intake::spawn_server(
        command_registry,
        sb_agent_core::command_intake::default_socket_path("ferro-sentry"),
        sb_agent_core::command_intake::SigningContext {
            server_token: cfg.token.clone(),
            target_agent: "ferrosentry".into(),
        },
    );

    // Iniciar chequeo diario de actualizaciones en segundo plano.
    // Mismo STARTUP_DELAY (60s) que ya tenía FerroSentry — coincide con
    // OxiPulse, no con los 300s de nexus-agent (ese fue el drift original
    // que motivó mover esto a sb-agent-core).
    sb_agent_core::updater::start_daily_check(sb_agent_core::updater::UpdaterConfig::new(
        "securyblack",
        "ferro-sentry",
        "ferro-sentry",
        env!("CARGO_PKG_VERSION"),
    ));

    // Crear output según modo
    let output: Arc<dyn Output> = match cfg.mode.as_str() {
        "direct" => Arc::new(DirectOutput::new(&cfg.api_url, &cfg.token)),
        "agent" | "local_agent" => Arc::new(SbAgentOutput::new()),
        _ => Arc::new(LocalFileOutput::new(&cfg.local_file_path)),
    };

    let engine = Arc::new(EventEngine::new());
    tokio::spawn(live_watch(engine.clone(), output.clone()));
    // Estado del agente (señuelos, cuarentena) solo para root.
    #[cfg(target_os = "linux")]
    management::sys::secure_state_dir();
    // Señuelos (CAN-FILE): fanotify/inotify en su propio hilo.
    #[cfg(target_os = "linux")]
    modules::canary::spawn(engine.clone(), output.clone());
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(3600)); // Escaneo cada hora

    loop {
        tokio::select! {
            _ = interval.tick() => {
                tracing::info!("Iniciando escaneos de seguridad...");
                engine.reset_scan_cache().await;

                // ─── Port Scanner (Fase 1) ───
                tracing::info!("Ejecutando Port Scanner…");
                match modules::port_scanner::scan(&engine).await {
                    Ok(findings) => {
                        tracing::info!(count = findings.len(), "Port Scanner completado");
                        for event in findings {
                            if let Some(event) = engine.process(event).await {
                                if let Err(e) = output.send(event).await {
                                    tracing::error!(error = %e, "Error enviando evento de Port Scanner");
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "Port Scanner falló");
                    }
                }

                // ─── DB Exposure (bases de datos sin contraseña) ───
                tracing::info!("Ejecutando DB Exposure…");
                match modules::db_exposure::scan(&engine).await {
                    Ok(findings) => {
                        tracing::info!(count = findings.len(), "DB Exposure completado");
                        for event in findings {
                            if let Some(event) = engine.process(event).await {
                                if let Err(e) = output.send(event).await {
                                    tracing::error!(error = %e, "Error enviando evento de DB Exposure");
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "DB Exposure falló");
                    }
                }

                // ─── Vulnerability Scanner (Fase 1/3) ───
                tracing::info!("Ejecutando Vulnerability Scanner…");
                match modules::vuln_scanner::scan(&engine).await {
                    Ok(findings) => {
                        tracing::info!(count = findings.len(), "Vulnerability Scanner completado");
                        for event in findings {
                            if let Some(event) = engine.process(event).await {
                                if let Err(e) = output.send(event).await {
                                    tracing::error!(error = %e, "Error enviando evento de Vulnerability Scanner");
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "Vulnerability Scanner falló");
                    }
                }

                // ─── SSH Auditor ───
                tracing::info!("Ejecutando SSH Auditor…");
                match modules::ssh_auditor::scan(&engine).await {
                    Ok(findings) => {
                        tracing::info!(count = findings.len(), "SSH Auditor completado");
                        for event in findings {
                            if let Some(event) = engine.process(event).await {
                                if let Err(e) = output.send(event).await {
                                    tracing::error!(error = %e, "Error enviando evento de SSH Auditor");
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "SSH Auditor falló");
                    }
                }

                // ─── File Integrity Monitor (FIM) ───
                tracing::info!("Ejecutando File Integrity Monitor (FIM)…");
                match modules::fim::scan(&engine).await {
                    Ok(findings) => {
                        tracing::info!(count = findings.len(), "FIM completado");
                        for event in findings {
                            if let Some(event) = engine.process(event).await {
                                if let Err(e) = output.send(event).await {
                                    tracing::error!(error = %e, "Error enviando evento de FIM");
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "FIM falló");
                    }
                }

                // ─── Permission Auditor ───
                tracing::info!("Ejecutando Permission Auditor…");
                match modules::permission_auditor::scan(&engine).await {
                    Ok(findings) => {
                        tracing::info!(count = findings.len(), "Permission Auditor completado");
                        for event in findings {
                            if let Some(event) = engine.process(event).await {
                                if let Err(e) = output.send(event).await {
                                    tracing::error!(error = %e, "Error enviando evento de Permission Auditor");
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "Permission Auditor falló");
                    }
                }

                // ─── Persistence Hunter ───
                tracing::info!("Ejecutando Persistence Hunter…");
                match modules::persistence_hunter::scan(&engine).await {
                    Ok(findings) => {
                        tracing::info!(count = findings.len(), "Persistence Hunter completado");
                        for event in findings {
                            if let Some(event) = engine.process(event).await {
                                if let Err(e) = output.send(event).await {
                                    tracing::error!(error = %e, "Error enviando evento de Persistence Hunter");
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "Persistence Hunter falló");
                    }
                }

                // ─── Process Sentinel ───
                tracing::info!("Ejecutando Process Sentinel…");
                match modules::process_sentinel::scan(&engine).await {
                    Ok(findings) => {
                        tracing::info!(count = findings.len(), "Process Sentinel completado");
                        for event in findings {
                            if let Some(event) = engine.process(event).await {
                                if let Err(e) = output.send(event).await {
                                    tracing::error!(error = %e, "Error enviando evento de Process Sentinel");
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "Process Sentinel falló");
                    }
                }

                // ─── Firewall Auditor ───
                tracing::info!("Ejecutando Firewall Auditor…");
                match modules::firewall_auditor::scan(&engine).await {
                    Ok(findings) => {
                        tracing::info!(count = findings.len(), "Firewall Auditor completado");
                        for event in findings {
                            if let Some(event) = engine.process(event).await {
                                if let Err(e) = output.send(event).await {
                                    tracing::error!(error = %e, "Error enviando evento de Firewall Auditor");
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "Firewall Auditor falló");
                    }
                }

                // ─── Intrusion Prevention Auditor (fail2ban/CrowdSec) ───
                tracing::info!("Ejecutando Intrusion Prevention Auditor…");
                match modules::intrusion_prevention_auditor::scan(&engine).await {
                    Ok(findings) => {
                        tracing::info!(count = findings.len(), "Intrusion Prevention Auditor completado");
                        for event in findings {
                            if let Some(event) = engine.process(event).await {
                                if let Err(e) = output.send(event).await {
                                    tracing::error!(error = %e, "Error enviando evento de Intrusion Prevention Auditor");
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "Intrusion Prevention Auditor falló");
                    }
                }

                // ─── Auth Monitor (intentos de login fallidos) ───
                tracing::info!("Ejecutando Auth Monitor…");
                match modules::auth_monitor::scan(&engine).await {
                    Ok(findings) => {
                        tracing::info!(count = findings.len(), "Auth Monitor completado");
                        for event in findings {
                            if let Some(event) = engine.process(event).await {
                                if let Err(e) = output.send(event).await {
                                    tracing::error!(error = %e, "Error enviando evento de Auth Monitor");
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "Auth Monitor falló");
                    }
                }

                // ─── Secrets Auditor (secretos en claro en el disco) ───
                tracing::info!("Ejecutando Secrets Auditor…");
                match modules::secrets_auditor::scan(&engine).await {
                    Ok(findings) => {
                        tracing::info!(count = findings.len(), "Secrets Auditor completado");
                        for event in findings {
                            if let Some(event) = engine.process(event).await {
                                if let Err(e) = output.send(event).await {
                                    tracing::error!(error = %e, "Error enviando evento de Secrets Auditor");
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "Secrets Auditor falló");
                    }
                }

                // ─── Data Hygiene (volcados y copias olvidados) ───
                tracing::info!("Ejecutando Data Hygiene…");
                match modules::data_hygiene::scan(&engine).await {
                    Ok(findings) => {
                        tracing::info!(count = findings.len(), "Data Hygiene completado");
                        for event in findings {
                            if let Some(event) = engine.process(event).await {
                                if let Err(e) = output.send(event).await {
                                    tracing::error!(error = %e, "Error enviando evento de Data Hygiene");
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "Data Hygiene falló");
                    }
                }

                // ─── SSL/TLS Auditor ───
                tracing::info!("Ejecutando SSL/TLS Auditor…");
                match modules::ssl_auditor::scan(&engine).await {
                    Ok(findings) => {
                        tracing::info!(count = findings.len(), "SSL/TLS Auditor completado");
                        for event in findings {
                            if let Some(event) = engine.process(event).await {
                                if let Err(e) = output.send(event).await {
                                    tracing::error!(error = %e, "Error enviando evento de SSL/TLS Auditor");
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "SSL/TLS Auditor falló");
                    }
                }

                tracing::info!("Escaneos de seguridad completados exitosamente");
                last_scan_unix.store(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0),
                    std::sync::atomic::Ordering::Relaxed,
                );
                management::commands::publish_status_details(&status_handle, &allow_remote_os_upgrade, &last_scan_unix);
            }
            _ = &mut shutdown => {
                tracing::info!("Señal de apagado recibida, deteniendo Ferro-Sentry");
                status_handle.set_state("stopping");
                break;
            }
        }
    }
}

/// Cada cuánto se revisan los ficheros críticos y lo nuevo de `auth.log`.
const LIVE_SECS: u64 = 10;

/// Tiempo real sin dependencias: FIM y AUTH-002 cada `LIVE_SECS`. Las dos
/// pasadas son incrementales (hash de una docena de ficheros pequeños y los
/// bytes nuevos del log), así que el coste es despreciable. En su propia tarea
/// para que el escaneo horario, que tarda minutos, no lo retrase.
async fn live_watch(engine: Arc<EventEngine>, output: Arc<dyn Output>) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(LIVE_SECS));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        let results = [
            ("FIM", modules::fim::scan(&engine).await),
            (
                "Auth Monitor",
                modules::auth_monitor::scan_live(&engine).await,
            ),
        ];
        for (name, result) in results {
            match result {
                Ok(findings) => {
                    for event in findings {
                        if let Some(event) = engine.process(event).await {
                            tracing::info!(module = name, rule = ?event.rule_triggered, "Hallazgo en tiempo real");
                            if let Err(e) = output.send(event).await {
                                tracing::error!(error = %e, module = name, "Error enviando evento en tiempo real");
                            }
                        }
                    }
                }
                Err(e) => tracing::error!(error = %e, module = name, "Pasada en tiempo real falló"),
            }
        }
    }
}

fn check_version_arg() {
    sb_agent_core::cli::dispatch_common_args(
        "ferro-sentry",
        "ferro-sentry",
        env!("CARGO_PKG_VERSION"),
    );
}

#[cfg(windows)]
fn main() {
    check_version_arg();
    // ERROR_FAILED_SERVICE_CONTROLLER_CONNECT (1063): process was not started
    // by the SCM, so run in console mode instead.
    match sb_agent_core::service::windows::run_service("FerroSentry", run) {
        Ok(_) => {}
        Err(e) if sb_agent_core::service::windows::is_not_started_by_scm(&e) => {
            sb_agent_core::service::run_console(run);
        }
        Err(e) => {
            eprintln!("[ferro-sentry] service error: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(not(windows))]
fn main() {
    check_version_arg();
    sb_agent_core::service::run_console(run);
}
