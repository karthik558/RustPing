use std::path::Path;
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use rocket::http::{CookieJar, Status};
use rocket::serde::json::Json;
use rocket::State;
use serde::{Deserialize, Serialize};

use crate::{Database, ManageSettings};

const RESTART: u8 = 75;
const CLEAN_RESTART: u8 = 76;

pub struct RestartState {
    managed: bool,
    instance: String,
    started_at_utc: String,
    requested: AtomicU8,
    rollback: bool,
}

impl Default for RestartState {
    fn default() -> Self {
        Self {
            managed: false,
            instance: uuid::Uuid::new_v4().to_string(),
            started_at_utc: chrono::Utc::now().to_rfc3339(),
            requested: AtomicU8::new(0),
            rollback: false,
        }
    }
}

impl RestartState {
    pub fn from_launcher() -> Self {
        Self {
            managed: std::env::var("RUSTPING_MANAGED_RESTART").as_deref() == Ok("1"),
            rollback: std::env::var("RUSTPING_RESTART_RESULT").as_deref() == Ok("rollback"),
            ..Self::default()
        }
    }

    pub fn monitoring_summary(&self) -> serde_json::Value {
        serde_json::json!({
            "started_at_utc": self.started_at_utc,
            "managed": self.managed,
            "status": if self.requested.load(Ordering::Acquire) != 0 {
                "restarting"
            } else if self.rollback {
                "previous build restored"
            } else {
                "online"
            }
        })
    }

    pub fn exit_code(&self) -> ExitCode {
        ExitCode::from(self.requested.load(Ordering::Acquire))
    }
}

#[derive(Deserialize)]
pub struct RestartRequest {
    clean: bool,
}

#[derive(Serialize)]
pub struct RestartStatus {
    managed: bool,
    instance: String,
    restarting: bool,
    rollback: bool,
    alert_hold_seconds: u64,
}

fn admin_session(auth: &ManageSettings, cookies: &CookieJar<'_>) -> Result<(), Status> {
    if auth.0.role.is_admin() && cookies.get("auth").is_some() {
        Ok(())
    } else {
        Err(Status::Forbidden)
    }
}

impl RestartState {
    fn status(&self, db: &Database) -> Json<RestartStatus> {
        Json(RestartStatus {
            managed: self.managed,
            instance: self.instance.clone(),
            restarting: self.requested.load(Ordering::Acquire) != 0,
            rollback: self.rollback,
            alert_hold_seconds: db.startup_alerts.remaining_seconds(),
        })
    }
}

#[rocket::get("/api/system/reboot")]
pub fn restart_status(
    auth: ManageSettings,
    cookies: &CookieJar<'_>,
    state: &State<RestartState>,
    db: &State<Database>,
) -> Result<Json<RestartStatus>, Status> {
    admin_session(&auth, cookies)?;
    Ok(state.status(db))
}

#[rocket::post("/api/system/reboot", format = "json", data = "<request>")]
pub fn request_restart(
    auth: ManageSettings,
    cookies: &CookieJar<'_>,
    request: Json<RestartRequest>,
    state: &State<RestartState>,
    db: &State<Database>,
    shutdown: rocket::Shutdown,
) -> Result<(Status, Json<RestartStatus>), Status> {
    admin_session(&auth, cookies)?;
    if !state.managed {
        return Err(Status::ServiceUnavailable);
    }
    let code = if request.clean {
        CLEAN_RESTART
    } else {
        RESTART
    };
    state
        .requested
        .compare_exchange(0, code, Ordering::AcqRel, Ordering::Acquire)
        .map_err(|_| Status::Conflict)?;
    eprintln!(
        "[RustPing] {} requested. Shutting down the server.",
        if request.clean {
            "Clean reboot"
        } else {
            "Reboot"
        }
    );
    let _ = db.log_audit(
        &auth.0.email,
        "RESTART_RUSTPING",
        if request.clean {
            "Clean and reboot"
        } else {
            "Reboot"
        },
    );
    rocket::tokio::spawn(async move {
        // Give the accepted response time to reach the browser before draining requests.
        rocket::tokio::time::sleep(Duration::from_millis(250)).await;
        shutdown.notify();
    });
    Ok((Status::Accepted, state.status(db)))
}

pub fn log_ready() -> rocket::fairing::AdHoc {
    rocket::fairing::AdHoc::on_liftoff("Report server readiness", |rocket| {
        Box::pin(async move {
            if let Some(state) = rocket.state::<RestartState>() {
                let outcome = if state.rollback {
                    "Previous build restored"
                } else {
                    "Online"
                };
                if let Some(db) = rocket.state::<Database>() {
                    if let Err(error) =
                        db.record_monitor_start(&state.instance, &state.started_at_utc, outcome)
                    {
                        log::warn!("Could not record server start: {error}");
                    }
                }
                if state.managed {
                    let port = rocket.config().port;
                    let build = if state.rollback {
                        "Previous build"
                    } else {
                        "Server"
                    };
                    eprintln!(
                        "[RustPing] {build} online on port {port}. Startup alert hold is active."
                    );
                }
            }
        })
    })
}

/// Runs outside Cargo's target directory so Windows can replace the exited server binary.
pub fn supervise(binary: &Path) -> ExitCode {
    let Ok(supervisor) = std::env::current_exe() else {
        return ExitCode::FAILURE;
    };
    let Some(staging) = supervisor.parent() else {
        return ExitCode::FAILURE;
    };
    let fallback = staging.join(if cfg!(windows) {
        "previous.exe"
    } else {
        "previous"
    });
    let mut active_binary = binary;
    let mut rollback = false;
    let mut rebuilt = false;

    loop {
        let started = std::time::Instant::now();
        let status = Command::new(active_binary)
            .env("RUSTPING_MANAGED_RESTART", "1")
            .env(
                "RUSTPING_RESTART_RESULT",
                if rollback { "rollback" } else { "ready" },
            )
            .status();
        let code = match status {
            Ok(status)
                if rebuilt
                    && matches!(status.code(), Some(1 | 101))
                    && started.elapsed() < Duration::from_secs(30)
                    && fallback.is_file() =>
            {
                eprintln!("The new server could not start. Starting the previous executable.");
                active_binary = &fallback;
                rollback = true;
                rebuilt = false;
                continue;
            }
            Ok(status) => status
                .code()
                .and_then(|code| u8::try_from(code).ok())
                .unwrap_or(1),
            Err(error) => {
                eprintln!("Could not start RustPing: {error}");
                return ExitCode::FAILURE;
            }
        };
        if code != RESTART && code != CLEAN_RESTART {
            return ExitCode::from(code);
        }

        if active_binary != fallback && std::fs::copy(active_binary, &fallback).is_err() {
            eprintln!("Could not stage a fallback build. Restarting the existing binary.");
            rollback = true;
            continue;
        }
        eprintln!("[RustPing] Server stopped.");
        let clean_ok = code != CLEAN_RESTART || {
            eprintln!("[RustPing] Clearing the Cargo build cache.");
            cargo(&["clean", "--target-dir", "target"])
        };
        let build_args = ["build", "--locked", "--release", "--target-dir", "target"];
        let mut offline_args = build_args.to_vec();
        offline_args.push("--offline");
        if clean_ok {
            eprintln!("[RustPing] Building the release executable.");
        }
        if clean_ok
            && (cargo(&offline_args) || {
                eprintln!(
                    "[RustPing] Offline build failed. Retrying with dependency downloads enabled."
                );
                cargo(&build_args)
            })
        {
            eprintln!("[RustPing] Build complete. Starting the server.");
            active_binary = binary;
            rollback = false;
            rebuilt = true;
        } else {
            eprintln!("RustPing rebuild failed. Starting the previous executable.");
            active_binary = &fallback;
            rollback = true;
            rebuilt = false;
        }
    }
}

fn cargo(args: &[&str]) -> bool {
    Command::new("cargo")
        .args(args)
        .status()
        .is_ok_and(|status| status.success())
}
