mod config;
mod hosts;
mod http;
mod platform;
mod policy;
mod process;
#[cfg(test)]
mod tests;

use config::{read_json_file, EnforcementConfig, GuardianConfig};
use hosts::{cleanup_hosts_file, update_hosts_file};
use http::{start_http_server, SharedState};
use std::fs;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime};

const DEFAULT_PORT: u16 = 48192;

fn perform_cleanup(cleanup_hosts: bool, cleanup_policies: bool) -> i32 {
    let mut exit_code = 0;
    if cleanup_hosts {
        let hp = platform::hosts_path();
        match cleanup_hosts_file(&hp) {
            Ok(true) => {
                platform::flush_dns_cache();
                eprintln!("[OK] Cleaned AmnShield entries from {}", hp.display());
            }
            Ok(false) => {
                eprintln!("[INFO] No AmnShield entries found in {}", hp.display());
            }
            Err(e) => {
                eprintln!("[ERROR] Hosts cleanup failed: {}", e);
                exit_code = 1;
            }
        }
    }
    if cleanup_policies {
        match policy::cleanup_browser_policies() {
            Ok(()) => eprintln!("[OK] Cleaned AmnShield browser policies"),
            Err(e) => {
                eprintln!("[WARNING] Browser policy cleanup issue: {}", e);
                exit_code = 1;
            }
        }
    }
    exit_code
}

fn load_and_apply_config(state: &Arc<Mutex<SharedState>>) {
    let cfg_path = platform::config_path();
    let cfg = if cfg_path.exists() {
        match read_json_file::<GuardianConfig>(&cfg_path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[WARNING] {}", e);
                return;
            }
        }
    } else {
        GuardianConfig::default()
    };

    let active_domains = cfg.active_domains().to_vec();
    match update_hosts_file(&platform::hosts_path(), &active_domains) {
        Ok(true) => {
            platform::flush_dns_cache();
            if active_domains.is_empty() {
                eprintln!("[INFO] Hosts file blocklist cleared");
            } else {
                eprintln!(
                    "[INFO] Hosts file updated ({} active domain entries)",
                    active_domains.len()
                );
            }
        }
        Ok(false) => {}
        Err(e) => eprintln!("[WARNING] Hosts update failed: {}", e),
    }

    let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
    guard.config = cfg;
}

fn load_and_apply_enforcement(state: &Arc<Mutex<SharedState>>) {
    let e_path = platform::enforcement_path();
    let enforced = if e_path.exists() {
        read_json_file::<EnforcementConfig>(&e_path)
            .map(|c| c.extension_enforced)
            .unwrap_or(false)
    } else {
        false
    };

    {
        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
        guard.extension_enforced = enforced;
    }

    if let Err(e) = policy::apply_browser_policies(enforced) {
        eprintln!("[WARNING] Failed applying browser policies: {}", e);
    }
}

fn file_mtime(path: &std::path::Path) -> Option<SystemTime> {
    fs::metadata(path).ok().and_then(|m| m.modified().ok())
}

fn run_daemon() {
    platform::install_signal_handlers();

    let state = Arc::new(Mutex::new(SharedState {
        config: GuardianConfig::default(),
        extension_enforced: false,
        service_mode: platform::service_mode(),
    }));

    load_and_apply_config(&state);
    load_and_apply_enforcement(&state);

    let port = std::env::var("AMNISHIELD_HTTP_PORT")
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(DEFAULT_PORT);

    if let Err(e) = start_http_server(Arc::clone(&state), port) {
        eprintln!("[WARNING] {}", e);
    }

    let cfg_path = platform::config_path();
    let enf_path = platform::enforcement_path();
    let mut last_cfg_mtime = file_mtime(&cfg_path);
    let mut last_enf_mtime = file_mtime(&enf_path);
    let mut tick: u64 = 0;

    eprintln!(
        "[OK] amnishield-guardian started (mode={}, config={})",
        platform::service_mode(),
        cfg_path.display()
    );

    while !platform::is_shutdown_requested() {
        thread::sleep(Duration::from_millis(500));
        tick = tick.wrapping_add(1);

        // Reload config immediately when modified or removed
        let cur_cfg_mtime = file_mtime(&cfg_path);
        if cur_cfg_mtime != last_cfg_mtime || tick % 10 == 0 {
            last_cfg_mtime = cur_cfg_mtime;
            load_and_apply_config(&state);
        }

        // Reload enforcement state when modified or periodically re-assert
        let cur_enf_mtime = file_mtime(&enf_path);
        if cur_enf_mtime != last_enf_mtime || tick % 60 == 0 {
            last_enf_mtime = cur_enf_mtime;
            load_and_apply_enforcement(&state);
        }

        // Process blocking every ~2.5s
        if tick % 5 == 0 {
            let active_apps = {
                let guard = state.lock().unwrap_or_else(|e| e.into_inner());
                guard.config.active_apps().to_vec()
            };
            if !active_apps.is_empty() {
                process::enforce_blocked_apps(&active_apps);
            }
        }
    }

    eprintln!("[INFO] Shutting down amnishield-guardian; cleaning up hosts entries...");
    perform_cleanup(true, false);
}

#[cfg(windows)]
mod win_service {
    use super::{platform, run_daemon};
    use std::ffi::OsString;
    use std::time::Duration;
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};

    const SERVICE_NAME: &str = "AmnShieldGuardian";

    define_windows_service!(ffi_service_main, service_main);

    pub fn run() -> windows_service::Result<()> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
    }

    fn service_main(_args: Vec<OsString>) {
        let status_handle = match service_control_handler::register(
            SERVICE_NAME,
            move |control_event| match control_event {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    platform::request_shutdown();
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            },
        ) {
            Ok(h) => h,
            Err(_) => return,
        };

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });

        run_daemon();

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.iter().any(|a| a == "--cleanup-hosts") {
        std::process::exit(perform_cleanup(true, false));
    }
    if args.iter().any(|a| a == "--cleanup-policies") {
        std::process::exit(perform_cleanup(false, true));
    }
    if args.iter().any(|a| a == "--cleanup-all") {
        std::process::exit(perform_cleanup(true, true));
    }
    if args.iter().any(|a| a == "--run-once") {
        let state = Arc::new(Mutex::new(SharedState {
            config: GuardianConfig::default(),
            extension_enforced: false,
            service_mode: platform::service_mode(),
        }));
        load_and_apply_config(&state);
        load_and_apply_enforcement(&state);
        return;
    }

    #[cfg(windows)]
    if args.iter().any(|a| a == "--service") {
        if let Err(e) = win_service::run() {
            eprintln!("[ERROR] Windows service failed: {}", e);
            std::process::exit(1);
        }
        return;
    }

    run_daemon();
}
