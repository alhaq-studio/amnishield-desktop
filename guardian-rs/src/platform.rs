use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

pub static SHUTDOWN_FLAG: AtomicBool = AtomicBool::new(false);

pub fn config_dir() -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(r"C:\ProgramData\AmnShield")
    }
    #[cfg(target_os = "linux")]
    {
        PathBuf::from("/etc/amnishield")
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        PathBuf::from("/tmp/amnishield")
    }
}

pub fn config_path() -> PathBuf {
    if let Ok(p) = std::env::var("AMNISHIELD_CONFIG_PATH") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    config_dir().join("config.json")
}

pub fn enforcement_path() -> PathBuf {
    if let Ok(p) = std::env::var("AMNISHIELD_ENFORCEMENT_PATH") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    config_dir().join("enforcement.json")
}

pub fn hosts_path() -> PathBuf {
    if let Ok(p) = std::env::var("AMNISHIELD_HOSTS_PATH") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    #[cfg(windows)]
    {
        PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/etc/hosts")
    }
}

pub fn service_mode() -> &'static str {
    #[cfg(windows)]
    {
        "windows_rust_service"
    }
    #[cfg(target_os = "linux")]
    {
        "linux_systemd_rust"
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        "rust_daemon"
    }
}

pub fn flush_dns_cache() {
    #[cfg(windows)]
    {
        extern "system" {
            fn DnsFlushResolverCache() -> i32;
        }
        unsafe {
            let _ = DnsFlushResolverCache();
        }
    }
    #[cfg(target_os = "linux")]
    {
        // Best-effort flush if systemd-resolved is active; ignore errors on non-resolved hosts.
        let _ = std::process::Command::new("resolvectl")
            .arg("flush-caches")
            .status();
    }
}

#[cfg(unix)]
extern "C" fn handle_unix_signal(_sig: libc::c_int) {
    SHUTDOWN_FLAG.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
pub fn install_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGTERM, handle_unix_signal as *const () as usize);
        libc::signal(libc::SIGINT, handle_unix_signal as *const () as usize);
    }
}

#[cfg(not(unix))]
pub fn install_signal_handlers() {}

#[cfg(windows)]
pub fn request_shutdown() {
    SHUTDOWN_FLAG.store(true, Ordering::SeqCst);
}

pub fn is_shutdown_requested() -> bool {
    SHUTDOWN_FLAG.load(Ordering::SeqCst)
}
