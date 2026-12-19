use std::collections::HashSet;

const PROTECTED_PROCESSES: &[&str] = &[
    // Self
    "amnishield",
    "amnishield-guardian",
    "amnshield_flutter",
    "amnshieldguardian",
    "amnshieldnativehost",
    // Linux core & desktop session
    "systemd",
    "init",
    "kthreadd",
    "dbus-daemon",
    "networkmanager",
    "wpa_supplicant",
    "sshd",
    "xorg",
    "xwayland",
    "wayland",
    "gnome-shell",
    "plasmashell",
    "kwin_x11",
    "kwin_wayland",
    "mutter",
    "gdm",
    "sddm",
    "lightdm",
    "pulseaudio",
    "pipewire",
    "wireplumber",
    "bash",
    "sh",
    "zsh",
    "fish",
    "sudo",
    "pkexec",
    "openvpn",
    "nm-openvpn",
    // Windows core
    "system",
    "smss",
    "csrss",
    "wininit",
    "services",
    "lsass",
    "winlogon",
    "svchost",
    "explorer",
    "dwm",
    "fontdrvhost",
    "taskmgr",
    "conhost",
    "cmd",
    "powershell",
    "pwsh",
];

pub fn normalize_proc_name(raw: &str) -> String {
    let base = raw
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw)
        .to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_string()
}

pub fn is_protected(name: &str) -> bool {
    let norm = normalize_proc_name(name);
    norm.is_empty() || PROTECTED_PROCESSES.contains(&norm.as_str())
}

/// Extracts the full executable basename from a Linux `/proc/<pid>/cmdline` buffer,
/// avoiding the 15-character truncation limit of `/proc/<pid>/comm`.
#[cfg(any(target_os = "linux", test))]
pub fn extract_cmdline_basename(cmdline_bytes: &[u8]) -> Option<String> {
    let first_arg = cmdline_bytes.split(|b| *b == 0).next()?;
    if first_arg.is_empty() {
        return None;
    }
    let s = std::str::from_utf8(first_arg).ok()?;
    let norm = normalize_proc_name(s);
    if norm.is_empty() {
        None
    } else {
        Some(norm)
    }
}

pub fn build_blocked_set(blocked_apps: &[String]) -> HashSet<String> {
    blocked_apps
        .iter()
        .map(|a| normalize_proc_name(a))
        .filter(|a| !a.is_empty() && !is_protected(a))
        .collect()
}

#[cfg(target_os = "linux")]
pub fn enforce_blocked_apps(blocked_apps: &[String]) -> usize {
    use std::fs;
    use std::thread;
    use std::time::Duration;

    let blocked = build_blocked_set(blocked_apps);
    if blocked.is_empty() {
        return 0;
    }

    let self_pid = std::process::id() as i32;
    let mut to_stop: Vec<(i32, String)> = Vec::new();

    let entries = match fs::read_dir("/proc") {
        Ok(e) => e,
        Err(_) => return 0,
    };

    for entry in entries.flatten() {
        let fname = entry.file_name();
        let pid_str = match fname.to_str() {
            Some(s) => s,
            None => continue,
        };
        let pid: i32 = match pid_str.parse() {
            Ok(p) if p > 1 && p != self_pid => p,
            _ => continue,
        };

        let pdir = entry.path();
        let cmdline = fs::read(pdir.join("cmdline")).ok();
        let comm = fs::read_to_string(pdir.join("comm")).ok();

        let matched = cmdline
            .as_deref()
            .and_then(extract_cmdline_basename)
            .filter(|n| !is_protected(n) && blocked.contains(n))
            .or_else(|| {
                comm.as_deref()
                    .map(normalize_proc_name)
                    .filter(|n| !is_protected(n) && blocked.contains(n))
            });

        if let Some(name) = matched {
            to_stop.push((pid, name));
        }
    }

    if to_stop.is_empty() {
        return 0;
    }

    // Graceful SIGTERM first
    let mut killed = 0usize;
    for (pid, name) in &to_stop {
        let rc = unsafe { libc::kill(*pid, libc::SIGTERM) };
        if rc == 0 {
            eprintln!("[INFO] Sent SIGTERM to blocked process '{}' (pid={})", name, pid);
            killed += 1;
        }
    }

    if killed > 0 {
        thread::sleep(Duration::from_millis(500));
        // Escalate stubborn processes to SIGKILL
        for (pid, name) in &to_stop {
            if unsafe { libc::kill(*pid, 0) } == 0 {
                if unsafe { libc::kill(*pid, libc::SIGKILL) } == 0 {
                    eprintln!("[INFO] Escalated SIGKILL for '{}' (pid={})", name, pid);
                }
            }
        }
    }

    killed
}

#[cfg(windows)]
pub fn enforce_blocked_apps(blocked_apps: &[String]) -> usize {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

    let blocked = build_blocked_set(blocked_apps);
    if blocked.is_empty() {
        return 0;
    }

    let mut killed = 0usize;
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return 0;
        }

        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe_name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                let norm = normalize_proc_name(&exe_name);

                if !is_protected(&norm) && blocked.contains(&norm) {
                    let h = OpenProcess(PROCESS_TERMINATE, 0, entry.th32ProcessID);
                    if !h.is_null() {
                        if TerminateProcess(h, 1) != 0 {
                            killed += 1;
                        }
                        CloseHandle(h);
                    }
                }

                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    killed
}

#[cfg(not(any(target_os = "linux", windows)))]
pub fn enforce_blocked_apps(_blocked_apps: &[String]) -> usize {
    0
}
