use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardianConfig {
    #[serde(default)]
    pub banned_apps: Vec<String>,
    #[serde(default)]
    pub banned_domains: Vec<String>,
    #[serde(default)]
    pub custom_domains: Vec<String>,
    #[serde(default)]
    pub focus_mode_active: bool,
    #[serde(default = "default_true")]
    pub web_filter_enabled: bool,
    #[serde(default = "default_true")]
    pub app_blocker_enabled: bool,
    #[serde(default = "default_true")]
    pub adult_pack_active: bool,
    #[serde(default)]
    pub social_pack_active: bool,
}

impl Default for GuardianConfig {
    fn default() -> Self {
        Self {
            banned_apps: Vec::new(),
            banned_domains: Vec::new(),
            custom_domains: Vec::new(),
            focus_mode_active: false,
            web_filter_enabled: true,
            app_blocker_enabled: true,
            adult_pack_active: true,
            social_pack_active: false,
        }
    }
}

impl GuardianConfig {
    /// Domains are only actively written to the hosts file when BOTH focus mode
    /// and the web filter toggle are enabled. Turning off either cleans up hosts.
    pub fn active_domains(&self) -> &[String] {
        if self.focus_mode_active && self.web_filter_enabled {
            &self.banned_domains
        } else {
            &[]
        }
    }

    /// Apps are only blocked when BOTH focus mode and the app blocker toggle are on.
    pub fn active_apps(&self) -> &[String] {
        if self.focus_mode_active && self.app_blocker_enabled {
            &self.banned_apps
        } else {
            &[]
        }
    }

    /// Merge updated custom domains while preserving pack domains.
    pub fn replace_custom_domains(&mut self, new_custom: Vec<String>) {
        let old_custom_set: HashSet<String> = self
            .custom_domains
            .iter()
            .map(|d| d.trim().to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        let new_custom_clean: Vec<String> = new_custom
            .into_iter()
            .map(|d| d.trim().to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        let new_custom_set: HashSet<String> = new_custom_clean.iter().cloned().collect();

        let mut merged = Vec::new();
        let mut seen = HashSet::new();

        for d in &self.banned_domains {
            let lower = d.trim().to_ascii_lowercase();
            if lower.is_empty() {
                continue;
            }
            if old_custom_set.contains(&lower) && !new_custom_set.contains(&lower) {
                continue;
            }
            if seen.insert(lower.clone()) {
                merged.push(lower);
            }
        }
        for d in &new_custom_clean {
            if seen.insert(d.clone()) {
                merged.push(d.clone());
            }
        }

        self.custom_domains = new_custom_clean;
        self.banned_domains = merged;
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EnforcementConfig {
    #[serde(default)]
    pub extension_enforced: bool,
}

pub fn read_json_file<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed reading {}: {}", path.display(), e))?;
    serde_json::from_str(&raw).map_err(|e| format!("Failed parsing {}: {}", path.display(), e))
}

/// Atomically writes UTF-8 content to `target` via a sibling temp file + fsync + rename.
/// On Unix, `rename` replaces `target` atomically without deleting it first.
pub fn atomic_write_bytes(target: &Path, content: &[u8]) -> Result<(), String> {
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating dir {}: {}", parent.display(), e))?;
        }
    }

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("amnishield");
    let tmp_path = target.with_file_name(format!(".{}.{}.tmp", file_name, std::process::id()));

    {
        let mut f = File::create(&tmp_path)
            .map_err(|e| format!("Failed creating temp {}: {}", tmp_path.display(), e))?;
        f.write_all(content)
            .map_err(|e| format!("Failed writing temp {}: {}", tmp_path.display(), e))?;
        f.sync_all()
            .map_err(|e| format!("Failed syncing temp {}: {}", tmp_path.display(), e))?;
    }

    #[cfg(windows)]
    {
        // On Windows, std::fs::rename may fail if target exists across some filesystems,
        // though Rust's implementation uses MoveFileExW(MOVEFILE_REPLACE_EXISTING).
        if let Err(e) = fs::rename(&tmp_path, target) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "Failed replacing {} with {}: {}",
                target.display(),
                tmp_path.display(),
                e
            ));
        }
    }

    #[cfg(not(windows))]
    {
        if let Err(e) = fs::rename(&tmp_path, target) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "Failed renaming {} -> {}: {}",
                tmp_path.display(),
                target.display(),
                e
            ));
        }
    }

    Ok(())
}

pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let encoded = serde_json::to_vec_pretty(value)
        .map_err(|e| format!("Failed serializing JSON for {}: {}", path.display(), e))?;
    atomic_write_bytes(path, &encoded)
}
