use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};

pub const CHROME_EXTENSION_ID: &str = "llbdoeiphjhnjlohogddiignodbmlomo";
pub const CHROME_UPDATE_URL: &str = "https://clients2.google.com/service/update2/crx";
pub const EDGE_EXTENSION_ID: &str = "efdpcgkjbapgkncdgnimpeddblnhbaac";
pub const EDGE_UPDATE_URL: &str = "https://edge.microsoft.com/extensionwebstorebase/v1/crx";
pub const LEGACY_AMNGAZE_CHROME_ID: &str = "opchbfkgkhchldkjhkcjhijogldbflna";

/// Merges or removes a single extension policy inside a Chromium `ExtensionSettings` JSON object,
/// preserving any unrelated corporate or accountability extensions.
/// Returns `None` when the resulting map is empty so callers can delete the file/value cleanly.
pub fn merge_extension_settings_json(
    existing_json: Option<&str>,
    extension_id: &str,
    update_url: &str,
    enforce: bool,
    legacy_remove_ids: &[&str],
) -> Option<String> {
    let mut map: Map<String, Value> = existing_json
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
        .and_then(|v| match v {
            Value::Object(m) => Some(m),
            _ => None,
        })
        .unwrap_or_default();

    for legacy in legacy_remove_ids {
        map.remove(*legacy);
    }

    if enforce {
        map.insert(
            extension_id.to_string(),
            json!({
                "installation_mode": "force_installed",
                "update_url": update_url,
                "toolbar_pin": "force_pinned"
            }),
        );
    } else {
        map.remove(extension_id);
    }

    if map.is_empty() {
        None
    } else {
        serde_json::to_string_pretty(&Value::Object(map)).ok()
    }
}

/// Applies/removes a single managed policy JSON file (used on Linux for Chrome, Chromium, Edge).
#[cfg(any(target_os = "linux", test))]
pub fn update_chromium_managed_policy_file(
    path: &Path,
    extension_id: &str,
    update_url: &str,
    enforce: bool,
    legacy_remove_ids: &[&str],
) -> Result<(), String> {
    if !enforce && !path.exists() {
        return Ok(());
    }

    let mut root: Map<String, Value> = if path.exists() {
        fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .and_then(|v| match v {
                Value::Object(m) => Some(m),
                _ => None,
            })
            .unwrap_or_default()
    } else {
        Map::new()
    };

    let existing_ext_json = root
        .get("ExtensionSettings")
        .and_then(|v| serde_json::to_string(v).ok());

    match merge_extension_settings_json(
        existing_ext_json.as_deref(),
        extension_id,
        update_url,
        enforce,
        legacy_remove_ids,
    ) {
        Some(merged_json) => {
            let parsed: Value = serde_json::from_str(&merged_json)
                .map_err(|e| format!("Failed re-parsing merged policy: {}", e))?;
            root.insert("ExtensionSettings".to_string(), parsed);
        }
        None => {
            root.remove("ExtensionSettings");
        }
    }

    if enforce {
        root.insert("IncognitoModeAvailability".to_string(), json!(1));
        root.insert("BrowserGuestModeEnabled".to_string(), json!(false));
    } else {
        root.remove("IncognitoModeAvailability");
        root.remove("BrowserGuestModeEnabled");
    }

    if root.is_empty() {
        if path.exists() {
            fs::remove_file(path)
                .map_err(|e| format!("Failed removing policy {}: {}", path.display(), e))?;
        }
        return Ok(());
    }

    let bytes = serde_json::to_vec_pretty(&Value::Object(root))
        .map_err(|e| format!("Failed serializing policy {}: {}", path.display(), e))?;
    crate::config::atomic_write_bytes(path, &bytes)
}

#[cfg(target_os = "linux")]
pub fn apply_browser_policies(enforce: bool) -> Result<(), String> {
    let targets: Vec<(PathBuf, &str, &str, &[&str])> = vec![
        (
            PathBuf::from("/etc/opt/chrome/policies/managed/amnishield.json"),
            CHROME_EXTENSION_ID,
            CHROME_UPDATE_URL,
            &[LEGACY_AMNGAZE_CHROME_ID],
        ),
        (
            PathBuf::from("/etc/chromium/policies/managed/amnishield.json"),
            CHROME_EXTENSION_ID,
            CHROME_UPDATE_URL,
            &[LEGACY_AMNGAZE_CHROME_ID],
        ),
        (
            PathBuf::from("/etc/opt/edge/policies/managed/amnishield.json"),
            EDGE_EXTENSION_ID,
            EDGE_UPDATE_URL,
            &[],
        ),
    ];

    let mut last_err: Option<String> = None;
    for (path, ext_id, update_url, legacy) in targets {
        // When enabling, only touch browser policy dirs whose parent browser root exists
        // (or if our policy file already exists when disabling).
        let browser_present = path
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
            .is_some_and(|root| root.exists());
        if enforce && !browser_present {
            continue;
        }
        if let Err(e) =
            update_chromium_managed_policy_file(&path, ext_id, update_url, enforce, legacy)
        {
            eprintln!("[WARNING] Browser policy update skipped for {}: {}", path.display(), e);
            last_err = Some(e);
        }
    }

    if let Some(err) = last_err {
        return Err(err);
    }
    Ok(())
}

#[cfg(windows)]
pub fn apply_browser_policies(enforce: bool) -> Result<(), String> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
    use winreg::RegKey;

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let specs = [
        (
            r"SOFTWARE\Policies\Google\Chrome",
            CHROME_EXTENSION_ID,
            CHROME_UPDATE_URL,
            "IncognitoModeAvailability",
            "BrowserGuestModeEnabled",
            &[LEGACY_AMNGAZE_CHROME_ID][..],
        ),
        (
            r"SOFTWARE\Policies\Microsoft\Edge",
            EDGE_EXTENSION_ID,
            EDGE_UPDATE_URL,
            "InPrivateModeAvailability",
            "AllowGuestMode",
            &[][..],
        ),
    ];

    for (key_path, ext_id, update_url, incognito_name, guest_name, legacy) in specs {
        let key_res = if enforce {
            hklm.create_subkey(key_path).map(|(k, _)| k)
        } else {
            hklm.open_subkey_with_flags(key_path, KEY_READ | KEY_WRITE)
        };

        let key = match key_res {
            Ok(k) => k,
            Err(_) if !enforce => continue,
            Err(e) => return Err(format!("Failed opening HKLM\\{}: {}", key_path, e)),
        };

        let existing: Option<String> = key.get_value("ExtensionSettings").ok();
        match merge_extension_settings_json(
            existing.as_deref(),
            ext_id,
            update_url,
            enforce,
            legacy,
        ) {
            Some(merged) => {
                let _ = key.set_value("ExtensionSettings", &merged);
            }
            None => {
                let _ = key.delete_value("ExtensionSettings");
            }
        }

        if enforce {
            let _ = key.set_value(incognito_name, &1u32);
            let _ = key.set_value(guest_name, &0u32);
        } else {
            let _ = key.delete_value(incognito_name);
            let _ = key.delete_value(guest_name);
        }
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", windows)))]
pub fn apply_browser_policies(_enforce: bool) -> Result<(), String> {
    Ok(())
}

pub fn cleanup_browser_policies() -> Result<(), String> {
    apply_browser_policies(false)
}
