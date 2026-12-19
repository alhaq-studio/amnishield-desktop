use crate::config::{atomic_write_bytes, read_json_file, write_json_atomic, GuardianConfig};
use crate::hosts::{
    build_cleaned_hosts_lines, cleanup_hosts_file, normalize_domain, update_hosts_file, BLOCK_END,
    BLOCK_START,
};
use crate::http::{is_allowed_origin, start_http_server, SharedState};
use crate::policy::{
    merge_extension_settings_json, update_chromium_managed_policy_file, CHROME_EXTENSION_ID,
    CHROME_UPDATE_URL, LEGACY_AMNGAZE_CHROME_ID,
};
use crate::process::{build_blocked_set, extract_cmdline_basename, is_protected, normalize_proc_name};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("amnishield_test_{}_{}_{}", name, std::process::id(), nanos));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_config_toggles_gate_blocking() {
    let mut cfg = GuardianConfig {
        banned_apps: vec!["discord".into()],
        banned_domains: vec!["example.com".into()],
        focus_mode_active: false,
        web_filter_enabled: true,
        app_blocker_enabled: true,
        ..Default::default()
    };
    assert!(cfg.active_domains().is_empty());
    assert!(cfg.active_apps().is_empty());

    cfg.focus_mode_active = true;
    assert_eq!(cfg.active_domains(), &["example.com".to_string()]);
    assert_eq!(cfg.active_apps(), &["discord".to_string()]);

    // Turning off web filter must clear active domains even while focus mode stays on
    cfg.web_filter_enabled = false;
    assert!(cfg.active_domains().is_empty());
    assert_eq!(cfg.active_apps(), &["discord".to_string()]);

    // Turning off app blocker must clear active apps
    cfg.app_blocker_enabled = false;
    assert!(cfg.active_apps().is_empty());
}

#[test]
fn test_replace_custom_domains_preserves_pack_domains() {
    let mut cfg = GuardianConfig {
        banned_domains: vec![
            "pack-adult.example".into(),
            "old-custom.example".into(),
            "keep-custom.example".into(),
        ],
        custom_domains: vec!["old-custom.example".into(), "keep-custom.example".into()],
        ..Default::default()
    };
    cfg.replace_custom_domains(vec![
        "KEEP-CUSTOM.EXAMPLE".into(),
        "new-custom.example".into(),
    ]);
    assert!(cfg.banned_domains.contains(&"pack-adult.example".into()));
    assert!(cfg.banned_domains.contains(&"keep-custom.example".into()));
    assert!(cfg.banned_domains.contains(&"new-custom.example".into()));
    assert!(!cfg.banned_domains.contains(&"old-custom.example".into()));
}

#[test]
fn test_normalize_domain() {
    assert_eq!(
        normalize_domain("https://www.Example.COM/path?q=1#frag"),
        Some("example.com".into())
    );
    assert_eq!(normalize_domain("http://reddit.com:8080/r/test"), Some("reddit.com".into()));
    assert_eq!(normalize_domain("localhost"), None);
    assert_eq!(normalize_domain("www.localhost"), None);
    assert_eq!(normalize_domain("bad domain.com"), None);
    assert_eq!(normalize_domain("notadomain"), None);
    assert_eq!(normalize_domain(""), None);
}

#[test]
fn test_hosts_insert_replace_cleanup_and_unclosed_marker_guard() {
    let base = vec![
        "127.0.0.1 localhost".to_string(),
        "192.168.0.10 mynas.local".to_string(),
    ];

    let blocked = build_cleaned_hosts_lines(
        &base,
        &["example.com".into(), "www.example.com".into(), "localhost".into()],
    );
    assert_eq!(blocked[0], "127.0.0.1 localhost");
    assert_eq!(blocked[1], "192.168.0.10 mynas.local");
    assert!(blocked.contains(&BLOCK_START.to_string()));
    assert!(blocked.contains(&"127.0.0.1 example.com".to_string()));
    assert!(blocked.contains(&"::1 www.example.com".to_string()));
    assert!(blocked.contains(&BLOCK_END.to_string()));
    assert!(!blocked.contains(&"127.0.0.1 www.localhost".to_string()));

    // Clearing restores exact base lines
    let cleaned = build_cleaned_hosts_lines(&blocked, &[]);
    assert_eq!(cleaned, base);

    // Unclosed Start marker must NOT swallow user entries after redirect lines
    let corrupted = vec![
        "127.0.0.1 localhost".to_string(),
        BLOCK_START.to_string(),
        "127.0.0.1 bad.example".to_string(),
        "::1 bad.example".to_string(),
        "10.0.0.5 internal.corp".to_string(),
    ];
    let recovered = build_cleaned_hosts_lines(&corrupted, &[]);
    assert_eq!(
        recovered,
        vec![
            "127.0.0.1 localhost".to_string(),
            "10.0.0.5 internal.corp".to_string(),
        ]
    );
}

#[test]
fn test_hosts_file_atomic_update_and_crlf_preservation() {
    let dir = temp_dir("hosts");
    let hosts_file = dir.join("hosts");
    fs::write(&hosts_file, "127.0.0.1 localhost\r\n").unwrap();

    assert!(update_hosts_file(&hosts_file, &["adult.example".into()]).unwrap());
    let written = fs::read_to_string(&hosts_file).unwrap();
    assert!(written.contains("\r\n"));
    assert!(written.contains("127.0.0.1 adult.example"));

    // Idempotent second call
    assert!(!update_hosts_file(&hosts_file, &["adult.example".into()]).unwrap());

    // Cleanup removes block completely
    assert!(cleanup_hosts_file(&hosts_file).unwrap());
    let restored = fs::read_to_string(&hosts_file).unwrap();
    assert_eq!(restored, "127.0.0.1 localhost\r\n");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_atomic_json_round_trip() {
    let dir = temp_dir("config");
    let path = dir.join("config.json");
    let cfg = GuardianConfig {
        banned_apps: vec!["steam".into()],
        banned_domains: vec!["bad.example".into()],
        custom_domains: vec!["bad.example".into()],
        focus_mode_active: true,
        web_filter_enabled: true,
        app_blocker_enabled: true,
        adult_pack_active: true,
        social_pack_active: false,
    };
    write_json_atomic(&path, &cfg).unwrap();
    let loaded: GuardianConfig = read_json_file(&path).unwrap();
    assert_eq!(loaded.banned_apps, cfg.banned_apps);
    assert_eq!(loaded.banned_domains, cfg.banned_domains);
    assert!(loaded.focus_mode_active);
    assert!(loaded.web_filter_enabled);

    // Overwrite atomically without delete-before-rename
    atomic_write_bytes(&path, b"{\"focus_mode_active\":false}").unwrap();
    let reloaded: GuardianConfig = read_json_file(&path).unwrap();
    assert!(!reloaded.focus_mode_active);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_origin_allowlist_blocks_spoofs() {
    assert!(is_allowed_origin(""));
    assert!(is_allowed_origin("chrome-extension://llbdoeiphjhnjlohogddiignodbmlomo"));
    assert!(is_allowed_origin("moz-extension://abc-123"));
    assert!(is_allowed_origin("http://localhost"));
    assert!(is_allowed_origin("http://localhost:3000"));
    assert!(is_allowed_origin("http://127.0.0.1:48192"));
    assert!(is_allowed_origin("https://app.amnishield.com"));

    // Must reject spoofed origins & arbitrary sites
    assert!(!is_allowed_origin("https://app.amnishield.com.evil.com"));
    assert!(!is_allowed_origin("http://localhost.evil.com"));
    assert!(!is_allowed_origin("http://127.0.0.1.evil.com"));
    assert!(!is_allowed_origin("https://evil.example"));
    assert!(!is_allowed_origin("*"));
}

#[test]
fn test_policy_merge_and_managed_file_cleanup() {
    let existing = r#"{"other_ext":{"installation_mode":"normal_installed"},"opchbfkgkhchldkjhkcjhijogldbflna":{"installation_mode":"force_installed"}}"#;
    let merged = merge_extension_settings_json(
        Some(existing),
        CHROME_EXTENSION_ID,
        CHROME_UPDATE_URL,
        true,
        &[LEGACY_AMNGAZE_CHROME_ID],
    )
    .expect("should produce JSON");
    assert!(merged.contains("other_ext"));
    assert!(merged.contains(CHROME_EXTENSION_ID));
    assert!(!merged.contains(LEGACY_AMNGAZE_CHROME_ID));

    let removed = merge_extension_settings_json(
        Some(&merged),
        CHROME_EXTENSION_ID,
        CHROME_UPDATE_URL,
        false,
        &[LEGACY_AMNGAZE_CHROME_ID],
    )
    .expect("other_ext must be preserved");
    assert!(removed.contains("other_ext"));
    assert!(!removed.contains(CHROME_EXTENSION_ID));

    // Removing the only extension returns None
    let only_us = merge_extension_settings_json(
        None,
        CHROME_EXTENSION_ID,
        CHROME_UPDATE_URL,
        true,
        &[],
    )
    .unwrap();
    assert!(merge_extension_settings_json(
        Some(&only_us),
        CHROME_EXTENSION_ID,
        CHROME_UPDATE_URL,
        false,
        &[]
    )
    .is_none());

    // Managed policy file creation & clean deletion on disable
    let dir = temp_dir("policy");
    let p = dir.join("amnishield.json");
    update_chromium_managed_policy_file(
        &p,
        CHROME_EXTENSION_ID,
        CHROME_UPDATE_URL,
        true,
        &[LEGACY_AMNGAZE_CHROME_ID],
    )
    .unwrap();
    assert!(p.exists());
    let contents = fs::read_to_string(&p).unwrap();
    assert!(contents.contains(CHROME_EXTENSION_ID));
    assert!(contents.contains("IncognitoModeAvailability"));

    update_chromium_managed_policy_file(
        &p,
        CHROME_EXTENSION_ID,
        CHROME_UPDATE_URL,
        false,
        &[LEGACY_AMNGAZE_CHROME_ID],
    )
    .unwrap();
    assert!(!p.exists(), "policy file must be removed when empty");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_process_whitelist_and_long_cmdline() {
    assert!(is_protected("systemd"));
    assert!(is_protected("amnishield-guardian"));
    assert!(is_protected("/usr/bin/openvpn"));
    assert!(is_protected("explorer.exe"));
    assert!(!is_protected("discord"));
    assert!(!is_protected("very-long-desktop-application-name"));

    let blocked = build_blocked_set(&[
        "systemd".into(),
        "C:\\Games\\Steam.exe".into(),
        "very-long-desktop-application-name".into(),
    ]);
    assert!(!blocked.contains("systemd"));
    assert!(blocked.contains("steam"));
    assert!(blocked.contains("very-long-desktop-application-name"));

    let cmdline = b"/opt/apps/very-long-desktop-application-name\0--minimized\0";
    assert_eq!(
        extract_cmdline_basename(cmdline),
        Some("very-long-desktop-application-name".into())
    );
    assert_eq!(normalize_proc_name("/usr/bin/Telegram.EXE"), "telegram");
}

fn send_http(port: u16, req: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    s.flush().unwrap();
    let mut buf = String::new();
    s.read_to_string(&mut buf).unwrap();
    buf
}

#[test]
fn test_http_server_endpoints_and_origin_security() {
    let dir = temp_dir("http");
    std::env::set_var("AMNISHIELD_CONFIG_PATH", dir.join("config.json"));
    std::env::set_var("AMNISHIELD_ENFORCEMENT_PATH", dir.join("enforcement.json"));
    let hosts_file = dir.join("hosts");
    fs::write(&hosts_file, "127.0.0.1 localhost\n").unwrap();
    std::env::set_var("AMNISHIELD_HOSTS_PATH", &hosts_file);

    let port = 49192u16;
    let state = Arc::new(Mutex::new(SharedState {
        config: GuardianConfig {
            focus_mode_active: true,
            web_filter_enabled: true,
            ..Default::default()
        },
        extension_enforced: false,
        service_mode: "test_mode",
    }));
    start_http_server(state, port).unwrap();
    std::thread::sleep(Duration::from_millis(80));

    // Disallowed origin => 403
    let r_forbidden = send_http(
        port,
        "GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://app.amnishield.com.evil.com\r\n\r\n",
    );
    assert!(r_forbidden.starts_with("HTTP/1.1 403"), "got: {}", r_forbidden);

    // Allowed OPTIONS => 204 echoing exact origin (never wildcard *)
    let r_opt = send_http(
        port,
        "OPTIONS /status HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://app.amnishield.com\r\n\r\n",
    );
    assert!(r_opt.starts_with("HTTP/1.1 204"), "got: {}", r_opt);
    assert!(r_opt.contains("Access-Control-Allow-Origin: https://app.amnishield.com"));
    assert!(!r_opt.contains("Access-Control-Allow-Origin: *"));

    // GET /status => 200 JSON
    let r_status = send_http(port, "GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    assert!(r_status.starts_with("HTTP/1.1 200"));
    assert!(r_status.contains("\"status\":\"online\""));

    // POST /update-domains => updates temp hosts file
    let payload = r#"{"blocked_domains":["testblock.example"]}"#;
    let r_upd = send_http(
        port,
        &format!(
            "POST /update-domains HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            payload.len(),
            payload
        ),
    );
    assert!(r_upd.starts_with("HTTP/1.1 200"), "got: {}", r_upd);
    let hosts_after = fs::read_to_string(&hosts_file).unwrap();
    assert!(hosts_after.contains("127.0.0.1 testblock.example"));

    // POST /update-domains empty => cleanly clears hosts file
    let empty_payload = r#"{"blocked_domains":[]}"#;
    let r_clr = send_http(
        port,
        &format!(
            "POST /update-domains HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            empty_payload.len(),
            empty_payload
        ),
    );
    assert!(r_clr.starts_with("HTTP/1.1 200"), "got: {}", r_clr);
    let hosts_cleared = fs::read_to_string(&hosts_file).unwrap();
    assert_eq!(hosts_cleared, "127.0.0.1 localhost\n");

    // Bad POST /enforcement => 400
    let bad = r#"{"wrong":true}"#;
    let r_bad = send_http(
        port,
        &format!(
            "POST /enforcement HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            bad.len(),
            bad
        ),
    );
    assert!(r_bad.starts_with("HTTP/1.1 400"));

    // 404 on unknown path
    let r_404 = send_http(port, "GET /nope HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    assert!(r_404.starts_with("HTTP/1.1 404"));

    let _ = fs::remove_dir_all(&dir);
}
