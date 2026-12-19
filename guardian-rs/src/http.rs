use crate::config::{write_json_atomic, GuardianConfig};
use crate::hosts::update_hosts_file;
use crate::platform;
use crate::policy;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const MAX_REQUEST_BODY_BYTES: usize = 8 * 1024 * 1024; // 8 MiB hard cap

pub struct SharedState {
    pub config: GuardianConfig,
    pub extension_enforced: bool,
    pub service_mode: &'static str,
}

#[derive(Deserialize)]
struct EnforcementRequest {
    enabled: bool,
}

#[derive(Deserialize)]
struct UpdateDomainsRequest {
    blocked_domains: Vec<String>,
}

#[derive(Serialize)]
struct StatusResponse<'a> {
    status: &'static str,
    service_mode: &'static str,
    extension_enforced: bool,
    focus_mode_active: bool,
    web_filter_enabled: bool,
    app_blocker_enabled: bool,
    adult_pack_active: bool,
    social_pack_active: bool,
    custom_domains: &'a [String],
    banned_apps_count: usize,
    banned_domains_count: usize,
    banned_domains: &'a [String],
}

/// Strict Origin allowlist for the local companion API (never wildcard `*`).
pub fn is_allowed_origin(origin: &str) -> bool {
    if origin.is_empty() {
        return true;
    }
    let lower = origin.to_ascii_lowercase();
    lower.starts_with("chrome-extension://")
        || lower.starts_with("moz-extension://")
        || lower == "http://localhost"
        || lower.starts_with("http://localhost:")
        || lower == "http://127.0.0.1"
        || lower.starts_with("http://127.0.0.1:")
        || lower == "https://app.amnishield.com"
}

pub fn start_http_server(state: Arc<Mutex<SharedState>>, port: u16) -> Result<(), String> {
    let addr = format!("127.0.0.1:{}", port);
    let listener =
        TcpListener::bind(&addr).map_err(|e| format!("Failed binding HTTP on {}: {}", addr, e))?;
    eprintln!("[INFO] Guardian HTTP API listening on http://{}/", addr);

    thread::spawn(move || {
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    let st = Arc::clone(&state);
                    thread::spawn(move || {
                        let _ = handle_connection(stream, st);
                    });
                }
                Err(e) => {
                    eprintln!("[WARNING] HTTP accept error: {}", e);
                    thread::sleep(Duration::from_millis(200));
                }
            }
        }
    });

    Ok(())
}

fn send_response(
    stream: &mut TcpStream,
    status_code: u16,
    reason: &str,
    origin: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let mut headers = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization\r\n",
        status_code,
        reason,
        content_type,
        body.len()
    );
    if !origin.is_empty() && is_allowed_origin(origin) {
        headers.push_str(&format!(
            "Access-Control-Allow-Origin: {}\r\nVary: Origin\r\n",
            origin
        ));
    }
    headers.push_str("\r\n");
    stream.write_all(headers.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn handle_connection(mut stream: TcpStream, state: Arc<Mutex<SharedState>>) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = request_line.trim().split_whitespace().collect();
    if parts.len() < 2 {
        return send_response(
            &mut stream,
            400,
            "Bad Request",
            "",
            "application/json",
            br#"{"success":false,"error":"Malformed request line"}"#,
        );
    }
    let method = parts[0].to_ascii_uppercase();
    let raw_path = parts[1].split('?').next().unwrap_or("/").to_ascii_lowercase();

    let mut headers: HashMap<String, String> = HashMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let origin = headers.get("origin").cloned().unwrap_or_default();
    if !is_allowed_origin(&origin) {
        return send_response(
            &mut stream,
            403,
            "Forbidden",
            "",
            "application/json",
            br#"{"success":false,"error":"Origin not allowed"}"#,
        );
    }

    if method == "OPTIONS" {
        return send_response(&mut stream, 204, "No Content", &origin, "text/plain", b"");
    }

    let content_length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if content_length > MAX_REQUEST_BODY_BYTES {
        return send_response(
            &mut stream,
            413,
            "Payload Too Large",
            &origin,
            "application/json",
            br#"{"success":false,"error":"Payload too large"}"#,
        );
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }

    match (method.as_str(), raw_path.as_str()) {
        ("POST", "/enforcement") | ("POST", "/enforcement/") => {
            let parsed: Result<EnforcementRequest, _> = serde_json::from_slice(&body);
            let req = match parsed {
                Ok(r) => r,
                Err(_) => {
                    return send_response(
                        &mut stream,
                        400,
                        "Bad Request",
                        &origin,
                        "application/json",
                        br#"{"success":false,"error":"Missing boolean 'enabled' field"}"#,
                    );
                }
            };

            let policy_result = {
                let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                guard.extension_enforced = req.enabled;
                let ecfg = crate::config::EnforcementConfig {
                    extension_enforced: req.enabled,
                };
                let _ = write_json_atomic(&platform::enforcement_path(), &ecfg);
                policy::apply_browser_policies(req.enabled)
            };

            let (code, reason, ok_body) = match policy_result {
                Ok(()) => (
                    200,
                    "OK",
                    serde_json::json!({
                        "success": true,
                        "extension_enforced": req.enabled,
                    }),
                ),
                Err(err) => (
                    500,
                    "Internal Server Error",
                    serde_json::json!({
                        "success": false,
                        "extension_enforced": req.enabled,
                        "error": err,
                    }),
                ),
            };
            let bytes = serde_json::to_vec(&ok_body).unwrap_or_default();
            send_response(&mut stream, code, reason, &origin, "application/json", &bytes)
        }
        ("POST", "/update-domains") | ("POST", "/update-domains/") => {
            let parsed: Result<UpdateDomainsRequest, _> = serde_json::from_slice(&body);
            let req = match parsed {
                Ok(r) => r,
                Err(_) => {
                    return send_response(
                        &mut stream,
                        400,
                        "Bad Request",
                        &origin,
                        "application/json",
                        br#"{"success":false,"error":"Missing blocked_domains"}"#,
                    );
                }
            };

            let updated_domains = {
                let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                guard.config.replace_custom_domains(req.blocked_domains);
                let _ = write_json_atomic(&platform::config_path(), &guard.config);
                if let Ok(true) =
                    update_hosts_file(&platform::hosts_path(), guard.config.active_domains())
                {
                    platform::flush_dns_cache();
                }
                guard.config.custom_domains.clone()
            };

            let bytes = serde_json::to_vec(&serde_json::json!({
                "success": true,
                "updated_domains": updated_domains,
            }))
            .unwrap_or_default();
            send_response(&mut stream, 200, "OK", &origin, "application/json", &bytes)
        }
        ("GET", "/") | ("GET", "/status") | ("GET", "/status/") => {
            let bytes = {
                let guard = state.lock().unwrap_or_else(|e| e.into_inner());
                let active_domains = guard.config.active_domains();
                let resp = StatusResponse {
                    status: "online",
                    service_mode: guard.service_mode,
                    extension_enforced: guard.extension_enforced,
                    focus_mode_active: guard.config.focus_mode_active,
                    web_filter_enabled: guard.config.web_filter_enabled,
                    app_blocker_enabled: guard.config.app_blocker_enabled,
                    adult_pack_active: guard.config.adult_pack_active,
                    social_pack_active: guard.config.social_pack_active,
                    custom_domains: &guard.config.custom_domains,
                    banned_apps_count: guard.config.active_apps().len(),
                    banned_domains_count: active_domains.len(),
                    banned_domains: active_domains,
                };
                serde_json::to_vec(&resp).unwrap_or_default()
            };
            send_response(&mut stream, 200, "OK", &origin, "application/json", &bytes)
        }
        _ => send_response(
            &mut stream,
            404,
            "Not Found",
            &origin,
            "application/json",
            br#"{"success":false,"error":"Not found"}"#,
        ),
    }
}
