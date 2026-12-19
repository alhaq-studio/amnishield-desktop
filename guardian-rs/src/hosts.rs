use crate::config::atomic_write_bytes;
use std::collections::HashSet;
use std::fs;
use std::path::Path;

pub const BLOCK_START: &str = "# AmnShield Blocklist Start";
pub const BLOCK_END: &str = "# AmnShield Blocklist End";

/// Normalizes a domain string into bare lowercase hostname, rejecting localhost and invalid entries.
pub fn normalize_domain(raw: &str) -> Option<String> {
    let mut clean = raw.trim().to_ascii_lowercase();
    if let Some(rest) = clean.strip_prefix("http://") {
        clean = rest.to_string();
    } else if let Some(rest) = clean.strip_prefix("https://") {
        clean = rest.to_string();
    }
    if let Some(idx) = clean.find('/') {
        clean.truncate(idx);
    }
    if let Some(idx) = clean.find('?') {
        clean.truncate(idx);
    }
    if let Some(idx) = clean.find('#') {
        clean.truncate(idx);
    }
    if let Some(idx) = clean.find(':') {
        clean.truncate(idx);
    }
    clean = clean.trim().trim_end_matches('.').to_string();

    if clean.is_empty()
        || clean == "localhost"
        || !clean.contains('.')
        || clean.bytes().any(|b| b.is_ascii_whitespace())
        || !clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }

    let bare = clean.strip_prefix("www.").unwrap_or(&clean).to_string();
    if bare.is_empty() || bare == "localhost" || !bare.contains('.') {
        return None;
    }
    Some(bare)
}

/// Removes any existing `# AmnShield Blocklist Start` ... `# AmnShield Blocklist End` block
/// (safely guarding against a missing End marker so user hosts lines are never lost)
/// and appends the new domain redirects if `domains` is non-empty.
pub fn build_cleaned_hosts_lines(existing_lines: &[String], domains: &[String]) -> Vec<String> {
    let mut clean_lines: Vec<String> = Vec::with_capacity(existing_lines.len());
    let mut in_block = false;

    for line in existing_lines {
        if line.contains(BLOCK_START) {
            in_block = true;
            continue;
        }
        if line.contains(BLOCK_END) {
            in_block = false;
            continue;
        }
        if in_block {
            // Safety guard if the End marker was deleted or corrupted:
            // only strip AmnShield-looking redirect lines inside an unclosed section.
            let trimmed = line.trim();
            if trimmed.is_empty()
                || trimmed.starts_with("127.0.0.1 ")
                || trimmed.starts_with("::1 ")
                || trimmed.starts_with("0.0.0.0 ")
            {
                continue;
            }
            in_block = false;
        }
        clean_lines.push(line.clone());
    }

    // Trim trailing blank lines created by previous append/removal cycles.
    while clean_lines.last().is_some_and(|l| l.trim().is_empty()) {
        clean_lines.pop();
    }

    let mut hosts_to_block: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for raw in domains {
        if let Some(bare) = normalize_domain(raw) {
            if seen.insert(bare.clone()) {
                hosts_to_block.push(bare.clone());
            }
            let with_www = format!("www.{}", bare);
            if seen.insert(with_www.clone()) {
                hosts_to_block.push(with_www);
            }
        }
    }

    if !hosts_to_block.is_empty() {
        clean_lines.push(String::new());
        clean_lines.push(BLOCK_START.to_string());
        for host in hosts_to_block {
            clean_lines.push(format!("127.0.0.1 {}", host));
            clean_lines.push(format!("::1 {}", host));
        }
        clean_lines.push(BLOCK_END.to_string());
    }

    clean_lines
}

/// Applies `domains` to the given hosts file path (empty slice cleanly removes the AmnShield block).
/// Returns `Ok(true)` if the file was modified, `Ok(false)` if unchanged.
pub fn update_hosts_file(hosts_path: &Path, domains: &[String]) -> Result<bool, String> {
    if !hosts_path.exists() {
        return Ok(false);
    }

    let existing_raw = fs::read_to_string(hosts_path)
        .map_err(|e| format!("Failed reading {}: {}", hosts_path.display(), e))?;
    let line_ending = if existing_raw.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let existing_lines: Vec<String> = existing_raw.lines().map(|l| l.to_string()).collect();
    let next_lines = build_cleaned_hosts_lines(&existing_lines, domains);

    if existing_lines == next_lines {
        return Ok(false);
    }

    let mut out = next_lines.join(line_ending);
    out.push_str(line_ending);

    atomic_write_bytes(hosts_path, out.as_bytes())?;
    Ok(true)
}

pub fn cleanup_hosts_file(hosts_path: &Path) -> Result<bool, String> {
    update_hosts_file(hosts_path, &[])
}
