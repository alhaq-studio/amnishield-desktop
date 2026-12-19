#!/usr/bin/env bash
# End-to-end verification of the Linux guardian daemon without touching the real /etc/hosts.
# Runs the real release daemon against temp files, drives it with the real app code
# (ConfigSyncer via flutter test) and exercises shell-level edge cases.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

PASS=0; FAIL=0
ok()   { echo "[OK]   $*"; PASS=$((PASS+1)); }
bad()  { echo "[FAIL] $*"; FAIL=$((FAIL+1)); }
check() { local desc="$1"; shift; if "$@"; then ok "$desc"; else bad "$desc"; fi; }

cargo build --release --manifest-path guardian-rs/Cargo.toml >/dev/null 2>&1 || { echo "[FAIL] cargo build"; exit 1; }
BIN="${REPO_ROOT}/guardian-rs/target/release/amnishield-guardian"

E2E_DIR="$(mktemp -d)"
PORT=49210
DPID=""
cleanup() { [[ -n "${DPID}" ]] && kill "${DPID}" 2>/dev/null; rm -rf "${E2E_DIR}"; }
trap cleanup EXIT

mkdir -p "${E2E_DIR}/shared"
printf '127.0.0.1 localhost\n10.0.0.2 nas.local\n' > "${E2E_DIR}/hosts"
export AMNISHIELD_HOSTS_PATH="${E2E_DIR}/hosts"
export AMNISHIELD_CONFIG_PATH="${E2E_DIR}/shared/config.json"
export AMNISHIELD_ENFORCEMENT_PATH="${E2E_DIR}/shared/enforcement.json"
export AMNISHIELD_HTTP_PORT="${PORT}"

start_daemon() { "${BIN}" >"${E2E_DIR}/daemon.log" 2>&1 & DPID=$!; sleep 0.8; }
stop_daemon()  { kill -TERM "${DPID}" 2>/dev/null; wait "${DPID}" 2>/dev/null; DPID=""; }
user_lines_ok() { grep -q '^127.0.0.1 localhost$' "${E2E_DIR}/hosts" && grep -q '^10.0.0.2 nas.local$' "${E2E_DIR}/hosts"; }
wait_grep() { local pat="$1" n=0; while ((n<40)); do grep -q -- "$pat" "${E2E_DIR}/hosts" && return 0; sleep 0.25; n=$((n+1)); done; return 1; }
wait_nogrep() { local pat="$1" n=0; while ((n<40)); do grep -q -- "$pat" "${E2E_DIR}/hosts" || return 0; sleep 0.25; n=$((n+1)); done; return 1; }

echo "=== A. App toggles -> daemon -> hosts (real ConfigSyncer, 9 scenarios) ==="
start_daemon
AMNISHIELD_E2E_DIR="${E2E_DIR}" flutter test test/e2e_guardian_daemon_test.dart 2>&1 | grep -E "^\S*[0-9]+:[0-9]+ \+[0-9]+|adult pack applied|All tests passed|Some tests failed|Timed out|Expected|Actual" | tail -n 25
A_RC=${PIPESTATUS[0]}
check "flutter e2e scenarios passed" test "${A_RC}" -eq 0
user_lines_ok && ok "user hosts lines intact after app scenarios" || bad "user hosts lines damaged"
stop_daemon

echo "=== B. Daemon edge cases ==="
# B1 config deleted while blocking -> hosts cleared
printf '{"banned_domains":["edge1.example"],"focus_mode_active":true,"web_filter_enabled":true}' > "${AMNISHIELD_CONFIG_PATH}"
start_daemon
check "B1 applied from config" wait_grep "127.0.0.1 edge1.example"
rm -f "${AMNISHIELD_CONFIG_PATH}"
check "B1 config file deleted -> hosts cleaned" wait_nogrep "edge1.example"
user_lines_ok && ok "B1 user lines intact" || bad "B1 user lines damaged"

# B2 malformed config: must not crash and must not corrupt hosts
printf '{"banned_domains":["edge2.example"],"focus_mode_active":true}' > "${AMNISHIELD_CONFIG_PATH}"
check "B2 valid config applied" wait_grep "edge2.example"
printf '{this is not json' > "${AMNISHIELD_CONFIG_PATH}"
sleep 1.5
check "B2 daemon survives malformed config" kill -0 "${DPID}"
user_lines_ok && ok "B2 user lines intact on malformed config" || bad "B2 user lines damaged"

# B3 recovery after malformed config
printf '{"banned_domains":[],"focus_mode_active":false}' > "${AMNISHIELD_CONFIG_PATH}"
check "B3 recovers and clears after valid config" wait_nogrep "edge2.example"

# B4 corrupted hosts (Start marker without End) gets repaired without losing user lines
printf '127.0.0.1 localhost\n10.0.0.2 nas.local\n# AmnShield Blocklist Start\n127.0.0.1 stale.example\n::1 stale.example\n10.9.9.9 keep.corp\n' > "${E2E_DIR}/hosts"
printf '{"banned_domains":["edge4.example"],"focus_mode_active":true}' > "${AMNISHIELD_CONFIG_PATH}"
check "B4 new block written over corrupted hosts" wait_grep "127.0.0.1 edge4.example"
check "B4 stale redirect lines removed" wait_nogrep "stale.example"
grep -q '^10.9.9.9 keep.corp$' "${E2E_DIR}/hosts" && ok "B4 unrelated line after unclosed marker preserved" || bad "B4 lost user line"

# B5 CRLF hosts file keeps CRLF endings
stop_daemon
printf '127.0.0.1 localhost\r\n' > "${E2E_DIR}/hosts"
printf '{"banned_domains":["edge5.example"],"focus_mode_active":true}' > "${AMNISHIELD_CONFIG_PATH}"
start_daemon
check "B5 CRLF hosts updated" wait_grep "edge5.example"
check "B5 CRLF line endings preserved" grep -q $'\r' "${E2E_DIR}/hosts"

# B6 /status reflects live state and rejects spoofed origins
check "B6 /status shows 1 active domain" bash -c "curl -sf http://127.0.0.1:${PORT}/status | grep -q '\"banned_domains_count\":1'"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Origin: http://localhost.evil.com' "http://127.0.0.1:${PORT}/status")
check "B6 spoofed Origin -> 403 (got ${code})" test "${code}" = "403"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{"nope":1}' "http://127.0.0.1:${PORT}/update-domains")
check "B6 invalid body -> 400 (got ${code})" test "${code}" = "400"

# B7 SIGTERM cleans hosts; SIGKILL leaves block but next start repairs it
stop_daemon
grep -q "AmnShield Blocklist" "${E2E_DIR}/hosts" && bad "B7 SIGTERM left block" || ok "B7 SIGTERM cleaned hosts"
start_daemon
wait_grep "edge5.example" >/dev/null
kill -KILL "${DPID}"; wait "${DPID}" 2>/dev/null; DPID=""
grep -q "edge5.example" "${E2E_DIR}/hosts" && ok "B7 SIGKILL leaves block (expected, no handler possible)" || bad "B7 unexpected"
printf '{"banned_domains":[],"focus_mode_active":false}' > "${AMNISHIELD_CONFIG_PATH}"
start_daemon
check "B7 restart repairs stale block from SIGKILL" wait_nogrep "edge5.example"
stop_daemon

# B8 CLI cleanup flags
printf '127.0.0.1 localhost\n# AmnShield Blocklist Start\n127.0.0.1 x.example\n# AmnShield Blocklist End\n' > "${E2E_DIR}/hosts"
"${BIN}" --cleanup-hosts >/dev/null 2>&1
grep -q "x.example" "${E2E_DIR}/hosts" && bad "B8 --cleanup-hosts left block" || ok "B8 --cleanup-hosts"
"${BIN}" --cleanup-hosts >/dev/null 2>&1; check "B8 --cleanup-hosts is idempotent" test $? -eq 0

echo
echo "RESULT: ${PASS} passed, ${FAIL} failed"
test "${FAIL}" -eq 0
