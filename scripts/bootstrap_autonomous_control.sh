#!/usr/bin/env bash
set -euo pipefail

REPO="${HOME}/AI-Agent-Orchestrator"
BRANCH="main"
TUNNEL_ID="tunnel_6ac423e10cac8191a231ac48bdbaaf1b"
CONFIG_DIR="${HOME}/.config/ai-agent-orchestrator"
CONFIG_FILE="${CONFIG_DIR}/tunnel.env"
STATE_DIR="${HOME}/.local/state/AI-Agent-Orchestrator"
STARTUP_NAME="AI-Agent-Orchestrator-Tunnel.cmd"

fail() {
  printf 'FAIL:%s\n' "$1" >&2
  exit 1
}

# Startup repair can be installed without fetching/resetting Git, reading keys or
# interrupting the live tunnel. The full bootstrap reuses exactly this generator.
install_startup() {
  [ -d "${REPO}/.git" ] || fail "REPO_NOT_FOUND"
  [ -x "${REPO}/scripts/tunnel_daemon.sh" ] || fail "TUNNEL_DAEMON_NOT_FOUND"
  command -v powershell.exe >/dev/null 2>&1 || fail "POWERSHELL_INTEROP_NOT_FOUND"
  command -v wslpath >/dev/null 2>&1 || fail "WSLPATH_NOT_FOUND"
  local distro startup_win startup_wsl startup_tmp
  distro="${WSL_DISTRO_NAME:-}"
  # This target's WSL treats a quoted distribution name literally. Restrict the
  # unquoted native arguments to safe single tokens; reject instead of guessing.
  [[ "${distro}" =~ ^[A-Za-z0-9_.-]+$ ]] || fail "WSL_DISTRO_NAME_UNSUPPORTED"
  [[ "${REPO}" =~ ^/[A-Za-z0-9_./-]+$ ]] || fail "STARTUP_REPO_PATH_UNSUPPORTED"
  startup_win="$(powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command '[Environment]::GetFolderPath("Startup")' | tr -d '\r' | tail -n 1)"
  [ -n "${startup_win}" ] || fail "WINDOWS_STARTUP_PATH_NOT_FOUND"
  startup_wsl="$(wslpath -u "${startup_win}")"
  [ -d "${startup_wsl}" ] || fail "WINDOWS_STARTUP_PATH_UNAVAILABLE"
  startup_tmp="$(mktemp "${startup_wsl}/.aao-startup-XXXXXX.tmp")" || fail "STARTUP_TEMP_FAILED"
  # Windows launches this file at user logon. WSL owns the foreground daemon;
  # no login shell, nested shell-code quoting, sudo, service or inbound port.
  if ! printf '%s\r\n' \
    '@echo off' \
    "start \"\" /min \"%SystemRoot%\\System32\\wsl.exe\" -d ${distro} --exec /bin/bash ${REPO}/scripts/tunnel_daemon.sh --startup" \
    'exit /b 0' > "${startup_tmp}"; then
    rm -f -- "${startup_tmp}"
    fail "STARTUP_WRITE_FAILED"
  fi
  if ! mv -f -- "${startup_tmp}" "${startup_wsl}/${STARTUP_NAME}"; then
    rm -f -- "${startup_tmp}"
    fail "STARTUP_INSTALL_FAILED"
  fi
  INSTALLED_STARTUP_PATH="${startup_wsl}/${STARTUP_NAME}"
  printf 'PASS:STARTUP_WRAPPER_INSTALLED\nSTARTUP=%s\nSTARTUP_LOG=%s/startup-wrapper.log\n' \
    "${startup_wsl}/${STARTUP_NAME}" "${STATE_DIR}"
}

if [ "${1:-}" = "--startup-only" ] && [ "$#" -eq 1 ]; then
  install_startup
  exit 0
fi
[ "$#" -eq 0 ] || fail "UNSUPPORTED_ARGUMENTS"

[ -d "${REPO}/.git" ] || fail "REPO_NOT_FOUND"
command -v git >/dev/null 2>&1 || fail "GIT_NOT_FOUND"
command -v powershell.exe >/dev/null 2>&1 || fail "POWERSHELL_INTEROP_NOT_FOUND"
command -v wslpath >/dev/null 2>&1 || fail "WSLPATH_NOT_FOUND"
command -v flock >/dev/null 2>&1 || fail "FLOCK_NOT_FOUND"

TUNNEL_CLIENT="$(command -v tunnel-client || true)"
if [ -z "${TUNNEL_CLIENT}" ] && [ -x "${HOME}/.local/bin/tunnel-client" ]; then
  TUNNEL_CLIENT="${HOME}/.local/bin/tunnel-client"
fi
[ -x "${TUNNEL_CLIENT}" ] || fail "TUNNEL_CLIENT_NOT_FOUND"

mkdir -p "${CONFIG_DIR}" "${STATE_DIR}"
chmod 700 "${CONFIG_DIR}" "${STATE_DIR}"

# Preserve the complete tracked state before replacing it with the accepted remote branch.
git -C "${REPO}" fetch --quiet origin "${BRANCH}" || fail "GIT_FETCH_FAILED"
remote_head="$(git -C "${REPO}" rev-parse FETCH_HEAD 2>/dev/null)" || fail "REMOTE_HEAD_NOT_FOUND"
[[ "${remote_head}" =~ ^[0-9a-f]{40}$ ]] || fail "REMOTE_HEAD_INVALID"
before_head="$(git -C "${REPO}" rev-parse HEAD 2>/dev/null)" || fail "LOCAL_HEAD_NOT_FOUND"
[[ "${before_head}" =~ ^[0-9a-f]{40}$ ]] || fail "LOCAL_HEAD_INVALID"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
backup_ref="refs/aao-backup/bootstrap-${stamp}-$$"
git -C "${REPO}" update-ref "${backup_ref}" "${before_head}" || fail "BACKUP_REF_FAILED"

if [ -n "$(git -C "${REPO}" status --porcelain --untracked-files=no)" ]; then
  git -C "${REPO}" stash push -m "aao-autonomous-bootstrap-${stamp}" -- . >/dev/null ||
    fail "TRACKED_CHANGES_BACKUP_FAILED"
  git -C "${REPO}" stash list -1 --format='%gd' > "${STATE_DIR}/bootstrap-preserved-stash.txt"
fi

git -C "${REPO}" checkout -q -B "${BRANCH}" "${remote_head}" || fail "REMOTE_CHECKOUT_FAILED"
# project_sync fetches the explicit allowed branch, so local upstream metadata is not a correctness requirement.
printf '%s\n' "${backup_ref}" > "${STATE_DIR}/bootstrap-backup-ref.txt"

# Local preflight on the actual target machine. The live tunnel is still untouched here.
VENV_PYTHON="${REPO}/mcp-server/.venv/bin/python"
[ -x "${VENV_PYTHON}" ] || fail "MCP_VENV_PYTHON_NOT_FOUND"
"${VENV_PYTHON}" -m py_compile   "${REPO}/mcp-server/server.py"   "${REPO}/mcp-server/job_runner.py"   "${REPO}/scripts/windows_pc_acceptance.py" ||
  fail "LOCAL_PYTHON_PREFLIGHT_FAILED"
"${VENV_PYTHON}" -m unittest discover -s "${REPO}/mcp-server/tests" -p 'test_*.py' >/dev/null ||
  fail "LOCAL_MCP_TESTS_FAILED"
bash -n "${REPO}/scripts/tunnel_daemon.sh" || fail "TUNNEL_DAEMON_SYNTAX_FAILED"
bash -n "${REPO}/scripts/bootstrap_autonomous_control.sh" || fail "BOOTSTRAP_SYNTAX_FAILED"
grep -Fq 'def project_sync()' "${REPO}/mcp-server/server.py" || fail "PROJECT_CONTROL_TOOL_MISSING"
grep -Fq 'def project_start_script(' "${REPO}/mcp-server/server.py" || fail "PROJECT_EXEC_TOOL_MISSING"

# Recover the already-working restricted Runtime key from the same-user live tunnel.
key=""
mapfile -t tunnel_pids < <(pgrep -u "$(id -u)" -f '[t]unnel-client run --profile windows-pc' || true)
for pid in "${tunnel_pids[@]}"; do
  candidate="$(tr '\0' '\n' < "/proc/${pid}/environ" 2>/dev/null |
    sed -n 's/^CONTROL_PLANE_API_KEY=//p' | head -n 1 || true)"
  if [ -n "${candidate}" ]; then
    key="${candidate}"
    break
  fi
done

if [ -z "${key}" ]; then
  [ -r /dev/tty ] || fail "RUNTIME_KEY_NOT_RECOVERED"
  read -r -s -p "Paste the restricted tunnel Runtime API key once: " key < /dev/tty
  printf '\n' > /dev/tty
fi
case "${key}" in
  sk-*) ;;
  *) fail "RUNTIME_KEY_FORMAT_INVALID" ;;
esac
[ "${#key}" -ge 20 ] || fail "RUNTIME_KEY_TOO_SHORT"
case "${key}" in
  *$'\n'*|*$'\r'*) fail "RUNTIME_KEY_INVALID" ;;
esac

# Prove the key/tunnel/profile before replacing the currently working process.
CONTROL_PLANE_API_KEY="${key}" "${TUNNEL_CLIENT}" admin tunnels get "${TUNNEL_ID}" >/dev/null 2>&1 ||
  fail "TUNNEL_RUNTIME_KEY_VALIDATION_FAILED"
CONTROL_PLANE_API_KEY="${key}" "${TUNNEL_CLIENT}" doctor --profile windows-pc \
  --health.listen-addr 127.0.0.1:0 >/dev/null 2>&1 ||
  fail "TUNNEL_PROFILE_PREFLIGHT_FAILED"

umask 077
printf 'CONTROL_PLANE_API_KEY=%q\n' "${key}" > "${CONFIG_FILE}"
chmod 600 "${CONFIG_FILE}"
unset key candidate

# Install the same minimal per-user entry used by standalone Startup repair.
install_startup

# Cut over only after all preflight checks above have passed.
for pid in "${tunnel_pids[@]}"; do
  kill "${pid}" 2>/dev/null || true
done
for _ in {1..50}; do
  if ! pgrep -u "$(id -u)" -f '[t]unnel-client run --profile windows-pc' >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done
if pgrep -u "$(id -u)" -f '[t]unnel-client run --profile windows-pc' >/dev/null 2>&1; then
  fail "OLD_TUNNEL_STILL_RUNNING"
fi

nohup "${REPO}/scripts/tunnel_daemon.sh" >/dev/null 2>&1 &
new_pid=""
for _ in {1..100}; do
  new_pid="$(pgrep -u "$(id -u)" -f '[t]unnel-client run --profile windows-pc' | head -n 1 || true)"
  if [ -n "${new_pid}" ]; then
    break
  fi
  sleep 0.1
done
[ -n "${new_pid}" ] || {
  tail -n 20 "${STATE_DIR}/tunnel-daemon.log" 2>/dev/null || true
  fail "TUNNEL_DAEMON_NOT_READY"
}

# Ensure the replacement process survives initial startup rather than merely appearing once.
sleep 1
kill -0 "${new_pid}" 2>/dev/null || {
  tail -n 20 "${STATE_DIR}/tunnel-daemon.log" 2>/dev/null || true
  fail "NEW_TUNNEL_EXITED_EARLY"
}

mkdir -p "${REPO}/.runtime"
chmod 700 "${REPO}/.runtime"
cat > "${REPO}/.runtime/autonomous-bootstrap.txt" <<EOF
STATUS=PASS
HEAD=${remote_head}
TUNNEL_ID=${TUNNEL_ID}
PROFILE=windows-pc
STARTUP=${INSTALLED_STARTUP_PATH}
BACKUP_REF=${backup_ref}
EOF
chmod 600 "${REPO}/.runtime/autonomous-bootstrap.txt"

printf 'PASS:AUTONOMOUS_CONTROL_BOOTSTRAPPED\n'
printf 'HEAD=%s\n' "${remote_head}"
printf 'STARTUP=%s\n' "${INSTALLED_STARTUP_PATH}"
printf 'STATE=%s\n' "${STATE_DIR}"
