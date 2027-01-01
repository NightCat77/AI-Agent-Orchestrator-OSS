#!/usr/bin/env bash
set -euo pipefail

REPO="${HOME}/AI-Agent-Orchestrator"
STATE="${HOME}/.local/state/AI-Agent-Orchestrator"
CONFIG="${HOME}/.config/ai-agent-orchestrator/tunnel.env"
PROFILE="windows-pc"

STARTUP_MODE=0
if [ "$#" -eq 1 ] && [ "$1" = "--startup" ]; then
  STARTUP_MODE=1
elif [ "$#" -ne 0 ]; then
  printf 'Unsupported tunnel daemon arguments\n' >&2
  exit 2
fi

umask 077
mkdir -p "${STATE}"
chmod 700 "${STATE}"
if [ "${STARTUP_MODE}" -eq 1 ]; then
  exec </dev/null >>"${STATE}/startup-wrapper.log" 2>&1
  printf '%s startup entry reached daemon pid=%s ppid=%s\n' "$(date -u +%FT%TZ)" "$$" "${PPID}"
fi
exec 9>"${STATE}/secure-tunnel.lock"
if ! flock -n 9; then
  if [ "${STARTUP_MODE}" -eq 1 ]; then
    printf '%s existing daemon holds lock; no duplicate tunnel started\n' "$(date -u +%FT%TZ)"
  fi
  exit 0
fi

[ -r "${CONFIG}" ] || { printf 'Missing %s\n' "${CONFIG}" >&2; exit 2; }
set -a
# shellcheck disable=SC1090
source "${CONFIG}"
set +a
[ -n "${CONTROL_PLANE_API_KEY:-}" ] || { printf 'CONTROL_PLANE_API_KEY missing\n' >&2; exit 2; }

TUNNEL_CLIENT="$(command -v tunnel-client || true)"
if [ -z "${TUNNEL_CLIENT}" ] && [ -x "${HOME}/.local/bin/tunnel-client" ]; then
  TUNNEL_CLIENT="${HOME}/.local/bin/tunnel-client"
fi
[ -x "${TUNNEL_CLIENT}" ] || { printf 'tunnel-client not found\n' >&2; exit 2; }

cd "${REPO}"
while true; do
  printf '%s tunnel-client start profile=%s\n' "$(date -u +%FT%TZ)" "${PROFILE}" >> "${STATE}/tunnel-daemon.log"
  "${TUNNEL_CLIENT}" run --profile "${PROFILE}" >> "${STATE}/tunnel-daemon.log" 2>&1 || rc=$?
  rc="${rc:-0}"
  printf '%s tunnel-client exit=%s; restart in 5s\n' "$(date -u +%FT%TZ)" "${rc}" >> "${STATE}/tunnel-daemon.log"
  unset rc
  sleep 5
done
