[CmdletBinding()]
param([string]$Distro = 'Ubuntu', [string]$ProjectPath = '', [ValidateRange(1024,65535)][int]$Port = 8765)
. (Join-Path $PSScriptRoot 'windows_common.ps1')
$ProjectPath = Resolve-OrchestratorWslProject -Distro $Distro -ProjectPath $ProjectPath -ScriptRoot $PSScriptRoot
$start = @'
set -euo pipefail
cd -- "$1"
test -x .venv/bin/python || { echo 'Run windows_setup.ps1 first.' >&2; exit 2; }
echo "Dashboard: http://127.0.0.1:$2 (Ctrl+C to stop)"
exec .venv/bin/python -m orchestrator --project . serve --port "$2"
'@
Invoke-OrchestratorWslScript -Distro $Distro -ProjectPath $ProjectPath -Script $start -Port $Port
