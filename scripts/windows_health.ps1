[CmdletBinding()]
param([string]$Distro = 'Ubuntu', [string]$ProjectPath = '', [ValidateRange(1024,65535)][int]$Port = 8765)
. (Join-Path $PSScriptRoot 'windows_common.ps1')
$ProjectPath = Resolve-OrchestratorWslProject -Distro $Distro -ProjectPath $ProjectPath -ScriptRoot $PSScriptRoot
$health = @'
set -euo pipefail
cd -- "$1"
test -x .venv/bin/python || { echo 'Missing venv. Run windows_setup.ps1 first.' >&2; exit 2; }
.venv/bin/python -m pip check
.venv/bin/python scripts/pc_smoke.py --health --port "$2"
'@
Invoke-OrchestratorWslScript -Distro $Distro -ProjectPath $ProjectPath -Script $health -Port $Port
