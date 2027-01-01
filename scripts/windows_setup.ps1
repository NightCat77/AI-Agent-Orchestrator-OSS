[CmdletBinding()]
param([string]$Distro = 'Ubuntu', [string]$ProjectPath = '')
. (Join-Path $PSScriptRoot 'windows_common.ps1')
$ProjectPath = Resolve-OrchestratorWslProject -Distro $Distro -ProjectPath $ProjectPath -ScriptRoot $PSScriptRoot
$setup = @'
set -euo pipefail
cd -- "$1"
for file in pyproject.toml orchestrator/__main__.py scripts/pc_smoke.py scripts/development_acceptance.py; do
    test -f "$file" || { echo "Missing project file: $file" >&2; exit 2; }
done
command -v python3 >/dev/null || { echo 'Python >=3.11 is required in WSL. Install it manually using your distribution package manager.' >&2; exit 2; }
python3 -c 'import sys; assert sys.version_info >= (3,11), "Python >=3.11 required"; print("Python", sys.version.split()[0])'
test "$(uname -m)" = x86_64 || { echo 'The development sandbox currently requires Linux x86_64; ARM Windows is unsupported.' >&2; exit 2; }
if [ ! -d .venv ]; then
    python3 -m venv .venv || { echo 'Cannot create venv. Install the matching python3-venv package in WSL, then retry.' >&2; exit 2; }
fi
.venv/bin/python -c 'import sys; assert sys.version_info >= (3,11), "Existing venv needs Python >=3.11"'
# Runtime dependencies are empty; these are only package build tools.
.venv/bin/python -m pip install 'setuptools>=68' wheel
.venv/bin/python -m pip install --no-build-isolation -e .
umask 077
mkdir -p .runtime .runtime/artifacts
chmod 700 .runtime .runtime/artifacts
.venv/bin/python scripts/pc_smoke.py
echo 'Setup complete. No secrets or Windows system configuration were created.'
echo 'Next: windows_health.ps1, then windows_start.ps1 with the same -Distro/-ProjectPath.'
echo 'Linux command: .venv/bin/python -m orchestrator --project . serve --port 8765'
echo 'Dashboard: http://127.0.0.1:8765'
'@
Invoke-OrchestratorWslScript -Distro $Distro -ProjectPath $ProjectPath -Script $setup
