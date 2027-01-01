# Shared launcher: fixed Linux script via stdin; user paths remain positional arguments.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Resolve-OrchestratorWslProject {
    param([string]$Distro, [string]$ProjectPath, [string]$ScriptRoot)
    if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
        throw 'WSL2 is required. Manually run: wsl --install -d Ubuntu, restart if requested, then open Ubuntu and create your Linux account.'
    }
    if ($Distro -notmatch '^[a-zA-Z0-9][a-zA-Z0-9._-]*$') { throw 'Invalid WSL distribution name.' }
    & wsl.exe --distribution $Distro --exec true
    if ($LASTEXITCODE -ne 0) { throw "WSL distribution '$Distro' is unavailable. Check wsl --list --verbose. Setup never installs WSL or changes Windows settings." }
    $kernel = & wsl.exe --distribution $Distro --exec uname -r
    if ($LASTEXITCODE -ne 0 -or ($kernel -join '') -notmatch '(?i)microsoft-standard|wsl2') {
        throw 'WSL2 is required; this distribution does not report a WSL2 kernel. Check wsl --list --verbose and follow Microsoft guidance to select/update WSL2 manually.'
    }
    if (-not $ProjectPath) {
        $repository = Split-Path -Parent $ScriptRoot
        $prefix = '^\\\\(?:wsl\.localhost|wsl\$)\\([^\\]+)\\(.+)$'
        if ($repository -notmatch $prefix) {
            throw 'Clone into the WSL Linux home directory. Launch this script through its \\wsl.localhost\DISTRO\home\USER\... path, or supply -ProjectPath /home/USER/AI-Agent-Orchestrator.'
        }
        if ($Matches[1] -ne $Distro) { throw 'The script UNC distribution differs from -Distro.' }
        $ProjectPath = '/' + $Matches[2].Replace('\', '/')
    }
    if (-not $ProjectPath.StartsWith('/') -or $ProjectPath -match '^/mnt/[a-zA-Z](?:/|$)' -or $ProjectPath.Contains("`n") -or $ProjectPath.Contains("`r")) {
        throw 'Use an absolute project path on the WSL Linux filesystem, such as /home/USER/AI-Agent-Orchestrator. Windows-mounted drives are unsupported for private POSIX runtime state.'
    }
    return $ProjectPath
}

function Invoke-OrchestratorWslScript {
    param([string]$Distro, [string]$ProjectPath, [string]$Script, [int]$Port = 8765)
    # No bash -c interpolation, profiles, credential copying, or system changes.
    $Script.Replace("`r", '') | & wsl.exe --distribution $Distro --exec bash -s -- $ProjectPath $Port
    if ($LASTEXITCODE -ne 0) { throw "Linux command failed (exit $LASTEXITCODE). Read the concrete error above; no unsafe fallback was attempted." }
}
