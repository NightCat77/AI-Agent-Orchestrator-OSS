# CI contract tests for launcher syntax and positional argument boundaries.
# No WSL distribution or Windows physical host is executed by these tests.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
foreach ($File in Get-ChildItem -LiteralPath $PSScriptRoot -Filter 'windows_*.ps1') {
    $Tokens = $null
    $Errors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($File.FullName, [ref]$Tokens, [ref]$Errors)
    if ($Errors.Count) { throw "PowerShell parse failure: $($File.Name): $Errors" }
}
. (Join-Path $PSScriptRoot 'windows_common.ps1')
$script:TestKernel = '6.6.87.2-microsoft-standard-WSL2'
function global:wsl.exe {
    # A basic function preserves native-command argv/stdin semantics. Advanced
    # PowerShell parameter binding would reinterpret native positional arguments.
    $script:RecordedArguments = @($args)
    $script:RecordedInput = ($input | Out-String)
    $global:LASTEXITCODE = 0
    if ($args -contains 'uname') { Write-Output $script:TestKernel }
}

try {
    foreach ($Bad in @('/mnt/c/project', "/home/project`ncommand")) {
        $Rejected = $false
        try { Resolve-OrchestratorWslProject -Distro 'Ubuntu' -ProjectPath $Bad -ScriptRoot $PSScriptRoot }
        catch { $Rejected = $true }
        if (-not $Rejected) { throw 'Unsafe project path accepted' }
    }
    $Rejected = $false
    try { Resolve-OrchestratorWslProject -Distro 'Ubuntu;command' -ProjectPath '/home/project' -ScriptRoot $PSScriptRoot }
    catch { $Rejected = $true }
    if (-not $Rejected) { throw 'Unsafe distribution accepted' }
    $script:TestKernel = '4.4.0-Microsoft'
    $Rejected = $false
    try { Resolve-OrchestratorWslProject -Distro 'Ubuntu' -ProjectPath '/home/project' -ScriptRoot $PSScriptRoot }
    catch { $Rejected = $_.Exception.Message -match 'WSL2 is required' }
    if (-not $Rejected) { throw 'WSL1 was not rejected' }
    $script:TestKernel = '6.6.87.2-microsoft-standard-WSL2'
    $PathArgument = '/home/name with spaces/project;literal'
    $Resolved = Resolve-OrchestratorWslProject -Distro 'Ubuntu' -ProjectPath $PathArgument -ScriptRoot $PSScriptRoot
    if ($Resolved -cne $PathArgument) { throw 'Project path changed' }
    Invoke-OrchestratorWslScript -Distro 'Ubuntu' -ProjectPath $Resolved -Script 'printf "%s\n" "$1"' -Port 8765
    if ($script:RecordedArguments[-2] -cne $PathArgument -or $script:RecordedArguments[-1] -ne '8765') { throw 'Path did not remain a positional argument' }
    if ($script:RecordedInput -notmatch 'printf') { throw 'Fixed script was not transmitted via stdin' }
    if ($script:RecordedArguments -contains '-c') { throw 'Interpolated shell command unexpectedly used' }
    Write-Output 'WINDOWS_LAUNCHER_CONTRACT_PASS: syntax and positional boundaries; no physical host proof'
}
finally { Remove-Item Function:\wsl.exe }
