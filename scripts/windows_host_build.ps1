param([switch]$Install, [switch]$Tests)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Compiler = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $Compiler)) { throw 'Required built-in .NET Framework compiler unavailable; no installer/elevation fallback.' }
$Repo = Split-Path -Parent $PSScriptRoot
$Source = Join-Path $Repo 'windows_host'
$BuildRoot = Join-Path $Repo '.runtime\windows-host-build'
$null = New-Item -ItemType Directory -Path $BuildRoot -Force
$ReviewedHashes = @{}
$FixedSources = @('Protocol.cs','TrustedRuntimeRoot.cs','HandshakeMetadata.cs','UserSecurity.cs','Journal.cs','Paths.cs','Inventory.cs','Host.cs','Bridge.cs') | ForEach-Object { Join-Path $Source $_ }
foreach ($Entry in @(@('WindowsHost.exe','Aao.WindowsHost.HostProgram'),@('WindowsHostBridge.exe','Aao.WindowsHost.BridgeProgram'))) {
    & $Compiler /nologo /optimize+ /target:exe /platform:x64 "/out:$BuildRoot\$($Entry[0])" "/main:$($Entry[1])" /r:System.Core.dll /r:System.Security.dll /r:System.Management.dll $FixedSources
    if ($LASTEXITCODE -ne 0) { throw "Compile failed: $($Entry[0])" }
    $ReviewedHashes[$Entry[0]] = (Get-FileHash -LiteralPath (Join-Path $BuildRoot $Entry[0]) -Algorithm SHA256).Hash
}
if ($Tests) {
    $TestSources = @('ProtocolTests.cs','PrivateFileTests.cs','RuntimeRootTests.cs','JournalTests.cs','PathTests.cs') | ForEach-Object { Join-Path $Source $_ }
    & $Compiler /nologo /target:exe /platform:x64 "/out:$BuildRoot\WindowsHostTests.exe" /main:Aao.WindowsHost.TestProgram /r:System.Core.dll /r:System.Security.dll /r:System.Management.dll $FixedSources $TestSources
    if ($LASTEXITCODE -ne 0) { throw 'Compile failed: WindowsHostTests.exe' }
    $ReviewedHashes['WindowsHostTests.exe'] = (Get-FileHash -LiteralPath (Join-Path $BuildRoot 'WindowsHostTests.exe') -Algorithm SHA256).Hash
}
if ($Install) {
    $Runtime = Join-Path $env:LOCALAPPDATA 'AI-Agent-Orchestrator\WindowsHost'
    Add-Type -Path (Join-Path $Source 'InstallerAcl.cs')
    for ($Cursor = $Runtime; $Cursor; $Cursor = Split-Path -Parent $Cursor) {
        if ((Test-Path -LiteralPath $Cursor) -and ((Get-Item -Force -LiteralPath $Cursor).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Runtime path contains a reparse point.' }
    }
    $null = New-Item -ItemType Directory -Path $Runtime -Force
    $DirectoryProof = [Aao.WindowsHostInstallation.InstallerAcl]::Apply($Runtime,$true)
    Write-Output "Runtime ACL: $DirectoryProof"
    $BuiltHost = Join-Path $BuildRoot 'WindowsHost.exe'
    [byte[]]$HostBytes = [IO.File]::ReadAllBytes($BuiltHost)
    $Digest = [Security.Cryptography.SHA256]::Create()
    try { $ByteSha = [BitConverter]::ToString($Digest.ComputeHash($HostBytes)).Replace('-','') }
    finally { $Digest.Dispose() }
    if ($ByteSha -ne $ReviewedHashes['WindowsHost.exe']) { throw 'INSTALLER_REVIEWED_BINARY_HASH_MISMATCH' }
    $Asm = [Reflection.Assembly]::Load($HostBytes)
    $SecurityType = $Asm.GetType('Aao.WindowsHost.UserSecurity',$true,$false)
    if ($SecurityType.FullName -ne 'Aao.WindowsHost.UserSecurity') { throw 'INSTALLER_REVIEWED_TYPE_MISMATCH' }
    $RootProperty = $SecurityType.GetProperty('Root',[Reflection.BindingFlags]'Public,Static')
    if ($null -eq $RootProperty) { throw 'INSTALLER_REVIEWED_TYPE_MISMATCH' }
    $Runtime = $RootProperty.GetValue($null,$null)
    Write-Output "Reviewed byte-load SHA256=$ByteSha; pinned runtime resolver PASS"
    [Array]::Clear($HostBytes,0,$HostBytes.Length)
    $HostBytes = $null
    $Asm = $null
    $Names = @('WindowsHost.exe','WindowsHostBridge.exe')
    if ($Tests) { $Names += 'WindowsHostTests.exe' }
    foreach ($Name in $Names) {
        $Target = Join-Path $Runtime $Name
        if ((Test-Path -LiteralPath $Target) -and ((Get-Item -Force -LiteralPath $Target).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Runtime binary is a reparse point.' }
        if (Test-Path -LiteralPath $Target) { [Aao.WindowsHost.UserSecurity]::VerifyPrivateFile($Target) }
        Copy-Item -LiteralPath (Join-Path $BuildRoot $Name) -Destination $Target -Force
        $FileProof = [Aao.WindowsHostInstallation.InstallerAcl]::Apply($Target,$false)
        [Aao.WindowsHost.UserSecurity]::VerifyPrivateFile($Target)
        Write-Output "$Name ACL: $FileProof"
        $Expected = $ReviewedHashes[$Name]
        $Actual = (Get-FileHash -LiteralPath $Target -Algorithm SHA256).Hash
        if ($Expected -ne $Actual) { throw 'Installed binary digest mismatch.' }
        Write-Output "$Name SHA256=$Actual"
    }
}
