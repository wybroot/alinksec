#Requires -RunAsAdministrator
param([Parameter(Mandatory=$true)][string]$Server, [Parameter(Mandatory=$true)][ValidatePattern('^INSTALL-[A-Z2-9]{40}$')][string]$Ticket)
$ErrorActionPreference = 'Stop'
if ($env:PROCESSOR_ARCHITECTURE -ne 'AMD64') { throw 'Use 64-bit PowerShell on Windows x64.' }
$dir = Join-Path $env:ProgramFiles 'ALinkSec'
$exe = Join-Path $dir 'alinksec-agent.exe'
$ca = Join-Path $dir 'alinksec-ca.crt'
$pending = Join-Path $dir '.install-pending'
$work = 'C:\ProgramData\alinksec-agent'
$extra = @()
if (Get-Service alinksec-agent -ErrorAction SilentlyContinue) { throw 'Agent service already exists.' }
if ((Test-Path $dir) -or (Test-Path $work)) {
    if (!(Test-Path $pending) -or (Test-Path "$work\state.yml")) { throw 'Existing Agent detected. No files changed.' }
    foreach ($file in @('alinksec-agent.exe','alinksec-ca.crt')) {
        if ((Get-FileHash "$dir\$file").Hash -ne (Get-FileHash "$PSScriptRoot\$file").Hash) { throw 'Installer changed.' }
    }
    if (Test-Path "$work\agent.yml") { $extra = @('--resume') }
}
if (!(Test-Path $dir)) {
    New-Item -ItemType Directory -Path $dir | Out-Null
    Copy-Item "$PSScriptRoot\alinksec-agent.exe" $exe
    Copy-Item "$PSScriptRoot\alinksec-ca.crt" $ca
    New-Item -ItemType File -Path $pending | Out-Null
}
$Ticket | & $exe install --server $Server --ca-file $ca --token-stdin @extra
if ($LASTEXITCODE -ne 0) { throw 'Enrollment failed. Check settings before retrying.' }
$Ticket = $null
Remove-Item -LiteralPath $pending
New-Service -Name alinksec-agent -BinaryPathName ('"' + $exe + '" run') -StartupType Automatic | Out-Null
sc.exe failure alinksec-agent reset= 86400 actions= restart/5000/restart/5000/restart/5000
if ($LASTEXITCODE -ne 0) { throw 'Failed to configure service recovery.' }
sc.exe failureflag alinksec-agent 1
if ($LASTEXITCODE -ne 0) { throw 'Failed to set service recovery flag.' }
Start-Service alinksec-agent
Get-Service alinksec-agent
