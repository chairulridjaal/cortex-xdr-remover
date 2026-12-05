<#
.SYNOPSIS
    Removes a Cortex XDR agent from Windows without the uninstall password.

.DESCRIPTION
    Auto-detects the installed agent, its MSI product code, registry keys and
    folders. Two modes:

    * Default (no password): stages the cleaner, forces one Safe Mode boot,
      runs the cleaner as SYSTEM at boot, removes leftovers, restores normal
      boot and reboots again. No menu navigation, no login interaction.

    * -UninstallPassword: runs the cleaner immediately in the current session,
      no reboot and no Safe Mode.

.NOTES
    Must be run elevated. The cleaner binary is not redistributed here; the
    script finds it on the machine (agent 8.7+) or next to this script.
#>
[CmdletBinding()]
param(
    [string]$UninstallPassword,
    [switch]$NoReboot,
    [string]$CleanerPath,
    [string]$WorkDir = 'C:\ProgramData\CortexRemoval'
)

$ErrorActionPreference = 'Stop'

function Test-Admin {
    $p = New-Object Security.Principal.WindowsPrincipal(
        [Security.Principal.WindowsIdentity]::GetCurrent()
    )
    $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Admin)) {
    Write-Host 'NOT ELEVATED - right-click PowerShell and choose "Run as administrator".' -ForegroundColor Red
    exit 2
}

function Convert-PSPathToRegPath {
    param([string]$Path)
    $Path -replace '^Microsoft\.PowerShell\.Core\\Registry::', '' -replace '^HKEY_LOCAL_MACHINE', 'HKLM'
}

function Find-CortexProduct {
    $roots = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    foreach ($root in $roots) {
        Get-ItemProperty $root -ErrorAction SilentlyContinue |
            Where-Object {
                $_.DisplayName -match 'Cortex XDR|Traps' -or
                ($_.Publisher -match 'Palo Alto' -and $_.DisplayName -match 'XDR|Traps')
            }
    }
}

function Find-UpgradeKeys {
    param([string]$ProductCode)
    if (-not $ProductCode) { return }
    $roots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UpgradeCodes',
        'HKLM:\SOFTWARE\Classes\Installer\UpgradeCodes'
    )
    foreach ($root in $roots) {
        Get-ChildItem $root -ErrorAction SilentlyContinue | ForEach-Object {
            $key = $_
            $props = (Get-ItemProperty $key.PSPath -ErrorAction SilentlyContinue).PSObject.Properties
            if ($props | Where-Object { $_.Value -match [regex]::Escape($ProductCode) }) {
                Convert-PSPathToRegPath $key.Name
            }
        }
    }
}

function Find-InstallerProductKeys {
    $root = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Products'
    Get-ChildItem $root -ErrorAction SilentlyContinue | ForEach-Object {
        $ip = Get-ItemProperty ("Registry::" + $_.Name + "\InstallProperties") -ErrorAction SilentlyContinue
        if ($ip -and $ip.ProductName -match 'Cortex|Traps') {
            Convert-PSPathToRegPath $_.Name
        }
    }
}

Write-Host '== Detecting Cortex XDR ==' -ForegroundColor Cyan
$product = Find-CortexProduct | Select-Object -First 1
if (-not $product) {
    Write-Host 'No Cortex XDR agent found. Nothing to do.' -ForegroundColor Green
    exit 0
}
Write-Host "  Product : $($product.DisplayName)"
Write-Host "  Version : $($product.DisplayVersion)"

$productCode = $null
if ($product.UninstallString -match '\{([0-9A-Fa-f-]{36})\}') {
    $productCode = $Matches[1]
}
Write-Host "  Code    : $productCode"

$regKeys = @()
if ($product.PSPath) { $regKeys += Convert-PSPathToRegPath $product.PSPath }
$regKeys += Find-UpgradeKeys -ProductCode $productCode
$regKeys += Find-InstallerProductKeys
$regKeys = $regKeys | Where-Object { $_ } | Select-Object -Unique

$folders = @()
if ($product.InstallLocation -and (Test-Path $product.InstallLocation)) {
    $folders += $product.InstallLocation
}
$folders += @(
    'C:\Program Files\Palo Alto Networks\Traps',
    'C:\Program Files (x86)\Palo Alto Networks\Traps',
    'C:\Program Files\Palo Alto Networks\Cortex XDR Health Helper',
    'C:\ProgramData\Cyvera'
) | Where-Object { Test-Path $_ }
$folders = $folders | Select-Object -Unique

$services = Get-Service -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match 'cyserver|xdrhealth' -or $_.DisplayName -match 'Cortex XDR' } |
    Select-Object -ExpandProperty Name

Write-Host "  Services: $($services -join ', ')"
Write-Host "  Folders : $($folders.Count)"
Write-Host "  Reg keys: $($regKeys.Count)"

# Locate the cleaner. We never redistribute it.
$cleanerCandidates = @(
    $CleanerPath,
    'C:\Program Files\Palo Alto Networks\Cortex XDR Health Helper\XdrAgentCleaner\XdrAgentCleaner.exe',
    'C:\Program Files (x86)\Palo Alto Networks\Cortex XDR Health Helper\XdrAgentCleaner\XdrAgentCleaner.exe',
    (Join-Path $PSScriptRoot 'XdrAgentCleaner.exe')
) | Where-Object { $_ -and (Test-Path $_) }
$cleaner = $cleanerCandidates | Select-Object -First 1
if (-not $cleaner) {
    throw @'
XdrAgentCleaner.exe was not found. Copy it from an agent 8.7+ install:
  C:\Program Files\Palo Alto Networks\Cortex XDR Health Helper\XdrAgentCleaner\
next to this script, or pass -CleanerPath <path>.
'@
}
Write-Host "  Cleaner : $cleaner"

$spec = [ordered]@{
    ProductName        = $product.DisplayName
    RegistryKeys       = @($regKeys)
    Folders            = @($folders)
    ServiceNames       = @($services)
    WorkDir            = $WorkDir
    AddedSafeBootEntry = $false
}

if ($UninstallPassword) {
    Write-Host "`n== Mode: password (no reboot, no Safe Mode) ==" -ForegroundColor Cyan
    $log = Join-Path $env:TEMP 'cortex-removal.log'
    & $cleaner --silent --password $UninstallPassword --log $log
    $code = $LASTEXITCODE
    "Cleaner exit code: $code"
    if (Test-Path $log) { Get-Content $log -Tail 20 }
    if ($code -ne 0) {
        Write-Host 'Password rejected. Re-run without -UninstallPassword to use the automatic Safe Mode path.' -ForegroundColor Yellow
        exit 1
    }
    foreach ($k in $spec.RegistryKeys) {
        if (Test-Path ("Registry::$k")) { & reg.exe delete $k /f 2>&1 | Out-Null }
    }
    foreach ($f in $spec.Folders) {
        if (Test-Path $f) {
            & takeown.exe /f $f /r /d y 2>&1 | Out-Null
            & icacls.exe $f /grant 'Administrators:F' /t 2>&1 | Out-Null
            Remove-Item $f -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    Write-Host 'Done. Reboot once, then run Verify-CortexRemoval.ps1.' -ForegroundColor Green
    exit 0
}

Write-Host "`n== Mode: automatic Safe Mode ==" -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
Copy-Item $cleaner (Join-Path $WorkDir 'XdrAgentCleaner.exe') -Force
$cleanerDir = Split-Path $cleaner -Parent
Get-ChildItem $cleanerDir -Filter '*.dll' -ErrorAction SilentlyContinue | Copy-Item -Destination $WorkDir -Force
$cfg = Join-Path $cleanerDir 'XdrAgentCleaner.exe.config'
if (Test-Path $cfg) { Copy-Item $cfg $WorkDir -Force }

$spec | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $WorkDir 'spec.json') -Encoding UTF8

$stage2 = @'
[CmdletBinding()]
param([string]$WorkDir = 'C:\ProgramData\CortexRemoval')
$ErrorActionPreference = 'Continue'
$log = Join-Path $WorkDir 'stage2.log'
Start-Transcript -Path $log -Force | Out-Null
"Stage2 started: $(Get-Date)"

Unregister-ScheduledTask -TaskName 'CortexRemovalStage2' -Confirm:$false -ErrorAction SilentlyContinue
Start-Sleep -Seconds 25

try {
    $spec = Get-Content (Join-Path $WorkDir 'spec.json') -Raw | ConvertFrom-Json
    $cleaner = Join-Path $WorkDir 'XdrAgentCleaner.exe'
    & $cleaner --silent --log (Join-Path $WorkDir 'cleaner.log')
    "Cleaner exit code: $LASTEXITCODE"

    foreach ($k in $spec.RegistryKeys) {
        if (Test-Path ("Registry::$k")) {
            & reg.exe delete $k /f 2>&1 | Out-Null
            if ($LASTEXITCODE -eq 0) { "Removed registry key: $k" } else { "FAILED registry key: $k" }
        }
    }
    foreach ($f in $spec.Folders) {
        if (Test-Path $f) {
            & takeown.exe /f $f /r /d y 2>&1 | Out-Null
            & icacls.exe $f /grant 'Administrators:F' /t 2>&1 | Out-Null
            Remove-Item $f -Recurse -Force -ErrorAction SilentlyContinue
            if (Test-Path $f) { "FAILED folder: $f" } else { "Removed folder: $f" }
        }
    }
} catch {
    "ERROR: $($_.Exception.Message)"
} finally {
    # Always restore normal boot, even if a step above failed.
    if ($spec.AddedSafeBootEntry) {
        & reg.exe delete 'HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\Schedule' /f 2>&1 | Out-Null
    }
    & bcdedit.exe /deletevalue '{default}' safeboot 2>&1
    "Boot configuration restored to normal."

    $procs = Get-Process -ErrorAction SilentlyContinue |
             Where-Object { $_.ProcessName -match 'cyserver|cortex|xdrhealth|cytray' }
    $svcs  = Get-Service -ErrorAction SilentlyContinue |
             Where-Object { $_.Name -match 'cyserver|xdrhealth' }
    "Final check -> processes: $(@($procs).Count), services: $(@($svcs).Count)"

    & shutdown.exe /r /t 30 /c "Cortex XDR removal complete - restarting normally"
}
Stop-Transcript | Out-Null
'@
Set-Content -Path (Join-Path $WorkDir 'Stage2.ps1') -Value $stage2 -Encoding UTF8

$safeBootKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\Schedule'
if (-not (Test-Path $safeBootKey)) {
    & reg.exe add 'HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\Schedule' /ve /d Service /f 2>&1 | Out-Null
    $spec.AddedSafeBootEntry = $true
    $spec | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $WorkDir 'spec.json') -Encoding UTF8
}

$action = New-ScheduledTaskAction -Execute 'powershell.exe' `
    -Argument ('-NoProfile -ExecutionPolicy Bypass -NonInteractive -File "{0}\Stage2.ps1" -WorkDir "{0}"' -f $WorkDir)
$trigger  = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName 'CortexRemovalStage2' -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null

& bcdedit.exe /set '{default}' safeboot minimal 2>&1

Write-Host 'Staged. Next boot enters Safe Mode automatically; cleanup runs unattended.' -ForegroundColor Green
Write-Host "Logs: $WorkDir\stage2.log and cleaner.log" -ForegroundColor Yellow

if (-not $NoReboot) {
    & shutdown.exe /r /t 20 /c "Cortex XDR removal - automatic reboot"
}
