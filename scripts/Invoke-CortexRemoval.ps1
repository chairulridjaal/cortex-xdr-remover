<#
.SYNOPSIS
    Removes a Cortex XDR agent from Windows without the uninstall password.

.DESCRIPTION
    Auto-detects the installed agent, its MSI product code, registry keys and
    folders. Two modes:

    * Default (no password): stages the cleaner, forces one Safe Mode boot,
      runs the cleaner as SYSTEM at boot, removes leftovers (including the
      detected services and driver files), restores normal boot and reboots
      again. No menu navigation, no login interaction.

    * -UninstallPassword: runs the cleaner immediately in the current session,
      removes the same detected leftovers, and asks for one reboot. No Safe
      Mode and no boot-configuration changes.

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

# A trailing backslash breaks the quoted -WorkDir argument in the scheduled
# task ("...\" escapes the closing quote), so normalize it once, up front.
if ($WorkDir.Length -gt 3) { $WorkDir = $WorkDir.TrimEnd('\') }

function Convert-PSPathToRegPath {
    param([string]$Path)
    if (-not $Path) { return $null }
    # Handles "Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\...",
    # "Registry::HKEY_LOCAL_MACHINE\..." and plain "HKEY_LOCAL_MACHINE\...".
    $p = $Path -replace '^.*?::', ''
    $p -replace '^HKEY_LOCAL_MACHINE', 'HKLM'
}

function ConvertTo-MsiCompressedGuid {
    param([string]$Guid)
    if (-not $Guid) { return $null }
    $hex = $Guid -replace '[^0-9A-Fa-f]', ''
    if ($hex.Length -ne 32) { return $null }
    # Windows Installer reverses the first three fields and drops the hyphens.
    $c1chars = $hex.Substring(0, 8).ToCharArray()
    $c2chars = $hex.Substring(8, 4).ToCharArray()
    $c3chars = $hex.Substring(12, 4).ToCharArray()
    $c1 = -join ($c1chars[7..0])
    $c2 = -join ($c2chars[3..0])
    $c3 = -join ($c3chars[3..0])
    ($c1 + $c2 + $c3 + $hex.Substring(16)).ToUpperInvariant()
}

function Test-IsOtherPaloAltoProduct {
    param([string]$Value)
    if (-not $Value) { return $false }
    # Never touch GlobalProtect or Prisma Access Browser.
    $Value -match 'GlobalProtect|Prisma'
}

function Find-CortexProducts {
    $roots = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    foreach ($root in $roots) {
        Get-ItemProperty $root -ErrorAction SilentlyContinue |
            Where-Object {
                $name = [string]$_.DisplayName
                $pub = [string]$_.Publisher
                -not (Test-IsOtherPaloAltoProduct $name) -and
                ($name -match 'Cortex XDR|Traps' -or
                 ($pub -match 'Palo Alto' -and $name -match 'XDR|Traps'))
            }
    }
}

function Find-UpgradeKeys {
    param([string]$ProductCode)
    if (-not $ProductCode) { return }
    $compressed = ConvertTo-MsiCompressedGuid $ProductCode
    $roots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UpgradeCodes',
        'HKLM:\SOFTWARE\Classes\Installer\UpgradeCodes'
    )
    foreach ($root in $roots) {
        Get-ChildItem $root -ErrorAction SilentlyContinue | ForEach-Object {
            $key = $_
            $item = Get-ItemProperty $key.PSPath -ErrorAction SilentlyContinue
            if (-not $item) { return }
            # MSI stores compressed product codes as VALUE NAMES here, not as
            # hyphenated strings in the value data.
            $props = @($item.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' })
            $hit = $false
            if ($compressed) {
                $hit = [bool]($props | Where-Object { $_.Name -match [regex]::Escape($compressed) })
            }
            if (-not $hit) {
                $hit = [bool]($props | Where-Object { $_.Value -match [regex]::Escape($ProductCode) })
            }
            if ($hit) { Convert-PSPathToRegPath $key.Name }
        }
    }
}

function Find-InstallerProductKeys {
    $userData = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData'
    Get-ChildItem $userData -ErrorAction SilentlyContinue | ForEach-Object {
        $sid = $_
        Get-ChildItem ('Registry::' + $sid.Name + '\Products') -ErrorAction SilentlyContinue |
            ForEach-Object {
                $ip = Get-ItemProperty ('Registry::' + $_.Name + '\InstallProperties') -ErrorAction SilentlyContinue
                if ($ip -and $ip.ProductName -match 'Cortex|XDR|Traps' -and
                    -not (Test-IsOtherPaloAltoProduct $ip.ProductName)) {
                    Convert-PSPathToRegPath $_.Name
                }
            }
    }
}

function Get-CortexDrivers {
    @(Get-ChildItem (Join-Path $env:windir 'System32\drivers') -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^(cyvr|cyvera|tedr|tdevflt)' } |
        Select-Object -ExpandProperty FullName)
}

function Remove-CortexLeftovers {
    param($Spec)
    foreach ($svc in @($Spec.ServiceNames)) {
        if (-not $svc) { continue }
        & sc.exe stop $svc 2>&1 | Out-Null
        & sc.exe delete $svc 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) { "Removed/marked service: $svc" } else { "FAILED service: $svc" }
    }
    foreach ($k in @($Spec.RegistryKeys)) {
        if (-not $k) { continue }
        if (Test-Path ("Registry::$k")) {
            & reg.exe delete $k /f 2>&1 | Out-Null
            if ($LASTEXITCODE -eq 0) { "Removed registry key: $k" } else { "FAILED registry key: $k" }
        }
    }
    foreach ($f in @($Spec.Folders)) {
        if (-not $f) { continue }
        if ((Test-Path $f) -and -not (Test-IsOtherPaloAltoProduct $f)) {
            & takeown.exe /f $f /r /d y 2>&1 | Out-Null
            & icacls.exe $f /grant 'Administrators:F' /t 2>&1 | Out-Null
            Remove-Item $f -Recurse -Force -ErrorAction SilentlyContinue
            if (Test-Path $f) { "FAILED folder: $f" } else { "Removed folder: $f" }
        }
    }
    foreach ($d in @($Spec.DriverFiles)) {
        if (-not $d) { continue }
        if (Test-Path $d) {
            Remove-Item $d -Force -ErrorAction SilentlyContinue
            if (Test-Path $d) { "FAILED driver: $d" } else { "Removed driver: $d" }
        }
    }
}

Write-Host '== Detecting Cortex XDR ==' -ForegroundColor Cyan
$products = @(Find-CortexProducts)
$product = $products | Select-Object -First 1

if (-not $product) {
    # A partially removed agent may have no Add/Remove entry but still have
    # folders, services or drivers. Clean those instead of claiming success.
    $leftoverFolders = @(
        'C:\Program Files\Palo Alto Networks\Traps',
        'C:\Program Files (x86)\Palo Alto Networks\Traps',
        'C:\Program Files\Palo Alto Networks\Cortex XDR',
        'C:\Program Files (x86)\Palo Alto Networks\Cortex XDR',
        'C:\Program Files\Palo Alto Networks\Cortex XDR Health Helper',
        'C:\ProgramData\Cyvera'
    ) | Where-Object { (Test-Path $_) -and -not (Test-IsOtherPaloAltoProduct $_) }
    $leftoverServices = @(Get-Service -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match 'cyserver|xdrhealth' -or $_.DisplayName -match 'Cortex XDR' } |
        Select-Object -ExpandProperty Name)
    $leftoverDrivers = @(Get-CortexDrivers)
    if (-not $leftoverFolders -and -not $leftoverServices -and -not $leftoverDrivers) {
        Write-Host 'No Cortex XDR agent found. Nothing to do.' -ForegroundColor Green
        exit 0
    }
    Write-Host '  No Add/Remove entry, but Cortex XDR leftovers detected; cleaning those.' -ForegroundColor Yellow
    $product = [pscustomobject]@{
        DisplayName = 'Cortex XDR (leftover artifacts)'
        DisplayVersion = 'n/a'
        PSPath = $null
        UninstallString = $null
        InstallLocation = $null
    }
} else {
    Write-Host "  Product : $($product.DisplayName)"
    Write-Host "  Version : $($product.DisplayVersion)"
}

$productCode = $null
if ($product.UninstallString -match '\{([0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12})\}') {
    $productCode = $Matches[1]
}
Write-Host "  Code    : $productCode"

$regKeys = @()
foreach ($p in $products) {
    if ($p.PSPath) { $regKeys += Convert-PSPathToRegPath $p.PSPath }
}
$regKeys += Find-UpgradeKeys -ProductCode $productCode
$regKeys += Find-InstallerProductKeys
$regKeys = $regKeys | Where-Object { $_ -and -not (Test-IsOtherPaloAltoProduct $_) } | Select-Object -Unique

$folders = @()
if ($product.InstallLocation -and (Test-Path $product.InstallLocation) -and
    -not (Test-IsOtherPaloAltoProduct $product.InstallLocation)) {
    $folders += $product.InstallLocation
}
$folders += @(
    'C:\Program Files\Palo Alto Networks\Traps',
    'C:\Program Files (x86)\Palo Alto Networks\Traps',
    'C:\Program Files\Palo Alto Networks\Cortex XDR',
    'C:\Program Files (x86)\Palo Alto Networks\Cortex XDR',
    'C:\Program Files\Palo Alto Networks\Cortex XDR Health Helper',
    'C:\ProgramData\Cyvera'
) | Where-Object { (Test-Path $_) -and -not (Test-IsOtherPaloAltoProduct $_) }
$folders = $folders | Select-Object -Unique

$services = @(Get-Service -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match 'cyserver|xdrhealth' -or $_.DisplayName -match 'Cortex XDR' } |
    Select-Object -ExpandProperty Name)
$drivers = @(Get-CortexDrivers)

Write-Host "  Services: $($services -join ', ')"
Write-Host "  Drivers : $($drivers.Count)"
Write-Host "  Folders : $($folders.Count)"
Write-Host "  Reg keys: $($regKeys.Count)"

# Locate the cleaner. We never redistribute it.
$cleanerCandidates = @(
    $CleanerPath,
    'C:\Program Files\Palo Alto Networks\Cortex XDR Health Helper\XdrAgentCleaner\XdrAgentCleaner.exe',
    'C:\Program Files (x86)\Palo Alto Networks\Cortex XDR Health Helper\XdrAgentCleaner\XdrAgentCleaner.exe',
    (Join-Path $PSScriptRoot 'XdrAgentCleaner.exe'),
    (Join-Path $PSScriptRoot 'XdrAgentCleaner\XdrAgentCleaner.exe')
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
    DriverFiles        = @($drivers)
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
    Remove-CortexLeftovers -Spec $spec
    Write-Host 'Done. Reboot once, then run Verify-CortexRemoval.ps1.' -ForegroundColor Green
    exit 0
}

Write-Host "`n== Mode: automatic Safe Mode ==" -ForegroundColor Cyan

$stage2 = @'
[CmdletBinding()]
param([string]$WorkDir = 'C:\ProgramData\CortexRemoval')
$ErrorActionPreference = 'Continue'
$log = Join-Path $WorkDir 'stage2.log'
Start-Transcript -Path $log -Force | Out-Null
"Stage2 started: $(Get-Date)"

Unregister-ScheduledTask -TaskName 'CortexRemovalStage2' -Confirm:$false -ErrorAction SilentlyContinue
Start-Sleep -Seconds 25

# Load the spec before the try block: the finally block must always know
# whether the SafeBoot entry was added by us, even if a later step fails.
$spec = $null
try {
    $spec = Get-Content (Join-Path $WorkDir 'spec.json') -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
} catch {
    "ERROR reading spec.json: $($_.Exception.Message)"
}

try {
    $cleaner = Join-Path $WorkDir 'XdrAgentCleaner.exe'
    if (-not (Test-Path $cleaner)) { throw "Cleaner missing: $cleaner" }
    & $cleaner --silent --log (Join-Path $WorkDir 'cleaner.log')
    "Cleaner exit code: $LASTEXITCODE"

    foreach ($svc in @($spec.ServiceNames)) {
        if (-not $svc) { continue }
        & sc.exe stop $svc 2>&1 | Out-Null
        & sc.exe delete $svc 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) { "Removed/marked service: $svc" } else { "FAILED service: $svc" }
    }
    foreach ($k in @($spec.RegistryKeys)) {
        if (-not $k) { continue }
        if (Test-Path ("Registry::$k")) {
            & reg.exe delete $k /f 2>&1 | Out-Null
            if ($LASTEXITCODE -eq 0) { "Removed registry key: $k" } else { "FAILED registry key: $k" }
        }
    }
    foreach ($f in @($spec.Folders)) {
        if (-not $f) { continue }
        if (Test-Path $f) {
            & takeown.exe /f $f /r /d y 2>&1 | Out-Null
            & icacls.exe $f /grant 'Administrators:F' /t 2>&1 | Out-Null
            Remove-Item $f -Recurse -Force -ErrorAction SilentlyContinue
            if (Test-Path $f) { "FAILED folder: $f" } else { "Removed folder: $f" }
        }
    }
    foreach ($d in @($spec.DriverFiles)) {
        if (-not $d) { continue }
        if (Test-Path $d) {
            Remove-Item $d -Force -ErrorAction SilentlyContinue
            if (Test-Path $d) { "FAILED driver: $d" } else { "Removed driver: $d" }
        }
    }
} catch {
    "ERROR: $($_.Exception.Message)"
} finally {
    # Always restore normal boot, even if a step above failed. The marker file
    # is independent of spec.json, so a damaged spec cannot leave SafeBoot behind.
    $addedSafeBoot = [bool]($spec -and $spec.AddedSafeBootEntry)
    if (Test-Path (Join-Path $WorkDir 'safeboot-added.flag')) { $addedSafeBoot = $true }
    if ($addedSafeBoot) {
        & reg.exe delete 'HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\Schedule' /f 2>&1 | Out-Null
        "Removed SafeBoot Minimal\Schedule entry."
    }
    & bcdedit.exe /deletevalue '{default}' safeboot 2>&1 | Out-Null
    if ($LASTEXITCODE -eq 0) {
        "Boot configuration restored to normal."
    } else {
        "ERROR: bcdedit /deletevalue failed with exit code $LASTEXITCODE"
    }

    $procs = Get-Process -ErrorAction SilentlyContinue |
             Where-Object { $_.ProcessName -match 'cyserver|cortex|xdrhealth|cytray' }
    $svcs  = Get-Service -ErrorAction SilentlyContinue |
             Where-Object { $_.Name -match 'cyserver|xdrhealth' }
    "Final check -> processes: $(@($procs).Count), services: $(@($svcs).Count)"

    & shutdown.exe /r /t 30 /c "Cortex XDR removal complete - restarting normally"
}
Stop-Transcript | Out-Null
'@

$addedSafeBoot = $false
$taskRegistered = $false
try {
    New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
    Copy-Item $cleaner (Join-Path $WorkDir 'XdrAgentCleaner.exe') -Force
    $cleanerDir = Split-Path $cleaner -Parent
    Get-ChildItem $cleanerDir -Filter '*.dll' -ErrorAction SilentlyContinue | Copy-Item -Destination $WorkDir -Force
    $cfg = Join-Path $cleanerDir 'XdrAgentCleaner.exe.config'
    if (Test-Path $cfg) { Copy-Item $cfg $WorkDir -Force }

    $spec | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $WorkDir 'spec.json') -Encoding UTF8
    Set-Content -Path (Join-Path $WorkDir 'Stage2.ps1') -Value $stage2 -Encoding UTF8

    $safeBootKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\Schedule'
    if (-not (Test-Path $safeBootKey)) {
        & reg.exe add 'HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\Schedule' /ve /d Service /f 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Failed to add SafeBoot\Minimal\Schedule entry.' }
        $spec.AddedSafeBootEntry = $true
        $addedSafeBoot = $true
        # Independent marker so Stage2 can restore even if spec.json is damaged.
        Set-Content (Join-Path $WorkDir 'safeboot-added.flag') -Value '1' -Encoding ASCII
        $spec | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $WorkDir 'spec.json') -Encoding UTF8
    }

    $powershell = Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $action = New-ScheduledTaskAction -Execute $powershell `
        -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}\Stage2.ps1" -WorkDir "{0}"' -f $WorkDir)
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName 'CortexRemovalStage2' -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null
    $taskRegistered = $true

    & bcdedit.exe /set '{default}' safeboot minimal 2>&1
    if ($LASTEXITCODE -ne 0) { throw "bcdedit /set safeboot minimal failed with exit code $LASTEXITCODE." }
} catch {
    Write-Host "Staging failed: $($_.Exception.Message)" -ForegroundColor Red
    if ($taskRegistered) {
        Unregister-ScheduledTask -TaskName 'CortexRemovalStage2' -Confirm:$false -ErrorAction SilentlyContinue
    }
    if ($addedSafeBoot) {
        & reg.exe delete 'HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\Schedule' /f 2>&1 | Out-Null
        Remove-Item (Join-Path $WorkDir 'safeboot-added.flag') -Force -ErrorAction SilentlyContinue
    }
    exit 1
}

Write-Host 'Staged. Next boot enters Safe Mode automatically; cleanup runs unattended.' -ForegroundColor Green
Write-Host "Logs: $WorkDir\stage2.log and cleaner.log" -ForegroundColor Yellow

if (-not $NoReboot) {
    & shutdown.exe /r /t 20 /c "Cortex XDR removal - automatic reboot"
}
