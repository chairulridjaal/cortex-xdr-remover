<#
.SYNOPSIS
    Read-only status check. Safe for anyone to run, elevated or not.
#>
$ErrorActionPreference = 'SilentlyContinue'

$procs = @(Get-Process |
    Where-Object { $_.ProcessName -match 'cyserver|cortex|xdrhealth|cytray|cyuserserver' })
$svcs = @(Get-Service |
    Where-Object { $_.Name -match 'cyserver|xdrhealth' -or $_.DisplayName -match 'Cortex XDR' })
$dirs = @(
    'C:\Program Files\Palo Alto Networks\Traps',
    'C:\Program Files (x86)\Palo Alto Networks\Traps',
    'C:\Program Files\Palo Alto Networks\Cortex XDR',
    'C:\Program Files (x86)\Palo Alto Networks\Cortex XDR',
    'C:\Program Files\Palo Alto Networks\Cortex XDR Health Helper',
    'C:\ProgramData\Cyvera'
) | Where-Object { Test-Path $_ }
$drivers = @(Get-ChildItem (Join-Path $env:windir 'System32\drivers') |
    Where-Object { $_.Name -match '^cyv|^cyvera|^tedr|^tdevflt' })
$uninst = @(Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*,
                             HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* |
    Where-Object { $_.DisplayName -match 'Cortex XDR|Traps' -and $_.DisplayName -notmatch 'GlobalProtect|Prisma' })

# Check both entries: a dual-boot machine can have safeboot set somewhere
# other than the default entry.
$pendingSafeBoot = $false
foreach ($entry in @('{default}', '{current}')) {
    if (bcdedit /enum $entry 2>&1 | Select-String -Pattern 'safeboot') {
        $pendingSafeBoot = $true
        break
    }
}

# Get-ScheduledTask can be denied for non-admin users; fall back to schtasks.
$task = Get-ScheduledTask -TaskName 'CortexRemovalStage2' -ErrorAction SilentlyContinue
if (-not $task) {
    $query = & schtasks.exe /query /TN 'CortexRemovalStage2' 2>&1
    $task = ($LASTEXITCODE -eq 0 -and [string]$query -notmatch 'ERROR')
}

"Processes : $(@($procs).Count)"
"Services  : $(@($svcs).Count)"
"Drivers   : $(@($drivers).Count)"
"Folders   : $(@($dirs).Count)"
"Add/Remove: $(@($uninst).Count)"
"Pending Safe Mode boot: $pendingSafeBoot"
"Leftover boot task: $([bool]$task)"

if (-not $procs -and -not $svcs -and -not $drivers -and -not $dirs -and -not $uninst) {
    Write-Host "`nCortex XDR is not present." -ForegroundColor Green
} else {
    $procs | Select-Object Id, ProcessName | Format-Table -AutoSize
    $svcs | Select-Object Name, Status | Format-Table -AutoSize
    $drivers | Select-Object Name | Format-Table -AutoSize
    $dirs | ForEach-Object { "  $_" }
    $uninst | Select-Object DisplayName, DisplayVersion | Format-Table -AutoSize
}

if ($pendingSafeBoot -or $task) {
    Write-Host "`nNote: cleanup tooling state is not clean (see the two flags above)." -ForegroundColor Yellow
}
