<#
.SYNOPSIS
    Read-only status check. Safe for anyone to run, elevated or not.
#>
$procs = Get-Process -ErrorAction SilentlyContinue |
    Where-Object { $_.ProcessName -match 'cyserver|cortex|xdrhealth|cytray|cyuserserver' }
$svcs = Get-Service -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match 'cyserver|xdrhealth' -or $_.DisplayName -match 'Cortex XDR' }
$dirs = @(
    'C:\Program Files\Palo Alto Networks\Traps',
    'C:\Program Files (x86)\Palo Alto Networks\Traps',
    'C:\Program Files\Palo Alto Networks\Cortex XDR Health Helper',
    'C:\ProgramData\Cyvera'
) | Where-Object { Test-Path $_ }
$drivers = Get-ChildItem 'C:\Windows\System32\drivers' -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match '^cyv|^cyvera|^tedr|^tdevflt' }
$uninst = Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*,
                            HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* `
    -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'Cortex XDR|Traps' }

"Processes : $(@($procs).Count)"
"Services  : $(@($svcs).Count)"
"Drivers   : $(@($drivers).Count)"
"Folders   : $(@($dirs).Count)"
"Add/Remove: $(@($uninst).Count)"
"Pending Safe Mode boot: $((bcdedit /enum '{default}' 2>&1 | Select-String 'safeboot') -ne $null)"
"Leftover boot task: $([bool](Get-ScheduledTask -TaskName 'CortexRemovalStage2' -ErrorAction SilentlyContinue))"

if (-not $procs -and -not $svcs -and -not $drivers -and -not $dirs -and -not $uninst) {
    Write-Host "`nCortex XDR is not present." -ForegroundColor Green
} else {
    $procs | Select-Object Id, ProcessName | Format-Table -AutoSize
    $svcs | Select-Object Name, Status | Format-Table -AutoSize
    $drivers | Select-Object Name | Format-Table -AutoSize
    $dirs | ForEach-Object { "  $_" }
}
