<#
.SYNOPSIS
    Read-only status check. Safe for anyone to run; run elevated to also
    verify BCD Safe Mode state and the SYSTEM scheduled task.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'Invoke-CortexRemoval.ps1')

$procs = @([System.Diagnostics.Process]::GetProcesses() | Where-Object { $_.ProcessName -match 'cyserver|cortex|xdrhealth|cytray|cyuserserver' })
$art = Find-CortexArtifacts -SkipInstallerScan

$pendingSafeBoot = $false; $bcdChecked = $false
foreach ($entry in @('{default}', '{current}')) {
    try {
        $r = Invoke-Native 'bcdedit.exe' @('/enum', $entry)
        if ($r.ExitCode -eq 0) { $bcdChecked = $true; if ($r.Output -match '\bsafeboot\b') { $pendingSafeBoot = $true; break } }
    } catch { break }
}
$pendingDisplay = if ($bcdChecked) { [string]$pendingSafeBoot } else { 'Unknown (run elevated to verify BCD)' }

$taskState = $null
try { $ts = New-Object -ComObject Schedule.Service; $ts.Connect(); $null = $ts.GetFolder('\').GetTask('CortexRemovalStage2'); $taskState = $true }
catch { if ($_.Exception.HResult -eq -2147024894) { $taskState = $false } }
$taskDisplay = if ($null -ne $taskState) { [string]$taskState } else { 'Unknown (run elevated to verify Task Scheduler)' }

"Processes : $($procs.Count)"; "Services  : $(@($art.Services).Count)"; "Drivers   : $(@($art.DriverFiles).Count)"
"Folders   : $(@($art.Folders).Count)"; "Add/Remove: $(@($art.Products).Count)"
"Pending Safe Mode boot: $pendingDisplay"; "Leftover boot task: $taskDisplay"

if ($procs.Count -eq 0 -and @($art.Services).Count -eq 0 -and @($art.DriverFiles).Count -eq 0 -and @($art.Folders).Count -eq 0 -and @($art.Products).Count -eq 0) {
    Write-Host "`nCortex XDR is not present." -ForegroundColor Green
} else {
    $procs | Select-Object Id, ProcessName | Format-Table -AutoSize
    $art.Services | Format-Table -AutoSize
    $art.DriverFiles | ForEach-Object { "  $([System.IO.Path]::GetFileName($_))" }
    $art.Folders | ForEach-Object { "  $_" }
    $art.Products | Select-Object DisplayName, DisplayVersion | Format-Table -AutoSize
}
if (-not $bcdChecked -or $null -eq $taskState) { Write-Host "`nNote: run from an elevated PowerShell to verify BCD and Task Scheduler status." -ForegroundColor Yellow }
elseif ($pendingSafeBoot -or $taskState) { Write-Host "`nNote: cleanup tooling state is not clean (see the two flags above)." -ForegroundColor Yellow }
