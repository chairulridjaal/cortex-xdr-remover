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

# Windows Security Center keeps its own provider registration, populated by the agent's own
# process at runtime. A force-removal (Safe Mode delete) skips the agent's normal uninstall
# path, so WSC can keep showing a stale "Cortex XDR" provider after everything else is gone.
# This is cosmetic (nothing is actually running/loaded - see the counters above), not a sign
# tamper protection survived, but Verify reports and best-effort clears it so it isn't mistaken
# for one.
$wscMatches = $null
try { $wscMatches = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop | Where-Object { $_.displayName -match 'Cortex|Traps' } | Select-Object -ExpandProperty displayName) } catch {}
$wscDisplay = if ($null -eq $wscMatches) { 'Unknown (Security Center query unavailable)' } else { [string]($wscMatches.Count -gt 0) }
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$wscFixed = $null
if ($wscMatches -and $wscMatches.Count -gt 0 -and $isAdmin) {
    $null = Invoke-Native 'sc.exe' @('stop', 'wscsvc'); Start-Sleep -Seconds 2; $null = Invoke-Native 'sc.exe' @('start', 'wscsvc'); Start-Sleep -Seconds 2
    try { $after = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop | Where-Object { $_.displayName -match 'Cortex|Traps' }) } catch { $after = $null }
    $wscFixed = ($null -ne $after -and $after.Count -eq 0)
}

"Processes : $($procs.Count)"; "Services  : $(@($art.Services).Count)"; "Drivers   : $(@($art.DriverFiles).Count)"
"Folders   : $(@($art.Folders).Count)"; "Add/Remove: $(@($art.Products).Count)"
"Pending Safe Mode boot: $pendingDisplay"; "Leftover boot task: $taskDisplay"
"Stale Security Center entry: $wscDisplay"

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
if ($null -eq $wscMatches) { Write-Host "Note: run elevated to verify/clear a stale Security Center entry." -ForegroundColor Yellow }
elseif ($wscMatches.Count -gt 0) {
    if ($wscFixed) { Write-Host "Cleared a stale Security Center entry ($($wscMatches -join ', ')) by restarting wscsvc." -ForegroundColor Green }
    elseif ($isAdmin) { Write-Host "Stale Security Center entry ($($wscMatches -join ', ')) is still present after restarting wscsvc. It is cosmetic (the agent itself is gone - see counters above); a reboot usually clears it, or it may need another pass once the service finishes re-enumerating providers." -ForegroundColor Yellow }
    else { Write-Host "Stale Security Center entry found ($($wscMatches -join ', ')). Re-run elevated to let Verify attempt to clear it automatically." -ForegroundColor Yellow }
}
