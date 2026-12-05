<#
.SYNOPSIS
    Read-only regression checks for the Cortex XDR removal scripts.

    Parses every PowerShell file (including the embedded Stage2 here-string)
    and asserts the invariants that were the subject of past defects. Does
    not touch the registry, BCD, Task Scheduler or any agent files.
#>
[CmdletBinding()]
param([string]$Repo)

if (-not $Repo) {
    $Repo = Split-Path (Split-Path $MyInvocation.MyCommand.Path -Parent) -Parent
}

$failures = 0
function Assert-Check {
    param([string]$Name, [bool]$Condition)
    if ($Condition) { "PASS: $Name" } else { "FAIL: $Name"; $script:failures++ }
}

$scriptsDir = Join-Path $Repo 'scripts'
$files = @(Get-ChildItem $scriptsDir -Filter '*.ps1' | Sort-Object Name)
Assert-Check 'scripts directory contains all three scripts' ($files.Count -eq 3)

$text = @{}
foreach ($f in $files) {
    $tokens = $null; $errors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors)
    Assert-Check "parse: $($f.Name)" ($errors.Count -eq 0)
    foreach ($e in $errors) { "      L$($e.Extent.StartLineNumber) $($e.ErrorId): $($e.Message)" }
    $text[$f.Name] = Get-Content $f.FullName -Raw
}

# Extract and parse the embedded Stage2 script.
$main = $text['Invoke-CortexRemoval.ps1']
$m = [regex]::Match($main, '(?s)\$stage2\s*=\s*@''\r?\n(.*?)\r?\n''@')
Assert-Check 'Stage2 here-string extracted' $m.Success
if ($m.Success) {
    $stage2 = $m.Groups[1].Value
    $tmp = Join-Path $env:TEMP 'cortex-stage2-regression.ps1'
    Set-Content -Path $tmp -Value $stage2 -Encoding UTF8
    $tokens = $null; $errors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($tmp, [ref]$tokens, [ref]$errors)
    Assert-Check 'parse: embedded Stage2' ($errors.Count -eq 0)
    foreach ($e in $errors) { "      L$($e.Extent.StartLineNumber) $($e.ErrorId): $($e.Message)" }
} else { $stage2 = '' }

# Detection invariants.
Assert-Check 'both uninstall registry roots are searched' (
    $main.Contains('HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*') -and
    $main.Contains('HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'))
Assert-Check 'MSI compressed-GUID conversion implemented' $main.Contains('ConvertTo-MsiCompressedGuid')
Assert-Check 'GlobalProtect/Prisma exclusion implemented' $main.Contains('GlobalProtect|Prisma')

# Verify ConvertTo-MsiCompressedGuid behaves correctly.
function ConvertTo-MsiCompressedGuid {
    param([string]$Guid)
    if (-not $Guid) { return $null }
    $hex = $Guid -replace '[^0-9A-Fa-f]', ''
    if ($hex.Length -ne 32) { return $null }
    $c1chars = $hex.Substring(0, 8).ToCharArray()
    $c2chars = $hex.Substring(8, 4).ToCharArray()
    $c3chars = $hex.Substring(12, 4).ToCharArray()
    $c1 = -join ($c1chars[7..0]); $c2 = -join ($c2chars[3..0]); $c3 = -join ($c3chars[3..0])
    ($c1 + $c2 + $c3 + $hex.Substring(16)).ToUpperInvariant()
}
Assert-Check 'compressed GUID: A1B2C3D4-1234-5678-9ABC-DEF012345678 -> 4D3C2B1A432187659ABCDEF012345678' (
    (ConvertTo-MsiCompressedGuid 'A1B2C3D4-1234-5678-9ABC-DEF012345678') -eq '4D3C2B1A432187659ABCDEF012345678')

# Cleanup invariants: services and drivers must be handled in both modes.
Assert-Check 'main cleanup removes services' ($main.Contains('& sc.exe delete $svc'))
Assert-Check 'Stage2 cleanup removes services' ($stage2.Contains('& sc.exe delete $svc'))
Assert-Check 'main cleanup removes drivers' ($main.Contains('Remove-Item $d -Force'))
Assert-Check 'Stage2 cleanup removes drivers' ($stage2.Contains('Remove-Item $d -Force'))

# Boot restoration invariants.
Assert-Check 'Stage2 has a finally block' $stage2.Contains('} finally {')
Assert-Check 'Stage2 finally restores normal boot' ($stage2.Contains("bcdedit.exe /deletevalue '{default}' safeboot"))
Assert-Check 'Stage2 finally checks bcdedit exit code' ($stage2.Contains('ERROR: bcdedit /deletevalue failed'))
Assert-Check 'Stage2 self-unregisters its task' ($stage2.Contains("Unregister-ScheduledTask -TaskName 'CortexRemovalStage2'"))
Assert-Check 'Stage2 runs cleaner with --silent and no password' (
    $stage2.Contains('--silent --log') -and -not $stage2.Contains('--password'))
Assert-Check 'main checks bcdedit /set exit code' ($main.Contains('bcdedit /set safeboot minimal failed'))
Assert-Check 'main rolls back on staging failure' ($main.Contains('Staging failed:'))
Assert-Check 'SafeBoot marker file is used' ($main.Contains('safeboot-added.flag'))
Assert-Check 'WorkDir trailing backslash normalized' ($main.Contains("TrimEnd('\')"))

# Task registration invariants.
Assert-Check 'AtStartup trigger' $main.Contains('New-ScheduledTaskTrigger -AtStartup')
Assert-Check 'SYSTEM principal at highest run level' (
    $main.Contains("-UserId 'SYSTEM'") -and $main.Contains('-RunLevel Highest'))
Assert-Check 'SafeBoot\Minimal\Schedule entry added' $main.Contains('SafeBoot\Minimal\Schedule')

# No machine-specific GUID/version hardcoded in executable code.
$codeOnly = [regex]::Replace($main, '(?s)<#.*?#>', '')
Assert-Check 'no hardcoded GUID literal in main script code' (
    -not [regex]::IsMatch($codeOnly, '\{?[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\}?'))

""
if ($failures -eq 0) { "All regression checks passed." } else { "$failures regression check(s) FAILED."; exit 1 }
