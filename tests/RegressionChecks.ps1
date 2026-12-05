<#
.SYNOPSIS
    AST-driven static verification + runner for ModelChecker and FaultInjectionTests.
    Completely read-only with respect to host HKLM, BCD, and Task Scheduler.
#>
[CmdletBinding()]
param([string]$Repo)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $Repo) { $Repo = Split-Path (Split-Path $MyInvocation.MyCommand.Path -Parent) -Parent }
$failures = 0
function Assert-Check([string]$Name, [bool]$Condition) {
    if ($Condition) { "PASS: $Name" } else { "FAIL: $Name"; $script:failures++ }
}

$scriptsDir = Join-Path $Repo 'scripts'
$files = @(Get-ChildItem $scriptsDir -Filter '*.ps1' | Sort-Object Name)
Assert-Check 'scripts directory contains all three scripts' ($files.Count -eq 3)

$totalLoc = 0; $asts = @{}; $texts = @{}
foreach ($f in $files) {
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors)
    Assert-Check "AST parse: $($f.Name)" ($errors.Count -eq 0)
    $asts[$f.Name] = $ast; $texts[$f.Name] = Get-Content $f.FullName -Raw
    $totalLoc += (Get-Content $f.FullName).Count
}
Assert-Check "Total script LOC ($totalLoc) is <= 479 (>=50% reduction from 959)" ($totalLoc -le 479)

$main = $texts['Invoke-CortexRemoval.ps1']
$mainAst = $asts['Invoke-CortexRemoval.ps1']

# AST-driven static checks across all production scripts
foreach ($name in $asts.Keys) {
    $ast = $asts[$name]; $txt = $texts[$name]
    Assert-Check "StrictMode Latest in $name" ($txt -match 'Set-StrictMode\s+-Version\s+Latest')

    # Ban bare 2>&1 redirections (must route through ProcessStartInfo in Invoke-Native)
    $redirs = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.RedirectionAst] }, $true))
    Assert-Check "Zero bare 2>&1 / pipeline redirections in $name" ($redirs.Count -eq 0)

    # Ban WMI/CIM cmdlets, slow Registry:: scans, blind sleeps, and Confirm-SecureBootUEFI
    $cmds = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() })
    $banned = @('Get-ScheduledTask', 'Register-ScheduledTask', 'Unregister-ScheduledTask', 'Get-CimInstance', 'Get-WmiObject', 'Get-Partition', 'Confirm-SecureBootUEFI', 'Start-Sleep', 'Get-ItemProperty', 'Get-Service')
    $hits = @($cmds | Where-Object { $banned -contains $_ })
    Assert-Check "Zero banned slow/CIM/sleep cmdlets in $name ($($hits -join ','))" ($hits.Count -eq 0)

    # Ban hardcoded machine GUID literals in executable string constants
    $strs = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true) | ForEach-Object { $_.Value })
    $guidHits = @($strs | Where-Object { $_ -match '^\{?[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\}?$' })
    Assert-Check "Zero hardcoded GUID literals in $name" ($guidHits.Count -eq 0)
    Assert-Check "Zero slow Registry:: provider scans in $name" (@($strs | Where-Object { $_ -match 'Registry::|HKLM:\\' }).Count -eq 0)
}

Assert-Check 'Single staged entrypoint (-Stage2) with zero embedded $stage2 here-string' (
    $main.Contains('[switch]$Stage2') -and -not ($main -match '\$stage2\s*=\s*@'''))
Assert-Check 'Locale-independent SIDs in icacls and Task XML (zero Administrators:F)' (
    $main.Contains('*S-1-5-32-544') -and $main.Contains('S-1-5-18') -and -not $main.Contains('Administrators:F'))

# Ensure status/exit-returning functions never emit bare string expressions into pipeline
$retFuncs = @('Invoke-Main', 'Invoke-Stage2', 'Clear-SafeBootBcd', 'Unregister-Stage2Task')
$fnAsts = @($mainAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and ($retFuncs -contains $n.Name) }, $true))
$bareStrs = @()
foreach ($fn in $fnAsts) {
    $bareStrs += @($fn.Body.FindAll({
        param($n)
        $n -is [System.Management.Automation.Language.CommandExpressionAst] -and
        ($n.Expression -is [System.Management.Automation.Language.StringConstantExpressionAst] -or
         $n.Expression -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) -and
        $n.Parent -is [System.Management.Automation.Language.PipelineAst] -and
        $n.Parent.PipelineElements.Count -eq 1 -and
        ($n.Parent.Parent -is [System.Management.Automation.Language.StatementBlockAst] -or
         $n.Parent.Parent -is [System.Management.Automation.Language.NamedBlockAst])
    }, $true) | ForEach-Object { "$($fn.Name):$($_.Extent.Text)" })
}
Assert-Check "Zero pipeline-polluting bare strings in int/bool functions ($($bareStrs -join '; '))" ($fnAsts.Count -eq $retFuncs.Count -and $bareStrs.Count -eq 0)

# Pure AST helper checks
. (Join-Path $scriptsDir 'Invoke-CortexRemoval.ps1')
Assert-Check 'compressed GUID swaps all 16 bytes (live Windows MSI vector)' (
    (ConvertTo-MsiCompressedGuid '{49727420-70BA-4495-9405-31F8D711CB5A}') -eq '02472794AB0759444950138F7D11BCA5' -and
    $null -eq (ConvertTo-MsiCompressedGuid 'not-a-guid'))
Assert-Check 'Test-IsCortexProductName matches Cortex/Traps and excludes GlobalProtect/Prisma/Defender/SNMP' (
    (Test-IsCortexProductName 'Cortex XDR' 'Palo Alto Networks') -and
    (Test-IsCortexProductName 'Traps' 'Palo Alto Networks') -and
    -not (Test-IsCortexProductName 'GlobalProtect' 'Palo Alto Networks') -and
    -not (Test-IsCortexProductName 'Prisma Browser' 'Palo Alto Networks') -and
    -not (Test-IsCortexProductName 'Microsoft Defender XDR' 'Microsoft') -and
    -not (Test-IsCortexProductName 'SNMP Traps' 'Vendor'))

# Parse test scripts too
foreach ($tf in @(Get-ChildItem (Join-Path $Repo 'tests') -Filter '*.ps1' | Sort-Object Name)) {
    $tTok = $null; $tErr = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($tf.FullName, [ref]$tTok, [ref]$tErr)
    Assert-Check "AST parse: tests/$($tf.Name)" ($tErr.Count -eq 0)
}

# Execute Model Checker + Fault-Injection Tests
try { & (Join-Path $Repo 'tests\ModelChecker.ps1') } catch { "FAIL: ModelChecker.ps1 -> $($_.Exception.Message)"; $failures++ }
try { & (Join-Path $Repo 'tests\FaultInjectionTests.ps1') -Repo $Repo } catch { "FAIL: FaultInjectionTests.ps1 -> $($_.Exception.Message)"; $failures++ }

"`nSummary:"
if ($failures -eq 0) { 'All AST checks, state-space model checks, and fault-injection tests PASSED.' }
else { "$failures check(s) FAILED."; exit 1 }
