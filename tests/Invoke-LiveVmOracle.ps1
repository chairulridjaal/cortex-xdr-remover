<#
.SYNOPSIS
    Disposable-VM live boot oracle for testing real Windows Safe Mode execution
    (SafeBoot\Minimal\Schedule + schtasks XML + bcdedit + -Stage2 + reboot back).

.DESCRIPTION
    MUST ONLY BE RUN INSIDE A DISPOSABLE VM WITH A SNAPSHOT TAKEN FIRST.
    Never run this on a production or primary machine.

    Usage inside a disposable Windows 10/11 VM (elevated 64-bit PowerShell):
      1. Snapshot the VM.
      2. .\tests\Invoke-LiveVmOracle.ps1 -Phase SeedAndStage -AcknowledgeDisposableMachine
         (Seeds safe synthetic Cortex-like test artifacts + dummy XdrAgentCleaner.exe
          if real Cortex XDR is not installed, then triggers Invoke-CortexRemoval.ps1.)
      3. Wait for the VM to reboot into Safe Mode and back to Normal Windows.
      4. .\tests\Invoke-LiveVmOracle.ps1 -Phase AssertAndClean -AcknowledgeDisposableMachine
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('SeedAndStage', 'AssertAndClean')][string]$Phase,
    [switch]$AcknowledgeDisposableMachine,
    [string]$CleanerPath,
    [switch]$NoReboot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $AcknowledgeDisposableMachine) {
    throw 'Refusing to modify live BCD/registry without -AcknowledgeDisposableMachine. Run ONLY inside a snapshotted disposable VM.'
}
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run elevated as Administrator.'
}
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    throw 'Run from 64-bit Windows PowerShell.'
}

$repo = Split-Path (Split-Path $MyInvocation.MyCommand.Path -Parent) -Parent
$oracleDir = Join-Path $(if ($env:ProgramData) { $env:ProgramData } else { 'C:\ProgramData' }) 'CortexRemovalOracle'
$workDir = Join-Path $(if ($env:ProgramData) { $env:ProgramData } else { 'C:\ProgramData' }) 'CortexRemoval'
$baseFile = Join-Path $oracleDir 'baseline.json'
$dummyCleaner = Join-Path $oracleDir 'XdrAgentCleaner.exe'
$neighborDir = Join-Path $env:ProgramFiles 'Palo Alto Networks\GlobalProtect_OracleGuard'

if ($Phase -eq 'SeedAndStage') {
    $null = New-Item -ItemType Directory -Force -Path $oracleDir
    $sbExisted = Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\Schedule'
    $bcdOut = (& bcdedit.exe /enum all /v 2>&1 | Out-String)

    $useSynthetic = -not (Test-Path 'C:\Program Files\Palo Alto Networks\Cortex XDR Health Helper\XdrAgentCleaner\XdrAgentCleaner.exe') -and -not $CleanerPath
    if ($useSynthetic) {
        # Seed synthetic Cortex-like footprint + non-Cortex neighbor guard (never touches real GlobalProtect/Prisma)
        $g = '{DEAD0001-0002-0003-0004-000000000001}'
        $sq = '1000DAED200030004000000000000001'
        $cxDir = Join-Path $env:ProgramFiles 'Palo Alto Networks\Cortex XDR'
        $cyDir = Join-Path $env:ProgramData 'Cyvera'
        $null = New-Item -ItemType Directory -Force -Path $cxDir, $cyDir, $neighborDir
        Set-Content -LiteralPath (Join-Path $neighborDir 'PanGPS_guard.txt') -Value 'must-survive' -Encoding ASCII
        $drvFile = Join-Path $env:windir 'System32\drivers\cyvroracletest.sys'
        Set-Content -LiteralPath $drvFile -Value 'synthetic-driver-test' -Encoding ASCII

        $uninst = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$g"
        $null = New-Item -Path $uninst -Force
        Set-ItemProperty -Path $uninst -Name DisplayName -Value 'Cortex XDR'
        Set-ItemProperty -Path $uninst -Name DisplayVersion -Value '8.7.0-oracle'
        Set-ItemProperty -Path $uninst -Name Publisher -Value 'Palo Alto Networks'
        Set-ItemProperty -Path $uninst -Name UninstallString -Value "MsiExec.exe /X$g"
        Set-ItemProperty -Path $uninst -Name InstallLocation -Value "$cxDir\.." # Traversal guard check!

        $feat = "HKLM:\SOFTWARE\Classes\Installer\Features\$sq"
        $null = New-Item -Path $feat -Force

        Add-Type -OutputAssembly $dummyCleaner -OutputType ConsoleApplication -TypeDefinition @'
using System;
using System.IO;
using System.Security.Principal;
public class Program {
    public static int Main(string[] args) {
        string log = null;
        for (int i = 0; i < args.Length - 1; i++) if (args[i] == "--log") log = args[i + 1];
        string who = WindowsIdentity.GetCurrent().Name;
        string sb = Environment.GetEnvironmentVariable("SAFEBOOT_OPTION") ?? "<none>";
        string msg = "OracleCleaner ran as=" + who + " SAFEBOOT_OPTION=" + sb + " args=" + string.Join(" ", args);
        Console.WriteLine(msg);
        if (log != null) File.WriteAllText(log, msg + Environment.NewLine);
        return 0;
    }
}
'@
        $CleanerPath = $dummyCleaner
    }

    [ordered]@{
        PreExistingSafeBoot = $sbExisted
        UsedSynthetic       = $useSynthetic
        StartedAt           = (Get-Date).ToString('o')
        PreBcdSnippet       = ($bcdOut -split '\r?\n' | Select-Object -First 40) -join "`n"
    } | ConvertTo-Json | Set-Content -LiteralPath $baseFile -Encoding UTF8

    $invokeArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $repo 'scripts\Invoke-CortexRemoval.ps1'))
    if ($CleanerPath) { $invokeArgs += @('-CleanerPath', $CleanerPath) }
    if ($NoReboot) { $invokeArgs += '-NoReboot' }
    & powershell.exe @invokeArgs
    exit $LASTEXITCODE
}

# Phase: AssertAndClean
if (-not (Test-Path -LiteralPath $baseFile)) { throw "Baseline file missing: $baseFile. Run -Phase SeedAndStage first." }
$base = Get-Content -LiteralPath $baseFile -Raw | ConvertFrom-Json
$failures = 0
function Assert-Vm([string]$Name, [bool]$Cond) {
    if ($Cond) { "PASS: $Name" } else { "FAIL: $Name"; $script:failures++ }
}

$verifyOut = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repo 'scripts\Verify-CortexRemoval.ps1') | Out-String)
$verifyOut
Assert-Vm 'Verify reports 0 processes/services/drivers/folders/add-remove' (
    $verifyOut -match 'Processes\s*:\s*0' -and $verifyOut -match 'Services\s*:\s*0' -and
    $verifyOut -match 'Drivers\s*:\s*0' -and $verifyOut -match 'Folders\s*:\s*0' -and $verifyOut -match 'Add/Remove:\s*0')
Assert-Vm 'Verify reports Pending Safe Mode boot: False' ($verifyOut -match 'Pending Safe Mode boot:\s*False')
Assert-Vm 'Verify reports Leftover boot task: False' ($verifyOut -match 'Leftover boot task:\s*False')

$sbNow = Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\Schedule'
Assert-Vm 'SafeBoot\Minimal\Schedule matches pre-test ownership' ($sbNow -eq [bool]$base.PreExistingSafeBoot)

$s2LogPath = Join-Path $workDir 'stage2.log'
$cLogPath = Join-Path $workDir 'cleaner.log'
Assert-Vm 'stage2.log exists and recorded Safe Mode execution' ((Test-Path $s2LogPath) -and ((Get-Content $s2LogPath -Raw) -match 'Boot configuration restored to normal'))
Assert-Vm 'cleaner.log exists' (Test-Path $cLogPath)
if ($base.UsedSynthetic) {
    $cLog = Get-Content $cLogPath -Raw
    Assert-Vm 'OracleCleaner executed as SYSTEM inside Safe Mode' ($cLog -match 'SYSTEM' -and $cLog -match 'SAFEBOOT_OPTION=Minimal')
    Assert-Vm 'Neighbor GlobalProtect guard folder survived traversal attack' (Test-Path (Join-Path $neighborDir 'PanGPS_guard.txt'))
    Remove-Item -LiteralPath $neighborDir -Recurse -Force -ErrorAction SilentlyContinue
}

if ($failures -eq 0) {
    Remove-Item -LiteralPath $oracleDir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
    'All live disposable-VM boot assertions PASSED and oracle staging cleaned up.'
} else {
    throw "$failures live VM assertion(s) FAILED. Inspect $s2LogPath and $cLogPath."
}
