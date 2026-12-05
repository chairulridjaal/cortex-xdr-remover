<#
.SYNOPSIS
    Removes a Cortex XDR agent from Windows with or without the uninstall password.
#>
[CmdletBinding()]
param([string]$UninstallPassword, [switch]$NoReboot, [string]$CleanerPath, [string]$WorkDir, [switch]$Stage2)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function New-DefaultConfig {
    @{
        Hive = [Microsoft.Win32.RegistryHive]::LocalMachine; RegPrefix = ''
        SysRoot = $(if ($env:SystemRoot) { $env:SystemRoot } elseif ($env:windir) { $env:windir } else { 'C:\Windows' }).TrimEnd('\', '/')
        ProgramData = $(if ($env:ProgramData) { $env:ProgramData } else { 'C:\ProgramData' }).TrimEnd('\', '/')
        ProgramRoots = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, 'C:\Program Files', 'C:\Program Files (x86)') | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\', '/') } | Select-Object -Unique
        ToolDir = $null; SelfPath = $PSCommandPath; SkipEnvGuards = $false; SafeBootOption = $null; RegOpener = $null; BitLockerActive = $null
    }
}
$script:Cfg = New-DefaultConfig
function Test-OtherPaloAltoProduct([string]$Value) { [bool]($Value -and ($Value -match 'GlobalProtect|Prisma|PanGP')) }
function Test-IsCortexProductName([string]$DisplayName, [string]$Publisher) {
    if (-not $DisplayName -or (Test-OtherPaloAltoProduct $DisplayName)) { return $false }
    ($DisplayName -match 'Cortex XDR') -or ($Publisher -match 'Palo Alto' -and $DisplayName -match 'XDR|Traps') -or ($DisplayName -match '^(?:Palo Alto Networks\s+)?Traps(?:\s|$)')
}
function Get-ObjProp($Obj, [string]$Name, $Default = $null) {
    if ($null -eq $Obj) { return $Default }
    if ($Obj -is [System.Collections.IDictionary]) { if ($Obj.Contains($Name)) { return $Obj[$Name] }; return $Default }
    if ($p = $Obj.PSObject.Properties[$Name]) { return $p.Value }; $Default
}

function Format-Win32Arg([AllowNull()][string]$Arg) {
    if ([string]::IsNullOrEmpty($Arg)) { return '""' }
    if ($Arg -notmatch '[\s"]') { return $Arg }
    $sb = [System.Text.StringBuilder]::new('"'); $bs = 0
    foreach ($ch in $Arg.ToCharArray()) {
        if ($ch -eq '\') { $bs++ }
        elseif ($ch -eq '"') { $null = $sb.Append('\', $bs * 2 + 1).Append('"'); $bs = 0 }
        else { if ($bs -gt 0) { $null = $sb.Append('\', $bs); $bs = 0 }; $null = $sb.Append($ch) }
    }
    if ($bs -gt 0) { $null = $sb.Append('\', $bs * 2) }
    $sb.Append('"').ToString()
}

function Invoke-Native([string]$FilePath, [string[]]$Arguments = @()) {
    $resolved = $FilePath
    if (-not [System.IO.Path]::IsPathRooted($FilePath)) {
        $stub = if ($script:Cfg.ToolDir) { Join-Path $script:Cfg.ToolDir $FilePath } else { $null }
        $isWow = [Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess
        $sys = Join-Path (Join-Path $script:Cfg.SysRoot $(if ($isWow) { 'Sysnative' } else { 'System32' })) $FilePath
        if ($stub -and [System.IO.File]::Exists($stub)) { $resolved = $stub } elseif ([System.IO.File]::Exists($sys)) { $resolved = $sys }
    }
    $psi = [System.Diagnostics.ProcessStartInfo]::new($resolved, (($Arguments | ForEach-Object { Format-Win32Arg $_ }) -join ' '))
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $o = $p.StandardOutput.ReadToEndAsync(); $e = $p.StandardError.ReadToEndAsync()
    $p.WaitForExit(); [System.Threading.Tasks.Task]::WaitAll(@($o, $e))
    [pscustomobject]@{ ExitCode = $p.ExitCode; Output = ((@($o.Result, $e.Result) | Where-Object { $_ }) -join [Environment]::NewLine).Trim() }
}

function Resolve-WorkDirPath([string]$Path, [string]$BasePath) {
    if (-not $Path) { $Path = Join-Path $script:Cfg.ProgramData 'CortexRemoval' }
    if ($Path -match '^[A-Za-z]:(?![\\/])') { throw "WorkDir cannot be drive-relative: '$Path'" }
    if (-not [System.IO.Path]::IsPathRooted($Path)) { $Path = Join-Path $(if ($BasePath) { $BasePath } else { $ExecutionContext.SessionState.Path.CurrentFileSystemLocation.ProviderPath }) $Path }
    $full = [System.IO.Path]::GetFullPath($Path); if ($full.StartsWith('\\')) { throw "WorkDir must be a local path (network shares are unavailable in Safe Mode): '$full'" }
    $trimmed = $full.TrimEnd('\', '/'); if (-not $trimmed -or $trimmed -match '^[A-Za-z]:$') { throw "WorkDir must be a subdirectory, not a drive root: '$full'" }
    $trimmed
}

function Test-IsSafeCortexFolder([string]$Path, [string]$ActiveWorkDir = '') {
    if (-not $Path -or $Path -match '^[A-Za-z]:(?![\\/])' -or $Path.StartsWith('\\')) { return $false }
    try { $norm = [System.IO.Path]::GetFullPath($Path).TrimEnd('\', '/') } catch { return $false }
    if (-not $norm -or $norm -match '^[A-Za-z]:$' -or (Test-OtherPaloAltoProduct $norm)) { return $false }
    $sr = [System.IO.Path]::GetFullPath($script:Cfg.SysRoot).TrimEnd('\', '/')
    if ($norm -ieq $sr -or $norm.StartsWith("$sr\", [StringComparison]::OrdinalIgnoreCase)) { return $false }
    if ($ActiveWorkDir) {
        $aw = [System.IO.Path]::GetFullPath($ActiveWorkDir).TrimEnd('\', '/')
        if ($norm -ieq $aw -or $aw.StartsWith("$norm\", [StringComparison]::OrdinalIgnoreCase)) { return $false }
    }
    foreach ($p in (@($script:Cfg.ProgramRoots) + @($script:Cfg.ProgramData, 'C:\Users') | Where-Object { $_ } | ForEach-Object { [System.IO.Path]::GetFullPath($_).TrimEnd('\', '/') })) {
        if ($norm -ieq $p -or $norm -ieq (Join-Path $p 'Palo Alto Networks')) { return $false }
    }
    $true
}

function ConvertTo-MsiCompressedGuid([string]$Guid) {
    if (-not $Guid) { return $null }
    $hex = $Guid -replace '[^0-9A-Fa-f]', ''; if ($hex.Length -ne 32) { return $null }
    $c1 = -join ($hex.Substring(0, 8).ToCharArray()[7..0]); $c2 = -join ($hex.Substring(8, 4).ToCharArray()[3..0]); $c3 = -join ($hex.Substring(12, 4).ToCharArray()[3..0])
    $tail = -join (0..7 | ForEach-Object { $i = 16 + ($_ * 2); $hex.Substring($i + 1, 1) + $hex.Substring($i, 1) })
    ($c1 + $c2 + $c3 + $tail).ToUpperInvariant()
}

function Open-RegBase([Microsoft.Win32.RegistryView]$View) {
    if ($script:Cfg.RegOpener) { return (& $script:Cfg.RegOpener $View) }
    [Microsoft.Win32.RegistryKey]::OpenBaseKey($script:Cfg.Hive, $View)
}
function Use-RegKey([Microsoft.Win32.RegistryView]$View, [string]$SubPath, [scriptblock]$Body) {
    $b = Open-RegBase $View; if (-not $b) { return }
    try {
        $full = if ($script:Cfg.RegPrefix) { "$($script:Cfg.RegPrefix)$(if ($View -eq [Microsoft.Win32.RegistryView]::Registry32) { 'HKLM32' } else { 'HKLM64' })\$SubPath" } else { $SubPath }
        $rk = try { $b.OpenSubKey($full, [Microsoft.Win32.RegistryKeyPermissionCheck]::Default, [System.Security.AccessControl.RegistryRights]::ReadKey) } catch { $null }
        if ($rk) { try { & $Body $rk } finally { $rk.Dispose() } }
    } finally { $b.Dispose() }
}
function Get-FullRegExePath([string]$SubPath, [switch]$Wow32) {
    if ($script:Cfg.RegPrefix) { return "HKCU\$($script:Cfg.RegPrefix)$(if ($Wow32) { 'HKLM32' } else { 'HKLM64' })\$SubPath" }
    if ($Wow32 -and $SubPath -match '^SOFTWARE\\(.*)$') { return "HKLM\SOFTWARE\WOW6432Node\$($Matches[1])" }
    "HKLM\$SubPath"
}
function Test-RegKey([string]$SubPath, [switch]$Wow32) {
    $hit = $false; $b = Open-RegBase $(if ($Wow32) { [Microsoft.Win32.RegistryView]::Registry32 } else { [Microsoft.Win32.RegistryView]::Registry64 }); if (-not $b) { return $false }
    try { $full = if ($script:Cfg.RegPrefix) { "$($script:Cfg.RegPrefix)$(if ($Wow32) { 'HKLM32' } else { 'HKLM64' })\$SubPath" } else { $SubPath }; $k = try { $b.OpenSubKey($full, [Microsoft.Win32.RegistryKeyPermissionCheck]::Default, [System.Security.AccessControl.RegistryRights]::QueryValues) } catch { $null }; if ($k) { $k.Dispose(); $hit = $true } } finally { $b.Dispose() }; $hit
}

function Find-CortexArtifacts([string]$ActiveWorkDir = '', [switch]$SkipMsiScan, [switch]$SkipInstallerScan) {
    $products = [System.Collections.Generic.List[object]]::new(); $regKeys = [System.Collections.Generic.List[string]]::new()
    $codes = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $squished = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $services = [System.Collections.Generic.List[object]]::new(); $svcNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $guidRx = '\{([0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12})\}'; $pc = [Microsoft.Win32.RegistryKeyPermissionCheck]::Default; $qv = [System.Security.AccessControl.RegistryRights]::QueryValues
    $v64 = [Microsoft.Win32.RegistryView]::Registry64; $v32 = [Microsoft.Win32.RegistryView]::Registry32

    if (-not $SkipMsiScan) {
        $uPath = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
        foreach ($view in @($v64, $v32)) {
            $is32 = ($view -eq $v32)
            Use-RegKey $view $uPath { param($uk)
                foreach ($n in $uk.GetSubKeyNames()) {
                    $sk = $null; try { $sk = $uk.OpenSubKey($n, $pc, $qv) } catch {}; if (-not $sk) { continue }
                    try {
                        $dn = [string]$sk.GetValue('DisplayName'); $pub = [string]$sk.GetValue('Publisher')
                        if ($dn -and $dn -notmatch 'GlobalProtect|Prisma|PanGP' -and ($dn -match 'Cortex XDR' -or ($pub -match 'Palo Alto' -and $dn -match 'XDR|Traps') -or $dn -match '^(?:Palo Alto Networks\s+)?Traps(?:\s|$)')) {
                            $regKeys.Add((Get-FullRegExePath "$uPath\$n" -Wow32:$is32))
                            foreach ($c in @([string]$sk.GetValue('UninstallString'), [string]$sk.GetValue('QuietUninstallString'), $n)) { if ($c -match $guidRx) { $null = $codes.Add($Matches[1].ToUpperInvariant()) } }
                            $products.Add([pscustomobject]@{ DisplayName = $dn; DisplayVersion = [string]$sk.GetValue('DisplayVersion'); InstallLocation = [string]$sk.GetValue('InstallLocation') })
                        }
                    } finally { $sk.Dispose() }
                }
            }
        }
        if (-not $SkipInstallerScan) {
            foreach ($c in $codes) { if ($sq = ConvertTo-MsiCompressedGuid $c) { $null = $squished.Add($sq) } }
            if ($codes.Count -gt 0) {
                foreach ($upRoot in @('SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UpgradeCodes', 'SOFTWARE\Classes\Installer\UpgradeCodes')) {
                    Use-RegKey $v64 $upRoot { param($rk)
                        foreach ($sub in $rk.GetSubKeyNames()) {
                            $sk = $null; try { $sk = $rk.OpenSubKey($sub, $pc, $qv) } catch {}; if (-not $sk) { continue }
                            try { foreach ($vn in $sk.GetValueNames()) { if ($squished.Contains($vn.ToUpperInvariant())) { $regKeys.Add((Get-FullRegExePath "$upRoot\$sub")); break } } } finally { $sk.Dispose() }
                        }
                    }
                }
            }
            $udRoot = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData'; $prodRoots = [System.Collections.Generic.List[string]]::new()
            Use-RegKey $v64 $udRoot { param($ud) foreach ($sid in $ud.GetSubKeyNames()) { $prodRoots.Add("$udRoot\$sid\Products") } }
            $prodRoots.Add('SOFTWARE\Classes\Installer\Products')
            foreach ($prRoot in $prodRoots) {
                $isUd = ($prRoot -like '*\UserData\*')
                Use-RegKey $v64 $prRoot { param($pr)
                    foreach ($sq in $pr.GetSubKeyNames()) {
                        $ip = $null; try { $ip = $pr.OpenSubKey($(if ($isUd) { "$sq\InstallProperties" } else { $sq }), $pc, $qv) } catch {}
                        $dn = ''; $pub = ''
                        if ($ip) { try { $dn = [string]$ip.GetValue($(if ($isUd) { 'DisplayName' } else { 'ProductName' })); if ($isUd -and -not $dn) { $dn = [string]$ip.GetValue('ProductName') }; if ($isUd) { $pub = [string]$ip.GetValue('Publisher') } } finally { $ip.Dispose() } }
                        $sqU = $sq.ToUpperInvariant()
                        if ($dn -notmatch 'GlobalProtect|Prisma|PanGP' -and ($squished.Contains($sqU) -or (Test-IsCortexProductName $dn $pub))) { $null = $squished.Add($sqU); $regKeys.Add((Get-FullRegExePath "$prRoot\$sq")) }
                    }
                }
            }
            foreach ($sq in @($squished)) { $fp = "SOFTWARE\Classes\Installer\Features\$sq"; if (Test-RegKey $fp) { $regKeys.Add((Get-FullRegExePath $fp)) } }
        }
    }

    Use-RegKey $v64 'SYSTEM\CurrentControlSet\Services' { param($svcs)
        foreach ($sn in $svcs.GetSubKeyNames()) {
            if ($sn -match 'GlobalProtect|Prisma|PanGP') { continue }
            $sk = $null; try { $sk = $svcs.OpenSubKey($sn, $pc, $qv) } catch {}; if (-not $sk) { continue }
            try {
                $dn = [string]$sk.GetValue('DisplayName'); $img = [string]$sk.GetValue('ImagePath')
                if ("$dn $img" -match 'GlobalProtect|Prisma|PanGP') { continue }
                if ($sn -match '^(cyserver|xdrhealth)$' -or $dn -match 'Cortex XDR' -or $img -match '\\(cyvr|cyvera|tedr|tdevflt)[^\\]*\.sys["''\s]*$') {
                    if ($svcNames.Add($sn)) { $services.Add([pscustomobject]@{ Name = $sn; Status = $(if ($sk.GetValue('DeleteFlag') -eq 1) { 'Pending deletion (reboot)' } else { 'Registered' }) }) }
                }
            } finally { $sk.Dispose() }
        }
    }

    $driversDir = Join-Path (Join-Path $script:Cfg.SysRoot $(if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { 'Sysnative' } else { 'System32' })) 'drivers'
    $drivers = @(if ([System.IO.Directory]::Exists($driversDir)) { [System.IO.Directory]::EnumerateFiles($driversDir, '*.sys') | Where-Object { [System.IO.Path]::GetFileName($_) -match '^(cyvr|cyvera|tedr|tdevflt).*\.sys$' } })
    $folderSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($r in $script:Cfg.ProgramRoots) { foreach ($sub in @('Palo Alto Networks\Traps', 'Palo Alto Networks\Cortex XDR', 'Palo Alto Networks\Cortex XDR Health Helper')) { $null = $folderSet.Add((Join-Path $r $sub)) } }
    $null = $folderSet.Add((Join-Path $script:Cfg.ProgramData 'Cyvera'))
    foreach ($p in $products) { if ($p.InstallLocation) { $null = $folderSet.Add($p.InstallLocation) } }
    $folders = @($folderSet | Where-Object { (Test-IsSafeCortexFolder $_ $ActiveWorkDir) -and [System.IO.Directory]::Exists($_) })
    [pscustomobject]@{ Products = @($products); ProductCodes = @($codes); RegistryKeys = @($regKeys | Select-Object -Unique); Folders = @($folders); ServiceNames = @($svcNames); Services = @($services); DriverFiles = @($drivers) }
}

function Remove-CortexLeftovers($Spec, [string]$ActiveWorkDir = '') {
    if (-not $Spec) { return }
    foreach ($svc in @(Get-ObjProp $Spec 'ServiceNames' @())) {
        if (-not $svc -or (Test-OtherPaloAltoProduct $svc) -or -not (Test-RegKey "SYSTEM\CurrentControlSet\Services\$svc")) { continue }
        $null = Invoke-Native 'sc.exe' @('stop', $svc); $del = Invoke-Native 'sc.exe' @('delete', $svc)
        if ($del.ExitCode -eq 0 -or $del.ExitCode -eq 1072) { "Removed/marked service: $svc" } elseif ($del.ExitCode -eq 1060) { "Already removed service: $svc" } else { "FAILED service ($($del.ExitCode)): $svc $($del.Output)" }
    }
    foreach ($k in @(Get-ObjProp $Spec 'RegistryKeys' @())) {
        if (-not $k -or (Test-OtherPaloAltoProduct $k)) { continue }
        $del = Invoke-Native 'reg.exe' @('delete', $k, '/f')
        if ($del.ExitCode -eq 0) { "Removed registry key: $k" }
        elseif ($k -match '^(?:HKLM|HKCU)\\(.+)$') {
            $sub = $Matches[1]; $is32 = ($sub -match '^SOFTWARE\\WOW6432Node\\(.*)'); $chk = if ($is32) { "SOFTWARE\$($Matches[1])" } else { $sub }
            if ($script:Cfg.RegPrefix -and $chk -match '^(?:[^\\]+\\)*?(HKLM32|HKLM64)\\(.+)$') { $is32 = ($Matches[1] -eq 'HKLM32'); $chk = $Matches[2] }
            if (Test-RegKey $chk -Wow32:$is32) { "FAILED registry key ($($del.ExitCode)): $k $($del.Output)" }
        } else { "FAILED registry key ($($del.ExitCode)): $k $($del.Output)" }
    }
    foreach ($f in @(Get-ObjProp $Spec 'Folders' @())) {
        if (-not $f -or -not (Test-IsSafeCortexFolder $f $ActiveWorkDir) -or -not [System.IO.Directory]::Exists($f)) { continue }
        $null = Invoke-Native 'takeown.exe' @('/f', $f, '/a', '/r', '/d', 'y'); $null = Invoke-Native 'icacls.exe' @($f, '/grant', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F', '/t', '/c', '/q')
        Remove-Item -LiteralPath $f -Recurse -Force -ErrorAction SilentlyContinue
        if ([System.IO.Directory]::Exists($f)) { "FAILED folder: $f" } else { "Removed folder: $f" }
    }
    foreach ($d in @(Get-ObjProp $Spec 'DriverFiles' @())) {
        if (-not $d -or ([System.IO.Path]::GetFileName($d) -notmatch '^(cyvr|cyvera|tedr|tdevflt).*\.sys$') -or -not [System.IO.File]::Exists($d)) { continue }
        Remove-Item -LiteralPath $d -Force -ErrorAction SilentlyContinue
        if ([System.IO.File]::Exists($d)) {
            $null = Invoke-Native 'takeown.exe' @('/f', $d, '/a'); $null = Invoke-Native 'icacls.exe' @($d, '/grant', '*S-1-5-32-544:F', '*S-1-5-18:F', '/q')
            Remove-Item -LiteralPath $d -Force -ErrorAction SilentlyContinue
        }
        if ([System.IO.File]::Exists($d)) { "FAILED driver: $d" } else { "Removed driver: $d" }
    }
}

function Get-BcdEntryGuid([string]$Entry) {
    $res = Invoke-Native 'bcdedit.exe' @('/enum', $Entry, '/v')
    if ($res.ExitCode -eq 0 -and $res.Output -match '(\{[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\})') { return $Matches[1].ToLowerInvariant() }
    $null
}
function Clear-SafeBootBcd($Spec) {
    $targets = [System.Collections.Generic.List[string]]::new(); $targets.Add('{current}')
    if ($bg = Get-ObjProp $Spec 'BcdTargetGuid') { $targets.Add($bg) }
    if ((Get-ObjProp $Spec 'BcdTarget') -eq '{default}' -or -not $Spec) { $targets.Add('{default}') }
    $clean = $true
    foreach ($t in ($targets | Select-Object -Unique)) {
        $res = Invoke-Native 'bcdedit.exe' @('/deletevalue', $t, 'safeboot')
        if ($res.ExitCode -eq 0) { Write-Host "Boot configuration restored to normal ($t)." }
        else { $chk = Invoke-Native 'bcdedit.exe' @('/enum', $t); if ($chk.ExitCode -ne 0 -or $chk.Output -match '\bsafeboot\b') { $clean = $false; Write-Host "ERROR: bcdedit /deletevalue $t failed ($($res.ExitCode)): $($res.Output)" } }
    }
    [bool]$clean
}
function Remove-SafeBootIfOwned([string]$FlagPath) {
    $sbSub = 'SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\Schedule'
    if (Test-RegKey $sbSub) {
        $sbRes = Invoke-Native 'reg.exe' @('delete', (Get-FullRegExePath $sbSub), '/f')
        if ($sbRes.ExitCode -eq 0 -or -not (Test-RegKey $sbSub)) { Write-Host 'Removed SafeBoot Minimal\Schedule entry.'; Remove-Item -LiteralPath $FlagPath -Force -ErrorAction SilentlyContinue }
        else { Write-Host "ERROR: failed to remove SafeBoot Minimal\Schedule ($($sbRes.ExitCode)): $($sbRes.Output)" }
    } else { Remove-Item -LiteralPath $FlagPath -Force -ErrorAction SilentlyContinue }
}
function Unregister-Stage2Task {
    $del = Invoke-Native 'schtasks.exe' @('/Delete', '/TN', 'CortexRemovalStage2', '/F')
    if ($del.ExitCode -ne 0 -and (Invoke-Native 'schtasks.exe' @('/Query', '/TN', 'CortexRemovalStage2')).ExitCode -eq 0) { Write-Host "ERROR: failed to unregister CortexRemovalStage2 ($($del.ExitCode)): $($del.Output)"; return $false }
    $true
}
function Test-SafeModeActive {
    if ($null -ne $script:Cfg.SafeBootOption) { return [bool]$script:Cfg.SafeBootOption }
    (Test-RegKey 'SYSTEM\CurrentControlSet\Control\SafeBoot\Option') -or [bool]$env:SAFEBOOT_OPTION
}
function Test-BitLockerActive([string]$Drive) {
    if ($null -ne $script:Cfg.BitLockerActive) { return [bool]$script:Cfg.BitLockerActive }
    try { $v = (New-Object -ComObject Shell.Application).NameSpace("$Drive\").Self.ExtendedProperty('System.Volume.BitLockerProtection'); return ($v -in @(1, 3, 4)) } catch { $false }
}

function Step-CounterFile([string]$Path, [switch]$Reset) {
    if ($Reset) { Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue; return 0 }
    $n = 1; try { if ((Test-Path -LiteralPath $Path) -and ((Get-Content -LiteralPath $Path -Raw -ErrorAction SilentlyContinue) -match '^\s*(\d+)')) { $n = [int]$Matches[1] + 1 }; Set-Content -LiteralPath $Path -Value $n -Encoding ASCII } catch { Write-Host "WARNING updating ${Path}: $($_.Exception.Message)" }; [int]$n
}

function Invoke-Stage2([string]$ActiveWorkDir, [switch]$SkipReboot) {
    $tx = $false; try { Start-Transcript -Path (Join-Path $ActiveWorkDir 'stage2.log') -Force | Out-Null; $tx = $true } catch {}
    $spec = $null; $flagPath = Join-Path $ActiveWorkDir 'safeboot-added.flag'
    try {
        Write-Host "Stage2 started: $(Get-Date)"
        if (-not (Test-SafeModeActive)) {
            Write-Host 'Stage2 invoked outside Safe Mode; clearing stray state without running cleaner or rebooting.'
            if (Clear-SafeBootBcd $null) { $null = Unregister-Stage2Task; if (Test-Path -LiteralPath $flagPath) { Remove-SafeBootIfOwned $flagPath } }
            return 0
        }
        $attempt = Step-CounterFile (Join-Path $ActiveWorkDir 'attempt.txt')
        if (Test-Path -LiteralPath ($sp = Join-Path $ActiveWorkDir 'spec.json')) { try { $spec = Get-Content -LiteralPath $sp -Raw | ConvertFrom-Json } catch { Write-Host "ERROR reading spec.json: $($_.Exception.Message)" } }
        try {
            if ($attempt -le 2) {
                $sf = Join-Path $ActiveWorkDir 'cleaner-started.flag'; $df = Join-Path $ActiveWorkDir 'cleaner-done.flag'; $cl = Join-Path $ActiveWorkDir 'XdrAgentCleaner.exe'
                if (Test-Path -LiteralPath $sf) { if (Test-Path -LiteralPath $df) { Write-Host "Skipping XdrAgentCleaner.exe on attempt $attempt (already completed)." } else { Write-Host "Skipping XdrAgentCleaner.exe on attempt $attempt (prior run interrupted mid-cleaner)." } }
                elseif (Test-Path -LiteralPath $cl -PathType Leaf) { Set-Content -LiteralPath $sf -Value '1' -Encoding ASCII; $cRes = Invoke-Native $cl @('--silent', '--log', (Join-Path $ActiveWorkDir 'cleaner.log')); Set-Content -LiteralPath $df -Value '1' -Encoding ASCII; Write-Host "Cleaner exit code: $($cRes.ExitCode)"; if ($cRes.Output) { Write-Host $cRes.Output } }
                else { throw "Cleaner missing: $cl" }
                if ($spec) { Remove-CortexLeftovers $spec $ActiveWorkDir | Out-Host }
            } else { Write-Host "Attempt $attempt exceeds retry limit; skipping cleanup for normal boot recovery." }
        } catch { Write-Host "ERROR: $($_.Exception.Message)" }
        finally {
            $bcdClean = Clear-SafeBootBcd $spec; $bfFile = Join-Path $ActiveWorkDir 'bcd-fails.txt'
            $bf = if ($bcdClean) { if ((Get-ObjProp $spec 'AddedSafeBootEntry' $false) -or (Test-Path -LiteralPath $flagPath)) { Remove-SafeBootIfOwned $flagPath }; $null = Unregister-Stage2Task; Step-CounterFile $bfFile -Reset } else { Step-CounterFile $bfFile }
            if (-not $bcdClean) { if ($bf -lt 2) { Write-Host 'Keeping CortexRemovalStage2 registered because BCD clear did not succeed yet.' } else { Write-Host "ERROR: BCD clear failed $bf times; keeping recovery task and halting auto-reboot. Run: bcdedit /deletevalue {current} safeboot" } }
            try { $rem = Find-CortexArtifacts -ActiveWorkDir $ActiveWorkDir -SkipMsiScan; $procs = @([System.Diagnostics.Process]::GetProcesses() | Where-Object { $_.ProcessName -match 'cyserver|cortex|xdrhealth|cytray|cyuserserver' }); Write-Host "Final check -> processes: $($procs.Count), services: $(@($rem.ServiceNames).Count)" } catch {}
            if (-not $SkipReboot -and ($bcdClean -or $bf -lt 2)) { $sh = Invoke-Native 'shutdown.exe' @('/r', '/t', '30', '/c', 'Cortex XDR removal complete - restarting normally'); if ($sh.ExitCode -ne 0) { Write-Host "WARNING: reboot command failed ($($sh.ExitCode)): $($sh.Output)" } }
        }
        return 0
    } finally { if ($tx) { try { Stop-Transcript | Out-Null } catch {} } }
}

function Invoke-Main {
    param([string]$UninstallPassword, [switch]$NoReboot, [string]$CleanerPath, [string]$WorkDir, [switch]$Stage2)
    $wd = Resolve-WorkDirPath -Path $WorkDir
    if ($Stage2) { return (Invoke-Stage2 -ActiveWorkDir $wd -SkipReboot:$NoReboot) }
    if (-not $script:Cfg.SkipEnvGuards) {
        if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Write-Host 'NOT ELEVATED - right-click PowerShell and choose "Run as administrator".' -ForegroundColor Red; return 2 }
        if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { Write-Host '32-BIT POWERSHELL DETECTED - re-run from 64-bit Windows PowerShell.' -ForegroundColor Red; return 2 }
    }
    Write-Host '== Detecting Cortex XDR ==' -ForegroundColor Cyan
    $art = Find-CortexArtifacts -ActiveWorkDir $wd
    if (@($art.Products).Count -eq 0 -and @($art.Folders).Count -eq 0 -and @($art.ServiceNames).Count -eq 0 -and @($art.DriverFiles).Count -eq 0 -and @($art.RegistryKeys).Count -eq 0) {
        Write-Host 'No Cortex XDR agent found. Nothing to do.' -ForegroundColor Green; return 0
    }
    foreach ($p in $art.Products) { Write-Host "  Product : $($p.DisplayName) ($($p.DisplayVersion))" }
    Write-Host "  Codes   : $($art.ProductCodes -join ', ')`n  Services: $($art.ServiceNames -join ', ') | Drivers: $(@($art.DriverFiles).Count) | Folders: $(@($art.Folders).Count) | RegKeys: $(@($art.RegistryKeys).Count)"

    $cleaner = if ($CleanerPath) {
        $cand = if (Test-Path -LiteralPath $CleanerPath -PathType Container) { Join-Path $CleanerPath 'XdrAgentCleaner.exe' } else { $CleanerPath }
        if (-not (Test-Path -LiteralPath $cand -PathType Leaf)) { throw "Specified -CleanerPath was not found: $cand" }
        [System.IO.Path]::GetFullPath($cand)
    } else {
        $sd = Split-Path $script:Cfg.SelfPath -Parent
        (($script:Cfg.ProgramRoots | ForEach-Object { Join-Path $_ 'Palo Alto Networks\Cortex XDR Health Helper\XdrAgentCleaner\XdrAgentCleaner.exe' }) +
        @((Join-Path $sd 'XdrAgentCleaner.exe'), (Join-Path $sd 'XdrAgentCleaner\XdrAgentCleaner.exe'), (Join-Path $wd 'XdrAgentCleaner.exe'))) |
        Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -First 1
    }
    if (-not $cleaner) { throw 'XdrAgentCleaner.exe was not found. Copy it next to this script or pass -CleanerPath <path>.' }
    Write-Host "  Cleaner : $cleaner"

    $spec = [ordered]@{
        ProductNames = @($art.Products | ForEach-Object { $_.DisplayName } | Where-Object { $_ }); ProductCodes = @($art.ProductCodes)
        RegistryKeys = @($art.RegistryKeys); Folders = @($art.Folders); ServiceNames = @($art.ServiceNames); DriverFiles = @($art.DriverFiles)
        WorkDir = $wd; AddedSafeBootEntry = $false; BcdTarget = '{default}'; BcdTargetGuid = $null
    }
    if ($UninstallPassword) {
        Write-Host "`n== Mode: password (no automatic reboot, no Safe Mode) ==" -ForegroundColor Cyan
        $log = Join-Path $env:TEMP 'cortex-removal.log'; $res = Invoke-Native $cleaner @('--silent', '--password', $UninstallPassword, '--log', $log)
        if ($res.Output) { Write-Host $res.Output }; Write-Host "Cleaner exit code: $($res.ExitCode)"
        if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log -Tail 20 | Out-Host }
        if ($res.ExitCode -ne 0) { Write-Host "Cleaner failed (exit code $($res.ExitCode)). Re-run without -UninstallPassword for automatic Safe Mode." -ForegroundColor Yellow; return 1 }
        Remove-CortexLeftovers $spec $wd | Out-Host; Write-Host 'Done. Reboot once, then run Verify-CortexRemoval.ps1.' -ForegroundColor Green; return 0
    }
    Write-Host "`n== Mode: automatic Safe Mode ==" -ForegroundColor Cyan
    $currentGuid = Get-BcdEntryGuid '{current}'; $defaultGuid = Get-BcdEntryGuid '{default}'
    if ($currentGuid -and $defaultGuid -and ($currentGuid -ne $defaultGuid)) {
        $spec.BcdTarget = '{current}'; $spec.BcdTargetGuid = $currentGuid
        Write-Host "  Multi-boot BCD detected ({current}=$currentGuid != {default}=$defaultGuid); targeting {current}." -ForegroundColor Yellow
    } else { $spec.BcdTargetGuid = $defaultGuid }
    $null = New-Item -ItemType Directory -Force -Path $wd
    $srcC = [System.IO.Path]::GetFullPath($cleaner); $dstC = [System.IO.Path]::GetFullPath((Join-Path $wd 'XdrAgentCleaner.exe'))
    if ($srcC -ine $dstC) { Copy-Item -LiteralPath $srcC -Destination $dstC -Force }
    if (($srcDir = (Split-Path $srcC -Parent).TrimEnd('\', '/')) -ine $wd) {
        foreach ($dll in [System.IO.Directory]::EnumerateFiles($srcDir, '*.dll')) { Copy-Item -LiteralPath $dll -Destination (Join-Path $wd ([System.IO.Path]::GetFileName($dll))) -Force }
        if ([System.IO.File]::Exists(($cfgF = Join-Path $srcDir 'XdrAgentCleaner.exe.config'))) { Copy-Item -LiteralPath $cfgF -Destination (Join-Path $wd 'XdrAgentCleaner.exe.config') -Force }
    }
    $destSelf = [System.IO.Path]::GetFullPath((Join-Path $wd 'Invoke-CortexRemoval.ps1'))
    if ([System.IO.Path]::GetFullPath($script:Cfg.SelfPath) -ine $destSelf) { Copy-Item -LiteralPath $script:Cfg.SelfPath -Destination $destSelf -Force }
    foreach ($stale in @('cleaner-started.flag', 'cleaner-done.flag', 'bcd-fails.txt')) { Remove-Item -LiteralPath (Join-Path $wd $stale) -Force -ErrorAction SilentlyContinue }
    Set-Content -LiteralPath (Join-Path $wd 'attempt.txt') -Value '0' -Encoding ASCII
    $sbSub = 'SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\Schedule'; $flagPath = Join-Path $wd 'safeboot-added.flag'
    $sbExists = Test-RegKey $sbSub; $weOwnSafeBoot = (-not $sbExists) -or (Test-Path -LiteralPath $flagPath)
    $spec.AddedSafeBootEntry = $weOwnSafeBoot; $spec | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $wd 'spec.json') -Encoding UTF8
    $taskReg = $false; $bcdSet = $false; $seqSet = $false; $blSusp = $false; $sysDrive = [System.IO.Path]::GetPathRoot($script:Cfg.SysRoot).TrimEnd('\')
    $xmlPath = Join-Path $wd 'stage2-task.xml'
    try {
        if ($weOwnSafeBoot) { Set-Content -LiteralPath $flagPath -Value '1' -Encoding ASCII }
        $psExe = [System.Security.SecurityElement]::Escape((Join-Path $script:Cfg.SysRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'))
        $psArgs = [System.Security.SecurityElement]::Escape(('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Stage2 -WorkDir "{1}"' -f $destSelf, $wd))
        $xml = "<?xml version=`"1.0`" encoding=`"UTF-16`"?>`r`n<Task version=`"1.2`" xmlns=`"http://schemas.microsoft.com/windows/2004/02/mit/task`"><Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers><Principals><Principal><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals><Settings><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><ExecutionTimeLimit>PT15M</ExecutionTimeLimit></Settings><Actions><Exec><Command>$psExe</Command><Arguments>$psArgs</Arguments></Exec></Actions></Task>"
        [System.IO.File]::WriteAllText($xmlPath, $xml, [System.Text.Encoding]::Unicode)
        $tRes = Invoke-Native 'schtasks.exe' @('/Create', '/TN', 'CortexRemovalStage2', '/XML', $xmlPath, '/F'); if ($tRes.ExitCode -ne 0) { throw "schtasks /Create failed ($($tRes.ExitCode)): $($tRes.Output)" }
        $taskReg = $true; Remove-Item -LiteralPath $xmlPath -Force -ErrorAction SilentlyContinue
        if ($weOwnSafeBoot -and -not $sbExists) { $sbAdd = Invoke-Native 'reg.exe' @('add', (Get-FullRegExePath $sbSub), '/ve', '/d', 'Service', '/f'); if ($sbAdd.ExitCode -ne 0) { throw "Failed to add SafeBoot\Minimal\Schedule: $($sbAdd.Output)" } }
        if ($sysDrive -and (Test-BitLockerActive $sysDrive)) {
            $blRes = Invoke-Native 'manage-bde.exe' @('-protectors', '-disable', $sysDrive, '-rc', '2')
            if ($blRes.ExitCode -eq 0) { $blSusp = $true; Write-Host "  Suspended BitLocker on $sysDrive for 2 reboots." -ForegroundColor Yellow }
            else { Write-Host "  Warning: could not suspend BitLocker on $sysDrive; have your 48-digit recovery key ready." -ForegroundColor Yellow }
        }
        if ($spec.BcdTarget -eq '{current}' -and $currentGuid) { $sRes = Invoke-Native 'bcdedit.exe' @('/bootsequence', $currentGuid, '/addfirst'); if ($sRes.ExitCode -ne 0) { throw "bcdedit /bootsequence $currentGuid failed ($($sRes.ExitCode)): $($sRes.Output)" }; $seqSet = $true }
        $bRes = Invoke-Native 'bcdedit.exe' @('/set', $spec.BcdTarget, 'safeboot', 'minimal'); if ($bRes.ExitCode -ne 0) { throw "bcdedit /set safeboot minimal failed ($($bRes.ExitCode)): $($bRes.Output)" }
        $bcdSet = $true
    } catch {
        Write-Host "Staging failed: $($_.Exception.Message)" -ForegroundColor Red; Remove-Item -LiteralPath $xmlPath -Force -ErrorAction SilentlyContinue
        if ($seqSet -and $currentGuid) { $null = Invoke-Native 'bcdedit.exe' @('/bootsequence', $currentGuid, '/remove') }
        $bcdClean = if ($bcdSet -or $taskReg) { Clear-SafeBootBcd $spec } else { $true }
        if ($blSusp) { $null = Invoke-Native 'manage-bde.exe' @('-protectors', '-enable', $sysDrive) }
        if ($taskReg -and $bcdClean) { $null = Unregister-Stage2Task }
        if ($weOwnSafeBoot -and $bcdClean) { Remove-SafeBootIfOwned $flagPath }
        if (-not $bcdClean) { Write-Host "CRITICAL: failed to clear safeboot on $($spec.BcdTarget); keeping recovery task." -ForegroundColor Red }
        return 1
    }
    Write-Host "Staged. Next boot enters Safe Mode automatically; cleanup runs unattended.`nLogs: $wd\stage2.log and cleaner.log" -ForegroundColor Green
    if (-not $NoReboot) { $sdRes = Invoke-Native 'shutdown.exe' @('/r', '/t', '20', '/c', 'Cortex XDR removal - automatic reboot'); if ($sdRes.ExitCode -ne 0) { Write-Host "Warning: automatic reboot command returned $($sdRes.ExitCode) ($($sdRes.Output)). Please restart manually." -ForegroundColor Yellow } }
    0
}

if ($MyInvocation.InvocationName -ne '.') { exit (Invoke-Main -UninstallPassword $UninstallPassword -NoReboot:$NoReboot -CleanerPath $CleanerPath -WorkDir $WorkDir -Stage2:$Stage2) }
