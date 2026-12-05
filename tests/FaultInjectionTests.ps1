<#
.SYNOPSIS
    Property-based and fault-injected execution tests against isolated test hives
    and real compiled Win32 stub binaries. Automatically uses real HKCU when writable,
    or a file-backed hive when running inside a read-only registry sandbox.
#>
[CmdletBinding()]
param([string]$Repo)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $Repo) { $Repo = Split-Path (Split-Path $MyInvocation.MyCommand.Path -Parent) -Parent }
$scriptPath = Join-Path $Repo 'scripts\Invoke-CortexRemoval.ps1'
$verifyPath = Join-Path $Repo 'scripts\Verify-CortexRemoval.ps1'

$failures = 0
function Assert-True([string]$Name, [bool]$Cond) {
    if ($Cond) { "PASS: $Name" } else { "FAIL: $Name"; $script:failures++ }
}

$hkcuWritable = $false
try {
    $probeKey = 'Software\CortexProbe_' + $PID
    $k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($probeKey)
    if ($k) { $k.Dispose(); [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKey($probeKey); $hkcuWritable = $true }
} catch {}

$rootTmp = Join-Path $env:TEMP ("CortexFaultTest_" + [guid]::NewGuid().ToString('N').Substring(0, 8))
$binDir = Join-Path $rootTmp 'bin'
$null = New-Item -ItemType Directory -Force -Path $binDir

$stubSrc = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Text;
using Microsoft.Win32;

public class FileHiveKey : IDisposable {
    private readonly string _hiveFile;
    private readonly string _path;
    public FileHiveKey(string hiveFile, string path) { _hiveFile = hiveFile; _path = path.Trim('\\'); }

    static Dictionary<string, Dictionary<string, string>> Load(string file) {
        var db = new Dictionary<string, Dictionary<string, string>>(StringComparer.OrdinalIgnoreCase);
        if (!File.Exists(file)) return db;
        foreach (var line in File.ReadAllLines(file)) {
            if (string.IsNullOrEmpty(line)) continue;
            var p = line.Split(new[] { '|' }, 3);
            if (p.Length < 1) continue;
            var k = Encoding.UTF8.GetString(Convert.FromBase64String(p[0])).Trim('\\');
            if (!db.ContainsKey(k)) db[k] = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (p.Length == 3) {
                var vn = Encoding.UTF8.GetString(Convert.FromBase64String(p[1]));
                var vv = Encoding.UTF8.GetString(Convert.FromBase64String(p[2]));
                db[k][vn] = vv;
            }
        }
        return db;
    }
    static void Save(string file, Dictionary<string, Dictionary<string, string>> db) {
        var lines = new List<string>();
        foreach (var kv in db) {
            var kb = Convert.ToBase64String(Encoding.UTF8.GetBytes(kv.Key));
            if (kv.Value.Count == 0) lines.Add(kb);
            else foreach (var v in kv.Value)
                lines.Add(kb + "|" + Convert.ToBase64String(Encoding.UTF8.GetBytes(v.Key)) + "|" + Convert.ToBase64String(Encoding.UTF8.GetBytes(v.Value ?? "")));
        }
        File.WriteAllLines(file, lines);
    }
    public static void CreateKey(string file, string path, string defVal = null) {
        var db = Load(file); var norm = path.Trim('\\');
        if (!db.ContainsKey(norm)) db[norm] = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (defVal != null) db[norm][""] = defVal;
        Save(file, db);
    }
    public static void SetVal(string file, string path, string name, string val) {
        var db = Load(file); var norm = path.Trim('\\');
        if (!db.ContainsKey(norm)) db[norm] = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        db[norm][name ?? ""] = val ?? "";
        Save(file, db);
    }
    public static bool Exists(string file, string path) {
        var db = Load(file); var norm = path.Trim('\\');
        if (db.ContainsKey(norm)) return true;
        string pfx = norm + "\\";
        return db.Keys.Any(k => k.StartsWith(pfx, StringComparison.OrdinalIgnoreCase));
    }
    public static void DeleteTree(string file, string path) {
        var db = Load(file); var norm = path.Trim('\\'); string pfx = norm + "\\";
        foreach (var k in db.Keys.Where(k => k.Equals(norm, StringComparison.OrdinalIgnoreCase) || k.StartsWith(pfx, StringComparison.OrdinalIgnoreCase)).ToList())
            db.Remove(k);
        Save(file, db);
    }
    public FileHiveKey OpenSubKey(string name) { return OpenSubKey(name, RegistryKeyPermissionCheck.Default, RegistryRights.ReadKey); }
    public FileHiveKey OpenSubKey(string name, RegistryKeyPermissionCheck pc, RegistryRights r) {
        string sub = string.IsNullOrEmpty(_path) ? name.Trim('\\') : (_path + "\\" + name.Trim('\\'));
        return Exists(_hiveFile, sub) ? new FileHiveKey(_hiveFile, sub) : null;
    }
    public string[] GetSubKeyNames() {
        var db = Load(_hiveFile);
        string pfx = string.IsNullOrEmpty(_path) ? "" : (_path + "\\");
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var k in db.Keys) {
            if (!k.StartsWith(pfx, StringComparison.OrdinalIgnoreCase)) continue;
            var rem = k.Substring(pfx.Length);
            if (rem.Length == 0) continue;
            int idx = rem.IndexOf('\\');
            set.Add(idx >= 0 ? rem.Substring(0, idx) : rem);
        }
        return set.ToArray();
    }
    public string[] GetValueNames() {
        var db = Load(_hiveFile);
        return db.ContainsKey(_path) ? db[_path].Keys.ToArray() : new string[0];
    }
    public object GetValue(string name) {
        var db = Load(_hiveFile);
        if (!db.ContainsKey(_path)) return null;
        string v; return db[_path].TryGetValue(name ?? "", out v) ? v : null;
    }
    public void Dispose() {}
}

public class StubTool {
    static string B64(string s) { return Convert.ToBase64String(Encoding.UTF8.GetBytes(s ?? "")); }
    static string UnB64(string s) { return string.IsNullOrEmpty(s) ? "" : Encoding.UTF8.GetString(Convert.FromBase64String(s)); }

    static Dictionary<string, string> LoadState(string path) {
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (!File.Exists(path)) return d;
        foreach (var line in File.ReadAllLines(path)) {
            int i = line.IndexOf('=');
            if (i > 0) d[line.Substring(0, i)] = UnB64(line.Substring(i + 1));
        }
        return d;
    }
    static void SaveState(string path, Dictionary<string, string> d) {
        var lines = new List<string>();
        foreach (var kv in d) lines.Add(kv.Key + "=" + B64(kv.Value));
        File.WriteAllLines(path, lines);
    }
    static void DeleteKey(string fullPath, string hiveFile) {
        if (!fullPath.StartsWith("HKCU\\", StringComparison.OrdinalIgnoreCase)) return;
        string sub = fullPath.Substring(5);
        if (!string.IsNullOrEmpty(hiveFile)) { FileHiveKey.DeleteTree(hiveFile, sub); return; }
        using (var cu = Registry.CurrentUser) { cu.DeleteSubKeyTree(sub, false); }
    }
    static void CreateDefaultValue(string fullPath, string val, string hiveFile) {
        if (!fullPath.StartsWith("HKCU\\", StringComparison.OrdinalIgnoreCase)) return;
        string sub = fullPath.Substring(5);
        if (!string.IsNullOrEmpty(hiveFile)) { FileHiveKey.CreateKey(hiveFile, sub, val ?? ""); return; }
        using (var k = Registry.CurrentUser.CreateSubKey(sub)) { if (k != null) k.SetValue("", val ?? ""); }
    }
    static bool ExistsKey(string fullPath, string hiveFile) {
        if (!fullPath.StartsWith("HKCU\\", StringComparison.OrdinalIgnoreCase)) return false;
        string sub = fullPath.Substring(5);
        if (!string.IsNullOrEmpty(hiveFile)) return FileHiveKey.Exists(hiveFile, sub);
        using (var k = Registry.CurrentUser.OpenSubKey(sub)) { return k != null; }
    }

    public static int Main(string[] args) {
        string exeName = Path.GetFileNameWithoutExtension(Environment.GetCommandLineArgs()[0]).ToLowerInvariant();
        string stateDir = Environment.GetEnvironmentVariable("CORTEX_STUB_DIR") ?? Path.GetTempPath();
        string logFile = Path.Combine(stateDir, "calls.log");
        string stateFile = Path.Combine(stateDir, "state.kv");
        var st = LoadState(stateFile);
        string hiveFile = st.ContainsKey("hiveFile") ? st["hiveFile"] : "";

        var sb = new StringBuilder();
        sb.Append(exeName);
        for (int i = 0; i < args.Length; i++) sb.Append("|").Append(B64(args[i]));
        File.AppendAllText(logFile, sb.ToString() + Environment.NewLine);

        string faultKey = "fault." + exeName + (args.Length > 0 ? "." + args[0].ToLowerInvariant() : "");
        string faultAny = "fault." + exeName;
        string faultSpec = st.ContainsKey(faultKey) ? st[faultKey] : (st.ContainsKey(faultAny) ? st[faultAny] : null);
        if (faultSpec != null) {
            var parts = faultSpec.Split(new[] { ':' }, 3);
            int code = int.Parse(parts[0]);
            int rem = parts.Length > 1 && parts[1] != "" ? int.Parse(parts[1]) : 99;
            if (rem > 0) {
                if (rem < 99) {
                    string fk = st.ContainsKey(faultKey) ? faultKey : faultAny;
                    if (rem - 1 <= 0) st.Remove(fk);
                    else st[fk] = code + ":" + (rem - 1) + (parts.Length > 2 ? ":" + parts[2] : "");
                    SaveState(stateFile, st);
                }
                if (parts.Length > 2 && parts[2] != "") Console.Error.WriteLine(parts[2]);
                return code;
            }
        }

        if (exeName == "xdragentcleaner") {
            if (st.ContainsKey("cleaner.stderr")) Console.Error.WriteLine(st["cleaner.stderr"]);
            int code = st.ContainsKey("cleaner.exit") ? int.Parse(st["cleaner.exit"]) : 0;
            for (int i = 0; i < args.Length; i++) if (args[i] == "--log" && i + 1 < args.Length) File.WriteAllText(args[i + 1], "Cleaner simulated run\r\n");
            return code;
        }
        if (exeName == "reg") {
            if (args.Length >= 2 && args[0].Equals("add", StringComparison.OrdinalIgnoreCase)) { CreateDefaultValue(args[1], "Service", hiveFile); return 0; }
            if (args.Length >= 2 && args[0].Equals("delete", StringComparison.OrdinalIgnoreCase)) {
                if (!ExistsKey(args[1], hiveFile)) { Console.Error.WriteLine("ERROR: The system was unable to find the specified registry key or value."); return 1; }
                DeleteKey(args[1], hiveFile); return 0;
            }
            return 0;
        }
        if (exeName == "sc") {
            if (args.Length >= 2 && args[0].Equals("delete", StringComparison.OrdinalIgnoreCase)) {
                int code = st.ContainsKey("sc.delete." + args[1]) ? int.Parse(st["sc.delete." + args[1]]) : 0;
                if (code == 0 && st.ContainsKey("regPrefix")) DeleteKey("HKCU\\" + st["regPrefix"] + "HKLM64\\SYSTEM\\CurrentControlSet\\Services\\" + args[1], hiveFile);
                return code;
            }
            return 0;
        }
        if (exeName == "schtasks") {
            if (args.Length >= 1 && args[0].Equals("/Create", StringComparison.OrdinalIgnoreCase)) {
                for (int i = 0; i < args.Length - 1; i++) if (args[i].Equals("/XML", StringComparison.OrdinalIgnoreCase) && File.Exists(args[i + 1])) st["task.xml"] = File.ReadAllText(args[i + 1]);
                st["task.exists"] = "1"; SaveState(stateFile, st); return 0;
            }
            if (args.Length >= 1 && args[0].Equals("/Delete", StringComparison.OrdinalIgnoreCase)) {
                if (!st.ContainsKey("task.exists") || st["task.exists"] != "1") return 1;
                st["task.exists"] = "0"; SaveState(stateFile, st); return 0;
            }
            if (args.Length >= 1 && args[0].Equals("/Query", StringComparison.OrdinalIgnoreCase)) return (st.ContainsKey("task.exists") && st["task.exists"] == "1") ? 0 : 1;
            return 0;
        }
        if (exeName == "manage-bde") {
            if (args.Length >= 2 && args[1].Equals("-disable", StringComparison.OrdinalIgnoreCase)) { st["bl.suspended"] = "1"; SaveState(stateFile, st); return 0; }
            if (args.Length >= 2 && args[1].Equals("-enable", StringComparison.OrdinalIgnoreCase)) { st["bl.suspended"] = "0"; SaveState(stateFile, st); return 0; }
            return 0;
        }
        if (exeName == "bcdedit") {
            string idLabel = st.ContainsKey("bcd.idLabel") ? st["bcd.idLabel"] : "identifier";
            string defGuid = st.ContainsKey("bcd.defaultGuid") ? st["bcd.defaultGuid"] : "{11111111-1111-1111-1111-111111111111}";
            string curGuid = st.ContainsKey("bcd.currentGuid") ? st["bcd.currentGuid"] : defGuid;
            if (args.Length >= 2 && args[0].Equals("/enum", StringComparison.OrdinalIgnoreCase)) {
                string tgt = args[1].ToLowerInvariant();
                bool isCur = (tgt == "{current}" || tgt == curGuid.ToLowerInvariant());
                string guid = isCur ? curGuid : defGuid;
                string sbKey = isCur ? "bcd.curSafeBoot" : "bcd.defSafeBoot";
                Console.WriteLine("Windows Boot Loader");
                Console.WriteLine(idLabel + "              " + guid);
                if (st.ContainsKey(sbKey) && st[sbKey] == "1") Console.WriteLine("safeboot                Minimal");
                return 0;
            }
            if (args.Length >= 3 && args[0].Equals("/set", StringComparison.OrdinalIgnoreCase)) {
                string tgt = args[1].ToLowerInvariant();
                if (tgt == "{current}" || tgt == curGuid.ToLowerInvariant()) st["bcd.curSafeBoot"] = "1";
                if (tgt == "{default}" || tgt == defGuid.ToLowerInvariant() || curGuid.Equals(defGuid, StringComparison.OrdinalIgnoreCase)) st["bcd.defSafeBoot"] = "1";
                SaveState(stateFile, st); return 0;
            }
            if (args.Length >= 3 && args[0].Equals("/deletevalue", StringComparison.OrdinalIgnoreCase)) {
                string tgt = args[1].ToLowerInvariant();
                bool isCur = (tgt == "{current}" || tgt == curGuid.ToLowerInvariant());
                bool isDef = (tgt == "{default}" || tgt == defGuid.ToLowerInvariant());
                bool had = false;
                if (isCur && st.ContainsKey("bcd.curSafeBoot") && st["bcd.curSafeBoot"] == "1") { st["bcd.curSafeBoot"] = "0"; had = true; if (curGuid.Equals(defGuid, StringComparison.OrdinalIgnoreCase)) st["bcd.defSafeBoot"] = "0"; }
                if (isDef && st.ContainsKey("bcd.defSafeBoot") && st["bcd.defSafeBoot"] == "1") { st["bcd.defSafeBoot"] = "0"; had = true; if (curGuid.Equals(defGuid, StringComparison.OrdinalIgnoreCase)) st["bcd.curSafeBoot"] = "0"; }
                SaveState(stateFile, st);
                if (!had) { Console.Error.WriteLine("Element not found."); return 1; }
                return 0;
            }
            if (args.Length >= 3 && args[0].Equals("/bootsequence", StringComparison.OrdinalIgnoreCase)) {
                st["bcd.bootseq"] = args[2].Equals("/remove", StringComparison.OrdinalIgnoreCase) ? "" : args[1];
                SaveState(stateFile, st); return 0;
            }
            return 0;
        }
        return 0;
    }
}
'@

$masterStub = Join-Path $binDir 'stubmaster.exe'
Add-Type -OutputAssembly $masterStub -OutputType ConsoleApplication -TypeDefinition $stubSrc
Add-Type -TypeDefinition $stubSrc # Also load FileHiveKey in current PS process
foreach ($tool in @('bcdedit.exe', 'reg.exe', 'sc.exe', 'schtasks.exe', 'takeown.exe', 'icacls.exe', 'shutdown.exe', 'manage-bde.exe', 'XdrAgentCleaner.exe')) {
    Copy-Item -LiteralPath $masterStub -Destination (Join-Path $binDir $tool) -Force
}

function Set-StubState([string]$StateDir, [hashtable]$Map) {
    $m = @{} + $Map
    $hf = Join-Path $StateDir 'hive.db'
    if (-not $hkcuWritable -and -not $m.ContainsKey('hiveFile')) { $m['hiveFile'] = $hf }
    $lines = foreach ($k in $m.Keys) { "$k=$([Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes([string]$m[$k])))" }
    Set-Content -LiteralPath (Join-Path $StateDir 'state.kv') -Value $lines -Encoding ASCII
}
function Get-StubState([string]$StateDir) {
    $d = @{}; $f = Join-Path $StateDir 'state.kv'
    if (Test-Path $f) { foreach ($line in (Get-Content $f)) { $idx = $line.IndexOf('='); if ($idx -gt 0) { $d[$line.Substring(0, $idx)] = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($line.Substring($idx + 1))) } } }
    $d
}
function Get-StubCalls([string]$StateDir) {
    $f = Join-Path $StateDir 'calls.log'; if (-not (Test-Path $f)) { return @() }
    @(Get-Content $f | ForEach-Object { $p = $_ -split '\|'; [pscustomobject]@{ Tool = $p[0]; Args = @($p[1..($p.Length - 1)] | ForEach-Object { [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($_)) }) } })
}

function New-TestEnv([string]$Name) {
    $id = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $dir = Join-Path $rootTmp "${Name}_$id"; $stateDir = Join-Path $dir 'state'; $workDir = Join-Path $dir 'Work & (Stage)'
    $sysRoot = Join-Path $dir 'WinRoot'; $pf64 = Join-Path $dir 'Program Files'; $pf32 = Join-Path $dir 'Program Files (x86)'; $pd = Join-Path $dir 'ProgramData'
    foreach ($d in @($dir, $stateDir, (Join-Path $sysRoot 'System32\drivers'), $pf64, $pf32, $pd)) { $null = New-Item -ItemType Directory -Force -Path $d }
    $regPrefix = "Software\CortexVerifierTest_${Name}_$id\"; $hiveFile = Join-Path $stateDir 'hive.db'
    $roots = @(
        'HKLM64\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM32\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKLM64\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UpgradeCodes', 'HKLM64\SOFTWARE\Classes\Installer\UpgradeCodes',
        'HKLM64\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Products', 'HKLM64\SOFTWARE\Classes\Installer\Products',
        'HKLM64\SOFTWARE\Classes\Installer\Features', 'HKLM64\SYSTEM\CurrentControlSet\Services', 'HKLM64\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal'
    )
    if ($hkcuWritable) { $cu = [Microsoft.Win32.Registry]::CurrentUser; foreach ($sub in $roots) { $null = $cu.CreateSubKey($regPrefix + $sub) } }
    else { foreach ($sub in $roots) { [FileHiveKey]::CreateKey($hiveFile, $regPrefix + $sub) } }
    @{ Dir = $dir; StateDir = $stateDir; WorkDir = $workDir; SysRoot = $sysRoot; PF64 = $pf64; PF32 = $pf32; PD = $pd; RegPrefix = $regPrefix; HiveFile = $hiveFile }
}

function Remove-TestEnv($Env) {
    if ($hkcuWritable) { try { [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($Env.RegPrefix.TrimEnd('\'), $false) } catch {} }
}
function Set-TestReg($Env, [string]$RelPath, [hashtable]$Values = @{}) {
    if ($hkcuWritable) {
        $k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($Env.RegPrefix + $RelPath)
        try { foreach ($vk in $Values.Keys) { $k.SetValue($vk, $Values[$vk]) } } finally { $k.Dispose() }
    } else {
        [FileHiveKey]::CreateKey($Env.HiveFile, $Env.RegPrefix + $RelPath)
        foreach ($vk in $Values.Keys) { [FileHiveKey]::SetVal($Env.HiveFile, $Env.RegPrefix + $RelPath, $vk, [string]$Values[$vk]) }
    }
}
function Test-TestReg($Env, [string]$RelPath) {
    if ($hkcuWritable) { $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($Env.RegPrefix + $RelPath); if ($k) { $k.Dispose(); return $true }; return $false }
    [FileHiveKey]::Exists($Env.HiveFile, $Env.RegPrefix + $RelPath)
}

. $scriptPath

function Bind-ScriptEnv($Env, [bool]$SafeMode = $false, [bool]$BitLocker = $false) {
    $script:Cfg = New-DefaultConfig
    $script:Cfg.Hive = [Microsoft.Win32.RegistryHive]::CurrentUser
    $script:Cfg.RegPrefix = $Env.RegPrefix; $script:Cfg.SysRoot = $Env.SysRoot; $script:Cfg.ProgramData = $Env.PD
    $script:Cfg.ProgramRoots = @($Env.PF64, $Env.PF32); $script:Cfg.ToolDir = $binDir; $script:Cfg.SelfPath = $scriptPath
    $script:Cfg.SkipEnvGuards = $true; $script:Cfg.SafeBootOption = $SafeMode; $script:Cfg.BitLockerActive = $BitLocker
    if (-not $hkcuWritable) {
        $hf = $Env.HiveFile
        $script:Cfg.RegOpener = { param($v) [FileHiveKey]::new($hf, '') }.GetNewClosure()
    }
    $env:CORTEX_STUB_DIR = $Env.StateDir
}

function Seed-SampleCortexAndNeighbors($Env) {
    $guid64 = '{A1B2C3D4-1234-5678-9ABC-DEF012345678}'; $sq64 = '4D3C2B1A43218765A9CBED0F21436587'
    $guid32 = '{11111111-2222-3333-4444-555555555555}'; $sq32 = '11111111222233334444555555555555'
    $cxDir = Join-Path $Env.PF64 'Palo Alto Networks\Cortex XDR'; $hhDir = Join-Path $Env.PF64 'Palo Alto Networks\Cortex XDR Health Helper'; $cyDir = Join-Path $Env.PD 'Cyvera'
    foreach ($d in @($cxDir, (Join-Path $hhDir 'XdrAgentCleaner'), $cyDir)) { $null = New-Item -ItemType Directory -Force -Path $d }
    Copy-Item -LiteralPath (Join-Path $binDir 'XdrAgentCleaner.exe') -Destination (Join-Path $hhDir 'XdrAgentCleaner\XdrAgentCleaner.exe') -Force
    Set-Content -LiteralPath (Join-Path $cxDir 'cyserver.exe') -Value 'dummy'
    Set-Content -LiteralPath (Join-Path $Env.SysRoot 'System32\drivers\cyvrfsfd.sys') -Value 'sys'
    Set-Content -LiteralPath (Join-Path $Env.SysRoot 'System32\drivers\tedrdrv.sys') -Value 'sys'

    Set-TestReg $Env "HKLM64\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$guid64" @{ DisplayName = 'Cortex XDR'; DisplayVersion = '8.7.0'; Publisher = 'Palo Alto Networks'; UninstallString = "MsiExec.exe /X$guid64"; InstallLocation = "$cxDir\.." }
    Set-TestReg $Env "HKLM32\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\CortexHealthHelper" @{ DisplayName = 'Cortex XDR Health Helper'; DisplayVersion = '8.7.0'; Publisher = 'Palo Alto Networks'; QuietUninstallString = "msiexec /x $guid32 /qn"; InstallLocation = $hhDir }
    Set-TestReg $Env "HKLM64\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UpgradeCodes\99999999999999999999999999999999" @{ $sq64 = '' }
    Set-TestReg $Env "HKLM64\SOFTWARE\Classes\Installer\UpgradeCodes\88888888888888888888888888888888" @{ $sq32 = '' }
    Set-TestReg $Env "HKLM64\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Products\$sq64\InstallProperties" @{ DisplayName = 'Cortex XDR'; Publisher = 'Palo Alto Networks' }
    Set-TestReg $Env "HKLM64\SOFTWARE\Classes\Installer\Products\$sq32" @{ ProductName = 'Cortex XDR Health Helper' }
    Set-TestReg $Env "HKLM64\SOFTWARE\Classes\Installer\Features\$sq64" @{}
    Set-TestReg $Env "HKLM64\SYSTEM\CurrentControlSet\Services\cyserver" @{ DisplayName = 'Cortex XDR'; ImagePath = "`"$cxDir\cyserver.exe`"" }
    Set-TestReg $Env "HKLM64\SYSTEM\CurrentControlSet\Services\cyvrfsfd" @{ ImagePath = '\SystemRoot\System32\drivers\cyvrfsfd.sys' }

    $gpDir = Join-Path $Env.PF64 'Palo Alto Networks\GlobalProtect'; $prDir = Join-Path $Env.PF64 'Palo Alto Networks\PrismaAccessBrowser'
    foreach ($d in @($gpDir, $prDir)) { $null = New-Item -ItemType Directory -Force -Path $d }
    Set-Content -LiteralPath (Join-Path $gpDir 'PanGPS.exe') -Value 'gp'; Set-Content -LiteralPath (Join-Path $prDir 'pab.exe') -Value 'pab'
    Set-TestReg $Env "HKLM64\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\GlobalProtect" @{ DisplayName = 'GlobalProtect'; Publisher = 'Palo Alto Networks'; InstallLocation = $gpDir }
    Set-TestReg $Env "HKLM32\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PrismaAccessBrowser" @{ DisplayName = 'Prisma Browser'; Publisher = 'Palo Alto Networks'; InstallLocation = $prDir }
    Set-TestReg $Env "HKLM64\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DefenderXDR" @{ DisplayName = 'Microsoft Defender XDR'; Publisher = 'Microsoft' }
    Set-TestReg $Env "HKLM64\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SnmpTraps" @{ DisplayName = 'SNMP Traps'; Publisher = 'Vendor' }
    Set-TestReg $Env "HKLM64\SYSTEM\CurrentControlSet\Services\PanGPS" @{ DisplayName = 'PanGPS'; ImagePath = "`"$gpDir\PanGPS.exe`"" }
    Set-TestReg $Env "HKLM64\SYSTEM\CurrentControlSet\Services\PanGpd" @{ DisplayName = 'PanGP Virtual Miniport'; ImagePath = '\SystemRoot\System32\DRIVERS\pangpd.sys' }
    Set-TestReg $Env "HKLM64\SYSTEM\CurrentControlSet\Services\PrismaAccessBrowserDriver" @{ DisplayName = 'Prisma Access Browser Driver'; ImagePath = "\??\$prDir\PabDriver.sys" }
    Set-TestReg $Env "HKLM64\SYSTEM\CurrentControlSet\Services\WindowsTrustedRT" @{ DisplayName = 'Windows Trusted Execution'; ImagePath = '\SystemRoot\System32\drivers\WindowsTrustedRT.sys' }
}

try {
    "Registry test backend: $(if ($hkcuWritable) { 'Real HKCU' } else { 'Isolated FileHive (HKCU read-only in sandbox)' })"

    # 1. Property-based CommandLineToArgvW & path validation
    $e1 = New-TestEnv 'Quoting'
    try {
        Bind-ScriptEnv $e1 $false
        Set-StubState $e1.StateDir @{ 'cleaner.stderr' = 'non-fatal cleaner stderr notice' }
        $advPayloads = @('', 'simple', 'space arg', 'abc "123" def\', 'trailing\', 'a&b|c(1)%TEMP%', "'single' `"double`"")
        $r = Invoke-Native 'XdrAgentCleaner.exe' (@('--silent') + $advPayloads)
        Assert-True 'Invoke-Native captures stderr under Stop without throwing' ($r.ExitCode -eq 0 -and $r.Output -match 'non-fatal cleaner stderr notice')
        $calls = Get-StubCalls $e1.StateDir; $got = @($calls[-1].Args)
        $matchAll = ($got.Count -eq (1 + $advPayloads.Count))
        for ($i = 0; $i -lt $advPayloads.Count; $i++) { if ($got[$i + 1] -ne $advPayloads[$i]) { $matchAll = $false } }
        Assert-True 'CommandLineToArgvW preserves all 7 adversarial payloads including quotes, trailing \, and empty string' $matchAll
        Assert-True 'Test-IsSafeCortexFolder blocks traversal to Palo Alto Networks parent' (-not (Test-IsSafeCortexFolder (Join-Path $e1.PF64 'Palo Alto Networks\Cortex XDR\..') $e1.WorkDir))
        Assert-True 'Test-IsSafeCortexFolder blocks Windows System32 subtree' (-not (Test-IsSafeCortexFolder (Join-Path $e1.SysRoot 'System32') $e1.WorkDir))
        Assert-True 'Test-IsSafeCortexFolder blocks active WorkDir' (-not (Test-IsSafeCortexFolder $e1.WorkDir $e1.WorkDir))
        $driveRelErr = $false; try { $null = Resolve-WorkDirPath 'C:relpath' $e1.Dir } catch { $driveRelErr = $true }
        Assert-True 'Resolve-WorkDirPath rejects drive-relative path C:relpath' $driveRelErr
    } finally { Remove-TestEnv $e1 }

    # 2. Full Stage 1 -> Stage 2 end-to-end + multi-boot German BCD + collateral exclusion
    $e2 = New-TestEnv 'E2E'
    try {
        Seed-SampleCortexAndNeighbors $e2
        Set-StubState $e2.StateDir @{
            'regPrefix' = $e2.RegPrefix; 'bcd.idLabel' = 'Bezeichner'
            'bcd.defaultGuid' = '{aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa}'; 'bcd.currentGuid' = '{bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb}'
            'cleaner.stderr' = 'cleaner diag on stderr'
        }
        Bind-ScriptEnv $e2 $false
        $rc1 = Invoke-Main -WorkDir $e2.WorkDir -NoReboot
        $st1 = Get-StubState $e2.StateDir
        Assert-True 'Stage 1 returns 0 on multi-boot German BCD' ($rc1 -eq 0)
        Assert-True 'Multi-boot German BCD targets {current} not {default} and sets bootsequence' ($st1['bcd.curSafeBoot'] -eq '1' -and $st1['bcd.defSafeBoot'] -ne '1' -and $st1['bcd.bootseq'] -eq '{bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb}')
        Assert-True 'Stage 1 creates SafeBoot\Minimal\Schedule and safeboot-added.flag' ((Test-TestReg $e2 'HKLM64\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\Schedule') -and (Test-Path -LiteralPath (Join-Path $e2.WorkDir 'safeboot-added.flag')))
        $xml = $st1['task.xml']
        Assert-True 'Task XML uses S-1-5-18, battery allowed, BootTrigger, and XML-escaped WorkDir' (
            $xml.Contains('<UserId>S-1-5-18</UserId>') -and $xml.Contains('<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>') -and
            $xml.Contains('<BootTrigger>') -and $xml.Contains('Work &amp; (Stage)') -and $xml.Contains('-Stage2'))

        Bind-ScriptEnv $e2 $true
        $rc2 = Invoke-Main -Stage2 -WorkDir $e2.WorkDir
        $st2 = Get-StubState $e2.StateDir; $icaclsCalls = @(Get-StubCalls $e2.StateDir | Where-Object { $_.Tool -eq 'icacls' })
        Assert-True 'Stage 2 returns 0 and restores BCD {current} + unregisters task + removes SafeBoot\Schedule + flag' (
            $rc2 -eq 0 -and $st2['bcd.curSafeBoot'] -eq '0' -and $st2['task.exists'] -eq '0' -and
            -not (Test-TestReg $e2 'HKLM64\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\Schedule') -and
            -not (Test-Path -LiteralPath (Join-Path $e2.WorkDir 'safeboot-added.flag')))
        Assert-True 'Stage 2 used locale-independent SID *S-1-5-32-544 in icacls' (
            $icaclsCalls.Count -gt 0 -and (($icaclsCalls | Where-Object { ($_.Args -join ' ') -match '\*S-1-5-32-544' }).Count -eq $icaclsCalls.Count))
        Assert-True 'Stage 2 removes ALL Cortex folders, drivers, services, and 64+32-bit MSI/Uninstall keys' (
            -not (Test-Path (Join-Path $e2.PF64 'Palo Alto Networks\Cortex XDR')) -and
            -not (Test-Path (Join-Path $e2.PF64 'Palo Alto Networks\Cortex XDR Health Helper')) -and
            -not (Test-Path (Join-Path $e2.PD 'Cyvera')) -and
            -not (Test-Path (Join-Path $e2.SysRoot 'System32\drivers\cyvrfsfd.sys')) -and
            -not (Test-TestReg $e2 'HKLM64\SYSTEM\CurrentControlSet\Services\cyserver') -and
            -not (Test-TestReg $e2 'HKLM64\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{A1B2C3D4-1234-5678-9ABC-DEF012345678}') -and
            -not (Test-TestReg $e2 'HKLM32\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\CortexHealthHelper') -and
            -not (Test-TestReg $e2 'HKLM64\SOFTWARE\Classes\Installer\Features\4D3C2B1A43218765A9CBED0F21436587'))
        Assert-True 'ZERO collateral damage to GlobalProtect, Prisma Access Browser, Defender XDR, SNMP Traps, and WindowsTrustedRT' (
            (Test-Path (Join-Path $e2.PF64 'Palo Alto Networks\GlobalProtect\PanGPS.exe')) -and
            (Test-Path (Join-Path $e2.PF64 'Palo Alto Networks\PrismaAccessBrowser\pab.exe')) -and
            (Test-TestReg $e2 'HKLM64\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\GlobalProtect') -and
            (Test-TestReg $e2 'HKLM32\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PrismaAccessBrowser') -and
            (Test-TestReg $e2 'HKLM64\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DefenderXDR') -and
            (Test-TestReg $e2 'HKLM64\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SnmpTraps') -and
            (Test-TestReg $e2 'HKLM64\SYSTEM\CurrentControlSet\Services\PanGPS') -and
            (Test-TestReg $e2 'HKLM64\SYSTEM\CurrentControlSet\Services\PanGpd') -and
            (Test-TestReg $e2 'HKLM64\SYSTEM\CurrentControlSet\Services\PrismaAccessBrowserDriver') -and
            (Test-TestReg $e2 'HKLM64\SYSTEM\CurrentControlSet\Services\WindowsTrustedRT'))
    } finally { Remove-TestEnv $e2 }

    # 3. Password mode
    $e3 = New-TestEnv 'Password'
    try {
        Seed-SampleCortexAndNeighbors $e3
        Set-StubState $e3.StateDir @{ 'regPrefix' = $e3.RegPrefix; 'cleaner.exit' = '5'; 'cleaner.stderr' = 'Authenticate failed (5)' }
        Bind-ScriptEnv $e3 $false
        $badRc = Invoke-Main -UninstallPassword 'wrong "pw"\' -WorkDir $e3.WorkDir
        Assert-True 'Password mode returns 1 on auth error and preserves agent files' ($badRc -eq 1 -and (Test-Path (Join-Path $e3.PF64 'Palo Alto Networks\Cortex XDR')))
        Set-StubState $e3.StateDir @{ 'regPrefix' = $e3.RegPrefix; 'cleaner.exit' = '0' }
        $okRc = Invoke-Main -UninstallPassword 'good "pw"\' -WorkDir $e3.WorkDir
        $cCalls = @(Get-StubCalls $e3.StateDir | Where-Object { $_.Tool -eq 'xdragentcleaner' })
        $bcdCalls = @(Get-StubCalls $e3.StateDir | Where-Object { $_.Tool -eq 'bcdedit' })
        Assert-True 'Password mode succeeds with adversarial password intact and zero BCD calls' (
            $okRc -eq 0 -and ($cCalls[-1].Args -contains 'good "pw"\') -and $bcdCalls.Count -eq 0 -and -not (Test-Path (Join-Path $e3.PF64 'Palo Alto Networks\Cortex XDR')))
    } finally { Remove-TestEnv $e3 }

    # 4. Fault injection scenarios
    $e4 = New-TestEnv 'Faults'
    try {
        Seed-SampleCortexAndNeighbors $e4
        Set-StubState $e4.StateDir @{ 'regPrefix' = $e4.RegPrefix; 'fault.bcdedit./set' = '1:1:Access denied' }
        Bind-ScriptEnv $e4 $false $true
        $rc4a = Invoke-Main -WorkDir $e4.WorkDir -NoReboot; $st4a = Get-StubState $e4.StateDir
        Assert-True 'Stage 1 rollback removes task, Schedule, flag, and re-enables BitLocker when bcdedit /set fails' (
            $rc4a -eq 1 -and $st4a['task.exists'] -ne '1' -and $st4a['bl.suspended'] -eq '0' -and
            -not (Test-TestReg $e4 'HKLM64\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\Schedule') -and
            -not (Test-Path -LiteralPath (Join-Path $e4.WorkDir 'safeboot-added.flag')))

        Set-StubState $e4.StateDir @{ 'regPrefix' = $e4.RegPrefix }
        Bind-ScriptEnv $e4 $false $true
        $rcBlOk = Invoke-Main -WorkDir $e4.WorkDir -NoReboot
        $blCalls = @(Get-StubCalls $e4.StateDir | Where-Object { $_.Tool -eq 'manage-bde' })
        Assert-True 'Stage 1 suspends BitLocker for 2 reboots (-rc 2) when BitLocker is active' (
            $rcBlOk -eq 0 -and (Get-StubState $e4.StateDir)['bl.suspended'] -eq '1' -and ($blCalls[-1].Args -contains '-rc') -and ($blCalls[-1].Args -contains '2'))

        Set-StubState $e4.StateDir @{ 'regPrefix' = $e4.RegPrefix; 'fault.manage-bde' = '1:1:Policy forbids suspension' }
        Bind-ScriptEnv $e4 $false $true
        $rcBlDeny = Invoke-Main -WorkDir $e4.WorkDir -NoReboot
        Assert-True 'Stage 1 continues cleanly with warning when BitLocker suspend is blocked by policy' ($rcBlDeny -eq 0)

        Set-StubState $e4.StateDir @{ 'regPrefix' = $e4.RegPrefix; 'task.exists' = '1'; 'bcd.defSafeBoot' = '1' }
        Set-Content -LiteralPath (Join-Path $e4.WorkDir 'safeboot-added.flag') -Value '1'
        Set-TestReg $e4 'HKLM64\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\Schedule' @{ '' = 'Service' }
        Remove-Item -LiteralPath (Join-Path $e4.StateDir 'calls.log') -Force -ErrorAction SilentlyContinue
        Bind-ScriptEnv $e4 $false
        $rc4b = Invoke-Main -Stage2 -WorkDir $e4.WorkDir; $calls4b = Get-StubCalls $e4.StateDir; $st4b = Get-StubState $e4.StateDir
        Assert-True 'Stage 2 outside Safe Mode clears stray BCD safeboot + task + Schedule without running cleaner or shutdown' (
            $rc4b -eq 0 -and $st4b['bcd.defSafeBoot'] -eq '0' -and $st4b['task.exists'] -eq '0' -and
            -not (Test-TestReg $e4 'HKLM64\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\Schedule') -and
            @($calls4b | Where-Object { $_.Tool -in @('xdragentcleaner', 'shutdown') }).Count -eq 0)

        Set-TestReg $e4 'HKLM64\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\Schedule' @{ '' = 'Service' }
        Remove-Item -LiteralPath (Join-Path $e4.WorkDir 'safeboot-added.flag') -Force -ErrorAction SilentlyContinue
        Set-StubState $e4.StateDir @{ 'regPrefix' = $e4.RegPrefix }
        Bind-ScriptEnv $e4 $false; $null = Invoke-Main -WorkDir $e4.WorkDir -NoReboot
        Set-Content -LiteralPath (Join-Path $e4.WorkDir 'attempt.txt') -Value '1'
        Set-Content -LiteralPath (Join-Path $e4.WorkDir 'cleaner-started.flag') -Value '1'
        Set-Content -LiteralPath (Join-Path $e4.WorkDir 'spec.json') -Value '{corrupt'
        $stPre = Get-StubState $e4.StateDir; $stPre['fault.bcdedit./deletevalue'] = '1:2:Transient BCD lock'; Set-StubState $e4.StateDir $stPre
        Remove-Item -LiteralPath (Join-Path $e4.StateDir 'calls.log') -Force -ErrorAction SilentlyContinue
        Bind-ScriptEnv $e4 $true
        $null = Invoke-Main -Stage2 -WorkDir $e4.WorkDir
        $stMid = Get-StubState $e4.StateDir; $callsMid = Get-StubCalls $e4.StateDir
        Assert-True 'Attempt 2 skips mid-crashed cleaner, preserves pre-existing SafeBoot\Schedule, and keeps task when BCD delete fails' (
            @($callsMid | Where-Object { $_.Tool -eq 'xdragentcleaner' }).Count -eq 0 -and
            $stMid['task.exists'] -eq '1' -and $stMid['bcd.defSafeBoot'] -eq '1' -and
            (Test-TestReg $e4 'HKLM64\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\Schedule'))
        $null = Invoke-Main -Stage2 -WorkDir $e4.WorkDir; $stEnd = Get-StubState $e4.StateDir
        Assert-True 'Attempt 3 clears BCD + unregisters task while preserving pre-existing SafeBoot\Schedule' (
            $stEnd['bcd.defSafeBoot'] -eq '0' -and $stEnd['task.exists'] -eq '0' -and
            (Test-TestReg $e4 'HKLM64\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\Schedule'))

        # Repeated BCD lock (2nd failure): keeps recovery task & HALTS auto-reboot instead of looping, then cleans up when Normal boot runs
        Set-Content -LiteralPath (Join-Path $e4.WorkDir 'bcd-fails.txt') -Value '1'
        Set-StubState $e4.StateDir @{ 'regPrefix' = $e4.RegPrefix; 'task.exists' = '1'; 'bcd.defSafeBoot' = '1'; 'bcd.curSafeBoot' = '1'; 'fault.bcdedit./deletevalue' = '1:5:Permanent BCD fault' }
        Remove-Item -LiteralPath (Join-Path $e4.StateDir 'calls.log') -Force -ErrorAction SilentlyContinue
        Bind-ScriptEnv $e4 $true
        $null = Invoke-Main -Stage2 -WorkDir $e4.WorkDir
        $stPerm = Get-StubState $e4.StateDir; $callsPerm = Get-StubCalls $e4.StateDir
        Assert-True 'Repeated BCD failure keeps recovery task and halts auto-reboot (no shutdown.exe)' (
            $stPerm['task.exists'] -eq '1' -and @($callsPerm | Where-Object { $_.Tool -eq 'shutdown' }).Count -eq 0)
        Set-StubState $e4.StateDir @{ 'regPrefix' = $e4.RegPrefix; 'task.exists' = '1'; 'bcd.defSafeBoot' = '0'; 'bcd.curSafeBoot' = '0' }
        Bind-ScriptEnv $e4 $false
        $null = Invoke-Main -Stage2 -WorkDir $e4.WorkDir
        Assert-True 'Subsequent Normal-mode boot after manual BCD clear unregisters lingering recovery task' ((Get-StubState $e4.StateDir)['task.exists'] -eq '0')

        Set-TestReg $e4 'HKLM64\SYSTEM\CurrentControlSet\Services\cyserver' @{ DisplayName = 'Cortex XDR' }
        Set-TestReg $e4 'HKLM64\SYSTEM\CurrentControlSet\Services\xdrhealth' @{ DisplayName = 'Cortex XDR' }
        Set-TestReg $e4 'HKLM32\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Locked32' @{ DisplayName = 'Cortex XDR' }
        Set-StubState $e4.StateDir @{ 'regPrefix' = $e4.RegPrefix; 'sc.delete.cyserver' = '1072'; 'sc.delete.xdrhealth' = '1060'; 'fault.reg.delete' = '1:1:Access is denied' }
        Bind-ScriptEnv $e4 $false
        $fakeSpec = [pscustomobject]@{
            ServiceNames = @('cyserver', 'xdrhealth', 'GlobalProtectSvc')
            RegistryKeys = @("HKCU\$($e4.RegPrefix)HKLM32\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Locked32")
            Folders = @(); DriverFiles = @()
        }
        $leftOut = (Remove-CortexLeftovers $fakeSpec $e4.WorkDir) -join "`n"
        Assert-True 'sc.exe 1072/1060 treated as non-fatal and reg.exe exit 1 with persisting WOW32 key reports FAILED' (
            $leftOut -match 'Removed/marked service: cyserver' -and $leftOut -match 'Already removed service: xdrhealth' -and $leftOut -match 'FAILED registry key \(1\)')
    } finally { Remove-TestEnv $e4 }

    # 5. WOW64 32-bit caller check on Verify-CortexRemoval.ps1
    $wowPs = Join-Path $env:windir 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path -LiteralPath $wowPs) {
        $wowOut = & $wowPs -NoProfile -ExecutionPolicy Bypass -File $verifyPath 2>&1 | Out-String
        Assert-True 'Verify-CortexRemoval.ps1 runs cleanly under 32-bit WOW64 PowerShell without StrictMode errors' (
            $LASTEXITCODE -eq 0 -and $wowOut -match 'Processes\s*:' -and $wowOut -notmatch 'PropertyNotFoundStrict')
    } else { 'SKIP: SysWOW64 powershell.exe not present on this host.' }
} finally {
    Remove-Item env:CORTEX_STUB_DIR -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $rootTmp -Recurse -Force -ErrorAction SilentlyContinue
}

if ($failures -eq 0) { 'All fault-injection & property tests PASSED.' } else { throw "$failures fault-injection test(s) FAILED." }
