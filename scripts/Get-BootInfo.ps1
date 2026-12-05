<#
.SYNOPSIS
    Reports firmware, Secure Boot, WinRE and boot configuration.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'Invoke-CortexRemoval.ps1')

$sbVal = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecureBoot\State', 'UEFISecureBootEnabled', $null)
'=== Firmware ==='
"Firmware type: $env:firmware_type"
"Secure Boot: $(if ($sbVal -eq 1) { 'True' } elseif ($sbVal -eq 0) { 'False' } else { 'unavailable' })"
"`n=== WinRE (built-in recovery, the no-USB proxy) ==="
(Invoke-Native 'reagentc.exe' @('/info')).Output
"`n=== BCD ==="
(((Invoke-Native 'bcdedit.exe' @('/enum', '{default}')).Output) -split '\r?\n' | Select-Object -First 30) -join [Environment]::NewLine
"`n=== Bootable USB readiness ==="
if ($env:firmware_type -eq 'UEFI') { 'UEFI detected. Use a Microsoft-signed WinRE/WinPE image, or disable Secure Boot in firmware.' }
else { 'Legacy BIOS detected: bootable USB should work without Secure Boot concerns.' }
