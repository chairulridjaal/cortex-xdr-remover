<#
.SYNOPSIS
    Reports firmware, Secure Boot, WinRE and boot configuration.
    Run elevated for full output.
#>
"=== Firmware ==="
"Firmware type: $env:firmware_type"
try { "Secure Boot: $(Confirm-SecureBootUEFI)" } catch { "Secure Boot: unavailable ($($_.Exception.Message))" }

"`n=== WinRE (built-in recovery, the no-USB proxy) ==="
reagentc /info 2>&1

"`n=== Recovery partition ==="
Get-Partition -ErrorAction SilentlyContinue |
    Where-Object { $_.Type -eq 'Recovery' } |
    Select-Object DiskNumber, PartitionNumber, DriveLetter, Size |
    Format-Table -AutoSize

"`n=== BCD ==="
bcdedit /enum '{default}' 2>&1 | Select-Object -First 30

"`n=== Bootable USB readiness ==="
if ($env:firmware_type -eq 'UEFI') {
    'UEFI detected. Bootable USB normally works; Secure Boot can block unsigned media.'
    'Use a Microsoft-signed WinRE/WinPE image, or disable Secure Boot in firmware.'
} else {
    'Legacy BIOS detected: bootable USB should work without Secure Boot concerns.'
}
