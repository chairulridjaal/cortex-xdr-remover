# How it works

## The problem

Cortex XDR installs a protected service (`cyserver`), a health helper
(`xdrhealth`), and several kernel drivers (`cyvr*.sys`, `cyvera*.sys`,
`tedr*.sys`, `tdevflt.sys`). The service is registered with `LaunchProtected` so
a normal admin process cannot stop or delete it. The cleaner must authenticate
with the uninstall password before it can disable that self-protection.

Without the password, the only reliable route is to run the cleaner where the
protection is not active: Safe Mode, WinRE, or offline boot.

## Why no USB is needed

A bootable USB is one way to reach an offline environment, but Windows ships
WinRE in a recovery partition and Safe Mode is available from the boot
configuration. The automatic mode uses `bcdedit /set <target> safeboot minimal`
(`{default}`, or `{current}` plus `/bootsequence` on multi-boot systems), which
makes the *next* boot enter Safe Mode without any menu navigation.

`scripts/Get-BootInfo.ps1` reports firmware type, Secure Boot registry state,
WinRE status (`reagentc /info`), and `{default}` BCD settings.

## The staged sequence

`Invoke-CortexRemoval.ps1` does the following, elevated, in 64-bit Windows:

1. Scans via `.NET` `[Microsoft.Win32.Registry]` (64-bit and 32-bit views) for
   matching Uninstall entries, MSI product codes, `Installer\UpgradeCodes`,
   `Installer\UserData\*\Products`, `Classes\Installer\Products`,
   `Classes\Installer\Features`, services/kernel drivers under
   `SYSTEM\CurrentControlSet\Services`, driver `.sys` files, and folders —
   explicitly excluding GlobalProtect (`PanGPS`, `PanGpd`), Prisma Access
   Browser, and parent/system directories.
2. Locates `XdrAgentCleaner.exe` on the machine (or next to the script).
3. Copies the cleaner, its DLLs/`.config`, and `Invoke-CortexRemoval.ps1` itself
   into `C:\ProgramData\CortexRemoval`, resets `attempt.txt` to `0`, and writes
   `spec.json` and `safeboot-added.flag` (if we own `SafeBoot\Minimal\Schedule`).
4. Registers a task `CortexRemovalStage2` directly via v1.2 Task XML and
   `schtasks.exe /Create /XML` (no WMI/CIM overhead) with a `BootTrigger`,
   `S-1-5-18` (`SYSTEM`) principal at `HighestAvailable`, battery execution
   enabled, launching `Invoke-CortexRemoval.ps1 -Stage2 -WorkDir ...`.
5. Adds `Schedule` to `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal`
   if it wasn't already present.
6. If BitLocker is active on the OS drive, suspends protection for 2 reboots
   (`manage-bde.exe -protectors -disable <drive> -rc 2`) so the reboot pair
   does not pause at a recovery prompt (rolling back with `-enable` if staging
   fails).
7. Sets `safeboot minimal` via `bcdedit` (and `/bootsequence` if multi-boot)
   and reboots.

## The unattended pass (`-Stage2`)

At the next boot, in Safe Mode:

1. The `SYSTEM` boot task fires before anyone logs in.
2. `Invoke-Stage2` first verifies Windows is actually in Safe Mode
   (`SafeBoot\Option` / `$env:SAFEBOOT_OPTION`); if fired outside Safe Mode due
   to an aborted Stage 1, it clears any stray task/flagged `SafeBoot` entry and
   exits without running the cleaner or rebooting.
3. It increments `attempt.txt` and guards `XdrAgentCleaner.exe --silent` with
   `cleaner-started.flag` / `cleaner-done.flag` (so if a prior attempt crashed
   mid-cleaner, Attempt 2 skips the cleaner and still finishes cleanup + normal
   boot recovery).
4. It deletes leftover services, drivers, registry keys, and folders listed in
   `spec.json`, taking ownership with locale-independent SIDs (`*S-1-5-32-544`,
   `*S-1-5-18`) where needed.
5. In a `finally` block it restores normal boot via `Clear-SafeBootBcd`,
   removes `SafeBoot\Minimal\Schedule` iff owned (`spec.AddedSafeBootEntry` or
   `safeboot-added.flag`), unregisters `CortexRemovalStage2` only once BCD clear
   is confirmed clean, logs remaining processes/services, and reboots back to
   normal Windows.

## Why the password mode is simpler

If the password is known, the cleaner disables self-protection in the running
session, so there is no need to touch BCD, `SafeBoot`, BitLocker, or Task
Scheduler. The script uses the same `Remove-CortexLeftovers` helper to clean
residuals, then asks for one reboot.
