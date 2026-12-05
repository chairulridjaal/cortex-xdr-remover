# How it works

## The problem

Cortex XDR installs a protected service (`cyserver`), a health helper
(`xdrhealth`), and several kernel drivers (`cyvr*.sys`, `tedr*.sys`,
`tdevflt.sys`). The service is registered with `LaunchProtected` so a normal
admin process cannot stop or delete it. The cleaner must authenticate with the
uninstall password before it can disable that self-protection.

Without the password, the only reliable route is to run the cleaner where the
protection is not active: Safe Mode.

## Why no USB is needed

A bootable USB is one way to reach an offline environment, but Windows ships
WinRE in a recovery partition and Safe Mode is available from the boot
configuration. The automatic mode uses `bcdedit /set {default} safeboot
minimal`, which makes the *next* boot enter Safe Mode without any menu
navigation. There is no external media involved.

`scripts/Get-BootInfo.ps1` reports WinRE, firmware and Secure Boot state if
you want to check the alternatives.

## The staged sequence

`Invoke-CortexRemoval.ps1` does the following, elevated, in normal Windows:

1. Finds the installed product in the Add/Remove registry keys and extracts
   its MSI product code.
2. Finds related `Installer\UpgradeCodes` and `Installer\UserData\Products`
   keys (across all user SIDs), the install folders, the running services and
   the matching kernel driver files.
3. Locates `XdrAgentCleaner.exe` on the machine (or next to the script).
4. Copies the cleaner and its dependencies into `C:\ProgramData\CortexRemoval`.
5. Writes `spec.json` (the detected items) and a generic `Stage2.ps1`.
6. Adds `Schedule` to `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal`
   so Task Scheduler runs in Safe Mode, but only if it wasn't already there.
7. Registers a task `CortexRemovalStage2` with an **AtStartup** trigger and a
   **SYSTEM** principal at highest run level. This is why no user login or
   UAC click is needed.
8. Sets `safeboot minimal` and reboots.

## The unattended pass

At the next boot, in Safe Mode:

1. The SYSTEM task fires before anyone logs in.
2. `Stage2.ps1` unregisters its own task first, so it cannot fire twice.
3. After a short delay for services to settle, it runs the cleaner with
   `--silent` and no password. Safe Mode means no self-protection to
   authenticate against.
4. It deletes the registry keys and folders listed in `spec.json`, taking
   ownership first where permissions block deletion.
5. In a `finally` block it removes the SafeBoot entry it added (tracked in
   `spec.json` and in an independent marker file), runs
   `bcdedit /deletevalue {default} safeboot`, checks the exit code, writes a
   summary, and reboots.

The `finally` block is deliberate: even if the cleaner fails, the machine
must not be left stuck in Safe Mode.

## Why the password mode is simpler

If the password is known, the cleaner can disable self-protection in the
running session, so there is no need to touch boot configuration. The script
uses the same runtime detection data as the staged pass to remove leftovers,
then asks for one reboot to finish. No `spec.json` is written in this mode.
