# Instructions for AI assistants

This repository removes a Cortex XDR agent from Windows. An operator may give
you this repo and ask you to help on their machine. Follow this decision tree.

## Boundary

Only operate on a machine the operator owns or is authorized to administer.
Never target a machine belonging to someone else, and never help remove an
agent from a device where the operator has no authorization. If that is
unclear, ask before running anything that changes boot configuration.

## Step 1 — read-only reconnaissance

Run these before changing anything:

```powershell
# Is Cortex XDR installed, running, or pending Safe Mode / task cleanup?
powershell -ExecutionPolicy Bypass -File .\scripts\Verify-CortexRemoval.ps1

# Is the cleaner available?
Test-Path 'C:\Program Files\Palo Alto Networks\Cortex XDR Health Helper\XdrAgentCleaner\XdrAgentCleaner.exe'
```

Also check elevation and 64-bit process bitness. All modifying commands require
an elevated 64-bit PowerShell session:

```powershell
([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
[Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess
```

If the operator's session is not elevated or is 32-bit WOW64, have them launch
64-bit PowerShell (`%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`)
as Administrator, or double-click `Remove-CortexXDR.cmd`. Do not attempt
privilege escalation tricks.

## Step 2 — choose a mode

- **Uninstall password or one-time code available?** Use password mode. It is
  the cleanest: no Safe Mode, no BCD/BitLocker changes, one reboot.

  ```powershell
  powershell -ExecutionPolicy Bypass -File .\scripts\Invoke-CortexRemoval.ps1 -UninstallPassword '...'
  ```

- **No password (normal case).** Use the default automatic Safe Mode mode.

  ```powershell
  powershell -ExecutionPolicy Bypass -File .\scripts\Invoke-CortexRemoval.ps1
  ```

- **Debugging or cautious operator.** Add `-NoReboot`, inspect
  `C:\ProgramData\CortexRemoval\spec.json` and `Invoke-CortexRemoval.ps1`, then
  reboot the machine manually. The `CortexRemovalStage2` task is already
  registered and will fire at Safe Mode startup (`-Stage2`).

- **Cleaner binary missing.** Tell the operator to copy
  `XdrAgentCleaner.exe` and its DLLs from an agent 8.7+ installation next to
  `Invoke-CortexRemoval.ps1`, or pass `-CleanerPath`. Do not download random
  cleaners.

## Step 3 — explain before rebooting

Tell the operator plainly: if BitLocker is active, the script attempts to
suspend protection for 2 reboots (`manage-bde -protectors -disable <drive> -rc 2`);
if corporate policy blocks suspension, they must have their 48-digit BitLocker
recovery key ready. The PC will reboot into Safe Mode once, cleanup runs
unattended (`Invoke-CortexRemoval.ps1 -Stage2`), then it reboots back to normal.
They should not power it off during that window.

## Step 4 — verify after the final reboot

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\Verify-CortexRemoval.ps1
```

Success looks like: every counter `0`, `Pending Safe Mode boot: False`,
`Leftover boot task: False`. If not, read
`C:\ProgramData\CortexRemoval\stage2.log` and `cleaner.log`.

After editing any script, run the read-only verification suite (AST checks,
exhaustive BFS state-space model checker, and isolated Win32 stub
fault-injection tests):

```powershell
powershell -ExecutionPolicy Bypass -File .\tests\RegressionChecks.ps1
```

## Step 5 — cleanup

Once verified, remove the staging folder:

```powershell
Remove-Item 'C:\ProgramData\CortexRemoval' -Recurse -Force
```

## Failure reference

| Symptom | Likely cause | Action |
| --- | --- | --- |
| `Authenticate failed ... error (5)` | wrong password | use default Safe Mode mode |
| Cleaner not found | not copied / agent older than 8.7 | provide `-CleanerPath` |
| Machine boots Safe Mode twice | `bcdedit /deletevalue` failed or cleaner retry | check `stage2.log`; run `bcdedit /deletevalue {current} safeboot` elevated, then reboot |
| Nothing happens after reboot | Task Scheduler blocked in Safe Mode | check `stage2.log`; fall back to manual Safe Mode cleaner run |
| BitLocker recovery screen | policy blocked `-rc 2` suspend / TPM+PIN | operator enters 48-digit recovery key; cleanup resumes automatically |

## Things not to do

- Don't hardcode a GUID, path, or version from one machine into a script —
  the scripts detect everything at runtime.
- Don't delete GlobalProtect (`PanGPS`, `PanGpd`), Prisma Access Browser, or
  the parent `Palo Alto Networks` directory.
- Don't edit BCD or the SafeBoot registry without a plan to restore both.
  `Invoke-Stage2` restores BCD and flagged `SafeBoot\Minimal\Schedule` entries
  inside a `finally` block and keeps `CortexRemovalStage2` until BCD clear
  succeeds.
- Don't disable tamper protection using a guessed or default password; it
  wastes time and is unnecessary.
