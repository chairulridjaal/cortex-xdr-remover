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
# Is Cortex XDR installed?
Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*,
                 HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* `
  -ErrorAction SilentlyContinue |
  Where-Object { $_.DisplayName -match 'Cortex XDR|Traps' } |
  Select-Object DisplayName, DisplayVersion, Publisher, InstallLocation, UninstallString

# Is it running?
Get-Process | Where-Object { $_.ProcessName -match 'cyserver|cortex|xdrhealth|cytray' }
Get-Service | Where-Object { $_.Name -match 'cyserver|xdrhealth' }

# Is the cleaner available?
Test-Path 'C:\Program Files\Palo Alto Networks\Cortex XDR Health Helper\XdrAgentCleaner\XdrAgentCleaner.exe'
```

Also check elevation. All modifying commands require an elevated session:

```powershell
([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
```

If the operator's session is not elevated, give them the command to run in an
elevated PowerShell. Do not attempt privilege escalation tricks.

## Step 2 — choose a mode

- **Uninstall password or one-time code available?** Use password mode. It is
  the cleanest: no Safe Mode, one reboot.

  ```powershell
  powershell -ExecutionPolicy Bypass -File .\scripts\Invoke-CortexRemoval.ps1 -UninstallPassword '...'
  ```

- **No password (normal case).** Use the default automatic Safe Mode mode.

  ```powershell
  powershell -ExecutionPolicy Bypass -File .\scripts\Invoke-CortexRemoval.ps1
  ```

- **Debugging or cautious operator.** Add `-NoReboot`, inspect
  `C:\ProgramData\CortexRemoval\spec.json` and `Stage2.ps1`, then reboot the
  machine manually. The task is already registered and will fire at startup.

- **Cleaner binary missing.** Tell the operator to copy
  `XdrAgentCleaner.exe` and its DLLs from an agent 8.7+ installation next to
  the script, or pass `-CleanerPath`. Do not download random cleaners.

## Step 3 — explain before rebooting

Tell the operator plainly: the PC will reboot into Safe Mode once, the cleanup
runs unattended, then it reboots back to normal. They should not power it off
during that window.

## Step 4 — verify after the final reboot

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\Verify-CortexRemoval.ps1
```

Success looks like: every counter `0`, no pending Safe Mode boot, no leftover
`CortexRemovalStage2` task. If not, read
`C:\ProgramData\CortexRemoval\stage2.log` and `cleaner.log`.

After editing any script, run the read-only regression checks (they parse every
script including the embedded Stage2 and assert the safety invariants):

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
| Machine boots Safe Mode twice | `bcdedit /deletevalue` failed | run `bcdedit /deletevalue {default} safeboot` elevated, then reboot |
| Nothing happens after reboot | Task Scheduler blocked in Safe Mode | check `stage2.log`; fall back to manual Safe Mode cleaner run |
| BitLocker recovery screen | TPM/pin policy | operator must enter recovery key; then cleanup resumes |

## Things not to do

- Don't hardcode a GUID, path, or version from one machine into a script —
  the scripts detect everything at runtime.
- Don't delete GlobalProtect or Prisma Access Browser folders.
- Don't edit BCD or the SafeBoot registry without a plan to restore both.
  The staged `Stage2.ps1` does this in a `finally` block for that reason.
- Don't disable tamper protection using a guessed or default password; it
  wastes time and is unnecessary.
