# Cortex XDR removal helper (Windows)

Removes a **Cortex XDR** endpoint agent from a Windows machine when you no
longer have the uninstall password. The scripts detect the installed agent
automatically — nothing is hardcoded to a particular machine or version.

> Use this only on machines you own or are authorized to administer.

## Why this isn't a one-liner

Cortex XDR has kernel-level tamper protection. Disabling it requires a
supervisor password or a one-time code from the management console. Without
either, the agent can only be removed from an environment where its driver is
not running: Safe Mode, WinRE, or offline boot.

The default mode here doesn't ask you to navigate menus. It forces one Safe
Mode boot and runs the official cleaner automatically as `SYSTEM`.

## What the automatic mode looks like

```
YOU                              NEXT BOOT (automatic, Safe Mode)       FINAL BOOT
───                              ────────────────────────────────       ───────────
run one command / launcher  →     SYSTEM task fires at startup     →    normal Windows
detect product & paths           cleaner runs with no password          run Verify
stage cleaner + self             registry keys + folders deleted        done
register boot-time task          safeboot setting removed
suspend BitLocker (2 reboots)    machine reboots again
set safeboot via bcdedit & reboot
```

You do not need a USB stick, WinRE, or a password. The PC reboots twice and
finishes on its own.

## Quick start

### Option 1 — Double-click launcher (easiest)

1. Download or copy this repository folder to the PC (and extract it if zipped).
2. Double-click **`Remove-CortexXDR.cmd`**.
3. Click **Yes** on the administrator UAC prompt, press **Enter** (`[1] Remove Cortex XDR`), and leave the PC alone for a few minutes across its two automatic reboots.
4. Once back in normal Windows, double-click **`Remove-CortexXDR.cmd`** and pick **`[2]`** to verify everything is clean.

### Option 2 — PowerShell CLI

1. Open **64-bit PowerShell as administrator**.
2. Run:

```powershell
powershell -ExecutionPolicy Bypass -File ".\scripts\Invoke-CortexRemoval.ps1"
```

3. Leave the machine alone for a few minutes. It will reboot into Safe Mode,
   clean the agent, restore normal boot, and reboot again.
4. Verify:

```powershell
powershell -ExecutionPolicy Bypass -File ".\scripts\Verify-CortexRemoval.ps1"
```

Expected verify output: all counters `0`, `Pending Safe Mode boot: False`,
`Leftover boot task: False`.

*(Keep the `scripts\` folder intact when copying — `Verify-CortexRemoval.ps1` and `Get-BootInfo.ps1` share helpers from `Invoke-CortexRemoval.ps1`.)*

## BitLocker note

If BitLocker is active on the OS drive, `Invoke-CortexRemoval.ps1` automatically
attempts `manage-bde -protectors -disable <drive> -rc 2` before setting Safe
Mode so BitLocker suspends across the two reboots and resumes automatically on
return to normal Windows. If corporate IT policy forbids suspending BitLocker,
have your 48-digit BitLocker recovery key ready before rebooting.

## The cleaner binary

Palo Alto's `XdrAgentCleaner.exe` is **not** included in this repository. The
script finds it on the machine at:

```
C:\Program Files\Palo Alto Networks\Cortex XDR Health Helper\XdrAgentCleaner\
```

(ships with agent 8.7 and later). If it isn't there, copy that folder's
contents next to `Invoke-CortexRemoval.ps1`, or pass `-CleanerPath <path>`.

## Modes

| Mode | Command | Reboots | Password |
| --- | --- | --- | --- |
| Automatic Safe Mode (default) | `Invoke-CortexRemoval.ps1` | 2 | no |
| Password / one-time code | `Invoke-CortexRemoval.ps1 -UninstallPassword '...'` | 1 (recommended) | yes |
| Stage only, inspect before reboot | `Invoke-CortexRemoval.ps1 -NoReboot` | 0 until you reboot | no |

The password mode skips Safe Mode and boot-configuration changes entirely. If
the password is wrong, it exits with a message telling you to use the default
mode.

## Options

```
-NoReboot              stage everything but don't reboot yet
-CleanerPath <path>    use a cleaner binary at a custom location
-WorkDir <path>        staging folder (default C:\ProgramData\CortexRemoval)
-UninstallPassword <s> use the known uninstall password / one-time code
-Stage2                internal boot-time flag invoked by CortexRemovalStage2
```

## What gets removed

Detected at runtime via `.NET` Registry APIs, not hardcoded:

- every matching Add/Remove Programs entry (64-bit and WOW64 32-bit, agent and
  Health Helper) and MSI product codes used to find related installer keys,
- related `Installer\UpgradeCodes`, `Installer\UserData\Products`,
  `Classes\Installer\Products`, and `Classes\Installer\Features` keys,
- `cyserver` / `xdrhealth` services and matching `cyvr*` / `cyvera*` / `tedr*` /
  `tdevflt*.sys` driver registrations and files,
- `Traps`, `Cortex XDR`, and `Cortex XDR Health Helper` install folders,
- `C:\ProgramData\Cyvera` (agent logs and data).

**Not touched:** GlobalProtect (`PanGPS`, `PanGpd`), Prisma Access Browser,
Windows system directories, or any other Palo Alto Networks product.

## Logs and staging

- `C:\ProgramData\CortexRemoval\stage2.log` — the unattended Safe Mode pass
- `C:\ProgramData\CortexRemoval\cleaner.log` — cleaner output
- `C:\ProgramData\CortexRemoval\spec.json` — what was detected and staged
- `C:\ProgramData\CortexRemoval\Invoke-CortexRemoval.ps1` — staged copy run with `-Stage2`
- `C:\ProgramData\CortexRemoval\attempt.txt` / `cleaner-*.flag` / `safeboot-added.flag` — crash-recovery & SafeBoot ownership markers

Remove the staging folder once you're satisfied:

```powershell
Remove-Item 'C:\ProgramData\CortexRemoval' -Recurse -Force
```

## If something sticks

See [docs/troubleshooting.md](docs/troubleshooting.md).

## For AI assistants

If someone points their AI at this repository, see [AGENTS.md](AGENTS.md).
It describes the decision tree, the exact detection commands, and the safety
boundary: only operate on a machine the operator owns or is authorized to
administer.

## Verification suite

A read-only suite parses every script AST, runs an exhaustive state-space BFS
model checker (`tests/ModelChecker.ps1`) across crash/fault interleavings, and
executes fault-injected property tests (`tests/FaultInjectionTests.ps1`) against
isolated hives and compiled Win32 stubs:

```powershell
powershell -ExecutionPolicy Bypass -File ".\tests\RegressionChecks.ps1"
```

It does not modify host `HKLM`, BCD, Task Scheduler, or live agent files.

## License

MIT — see [LICENSE](LICENSE). The cleaner utility itself remains Palo Alto
Networks software and is not redistributed here.
