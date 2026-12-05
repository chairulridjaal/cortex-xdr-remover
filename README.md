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

## What Option A looks like

```
YOU                              NEXT BOOT (automatic, Safe Mode)       FINAL BOOT
───                              ────────────────────────────────       ───────────
run one elevated command    →     SYSTEM task fires at startup     →    normal Windows
detect product & paths           cleaner runs with no password          run Verify
stage cleaner to ProgramData     registry keys + folders deleted        done
register boot-time task          safeboot setting removed
set safeboot via bcdedit         machine reboots again
reboot
```

You do not need a USB stick, WinRE, or a password. The PC reboots twice and
finishes on its own.

## Quick start

1. Copy this whole repository (or at least the `scripts` folder) to the PC.
2. Open **PowerShell as administrator**.
3. Run:

```powershell
powershell -ExecutionPolicy Bypass -File ".\scripts\Invoke-CortexRemoval.ps1"
```

4. Leave the machine alone for a few minutes. It will reboot into Safe Mode,
   clean the agent, restore normal boot, and reboot again.
5. Verify:

```powershell
powershell -ExecutionPolicy Bypass -File ".\scripts\Verify-CortexRemoval.ps1"
```

Expected verify output: all counters `0`, `Pending Safe Mode boot: False`,
`Leftover boot task: False`.

## The cleaner binary

Palo Alto's `XdrAgentCleaner.exe` is **not** included in this repository. The
script finds it on the machine at:

```
C:\Program Files\Palo Alto Networks\Cortex XDR Health Helper\XdrAgentCleaner\
```

(ships with agent 8.7 and later). If it isn't there, copy that folder's
contents next to the script, or pass `-CleanerPath <path>`.

## Modes

| Mode | Command | Reboots | Password |
| --- | --- | --- | --- |
| Automatic Safe Mode (default) | `Invoke-CortexRemoval.ps1` | 2 | no |
| Password / one-time code | `Invoke-CortexRemoval.ps1 -UninstallPassword '...'` | 1 (recommended) | yes |
| Stage only, inspect before reboot | `Invoke-CortexRemoval.ps1 -NoReboot` | 0 until you reboot | no |

The password mode skips Safe Mode entirely. If the password is wrong, it
exits with a message telling you to use the default mode.

## Options

```
-NoReboot              stage everything but don't reboot yet
-CleanerPath <path>    use a cleaner binary at a custom location
-WorkDir <path>        staging folder (default C:\ProgramData\CortexRemoval)
-UninstallPassword <s> use the known uninstall password / one-time code
```

## What gets removed

Detected at runtime, not hardcoded:

- every matching Add/Remove Programs entry (agent and Health Helper) and the
  MSI product code used to find related installer keys,
- related `Installer\UpgradeCodes` and `Installer\UserData\Products` keys,
- `cyserver` / `xdrhealth` services and the matching `cyvr*` / `tedr*` /
  `tdevflt*.sys` driver files,
- `Traps`, `Cortex XDR`, and `Cortex XDR Health Helper` install folders,
- `C:\ProgramData\Cyvera` (agent logs and data).

**Not touched:** GlobalProtect, Prisma Access Browser, or any other Palo Alto
product. Those are separate applications.

## Logs and staging

- `C:\ProgramData\CortexRemoval\stage2.log` — the unattended Safe Mode pass
- `C:\ProgramData\CortexRemoval\cleaner.log` — cleaner output
- `C:\ProgramData\CortexRemoval\spec.json` — what was detected and removed

Remove the staging folder once you're satisfied:

```powershell
Remove-Item 'C:\ProgramData\CortexRemoval' -Recurse -Force
```

## If something sticks

See [docs/troubleshooting.md](docs/troubleshooting.md). The most common
causes are a cleaner binary that wasn't found, a BitLocker recovery prompt at
boot, or a reboot that happened before the staged task fired.

## For AI assistants

If someone points their AI at this repository, see [AGENTS.md](AGENTS.md).
It describes the decision tree, the exact detection commands, and the safety
boundary: only operate on a machine the operator owns or administers.

## Development checks

A read-only regression script parses every PowerShell file (including the
embedded Stage2) and checks the invariants that have caused bugs before:

```powershell
powershell -ExecutionPolicy Bypass -File ".\tests\RegressionChecks.ps1"
```

It does not touch the registry, BCD, Task Scheduler or any agent files.

## License

MIT — see [LICENSE](LICENSE). The cleaner utility itself remains Palo Alto
Networks software and is not redistributed here.
