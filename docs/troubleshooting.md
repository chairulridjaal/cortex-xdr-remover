# Troubleshooting

## Check these first

```powershell
# status
powershell -ExecutionPolicy Bypass -File .\scripts\Verify-CortexRemoval.ps1

# staging logs
Get-Content 'C:\ProgramData\CortexRemoval\stage2.log' -Tail 60
Get-Content 'C:\ProgramData\CortexRemoval\cleaner.log' -Tail 60
```

## Common problems

### "XdrAgentCleaner.exe was not found"

The cleaner ships with agent 8.7+ at:

```
C:\Program Files\Palo Alto Networks\Cortex XDR Health Helper\XdrAgentCleaner\
```

Copy that whole folder next to `Invoke-CortexRemoval.ps1`, or pass
`-CleanerPath <path>`. Do not download a cleaner from an unofficial source.

### "Authenticate failed with error (5)" in password mode

The password or one-time code is wrong. Re-run without `-UninstallPassword` to
use the automatic Safe Mode path.

### Machine boots into Safe Mode repeatedly

`bcdedit /deletevalue` did not succeed. Fix it manually, elevated:

```powershell
bcdedit /deletevalue {current} safeboot
bcdedit /deletevalue {default} safeboot
shutdown /r /t 5
```

Then run `Verify-CortexRemoval.ps1` again. If the agent is gone, remove the
staging folder.

### Nothing happens in Safe Mode

The boot-time task did not fire. Check `stage2.log`. If it is empty or absent,
Task Scheduler was unavailable in that Safe Mode variant. Fall back to the
manual method:

1. Stay in Safe Mode, open an elevated 64-bit PowerShell.
2. Run the staged cleaner directly:

```powershell
& 'C:\ProgramData\CortexRemoval\XdrAgentCleaner.exe' --silent --log 'C:\ProgramData\CortexRemoval\cleaner-manual.log'
```

3. Restore normal boot and reboot:

```powershell
bcdedit /deletevalue {current} safeboot
shutdown /r /t 5
```

### BitLocker recovery screen at boot

Stage 1 attempts `manage-bde -protectors -disable <drive> -rc 2` automatically.
If corporate IT policy blocks suspending BitLocker, Windows will ask for the
48-digit recovery key once. Enter the key; Stage 2 will run once Windows
finishes booting into Safe Mode, and normal boot will resume afterward.

### "No Cortex XDR agent found"

Either it is already removed, or the product name differs. Check manually:

```powershell
Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*,
                 HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* `
  -ErrorAction SilentlyContinue |
  Where-Object { $_.Publisher -match 'Palo Alto' } |
  Select-Object DisplayName, DisplayVersion, UninstallString
```

If a Palo Alto product shows up but it isn't Cortex XDR (for example
GlobalProtect or Prisma Browser), this tool intentionally leaves it alone.

### Windows Security Center still lists "Cortex XDR" after removal

The agent registers itself as a security provider with Windows Security Center
(`root\SecurityCenter2`) while it runs. A force-removal via Safe Mode skips the
agent's own uninstaller cleanup path, so that registration can be left behind
even once the process, service, driver, and files are all gone.

This is cosmetic, not protective: nothing is actually running or blocking
anything. `Verify-CortexRemoval.ps1` reports it ("Stale Security Center
entry"), but cannot clear it for you: `wscsvc`'s own service ACL
(`sc.exe sdshow wscsvc`) grants Start/Stop to neither
`BUILTIN\Administrators` nor `NT AUTHORITY\SYSTEM`, only to its own service
SID, by design, specifically so nothing (not even an elevated admin, and not
this tool) can force it to restart. `Restart-Service wscsvc` will always fail
with "Cannot open wscsvc service" for this reason; that failure is expected,
not a sign anything is broken.

The only practical remedy is a reboot:

```powershell
shutdown /r /t 5
```

If it's still listed after that, that's a known limitation of this tool,
since it doesn't attempt to unregister the provider directly. That touches
undocumented WMI/COM internals shared with Windows' own security UI, and
getting it wrong risks breaking Security Center for everything else on the
machine, not just this leftover entry.

## Cleaning up after success

```powershell
Remove-Item 'C:\ProgramData\CortexRemoval' -Recurse -Force
```
