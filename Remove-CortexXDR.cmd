@echo off
setlocal
set "ROOT=%~dp0"
set "PS64=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "PS64=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"

net session >nul 2>&1
if %errorlevel% neq 0 (
    set "SELF=%~f0"
    "%PS64%" -NoProfile -Command "Start-Process -FilePath $env:SELF -Verb RunAs"
    exit /b %errorlevel%
)

echo ========================================================
echo   Cortex XDR Unattended Remover (Windows)
echo ========================================================
echo.
echo   [1] Remove Cortex XDR (automatic Safe Mode + 2 reboots)
echo   [2] Check Cortex XDR removal status (Verify)
echo   [Q] Cancel
echo.
set /p "CHOICE=Select option [1]: "
if "%CHOICE%"=="" set "CHOICE=1"
if /i "%CHOICE%"=="Q" exit /b 0
if "%CHOICE%"=="2" (
    "%PS64%" -NoProfile -ExecutionPolicy Bypass -File "%ROOT%scripts\Verify-CortexRemoval.ps1"
    set "VRC=%errorlevel%"
    echo.
    pause
    exit /b %VRC%
)

echo.
echo IMPORTANT: Save all open work before continuing.
echo If BitLocker is active, this tool attempts to suspend it for 2 reboots;
echo if your IT policy blocks that, have your 48-digit BitLocker recovery key ready.
echo.
pause
"%PS64%" -NoProfile -ExecutionPolicy Bypass -File "%ROOT%scripts\Invoke-CortexRemoval.ps1"
set "RC=%errorlevel%"
echo.
if %RC% neq 0 (
    echo Finished with exit code %RC%. See message above.
) else (
    echo Done. If a reboot was scheduled, save work or wait 20s for automatic restart.
)
pause
exit /b %RC%
