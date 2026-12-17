@echo off
REM Rebuilds the dashboard every 30 minutes while you're logged in.
REM An open dashboard window reloads itself to show the new data.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0CyberDashboard.ps1" -Schedule -ScheduleMinutes 30
pause
