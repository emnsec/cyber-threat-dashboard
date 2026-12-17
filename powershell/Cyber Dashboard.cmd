@echo off
REM Double-click to pull the latest data and open the Cyber Threat Dashboard.
REM Uses PowerShell, which is built into Windows - nothing to install.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0CyberDashboard.ps1" %*
if errorlevel 1 pause
