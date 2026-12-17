@echo off
REM Opens the Cyber Dashboard Mailer: pick articles and email them to your recipient groups.
REM Uses PowerShell, which is built into Windows - nothing to install.
start "" "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File "%~dp0CyberDashboardMailer.ps1"
