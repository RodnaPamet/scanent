@echo off
rem scanent on Windows: runs scanent.ps1 beside this file, which checks the folders' access lists and then starts the scanner.
rem -ExecutionPolicy Bypass applies to this one PowerShell process only: the script is not code-signed.
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0scanent.ps1" %*
exit /b %ERRORLEVEL%
