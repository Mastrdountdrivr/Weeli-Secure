@echo off
setlocal
cd /d "%~dp0"
set "PYTHONUTF8=1"
echo Weeli-Secure - Private Remote Access
echo Open and connect Tailscale on your PC and iPhone first.
where py >nul 2>&1
if %errorlevel%==0 (
    py -3 remote_access.py
) else (
    python remote_access.py
)
pause
