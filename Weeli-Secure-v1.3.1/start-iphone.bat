@echo off
setlocal
cd /d "%~dp0"
echo Weeli-Secure iPhone Wi-Fi setup
echo Use only on a trusted private Wi-Fi network.
echo.
ipconfig
echo.
echo Find the IPv4 Address under your active Wireless LAN adapter (or Ethernet).
set "PYTHONUTF8=1"
where py >nul 2>&1
if %errorlevel%==0 (
    py -3 server.py --lan-prompt
) else (
    python server.py --lan-prompt
)
pause
