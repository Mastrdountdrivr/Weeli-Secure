@echo off
setlocal
cd /d "%~dp0"
echo Weeli-Secure GitHub portfolio publisher
echo This will request your confirmation before publishing ANY files publicly.
where py >nul 2>&1
if %errorlevel%==0 (
    py -3 publish_github.py
) else (
    python publish_github.py
)
pause
