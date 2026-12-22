@echo off
rem Stops the HACTU8 review page.
cd /d "%~dp0"
where py >nul 2>nul && (py -3 review_server.py --stop & goto done)
where python >nul 2>nul && (python review_server.py --stop & goto done)
echo Python was not found, so there is nothing to stop.
:done
timeout /t 3 >nul
