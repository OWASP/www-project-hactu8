@echo off
rem Starts the HACTU8 review page on this computer only, and opens it in your browser.
cd /d "%~dp0"
where pyw >nul 2>nul && (start "" pyw -3 review_server.py & goto :eof)
where pythonw >nul 2>nul && (start "" pythonw review_server.py & goto :eof)
where py >nul 2>nul && (start "HACTU8 review page" /min py -3 review_server.py & goto :eof)
where python >nul 2>nul && (start "HACTU8 review page" /min python review_server.py & goto :eof)
echo Python was not found, so the page opens straight from the folder.
echo Skipping through a video may not work that way. Python is free from python.org.
start "" "HACTU8 review page.html"
pause
