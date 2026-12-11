@echo off
cd /d "%~dp0"
if exist findings.json del findings.json
if exist report.md del report.md
python agent.py
echo.
echo Done. Opening report.md ...
if exist report.md notepad report.md
pause
