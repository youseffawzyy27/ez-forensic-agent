@echo off
cd /d "%~dp0"
rem Writes report.md from findings.json with ONE AI request (agent writes summary + conclusion)
python agent.py --report
echo.
if exist report.md notepad report.md
pause
