@echo off
cd /d "%~dp0.."
".venv\Scripts\python.exe" "tools\client_patch.py" restore
pause
