@echo off
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" -B monitor.py --open
) else (
  python -B monitor.py --open
)
