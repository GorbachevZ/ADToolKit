@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 audit_toolkit.py
) else (
  python audit_toolkit.py
)

