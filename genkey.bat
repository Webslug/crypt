@echo off
setlocal EnableExtensions

set "DIR=%~dp0"

where py >nul 2>&1
if %ERRORLEVEL%==0 (
  py -3 "%DIR%crypt.py" genkey %*
) else (
  python "%DIR%crypt.py" genkey %*
)
exit /b %ERRORLEVEL%
