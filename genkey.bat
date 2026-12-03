@echo off
setlocal EnableExtensions

set "DIR=%~dp0"
if "%~1"=="" (
  set "KEY=%DIR%enc.key"
) else (
  set "KEY=%~1"
)

if exist "%KEY%" (
  choice /c YN /n /m "%KEY% already exists. Overwrite? [Y/N] "
  if errorlevel 2 (
    echo Aborted.
    exit /b 1
  )
)

set "TMPKEY=%KEY%.new"

where py >nul 2>&1
if %ERRORLEVEL%==0 (
  py -3 "%DIR%crypt.py" genkey "%TMPKEY%" >nul
) else (
  python "%DIR%crypt.py" genkey "%TMPKEY%" >nul
)
if errorlevel 1 (
  if exist "%TMPKEY%" del /f /q "%TMPKEY%"
  exit /b 1
)

move /Y "%TMPKEY%" "%KEY%" >nul
echo wrote %KEY%
exit /b 0
