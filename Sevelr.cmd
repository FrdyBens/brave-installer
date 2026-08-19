@echo off
set "DIR=%~dp0"
if exist "%DIR%build\Sevelr.exe" (
    "%DIR%build\Sevelr.exe" %*
) else (
    echo [ERROR] Sevelr.exe not found. Run scripts\build.ps1 first.
    pause
)