@echo off
rem ==== Windows Security Check launcher v1.1 (ASCII only - do not add Korean text here) ====
rem Double-click: elevate (UAC) and open the menu in win_sec.ps1
rem Options are passed through to win_sec.ps1, e.g.  -CheckOnly / -Force / -Restore
chcp 949 >nul
title Windows Security Check and Remediation v1.1
cd /d "%~dp0"
if not exist "%~dp0win_sec.ps1" (
    echo [ERROR] win_sec.ps1 not found. Extract the whole zip folder first, then run again.
    pause
    exit /b 1
)
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo.
    echo Administrator privileges required. Click [Yes] on the UAC prompt...
    if "%~1"=="" (
        powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    ) else (
        powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs"
    )
    exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0win_sec.ps1" %*
echo.
pause
