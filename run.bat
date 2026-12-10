@echo off
title PhishGuard AI - Cyber Defense Scanner
echo ========================================================
echo        PHISHGUARD AI - CYBER DEFENSE SYSTEM             
echo ========================================================
echo.
echo [*] Starting PhishGuard Server on http://127.0.0.1:8000 ...
echo [*] Opening browser dashboard...
echo.

start "" http://127.0.0.1:8000

where py >nul 2>nul
if %ERRORLEVEL% equ 0 (
    py app.py
) else (
    python app.py
)

pause
