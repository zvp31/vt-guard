@echo off
chcp 65001 >nul
title VT File Guard
cd /d "%~dp0"
python vt_guard_not_ai_1_fixed.py watch
echo.
pause
