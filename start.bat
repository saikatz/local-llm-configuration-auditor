@echo off
title Local LLM Configuration Auditor
cd /d "%~dp0"

:: Try 'py' launcher first (most reliable on Windows)
py -3 run.py 2>nul
if %errorlevel% neq 9009 goto :done

:: Try 'python3' next
python3 run.py 2>nul
if %errorlevel% neq 9009 goto :done

:: Try 'python' last
python run.py 2>nul
if %errorlevel% neq 9009 goto :done

echo.
echo  ERROR: Python was not found on your system.
echo.
echo  Please install Python 3.8+ from https://www.python.org/downloads/
echo  Make sure to check "Add Python to PATH" during installation.
echo.

:done
echo.
pause
