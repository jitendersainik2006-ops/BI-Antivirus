@echo off
title BI Antivirus - Desktop Dashboard
cd /d "%~dp0"
echo Starting BI Antivirus Cyber Defense Dashboard...
if exist "%~dp0python_runtime\pythonw.exe" (
    start "" "%~dp0python_runtime\pythonw.exe" "%~dp0main.py" --gui
    goto :eof
)
set "PYTHON_EXE=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
if not exist "%PYTHON_EXE%" set "PYTHON_EXE=python"
start "" "%PYTHON_EXE%" "%~dp0main.py" --gui
