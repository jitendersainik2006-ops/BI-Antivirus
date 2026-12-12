@echo off
cd /d "%~dp0"
if exist "%~dp0python_runtime\python.exe" (
    "%~dp0python_runtime\python.exe" "%~dp0main.py" %*
    exit /b %ERRORLEVEL%
)
set "PYTHON_EXE=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
if not exist "%PYTHON_EXE%" set "PYTHON_EXE=python"
"%PYTHON_EXE%" "%~dp0main.py" %*
