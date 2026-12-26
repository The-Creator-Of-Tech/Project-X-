@echo off
setlocal
cd /d "%~dp0" || goto :failed
if not exist "app.py" goto :failed
where py >nul 2>nul
if errorlevel 1 goto :try_python
py -3 -c "import sys; raise SystemExit(sys.version_info < (3,10))" >nul 2>nul
if errorlevel 1 goto :try_python
py -3 "app.py"
if errorlevel 1 goto :failed
exit /b 0
:try_python
where python >nul 2>nul
if errorlevel 1 goto :no_python
python -c "import sys; raise SystemExit(sys.version_info < (3,10))" >nul 2>nul
if errorlevel 1 goto :no_python
python "app.py"
if errorlevel 1 goto :failed
exit /b 0
:no_python
echo Python 3.10 or newer was not found. Install it from python.org and reopen this launcher.
pause
exit /b 1
:failed
echo Project X could not start. Extract the complete project and review the message above.
pause
exit /b 1
