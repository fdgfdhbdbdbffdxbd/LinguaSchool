@echo off
setlocal
if not exist "%~dp0..\START.bat" goto local
call "%~dp0..\START.bat"
exit /b %errorlevel%
:local
cd /d "%~dp0"
if not exist "app.py" goto wrong_folder
if exist ".venv\Scripts\python.exe" goto install
py -3 -V >nul 2>&1
if errorlevel 1 goto try_python
py -3 -m venv .venv
if errorlevel 1 goto fail
goto install
:try_python
python -V >nul 2>&1
if errorlevel 1 goto no_python
python -m venv .venv
if errorlevel 1 goto fail
:install
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto fail
if exist "instance\school.sqlite3" goto run
".venv\Scripts\python.exe" manage.py init-demo
if errorlevel 1 goto fail
:run
echo.
echo Open http://127.0.0.1:5000 in your browser.
echo Press Ctrl+C in this window to stop the server.
".venv\Scripts\python.exe" app.py
if errorlevel 1 goto fail
pause
exit /b 0
:wrong_folder
echo ERROR: Put this BAT file in the folder containing app.py.
goto stop
:no_python
echo ERROR: Install Python 3.12 or 3.13 from python.org.
echo Enable the Python launcher or Add Python to PATH.
goto stop
:fail
echo.
echo ERROR: Setup or startup failed. Copy the error text above.
:stop
pause
exit /b 1
