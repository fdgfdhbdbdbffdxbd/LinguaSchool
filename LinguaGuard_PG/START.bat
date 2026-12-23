@echo off
setlocal
pushd "%~dp0" || exit /b 1
if not defined LG_PG_BIN set "LG_PG_BIN=%ProgramFiles%\PostgreSQL\17\bin"
if not exist "%LG_PG_BIN%\initdb.exe" (
  echo Install PostgreSQL 17 or set LG_PG_BIN to its bin directory.
  goto fail
)
if not exist ".venv\Scripts\python.exe" (
  py -3 -m venv .venv || goto fail
)
if not exist ".venv\school-ready" (
  ".venv\Scripts\python.exe" -m pip install -r project\requirements.txt || goto fail
  echo OK > ".venv\school-ready"
)
echo Initial demo password: project\instance\demo-password.txt
".venv\Scripts\python.exe" -X utf8 -u project\portable.py run
if errorlevel 1 goto fail
popd
exit /b 0
:fail
pause
popd
exit /b 1
