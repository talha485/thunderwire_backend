@echo off
rem Starts both ThunderWire servers, each in its own window, for this and other computers.
cd /d "%~dp0"
set PY=..\venv\Scripts\python.exe
%PY% manage.py migrate --noinput || (pause & exit /b 1)
start "ThunderWire HTTPS server" cmd /k %PY% manage.py run_https_server --host 0.0.0.0
start "ThunderWire UCP server" cmd /k %PY% manage.py run_ucp_server --host 0.0.0.0
