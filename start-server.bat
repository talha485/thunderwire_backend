@echo off
rem Starts both ThunderWire servers, each in its own window, for this and other computers.
cd /d "%~dp0"
set PY=..\venv\Scripts\python.exe

rem Servers that still run would keep the ports, and the app would talk to the old ones.
netstat -an | findstr /r /c:"TCP.*:8443 .*LISTENING" /c:"UDP.*:9000 " >nul && (
  echo A ThunderWire server is already running. Close its windows first, then start again.
  pause
  exit /b 1
)

%PY% manage.py prepare_database || (pause & exit /b 1)
start "ThunderWire HTTPS server" cmd /k %PY% manage.py run_https_server --host 0.0.0.0
start "ThunderWire UCP server" cmd /k %PY% manage.py run_ucp_server --host 0.0.0.0
