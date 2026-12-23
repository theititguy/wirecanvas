@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>&1
if not errorlevel 1 (
  set "PY_CMD=py -3"
) else (
  set "PY_CMD=python"
)
%PY_CMD% -c "import authdb; authdb.init_db(); raise SystemExit(0 if authdb.user_count() else 1)" >nul 2>&1
if errorlevel 1 (
  echo.
  echo PRIMO AVVIO: crea l'account amministratore locale.
  echo La password deve avere almeno 12 caratteri.
  %PY_CMD% manage.py init-admin admin
  if errorlevel 1 (
    echo Creazione account non riuscita.
    pause
    exit /b 1
  )
)
echo Avvio WireCanvas v0.12.1 su http://127.0.0.1:8765
start "" "http://127.0.0.1:8765"
%PY_CMD% server.py
pause
