@echo off
REM Lanceur Windows : venv + dependances, puis demarre sur http://127.0.0.1:8800
cd /d "%~dp0"
if not exist .venv (
  python -m venv .venv
  .venv\Scripts\pip install -q --upgrade pip
  .venv\Scripts\pip install -q -r requirements.txt
)
set OSINT_HOST=127.0.0.1
set OSINT_PORT=8800
echo [*] OSINT Console -^> http://127.0.0.1:8800  (Ctrl+C pour arreter)
.venv\Scripts\uvicorn app.main:app --host %OSINT_HOST% --port %OSINT_PORT%
