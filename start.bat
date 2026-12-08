@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"

set "PY_CMD="
py -3 --version >nul 2>nul
if not errorlevel 1 (
    set "PY_CMD=py -3"
    goto :found_python
)

python --version >nul 2>nul
if not errorlevel 1 (
    set "PY_CMD=python"
    goto :found_python
)

echo [CHYBA] Python 3 nebyl nalezen v PATH.
echo Nainstaluj Python 3.9+ z https://www.python.org/downloads/ a zaskrtni Add Python to PATH.
pause
exit /b 1

:found_python
if not exist ".venv\Scripts\python.exe" (
    echo [INFO] Vytvarim virtualni prostredi .venv...
    %PY_CMD% -m venv .venv
    if errorlevel 1 goto :venv_error
)

".venv\Scripts\python.exe" -c "import uvicorn, fastapi, openpyxl" >nul 2>nul
if errorlevel 1 (
    echo [INFO] Instaluji potrebne knihovny z requirements.txt...
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt
    if errorlevel 1 goto :pip_error
)

where ollama >nul 2>nul
if not errorlevel 1 (
    tasklist /FI "IMAGENAME eq ollama.exe" 2>nul | find /I "ollama.exe" >nul
    if errorlevel 1 (
        echo [INFO] Spoustim lokalni Ollamu na pozadi...
        start "" /B ollama serve >nul 2>nul
    )
)

echo.
echo ============================================================
echo   Mitigace Vulnerabilit bezi na: http://127.0.0.1:8000
echo   Ukoncis stiskem Ctrl+C v tomto okne.
echo ============================================================
echo.

start "" http://127.0.0.1:8000
".venv\Scripts\python.exe" -m uvicorn app.main:app --host 127.0.0.1 --port 8000
pause
exit /b 0

:venv_error
echo [CHYBA] Nepodarilo se vytvorit virtualni prostredi .venv.
pause
exit /b 1

:pip_error
echo [CHYBA] Instalace knihoven z requirements.txt selhala.
pause
exit /b 1
