@echo off
chcp 65001 >nul
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 (
    echo [CHYBA] Python nebyl nalezen v PATH. Nainstaluj Python 3.9+ z https://www.python.org/downloads/ (zaskrtni "Add Python to PATH").
    pause
    exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
    echo [INFO] Vytvarim virtualni prostredi .venv...
    python -m venv .venv
    if errorlevel 1 (
        echo [CHYBA] Nepodarilo se vytvorit .venv.
        pause
        exit /b 1
    )
    echo [INFO] Instaluji potrebne knihovny z requirements.txt...
    .venv\Scripts\pip.exe install -r requirements.txt
    if errorlevel 1 (
        echo [CHYBA] Instalace knihoven selhala.
        pause
        exit /b 1
    )
)

echo.
echo ============================================================
echo   Mitigace Vulnerabilit bezi na: http://127.0.0.1:8000
echo   Ukoncis stiskem Ctrl+C v tomto okne.
echo ============================================================
echo.

start "" http://127.0.0.1:8000
.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
pause
