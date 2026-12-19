@echo off
setlocal
echo ============================================
echo  Launching CyberAgent Local Platform
echo ============================================
echo.

call powershell -NoProfile -Command "try { Invoke-RestMethod 'http://localhost:11434/api/tags' -TimeoutSec 3 | Out-Null; Write-Host '[OK] Ollama is reachable at http://localhost:11434' } catch { Write-Host '[WARN] Ollama is not reachable at http://localhost:11434. AI features will degrade gracefully.' }"

if not exist "%~dp0backend\.venv\Scripts\python.exe" (
    echo [ERROR] Backend virtual environment missing: backend\.venv
    pause
    exit /b 1
)

if not exist "%~dp0frontend\node_modules" (
    echo [ERROR] Frontend node_modules missing. Run npm install in frontend\.
    pause
    exit /b 1
)

echo Starting Backend (http://127.0.0.1:8000)...
start "CyberAgent Backend" cmd /k "%~dp0start_backend.bat"

timeout /t 3 /nobreak >nul

echo Starting Frontend (http://localhost:5173)...
start "CyberAgent Frontend" cmd /k "%~dp0start_frontend.bat"

echo.
echo CyberAgent is starting!
echo   Dashboard: http://localhost:5173
echo   API Docs : http://127.0.0.1:8000/api/docs
echo.
pause
