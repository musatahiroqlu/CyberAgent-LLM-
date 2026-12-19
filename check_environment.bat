@echo off
setlocal
echo ============================================
echo  CyberAgent Environment Check
echo ============================================
echo.

where python >nul 2>&1 && (python --version) || (echo [MISSING] Python 3.12)
where node >nul 2>&1 && (echo Node.js: & node --version) || (if exist "%~dp0local_tools\node\node.exe" (echo Node.js (portable): & "%~dp0local_tools\node\node.exe" --version) else echo [MISSING] Node.js)
where npm >nul 2>&1 && (echo npm: & npm --version) || (if exist "%~dp0local_tools\node\npm.cmd" (echo npm (portable): & call "%~dp0local_tools\node\npm.cmd" --version) else echo [MISSING] npm)
where git >nul 2>&1 && (git --version) || (echo [MISSING] Git)
where ollama >nul 2>&1 && (ollama --version) || (echo [MISSING] Ollama)

echo.
echo Checking Ollama API (http://localhost:11434)...
powershell -NoProfile -Command "try { $r = Invoke-RestMethod 'http://localhost:11434/api/tags' -TimeoutSec 3; Write-Host '[OK] Ollama reachable. Models:' (($r.models | ForEach-Object { $_.name }) -join ', ') } catch { Write-Host '[WARN] Ollama API not reachable.' }"

echo.
echo Checking local security tools...
if exist "%~dp0local_tools\semgrep_venv\Scripts\python.exe" (echo [OK] Semgrep (isolated venv)) else (if exist "%~dp0backend\.venv\Scripts\semgrep.exe" (echo [OK] Semgrep (venv)) else (where semgrep >nul 2>&1 && echo [OK] Semgrep (PATH) || echo [MISSING] Semgrep))
if exist "%~dp0local_tools\trivy\trivy.exe" (echo [OK] Trivy (local_tools)) else (where trivy >nul 2>&1 && echo [OK] Trivy (PATH) || echo [MISSING] Trivy)
if exist "%~dp0local_tools\gitleaks\gitleaks.exe" (echo [OK] Gitleaks (local_tools)) else (where gitleaks >nul 2>&1 && echo [OK] Gitleaks (PATH) || echo [MISSING] Gitleaks)
where nmap >nul 2>&1 && echo [OK] Nmap || (if exist "C:\Program Files (x86)\Nmap\nmap.exe" (echo [OK] Nmap (Program Files)) else echo [OPTIONAL/MISSING] Nmap)
if exist "C:\Program Files\ZAP\Zed Attack Proxy\zap.bat" (echo [OK] OWASP ZAP) else (echo [OPTIONAL/MISSING] OWASP ZAP)

echo.
pause
