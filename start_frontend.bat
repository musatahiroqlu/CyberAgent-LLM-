@echo off
setlocal
if exist "%~dp0local_tools\node\node.exe" (
    set "PATH=%~dp0local_tools\node;%PATH%"
)
cd /d "%~dp0frontend"
if not exist "node_modules" (
    echo [ERROR] Frontend dependencies not installed. Run: npm install
    pause
    exit /b 1
)
echo Starting CyberAgent Frontend on http://localhost:5173 ...
call npm run dev -- --host 127.0.0.1 --port 5173
