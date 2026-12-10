@echo off
setlocal
cd /d "%~dp0"
title Firewall Control Center

echo Preparing Firewall Control Center...
where /q python
if errorlevel 1 goto missing_python
where /q npm
if errorlevel 1 goto missing_node
python -c "import fastapi, uvicorn" >nul 2>&1
if errorlevel 1 goto missing_python_packages

powershell -NoProfile -Command "$engine = Get-Item -LiteralPath 'firewall.exe' -ErrorAction SilentlyContinue; if (-not $engine) { exit 1 }; $newer = Get-ChildItem -Path 'main.cpp','include','src' -File -Recurse | Where-Object LastWriteTimeUtc -gt $engine.LastWriteTimeUtc | Select-Object -First 1; if ($newer) { exit 1 }"
if errorlevel 1 (
    call build.bat
    if errorlevel 1 goto failed
)

pushd frontend
if not exist "node_modules\.bin\vite.cmd" (
    call npm ci --no-audit --no-fund
    if errorlevel 1 (
        popd
        goto failed
    )
)
call npm run build
if errorlevel 1 (
    popd
    goto failed
)
popd

echo.
echo Keep this window open during the demo. Press Ctrl+C to stop.
python -m backend.app --open
if errorlevel 1 goto failed
exit /b 0

:missing_python
echo Python was not found on PATH.
goto failed

:missing_node
echo Node.js and npm were not found on PATH.
goto failed

:missing_python_packages
echo Install the Python packages with: python -m pip install fastapi uvicorn
goto failed

:failed
echo Launch failed. See the output above.
pause
exit /b 1
