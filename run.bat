@echo off
cd /d "%~dp0"

if not exist target\release\proxy-client.exe (
    echo Building Proxy Client...
    cargo build --release --features custom-protocol
    if errorlevel 1 exit /b 1
)

start "" target\release\proxy-client.exe
