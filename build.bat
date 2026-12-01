@echo off
cd /d "%~dp0"
echo Building Proxy Client...
cargo build --release --features custom-protocol
if errorlevel 1 goto fail
echo.
echo Done: target\release\proxy-client.exe
pause
exit /b 0
:fail
echo.
echo Build failed. Need: Rust (rustup.rs), Visual Studio Build Tools (C++), WebView2.
pause
exit /b 1
