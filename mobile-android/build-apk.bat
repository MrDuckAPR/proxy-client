@echo off
cd /d "%~dp0\.."

if not defined JAVA_HOME set "JAVA_HOME=C:\Program Files\ojdkbuild\java-17-openjdk-17.0.3.0.6-1"
if not defined ANDROID_HOME set "ANDROID_HOME=C:\AndroidSdk"
if not defined ANDROID_SDK_ROOT set "ANDROID_SDK_ROOT=C:\AndroidSdk"
if not defined ANDROID_NDK_HOME set "ANDROID_NDK_HOME=C:\AndroidSdk\ndk\27.2.12479018"
if not defined NDK_HOME set "NDK_HOME=%ANDROID_NDK_HOME%"

set CARGO_PROFILE_DEV_DEBUG=0
set CARGO_PROFILE_DEV_STRIP=symbols

cargo tauri android build --debug --target aarch64 --apk --ci
if errorlevel 1 exit /b 1

if not exist dist mkdir dist
copy /Y src-tauri\gen\android\app\build\outputs\apk\universal\debug\app-universal-debug.apk dist\app-universal-debug.apk >nul
echo APK: %CD%\dist\app-universal-debug.apk
