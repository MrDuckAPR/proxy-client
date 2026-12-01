# Скачивает sing-box и wintun.dll в папку resources (нужно, если их нет, например в CI).
$ErrorActionPreference = "Stop"
$sb = "1.14.4"
$res = Join-Path $PSScriptRoot "..\resources"
New-Item -ItemType Directory -Force $res | Out-Null
$tmp = New-Item -ItemType Directory -Force (Join-Path $env:TEMP "pc-core")

Invoke-WebRequest "https://github.com/SagerNet/sing-box/releases/download/v$sb/sing-box-$sb-windows-amd64.zip" -OutFile "$tmp\sb.zip"
Expand-Archive "$tmp\sb.zip" "$tmp\sb" -Force
Copy-Item "$tmp\sb\sing-box-$sb-windows-amd64\sing-box.exe" $res -Force
Copy-Item "$tmp\sb\sing-box-$sb-windows-amd64\libcronet.dll" $res -Force

Invoke-WebRequest "https://www.wintun.net/builds/wintun-0.14.1.zip" -OutFile "$tmp\wt.zip"
Expand-Archive "$tmp\wt.zip" "$tmp\wt" -Force
Copy-Item "$tmp\wt\wintun\bin\amd64\wintun.dll" $res -Force
Write-Host "Готово: $res"
