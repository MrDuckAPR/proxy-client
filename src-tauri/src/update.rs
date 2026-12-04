//! Автообновление Vela.
//!
//! `update.json` лежит рядом с релизом и содержит время сборки, ссылки и
//! SHA256. Android сравнивает `built_at` с `PackageManager.lastUpdateTime`,
//! скачивает APK и открывает системный установщик. Windows скачивает exe,
//! проверяет хеш и подменяет файл после выхода процесса.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Duration;
use tauri::{AppHandle, Emitter};
use tokio::io::AsyncWriteExt;

const UPDATE_URL: &str =
    "https://github.com/MrDuckAPR/proxy-client/releases/download/v0.1.0-test/update.json";

#[derive(Clone, Serialize, Deserialize)]
pub struct UpdateInfo {
    /// Время сборки APK/exe, миллисекунды Unix.
    #[serde(default)]
    pub built_at: u64,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub apk: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub windows: String,
    #[serde(default)]
    pub windows_sha256: String,
    #[serde(default)]
    pub windows_size: u64,
    #[serde(default)]
    pub windows_built_at: u64,
}

#[derive(Clone, Serialize)]
struct Progress {
    phase: &'static str,
    downloaded: u64,
    total: u64,
}

fn client(timeout: u64) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .user_agent("Vela-Updater/0.1")
        .timeout(Duration::from_secs(timeout))
        .build()
        .map_err(|e| format!("HTTP-клиент: {e}"))
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn current_build_time() -> u64 {
    #[cfg(target_os = "android")]
    {
        crate::android::installed_at()
    }
    #[cfg(windows)]
    {
        std::env::current_exe()
            .ok()
            .and_then(|p| std::fs::metadata(p).ok())
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
    #[cfg(not(any(target_os = "android", windows)))]
    {
        0
    }
}

/// Проверить, есть ли сборка новее установленной. Ошибки сети не должны
/// мешать работе приложения — UI просто не покажет баннер.
#[tauri::command]
pub async fn check_update() -> Result<Option<UpdateInfo>, String> {
    let url = format!("{UPDATE_URL}?t={}", now_ms());
    let resp = client(20)?
        .get(&url)
        .header("Cache-Control", "no-cache")
        .send()
        .await
        .map_err(|e| format!("Проверка обновлений: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Сервер обновлений: HTTP {}", resp.status()));
    }
    let text = resp
        .text()
        .await
        .map_err(|e| format!("update.json: {e}"))?;
    let info: UpdateInfo =
        serde_json::from_str(&text).map_err(|e| format!("update.json: {e}"))?;
    let current = current_build_time();
    #[cfg(windows)]
    let latest = if info.windows_built_at > 0 { info.windows_built_at } else { info.built_at };
    #[cfg(not(windows))]
    let latest = info.built_at;
    Ok(if latest > current { Some(info) } else { None })
}

/// Скачать и установить обновление. На Android откроется системный
/// установщик, на Windows — скрипт, который заменит exe после выхода.
#[tauri::command]
pub async fn install_update(app: AppHandle, url: String, sha256: String) -> Result<String, String> {
    if url.is_empty() {
        return Err("В update.json нет ссылки на файл".into());
    }

    #[cfg(target_os = "android")]
    {
        let dir = tauri::Manager::path(&app)
            .app_cache_dir()
            .map_err(|e| format!("Каталог обновления: {e}"))?;
        tokio::fs::create_dir_all(&dir)
            .await
            .map_err(|e| format!("Каталог обновления: {e}"))?;
        let path = dir.join("vela-update.apk");
        download(&app, &url, &path, &sha256).await?;
        crate::android::install_apk(&path.to_string_lossy())?;
        Ok(path.to_string_lossy().into_owned())
    }

    #[cfg(windows)]
    {
        let dir = std::env::temp_dir().join("vela-update");
        tokio::fs::create_dir_all(&dir)
            .await
            .map_err(|e| format!("Каталог обновления: {e}"))?;
        let path = dir.join("vela-windows-x64.exe");
        download(&app, &url, &path, &sha256).await?;
        schedule_windows_update(&app, &path)?;
        Ok(path.to_string_lossy().into_owned())
    }

    #[cfg(not(any(target_os = "android", windows)))]
    {
        let _ = (&app, &url, &sha256);
        Err("Автообновление поддерживается на Windows и Android".into())
    }
}

async fn download(
    app: &AppHandle,
    url: &str,
    path: &Path,
    expected: &str,
) -> Result<(), String> {
    let _ = tokio::fs::remove_file(path).await;
    let mut resp = client(900)?
        .get(url)
        .send()
        .await
        .map_err(|e| format!("Скачивание: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Скачивание: HTTP {}", resp.status()));
    }
    let total = resp.content_length().unwrap_or(0);
    let mut file = tokio::fs::File::create(path)
        .await
        .map_err(|e| format!("Файл обновления: {e}"))?;
    let mut hasher = Sha256::new();
    let mut downloaded = 0u64;

    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Скачивание: {e}"))?
    {
        hasher.update(&chunk);
        file.write_all(&chunk)
            .await
            .map_err(|e| format!("Запись обновления: {e}"))?;
        downloaded += chunk.len() as u64;
        let _ = app.emit(
            "update-progress",
            Progress { phase: "download", downloaded, total },
        );
    }
    file.flush().await.map_err(|e| e.to_string())?;
    drop(file);

    let got = hex::encode(hasher.finalize());
    if !expected.trim().is_empty() && !got.eq_ignore_ascii_case(expected.trim()) {
        let _ = tokio::fs::remove_file(path).await;
        return Err(format!("SHA256 не совпал: получен {got}"));
    }
    let _ = app.emit(
        "update-progress",
        Progress { phase: "done", downloaded, total },
    );
    Ok(())
}

#[cfg(windows)]
fn schedule_windows_update(app: &AppHandle, new_exe: &Path) -> Result<(), String> {
    let current = std::env::current_exe().map_err(|e| format!("Текущий exe: {e}"))?;
    let pid = std::process::id();
    let script = new_exe.with_file_name("apply-update.ps1");
    let quote = |p: &Path| format!("'{}'", p.to_string_lossy().replace('\'', "''"));
    let body = format!(
        "$ErrorActionPreference = 'SilentlyContinue'\r\n\
         Wait-Process -Id {pid}\r\n\
         Start-Sleep -Milliseconds 900\r\n\
         Copy-Item -LiteralPath {} -Destination {} -Force\r\n\
         Start-Process -FilePath {}\r\n\
         Remove-Item -LiteralPath $PSCommandPath -Force\r\n",
        quote(new_exe),
        quote(&current),
        quote(&current),
    );
    std::fs::write(&script, body).map_err(|e| format!("Скрипт обновления: {e}"))?;
    std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-WindowStyle",
            "Hidden",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(&script)
        .spawn()
        .map_err(|e| format!("Запуск обновления: {e}"))?;

    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(700)).await;
        app.exit(0);
    });
    Ok(())
}
