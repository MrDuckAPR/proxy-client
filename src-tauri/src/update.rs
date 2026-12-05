//! Автообновление Vela.
//!
//! `update.json` лежит рядом с релизом и содержит время сборки, ссылки и
//! SHA256. Android сравнивает `built_at` с `PackageManager.lastUpdateTime`,
//! скачивает APK и открывает системный установщик. Windows скачивает exe,
//! проверяет хеш и подменяет файл после выхода процесса.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager};
use tokio::io::AsyncWriteExt;

const UPDATE_URL: &str =
    "https://github.com/MrDuckAPR/proxy-client/releases/download/v0.1.0-test/update.json";
const CHANGELOG_FILE: &str = "update-changelog.json";
/// Насколько текущая сборка должна быть не старее target, чтобы считать
/// обновление установленным. Нужен запас на часовые пояса и время скачивания.
const INSTALL_TOLERANCE_MS: u64 = 5 * 60 * 1000;

#[derive(Clone, Serialize, Deserialize)]
pub struct UpdateInfo {
    /// Время сборки APK/exe, миллисекунды Unix.
    #[serde(default)]
    pub built_at: u64,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub notes: String,
    /// Обязательное обновление: баннер нельзя закрыть, «Позже» скрыта.
    #[serde(default)]
    pub mandatory: bool,
    /// Если установленная версия ниже min_version, обновление тоже обязательно.
    #[serde(default)]
    pub min_version: String,
    /// Список изменений для баннера и окна после установки.
    #[serde(default)]
    pub changelog: Vec<String>,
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

/// То, что показываем один раз после успешной установки обновления.
#[derive(Clone, Serialize, Deserialize)]
pub struct ChangelogInfo {
    pub version: String,
    pub notes: String,
    pub changelog: Vec<String>,
    /// Время сборки установленной версии: защита от показа, если установка
    /// не состоялась (например, пользователь отменил системный установщик).
    pub built_at: u64,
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

/// Сравнить версии вида `1.2.3` без внешних зависимостей.
/// Любые суффиксы (`-beta.2`) сравниваются по числам, пустые части — как 0.
fn version_cmp(a: &str, b: &str) -> Ordering {
    fn parts(v: &str) -> Vec<u64> {
        v.split(|c: char| !c.is_ascii_digit())
            .filter(|p| !p.is_empty())
            .map(|p| p.parse::<u64>().unwrap_or(0))
            .collect()
    }
    let a = parts(a);
    let b = parts(b);
    for i in 0..a.len().max(b.len()) {
        let av = a.get(i).copied().unwrap_or(0);
        let bv = b.get(i).copied().unwrap_or(0);
        match av.cmp(&bv) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    Ordering::Equal
}

fn version_lt(a: &str, b: &str) -> bool {
    version_cmp(a, b) == Ordering::Less
}

fn changelog_lines(info: &UpdateInfo) -> Vec<String> {
    let source = if info.changelog.is_empty() {
        info.notes.lines().map(str::to_string).collect::<Vec<_>>()
    } else {
        info.changelog.clone()
    };
    source
        .into_iter()
        .map(|line| {
            line.trim()
                .trim_start_matches(|c: char| matches!(c, '-' | '•' | '*' | '·'))
                .trim()
                .to_string()
        })
        .filter(|line| !line.is_empty())
        .take(60)
        .collect()
}

fn target_build_time(info: &UpdateInfo) -> u64 {
    #[cfg(windows)]
    {
        if info.windows_built_at > 0 {
            info.windows_built_at
        } else {
            info.built_at
        }
    }
    #[cfg(not(windows))]
    {
        info.built_at
    }
}

fn changelog_path(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| format!("Каталог данных: {e}"))?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("Каталог данных: {e}"))?;
    Ok(dir.join(CHANGELOG_FILE))
}

/// Запомнить changelog перед установкой. После перезапуска UI один раз
/// покажет его через `take_update_changelog`.
#[tauri::command]
pub fn remember_update(app: AppHandle, info: UpdateInfo) -> Result<(), String> {
    let pending = ChangelogInfo {
        version: info.version.clone(),
        notes: info.notes.clone(),
        changelog: changelog_lines(&info),
        built_at: target_build_time(&info),
    };
    let path = changelog_path(&app)?;
    let text = serde_json::to_string_pretty(&pending)
        .map_err(|e| format!("Changelog: {e}"))?;
    std::fs::write(&path, text).map_err(|e| format!("Changelog: {e}"))
}

/// Забрать changelog после обновления. Файл удаляется в любом случае, чтобы
/// не показывать одно и то же дважды. Если сборка не изменилась (установку
/// отменили), возвращаем None.
#[tauri::command]
pub fn take_update_changelog(app: AppHandle) -> Option<ChangelogInfo> {
    let path = changelog_path(&app).ok()?;
    let text = std::fs::read_to_string(&path).ok()?;
    let _ = std::fs::remove_file(&path);
    let pending: ChangelogInfo = serde_json::from_str(&text).ok()?;
    if pending.built_at > 0 {
        let current = current_build_time();
        if current.saturating_add(INSTALL_TOLERANCE_MS) < pending.built_at {
            return None;
        }
    }
    Some(pending)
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
    let mut info: UpdateInfo =
        serde_json::from_str(&text).map_err(|e| format!("update.json: {e}"))?;
    // Совместимость со старым update.json: notes без changelog.
    if info.changelog.is_empty() {
        info.changelog = changelog_lines(&info);
    }
    // min_version — жёсткое требование релиза, даже если mandatory=false.
    if !info.min_version.is_empty()
        && version_lt(env!("CARGO_PKG_VERSION"), &info.min_version)
    {
        info.mandatory = true;
    }
    let current = current_build_time();
    let latest = target_build_time(&info);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_numerically() {
        assert!(version_lt("0.9.9", "0.10.0"));
        assert!(version_lt("1.0", "1.0.1"));
        assert!(!version_lt("1.0.1", "1.0"));
        assert!(!version_lt("0.1.0", "0.1.0"));
        assert!(!version_lt("0.1.0-beta.2", "0.1.0"));
    }

    #[test]
    fn changelog_falls_back_to_notes() {
        let info = UpdateInfo {
            built_at: 0,
            version: "0.2.0".into(),
            notes: "- Первый пункт\n* Второй пункт\n\n".into(),
            mandatory: false,
            min_version: String::new(),
            changelog: vec![],
            apk: String::new(),
            sha256: String::new(),
            size: 0,
            windows: String::new(),
            windows_sha256: String::new(),
            windows_size: 0,
            windows_built_at: 0,
        };
        assert_eq!(changelog_lines(&info), vec!["Первый пункт", "Второй пункт"]);
    }

    #[test]
    fn target_prefers_platform_build() {
        let info = UpdateInfo {
            built_at: 100,
            version: String::new(),
            notes: String::new(),
            mandatory: false,
            min_version: String::new(),
            changelog: vec![],
            apk: String::new(),
            sha256: String::new(),
            size: 0,
            windows: String::new(),
            windows_sha256: String::new(),
            windows_size: 0,
            windows_built_at: 200,
        };
        #[cfg(windows)]
        assert_eq!(target_build_time(&info), 200);
        #[cfg(not(windows))]
        assert_eq!(target_build_time(&info), 100);
    }
}
