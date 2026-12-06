//! Системные функции: системный прокси Windows, автозапуск, single-instance.

#[cfg(not(target_os = "android"))]
use std::fs::File;
use std::path::Path;

/// Версия собственного Rust-ядра (показывается в UI).
pub const CORE_VERSION: &str = "rust-engine 0.1";

#[cfg(windows)]
fn quiet(cmd: &mut std::process::Command) -> &mut std::process::Command {
    use std::os::windows::process::CommandExt;
    cmd.creation_flags(0x0800_0000) // CREATE_NO_WINDOW
}

#[cfg(windows)]
fn refresh_proxy() {
    unsafe {
        use windows_sys::Win32::Networking::WinInet::InternetSetOptionW;
        // 39 = INTERNET_OPTION_SETTINGS_CHANGED, 37 = INTERNET_OPTION_REFRESH
        InternetSetOptionW(std::ptr::null_mut(), 39, std::ptr::null(), 0);
        InternetSetOptionW(std::ptr::null_mut(), 37, std::ptr::null(), 0);
    }
}

/// Состояние системного прокси перед включением (для восстановления).
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct ProxyBackup {
    pub proxy_enable: Option<String>,
    pub proxy_server: Option<String>,
    pub proxy_override: Option<String>,
}

const PROXY_MARKER: &str = "system-proxy.json";

fn marker_path(dir: &Path) -> std::path::PathBuf {
    dir.join(PROXY_MARKER)
}

/// Запомнить исходный прокси на диске: если процесс упадёт, следующий запуск
/// вернёт настройки. Без этого нельзя отличить свой прокси от чужого.
#[cfg(windows)]
pub fn save_proxy_marker(dir: &Path, backup: &ProxyBackup) -> Result<(), String> {
    let text = serde_json::to_string(backup).map_err(|e| format!("прокси-бэкап: {e}"))?;
    std::fs::write(marker_path(dir), text)
        .map_err(|e| format!("не удалось сохранить состояние прокси: {e}"))
}

pub fn remove_proxy_marker(dir: &Path) {
    let _ = std::fs::remove_file(marker_path(dir));
}

/// Вернуть прокси, который был до Vela, если прошлый запуск не завершился штатно.
pub fn recover_system_proxy(dir: &Path) {
    let path = marker_path(dir);
    if let Ok(text) = std::fs::read_to_string(&path) {
        if let Ok(backup) = serde_json::from_str::<ProxyBackup>(&text) {
            restore_system_proxy(backup);
        }
        let _ = std::fs::remove_file(&path);
    }
}

/// Включить системный прокси Windows на локальный порт движка.
/// Возвращает предыдущее состояние для восстановления при отключении.
#[cfg(windows)]
pub fn set_system_proxy(port: u16, dir: &Path) -> Result<ProxyBackup, String> {
    const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let server = format!("127.0.0.1:{port}");
    let bypass = "<local>;localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*";

    let backup = ProxyBackup {
        proxy_enable: read_reg_value(KEY, "ProxyEnable"),
        proxy_server: read_reg_value(KEY, "ProxyServer"),
        proxy_override: read_reg_value(KEY, "ProxyOverride"),
    };
    save_proxy_marker(dir, &backup)?;

    let result = (|| -> Result<(), String> {
        for args in [
            vec!["add", KEY, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f"],
            vec!["add", KEY, "/v", "ProxyServer", "/t", "REG_SZ", "/d", server.as_str(), "/f"],
            vec!["add", KEY, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", bypass, "/f"],
        ] {
            let out = quiet(std::process::Command::new("reg").args(&args))
                .output()
                .map_err(|e| format!("reg: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "не удалось включить системный прокси: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
        }
        Ok(())
    })();

    if let Err(e) = result {
        // Откатываем частично изменённые значения.
        restore_system_proxy(backup.clone());
        remove_proxy_marker(dir);
        return Err(e);
    }

    refresh_proxy();
    Ok(backup)
}

#[cfg(not(windows))]
pub fn set_system_proxy(_port: u16, _dir: &Path) -> Result<ProxyBackup, String> {
    Err("системный прокси не поддерживается на этой платформе".into())
}

/// Восстановить состояние системного прокси, сохранённое перед включением.
#[cfg(windows)]
pub fn restore_system_proxy(backup: ProxyBackup) {
    const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    restore_reg_value(KEY, "ProxyEnable", backup.proxy_enable, "REG_DWORD");
    restore_reg_value(KEY, "ProxyServer", backup.proxy_server, "REG_SZ");
    restore_reg_value(KEY, "ProxyOverride", backup.proxy_override, "REG_SZ");
    refresh_proxy();
}

#[cfg(not(windows))]
pub fn restore_system_proxy(_backup: ProxyBackup) {}

#[cfg(windows)]
fn restore_reg_value(key: &str, name: &str, value: Option<String>, kind: &str) {
    match value {
        Some(v) => {
            let data = if kind == "REG_DWORD" {
                dword_to_decimal(&v).unwrap_or_else(|| v.clone())
            } else {
                v
            };
            let _ = quiet(std::process::Command::new("reg").args([
                "add", key, "/v", name, "/t", kind, "/d", &data, "/f",
            ]))
            .status();
        }
        None => {
            let _ = quiet(std::process::Command::new("reg").args(["delete", key, "/v", name, "/f"]))
                .status();
        }
    }
}

#[cfg(windows)]
fn read_reg_value(key: &str, name: &str) -> Option<String> {
    let out = quiet(std::process::Command::new("reg").args(["query", key, "/v", name]))
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_reg_value(&String::from_utf8_lossy(&out.stdout), name)
}

/// Разобрать строку `Name    REG_TYPE    value` из вывода `reg query`.
#[cfg(any(windows, test))]
fn parse_reg_value(output: &str, name: &str) -> Option<String> {
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || !trimmed.contains(name) {
            continue;
        }
        for kind in ["REG_DWORD", "REG_SZ", "REG_EXPAND_SZ", "REG_BINARY", "REG_MULTI_SZ", "REG_NONE"] {
            if let Some(pos) = trimmed.find(kind) {
                return Some(trimmed[pos + kind.len()..].trim().to_string());
            }
        }
    }
    None
}

#[cfg(windows)]
fn dword_to_decimal(v: &str) -> Option<String> {
    let v = v.trim();
    let n = if let Some(hex) = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()?
    } else {
        v.parse::<u32>().ok()?
    };
    Some(n.to_string())
}

/// Защита от двойного запуска: эксклюзивный lock-файл в app data.
/// На Android не нужна: Activity можно открыть заново, пока VPN живёт.
#[cfg(not(target_os = "android"))]
pub fn acquire_single_instance(dir: &Path) -> Result<File, String> {
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("не удалось создать папку {}: {e}", dir.display()))?;
    let lock_path = dir.join("proxy-client.lock");
    let f = File::create(&lock_path)
        .map_err(|e| format!("не удалось создать {}: {e}", lock_path.display()))?;
    f.try_lock()
        .map_err(|_| "уже запущена другая копия Vela".to_string())?;
    Ok(f)
}

/// Флаг «покажи окно» для уже запущенной копии. Второй процесс не может
/// управлять чужим окном напрямую, поэтому оставляет файл, а первый процесс
/// замечает его и вызывает `show_main`.
#[cfg(not(target_os = "android"))]
const SHOW_WINDOW_FILE: &str = "show-window";

#[cfg(not(target_os = "android"))]
pub fn request_show_window(dir: &Path) {
    let _ = std::fs::write(dir.join(SHOW_WINDOW_FILE), b"1");
}

#[cfg(not(target_os = "android"))]
pub fn take_show_window_request(dir: &Path) -> bool {
    let path = dir.join(SHOW_WINDOW_FILE);
    if path.exists() {
        let _ = std::fs::remove_file(&path);
        true
    } else {
        false
    }
}

/// Автозапуск при входе в Windows (без прав администратора).
#[cfg(windows)]
pub fn set_autostart(enable: bool) -> Result<(), String> {
    let mut cmd = std::process::Command::new("schtasks");
    if enable {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let tr = format!("\"{}\" --minimized", exe.display());
        cmd.args([
            "/Create", "/TN", "ProxyClient", "/TR", &tr, "/SC", "ONLOGON", "/RL", "LIMITED", "/F",
        ]);
    } else {
        cmd.args(["/Delete", "/TN", "ProxyClient", "/F"]);
    }
    let out = quiet(&mut cmd).output().map_err(|e| format!("schtasks: {e}"))?;
    if out.status.success() || !enable {
        Ok(())
    } else {
        Err(format!(
            "не удалось настроить автозапуск: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// На не-Windows автозапуск платформенный; не вызываем `schtasks`.
#[cfg(not(windows))]
pub fn set_autostart(_enable: bool) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_reg_value_dword_and_sz() {
        let out = "HKEY_CURRENT_USER\\x\n    ProxyEnable    REG_DWORD    0x1\n    ProxyServer    REG_SZ    127.0.0.1:2080\n";
        assert_eq!(parse_reg_value(out, "ProxyEnable").as_deref(), Some("0x1"));
        assert_eq!(parse_reg_value(out, "ProxyServer").as_deref(), Some("127.0.0.1:2080"));
        assert!(parse_reg_value(out, "Missing").is_none());
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn show_window_request_is_one_shot() {
        let dir = std::env::temp_dir().join(format!(
            "vela-show-window-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!take_show_window_request(&dir));
        request_show_window(&dir);
        assert!(take_show_window_request(&dir));
        assert!(!take_show_window_request(&dir));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
