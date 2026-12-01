//! Работа с Windows: распаковка ядра, системный прокси, автозапуск.

use std::path::{Path, PathBuf};

// Ядро и драйвер вшиты в exe: рядом с программой ничего лежать не должно.
const SINGBOX: &[u8] = include_bytes!("../../resources/sing-box.exe");
const CRONET: &[u8] = include_bytes!("../../resources/libcronet.dll");
const WINTUN: &[u8] = include_bytes!("../../resources/wintun.dll");

pub const CORE_VERSION: &str = "1.14.4";

/// Распаковать ядро в папку данных (если файла нет или он другого размера).
pub fn ensure_core(dir: &Path) -> Result<PathBuf, String> {
    let core = dir.join("core");
    std::fs::create_dir_all(&core).map_err(|e| format!("не удалось создать папку {}: {e}", core.display()))?;
    for (name, bytes) in [("sing-box.exe", SINGBOX), ("libcronet.dll", CRONET), ("wintun.dll", WINTUN)] {
        let p = core.join(name);
        let same = std::fs::metadata(&p).map(|m| m.len() == bytes.len() as u64).unwrap_or(false);
        if !same {
            std::fs::write(&p, bytes).map_err(|e| {
                format!("не удалось записать {}: {e}. Закройте другие копии программы и повторите.", p.display())
            })?;
        }
    }
    Ok(core.join("sing-box.exe"))
}

#[cfg(windows)]
fn quiet(cmd: &mut std::process::Command) -> &mut std::process::Command {
    use std::os::windows::process::CommandExt;
    cmd.creation_flags(0x0800_0000) // CREATE_NO_WINDOW
}

#[cfg(not(windows))]
fn quiet(cmd: &mut std::process::Command) -> &mut std::process::Command {
    cmd
}

/// Выключить системный прокси Windows (нужно, если ядро убито, а не закрыто штатно).
pub fn clear_system_proxy() {
    #[cfg(windows)]
    {
        let _ = quiet(std::process::Command::new("reg").args([
            "add",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            "/v",
            "ProxyEnable",
            "/t",
            "REG_DWORD",
            "/d",
            "0",
            "/f",
        ]))
        .status();
        unsafe {
            use windows_sys::Win32::Networking::WinInet::InternetSetOptionW;
            // 39 = INTERNET_OPTION_SETTINGS_CHANGED, 37 = INTERNET_OPTION_REFRESH
            InternetSetOptionW(std::ptr::null_mut(), 39, std::ptr::null(), 0);
            InternetSetOptionW(std::ptr::null_mut(), 37, std::ptr::null(), 0);
        }
    }
}

/// Автозапуск при входе в Windows с правами администратора (через планировщик).
pub fn set_autostart(enable: bool) -> Result<(), String> {
    let mut cmd = std::process::Command::new("schtasks");
    if enable {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let tr = format!("\"{}\" --minimized", exe.display());
        cmd.args(["/Create", "/TN", "ProxyClient", "/TR", &tr, "/SC", "ONLOGON", "/RL", "HIGHEST", "/F"]);
    } else {
        cmd.args(["/Delete", "/TN", "ProxyClient", "/F"]);
    }
    let out = quiet(&mut cmd).output().map_err(|e| format!("schtasks: {e}"))?;
    if out.status.success() || !enable {
        Ok(())
    } else {
        Err(format!("не удалось настроить автозапуск: {}", String::from_utf8_lossy(&out.stderr).trim()))
    }
}
