use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64},
        Mutex,
    },
};
use tauri::{AppHandle, Emitter, Manager};
use vpn_core::{Mode, Server, Settings};

/// Каталог данных приложения. `VELA_DATA_DIR` нужен для изолированных
/// e2e-тестов: на Windows Tauri берёт AppData из системы, а не из `%APPDATA%`,
/// поэтому подменить его переменной окружения иначе нельзя.
pub fn data_dir(app: &AppHandle) -> tauri::Result<PathBuf> {
    if let Some(dir) = std::env::var_os("VELA_DATA_DIR") {
        if !dir.is_empty() {
            return Ok(PathBuf::from(dir));
        }
    }
    app.path().app_data_dir()
}

#[derive(Clone, Serialize, Deserialize, Default)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub updated: u64,
    #[serde(default)]
    pub upload: u64,
    #[serde(default)]
    pub download: u64,
    #[serde(default)]
    pub total: u64,
    #[serde(default)]
    pub expire: u64,
}

#[derive(Serialize, Deserialize, Default)]
pub struct Data {
    pub servers: Vec<Server>,
    pub subscriptions: Vec<Subscription>,
    pub selected: Option<String>,
    pub settings: Settings,
}

#[derive(Clone, Serialize)]
pub struct Status {
    /// disconnected | connecting | connected | error
    pub state: &'static str,
    pub message: String,
}

pub enum RunningEngine {
    Proxy(vpn_core::engine::EngineHandle),
    Tun(vpn_core::engine::TunHandle),
}

/// Запущенное ядро.
pub struct Running {
    pub engine: RunningEngine,
    /// Режим «Системный»: сохранённое состояние прокси для восстановления.
    pub system_proxy: Option<crate::sys::ProxyBackup>,
    pub mode: Mode,
}

pub struct AppState {
    pub dir: PathBuf,
    pub data: Mutex<Data>,
    pub status: Mutex<Status>,
    pub pings: Mutex<HashMap<String, Option<u32>>>,
    pub logs: Mutex<VecDeque<String>>,
    pub run: tokio::sync::Mutex<Option<Running>>,
    pub generation: AtomicU64,
    /// Найдено обязательное обновление: подключение запрещено, пока новая
    /// сборка не установлена. Флаг ставит UI после проверки update.json.
    pub update_required: AtomicBool,
    /// Активный WFP kill switch (Windows). На Android аналогом управляет
    /// VpnService, поэтому поле существует только под Windows.
    #[cfg(windows)]
    pub wfp: Mutex<Option<crate::wfp::KillSwitch>>,
}

impl AppState {
    pub fn new(dir: PathBuf) -> Self {
        let path = dir.join("data.json");
        #[allow(unused_mut)]
        let mut data = match std::fs::read_to_string(&path) {
            Ok(text) => {
                // PowerShell `Set-Content -Encoding UTF8` добавляет BOM.
                let text = text.trim_start_matches('\u{feff}');
                match serde_json::from_str::<Data>(text) {
                    Ok(data) => data,
                    Err(_) => {
                        // Не затираем повреждённый файл молча: оставляем копию.
                        let _ = std::fs::copy(&path, dir.join("data.json.broken"));
                        Data::default()
                    }
                }
            }
            Err(_) => Data::default(),
        };
        #[cfg(target_os = "android")]
        {
            // На Android «TUN» — это настоящий VpnService, а системного прокси нет.
            if data.settings.mode == Mode::System {
                data.settings.mode = Mode::Tun;
            }
        }
        #[cfg(all(not(windows), not(target_os = "android")))]
        {
            // TUN пока не реализован на этой платформе.
            if data.settings.mode == Mode::Tun {
                data.settings.mode = Mode::Proxy;
            }
            if data.settings.mode == Mode::System {
                data.settings.mode = Mode::Proxy;
            }
        }
        #[cfg(windows)]
        // P2 Windows TUN реализован через Wintun; больше не переписываем Tun -> System.
        let _ = &data.settings.mode;
        Self {
            dir,
            data: Mutex::new(data),
            status: Mutex::new(Status { state: "disconnected", message: String::new() }),
            pings: Mutex::new(HashMap::new()),
            logs: Mutex::new(VecDeque::new()),
            run: tokio::sync::Mutex::new(None),
            generation: AtomicU64::new(0),
            update_required: AtomicBool::new(false),
            #[cfg(windows)]
            wfp: Mutex::new(None),
        }
    }

    pub fn save(&self) {
        let text = {
            let d = self.data.lock().unwrap();
            serde_json::to_string_pretty(&*d)
        };
        if let Ok(t) = text {
            let tmp = self.dir.join("data.json.tmp");
            if std::fs::write(&tmp, t).is_ok() {
                let _ = std::fs::rename(&tmp, self.dir.join("data.json"));
            }
        }
    }
}

pub fn push_log(app: &AppHandle, st: &AppState, line: impl Into<String>) {
    let line = line.into();
    {
        let mut l = st.logs.lock().unwrap();
        l.push_back(line.clone());
        while l.len() > 800 {
            l.pop_front();
        }
    }
    let _ = app.emit("log", line);
}

pub fn set_status(app: &AppHandle, st: &AppState, state: &'static str, message: impl Into<String>) {
    let s = Status { state, message: message.into() };
    *st.status.lock().unwrap() = s.clone();
    let _ = app.emit("status", s);
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Стабильный короткий id из строки.
pub fn hash_id(s: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{:016x}", h)
}

#[allow(dead_code)]
pub fn server_name(d: &Data, id: &str) -> String {
    d.servers.iter().find(|s| s.id == id).map(|s| s.name.clone()).unwrap_or_default()
}
