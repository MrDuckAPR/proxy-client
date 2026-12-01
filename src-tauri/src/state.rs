use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    path::PathBuf,
    sync::{atomic::AtomicU64, Mutex},
};
use tauri::{AppHandle, Emitter};
use tokio::sync::oneshot;
use vpn_core::{Mode, Server, Settings};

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

/// Запущенное ядро.
pub struct Running {
    pub stop: Option<oneshot::Sender<()>>,
    pub done: oneshot::Receiver<()>,
    pub gen: u64,
    pub system_proxy: bool,
    #[allow(dead_code)]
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
}

impl AppState {
    pub fn new(dir: PathBuf) -> Self {
        let data = std::fs::read_to_string(dir.join("data.json"))
            .ok()
            .and_then(|t| serde_json::from_str::<Data>(&t).ok())
            .unwrap_or_default();
        Self {
            dir,
            data: Mutex::new(data),
            status: Mutex::new(Status { state: "disconnected", message: String::new() }),
            pings: Mutex::new(HashMap::new()),
            logs: Mutex::new(VecDeque::new()),
            run: tokio::sync::Mutex::new(None),
            generation: AtomicU64::new(0),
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

    pub fn recent_logs(&self, n: usize) -> Vec<String> {
        let l = self.logs.lock().unwrap();
        l.iter().rev().take(n).rev().cloned().collect()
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
