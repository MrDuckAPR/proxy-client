//! Запуск и остановка sing-box, статистика трафика, проверка задержки.

use crate::state::*;
use crate::sys;
use serde::Serialize;
use std::{
    process::Stdio,
    sync::{
        atomic::{AtomicBool, Ordering::SeqCst},
        Arc,
    },
    time::{Duration, Instant},
};
use tauri::{AppHandle, Emitter, Manager};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, BufReader},
    sync::oneshot,
};
use vpn_core::{build_config, ConfigOptions, Mode};

/// Убирает ANSI-цвета (ESC [ ... буква) из строк журнала.
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\u{1b}' && it.peek() == Some(&'[') {
            it.next();
            while let Some(&n) = it.peek() {
                it.next();
                if n.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn pipe_logs<R: AsyncRead + Unpin + Send + 'static>(app: AppHandle, r: R) {
    tauri::async_runtime::spawn(async move {
        let mut lines = BufReader::new(r).lines();
        while let Ok(Some(l)) = lines.next_line().await {
            let st = app.state::<AppState>();
            push_log(&app, &st, strip_ansi(&l));
        }
    });
}

fn free_port() -> Option<u16> {
    std::net::TcpListener::bind(("127.0.0.1", 0)).ok().and_then(|l| l.local_addr().ok()).map(|a| a.port())
}

fn port_free(port: u16) -> bool {
    std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
}

fn random_secret() -> String {
    rand::random::<[u8; 12]>().iter().map(|b| format!("{:02x}", b)).collect()
}

pub async fn connect(app: &AppHandle) -> Result<(), String> {
    let st = app.state::<AppState>();
    let mut run = st.run.lock().await;
    if run.is_some() {
        return Ok(());
    }
    set_status(app, &st, "connecting", "Подключаем…");
    match start(app, &st).await {
        Ok(r) => {
            *run = Some(r);
            Ok(())
        }
        Err(e) => {
            set_status(app, &st, "error", e.clone());
            Err(e)
        }
    }
}

async fn start(app: &AppHandle, st: &AppState) -> Result<Running, String> {
    let (server, mut settings) = {
        let d = st.data.lock().unwrap();
        let sel = d.selected.clone().and_then(|id| d.servers.iter().find(|s| s.id == id).cloned());
        (sel.or_else(|| d.servers.first().cloned()), d.settings.clone())
    };
    let server = server.ok_or("Сначала добавьте сервер")?;

    if !port_free(settings.mixed_port) {
        return Err(format!(
            "Порт {} занят другой программой. Укажите другой порт в настройках.",
            settings.mixed_port
        ));
    }
    let api_port = free_port().ok_or("Не удалось выбрать свободный порт")?;
    let secret = random_secret();

    // Сам клиент ходит мимо туннеля: подписки и проверка задержки не зацикливаются.
    if let Ok(exe) = std::env::current_exe() {
        if let Some(n) = exe.file_name().and_then(|n| n.to_str()) {
            settings.direct_processes.push(n.to_string());
        }
    }
    let config = build_config(&server, &settings, &ConfigOptions { api_port, api_secret: secret.clone() });
    let cfg_path = st.dir.join("config.json");
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&config).unwrap())
        .map_err(|e| format!("не удалось записать конфиг: {e}"))?;

    let exe = sys::ensure_core(&st.dir)?;
    push_log(app, st, format!("— запуск: {} ({}), режим {:?}", server.name, server.protocol, settings.mode));

    let mut cmd = tokio::process::Command::new(&exe);
    cmd.arg("run")
        .arg("-c")
        .arg(&cfg_path)
        .arg("-D")
        .arg(&st.dir)
        .current_dir(exe.parent().unwrap())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);
    let mut child = cmd.spawn().map_err(|e| format!("не удалось запустить ядро: {e}"))?;
    if let Some(o) = child.stdout.take() {
        pipe_logs(app.clone(), o);
    }
    if let Some(e) = child.stderr.take() {
        pipe_logs(app.clone(), e);
    }

    let gen = st.generation.fetch_add(1, SeqCst) + 1;
    let exited = Arc::new(AtomicBool::new(false));
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let (done_tx, done_rx) = oneshot::channel::<()>();
    let system_proxy = settings.mode == Mode::System;

    {
        let app = app.clone();
        let exited = exited.clone();
        tauri::async_runtime::spawn(async move {
            let stopped = tokio::select! {
                _ = child.wait() => false,
                _ = stop_rx => { let _ = child.kill().await; true }
            };
            exited.store(true, SeqCst);
            if !stopped {
                // ядро упало само
                let st = app.state::<AppState>();
                let mut run = st.run.lock().await;
                if run.as_ref().map(|r| r.gen) == Some(gen) {
                    let sys_proxy = run.as_ref().map(|r| r.system_proxy).unwrap_or(false);
                    *run = None;
                    st.generation.fetch_add(1, SeqCst);
                    if sys_proxy {
                        sys::clear_system_proxy();
                    }
                    let tail = st.recent_logs(4).join("\n");
                    set_status(&app, &st, "error", format!("Ядро остановилось.\n{tail}"));
                }
            }
            let _ = done_tx.send(());
        });
    }

    // ждём, пока ядро поднимет локальный API
    let client = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(2)).build().unwrap();
    let url = format!("http://127.0.0.1:{api_port}/version");
    let started = Instant::now();
    loop {
        if exited.load(SeqCst) {
            if system_proxy {
                sys::clear_system_proxy();
            }
            let tail = st.recent_logs(5).join("\n");
            return Err(format!("Ядро не запустилось.\n{tail}"));
        }
        if client.get(&url).bearer_auth(&secret).send().await.map(|r| r.status().is_success()).unwrap_or(false) {
            break;
        }
        if started.elapsed() > Duration::from_secs(20) {
            let _ = stop_tx.send(());
            let _ = done_rx.await;
            if system_proxy {
                sys::clear_system_proxy();
            }
            return Err("Ядро слишком долго запускается. Загляните в журнал.".into());
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    set_status(app, st, "connected", server.name.clone());
    {
        let app = app.clone();
        let secret = secret.clone();
        tauri::async_runtime::spawn(async move { traffic_loop(app, api_port, secret, gen).await });
    }
    Ok(Running { stop: Some(stop_tx), done: done_rx, gen, system_proxy, mode: settings.mode })
}

pub async fn disconnect(app: &AppHandle) {
    let st = app.state::<AppState>();
    let mut run = st.run.lock().await;
    if let Some(mut r) = run.take() {
        st.generation.fetch_add(1, SeqCst);
        if let Some(tx) = r.stop.take() {
            let _ = tx.send(());
        }
        let _ = r.done.await;
        if r.system_proxy {
            sys::clear_system_proxy();
        }
        push_log(app, &st, "— отключено");
    }
    set_status(app, &st, "disconnected", "");
}

#[derive(Serialize, Clone)]
struct Traffic {
    up_speed: u64,
    down_speed: u64,
    up_total: u64,
    down_total: u64,
}

async fn traffic_loop(app: AppHandle, api_port: u16, secret: String, gen: u64) {
    let client = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(2)).build().unwrap();
    let url = format!("http://127.0.0.1:{api_port}/connections");
    let mut last: Option<(u64, u64, Instant)> = None;
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let st = app.state::<AppState>();
        if st.generation.load(SeqCst) != gen {
            break;
        }
        let Ok(resp) = client.get(&url).bearer_auth(&secret).send().await else { continue };
        let Ok(text) = resp.text().await else { continue };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { continue };
        let up = v["uploadTotal"].as_u64().unwrap_or(0);
        let down = v["downloadTotal"].as_u64().unwrap_or(0);
        let now = Instant::now();
        let (us, ds) = match last {
            Some((lu, ld, t)) => {
                let dt = now.duration_since(t).as_secs_f64().max(0.2);
                (
                    (up.saturating_sub(lu) as f64 / dt) as u64,
                    (down.saturating_sub(ld) as f64 / dt) as u64,
                )
            }
            None => (0, 0),
        };
        last = Some((up, down, now));
        let _ = app.emit("traffic", Traffic { up_speed: us, down_speed: ds, up_total: up, down_total: down });
    }
}

#[derive(Serialize, Clone)]
struct PingEvent {
    id: String,
    ms: Option<u32>,
}

/// TCP-задержка до серверов. Для UDP-протоколов (Hysteria2, TUIC) замер не делается.
pub async fn ping_all(app: AppHandle) {
    let servers = { app.state::<AppState>().data.lock().unwrap().servers.clone() };
    let sem = Arc::new(tokio::sync::Semaphore::new(16));
    let mut tasks = vec![];
    for s in servers {
        let app = app.clone();
        let sem = sem.clone();
        tasks.push(tauri::async_runtime::spawn(async move {
            let _permit = sem.acquire().await;
            let ms = if matches!(s.protocol.as_str(), "hysteria2" | "tuic" | "wireguard") || s.address.is_empty() {
                None
            } else {
                let t = Instant::now();
                match tokio::time::timeout(
                    Duration::from_secs(4),
                    tokio::net::TcpStream::connect((s.address.as_str(), s.port)),
                )
                .await
                {
                    Ok(Ok(_)) => Some(t.elapsed().as_millis().max(1) as u32),
                    _ => None,
                }
            };
            app.state::<AppState>().pings.lock().unwrap().insert(s.id.clone(), ms);
            let _ = app.emit("ping", PingEvent { id: s.id, ms });
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    let _ = app.emit("ping-done", ());
}
