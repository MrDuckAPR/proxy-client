//! Запуск/остановка собственного Rust-ядра, статистика трафика, проверка задержки.

use crate::state::*;
use crate::sys;
use serde::Serialize;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, Manager};
use vpn_core::engine;
use vpn_core::{Mode, Server, Settings};

pub async fn connect(app: &AppHandle) -> Result<(), String> {
    let st = app.state::<AppState>();

    // Обязательное обновление: не даём пользоваться VPN в старой сборке.
    // Проверка здесь, а не только в UI, закрывает и путь через трей.
    if st.update_required.load(SeqCst) {
        let e = "Сначала установите обязательное обновление Vela";
        set_status(app, &st, "error", e);
        return Err(e.into());
    }

    let (server, settings) = {
        let d = st.data.lock().unwrap();
        let sel = d
            .selected
            .clone()
            .and_then(|id| d.servers.iter().find(|s| s.id == id).cloned());
        (sel.or_else(|| d.servers.first().cloned()), d.settings.clone())
    };
    let mut server = server.ok_or("Сначала добавьте сервер")?;

    // P2 health-check: TCP ping всех серверов и выбор лучшего для этого подключения.
    if settings.auto_select_best {
        let all = {
            let d = st.data.lock().unwrap();
            d.servers.clone()
        };
        if all.len() > 1 {
            ping_all(app.clone()).await;
            let pings = st.pings.lock().unwrap();
            if let Some(best) = all.iter()
                .filter_map(|s| pings.get(&s.id).and_then(|p| *p).map(|ms| (s.clone(), ms)))
                .min_by_key(|(_, ms)| *ms)
                .map(|(s, _)| s)
            {
                server = best;
            }
        }
    }

    let mut run = st.run.lock().await;
    let current_state = st.status.lock().unwrap().state;

    // Движок уже запущен. Это защита от рассинхрона статуса (например, после
    // переключения режима): не поднимаем второй listener, а честно показываем
    // «Подключено». Если режим изменился — ниже остановим старый движок.
    if let Some(existing) = run.as_ref() {
        if existing.mode == settings.mode {
            if current_state != "connected" {
                push_log(app, &st, "— статус синхронизирован с работающим ядром");
                set_status(app, &st, "connected", server.name.clone());
            }
            return Ok(());
        }
    }

    let mut stopped_old = false;
    if let Some(old) = run.take() {
        st.generation.fetch_add(1, SeqCst);
        let system_proxy = old.system_proxy;
        match old.engine {
            RunningEngine::Proxy(engine) => engine.stop().await,
            RunningEngine::Tun(tun) => tun.stop().await,
        }
        if let Some(backup) = system_proxy {
            sys::restore_system_proxy(backup);
            sys::remove_proxy_marker(&st.dir);
        }
        stopped_old = true;
        push_log(app, &st, "— прошлое ядро остановлено перед сменой режима");
    }

    if !stopped_old {
        // Android TUN живёт в отдельном процессе `:vpn` и не имеет Running
        // в UI-процессе. Статус connected + режим TUN — это и есть живой VPN.
        #[cfg(target_os = "android")]
        {
            if settings.mode == Mode::Tun && current_state == "connected" {
                return Ok(());
            }
            if settings.mode != Mode::Tun && current_state == "connected" {
                crate::android::stop_vpn();
            }
        }
    }

    // Android: настоящий VpnService, запрос разрешения и TUN в Rust.
    #[cfg(target_os = "android")]
    if settings.mode == Mode::Tun {
        set_status(app, &st, "connecting", "Открываем системный запрос VPN…");
        if let Err(e) = crate::android::start_vpn(&server, &settings) {
            set_status(app, &st, "error", e.clone());
            return Err(e);
        }
        return Ok(());
    }

    set_status(app, &st, "connecting", "Подключаем…");
    match start(app, &st, server, settings).await {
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

async fn start(
    app: &AppHandle,
    st: &AppState,
    server: Server,
    settings: Settings,
) -> Result<Running, String> {
    #[cfg(not(any(target_os = "android", windows)))]
    if settings.mode == Mode::Tun {
        return Err(
            "TUN-режим в Rust-ядре пока не реализован на этой платформе. Выберите «Системный прокси» или «Только локальный прокси»."
                .into(),
        );
    }

    let log_app = app.clone();
    let log: engine::LogFn = Arc::new(move |line| {
        let st = log_app.state::<AppState>();
        push_log(&log_app, &st, line);
    });

    let mut system_proxy = None;
    let running_engine;
    let stats;

    #[cfg(windows)]
    let windows_tun = settings.mode == Mode::Tun;
    #[cfg(not(windows))]
    let windows_tun = false;

    if windows_tun {
        #[cfg(windows)]
        {
            let tun = engine::start_tun_windows(server.clone(), settings.clone(), log.clone()).await?;
            // Wintun пересоздаёт адаптер, поэтому permit-фильтр по LUID
            // обновляем после каждого подключения, пока идёт WFP-проверка.
            let (wfp_on, wfp_result) = {
                let mut guard = st.wfp.lock().unwrap();
                match guard.as_mut() {
                    Some(ks) => (true, ks.set_tun_interface()),
                    None => (false, Ok(())),
                }
            };
            if let Err(e) = wfp_result {
                tun.stop().await;
                return Err(e);
            }
            if wfp_on {
                push_log(app, st, "Kill switch WFP: разрешён трафик через TUN");
            }
            stats = tun.stats.clone();
            running_engine = RunningEngine::Tun(tun);
        }
        #[cfg(not(windows))]
        { unreachable!() }
    } else {
        let engine = engine::start(server.clone(), settings.clone(), log).await?;
        if settings.mode == Mode::System {
            match sys::set_system_proxy(settings.mixed_port, &st.dir) {
                Ok(backup) => system_proxy = Some(backup),
                Err(e) => {
                    engine.stop().await;
                    return Err(e);
                }
            }
        }
        stats = engine.stats.clone();
        running_engine = RunningEngine::Proxy(engine);
    }

    push_log(
        app,
        st,
        format!(
            "— запуск: {} ({}), режим {:?}, порт {}",
            server.name, server.protocol, settings.mode, settings.mixed_port
        ),
    );
    set_status(app, st, "connected", server.name.clone());

    let gen = st.generation.fetch_add(1, SeqCst) + 1;
    let traffic_app = app.clone();
    tauri::async_runtime::spawn(async move {
        traffic_loop(traffic_app, stats, gen).await;
    });

    Ok(Running {
        engine: running_engine,
        system_proxy,
        mode: settings.mode,
    })
}

pub async fn disconnect(app: &AppHandle) {
    let st = app.state::<AppState>();
    #[cfg(target_os = "android")]
    crate::android::stop_vpn();
    let mut run = st.run.lock().await;
    if let Some(r) = run.take() {
        st.generation.fetch_add(1, SeqCst);
        let system_proxy = r.system_proxy;
        match r.engine {
            RunningEngine::Proxy(engine) => engine.stop().await,
            RunningEngine::Tun(tun) => tun.stop().await,
        }
        if let Some(backup) = system_proxy {
            sys::restore_system_proxy(backup);
            sys::remove_proxy_marker(&st.dir);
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

async fn traffic_loop(app: AppHandle, stats: Arc<engine::Stats>, gen: u64) {
    let mut last: Option<(u64, u64, Instant)> = None;
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let st = app.state::<AppState>();
        if st.generation.load(SeqCst) != gen {
            break;
        }
        let up = stats.up();
        let down = stats.down();
        let now = Instant::now();
        let (up_speed, down_speed) = match last {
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
        let _ = app.emit(
            "traffic",
            Traffic {
                up_speed,
                down_speed,
                up_total: up,
                down_total: down,
            },
        );
    }
}

#[derive(Serialize, Clone)]
struct PingEvent {
    id: String,
    ms: Option<u32>,
}

/// TCP-задержка до серверов. Для UDP/QUIC-протоколов замер не делается.
pub async fn ping_all(app: AppHandle) {
    let servers = {
        app.state::<AppState>()
            .data
            .lock()
            .unwrap()
            .servers
            .clone()
    };
    let sem = Arc::new(tokio::sync::Semaphore::new(16));
    let mut tasks = vec![];
    for s in servers {
        let app = app.clone();
        let sem = sem.clone();
        tasks.push(tauri::async_runtime::spawn(async move {
            let _permit = sem.acquire().await;
            let ms = if matches!(s.protocol.as_str(), "hysteria2" | "tuic" | "wireguard")
                || s.address.is_empty()
            {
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
            app.state::<AppState>()
                .pings
                .lock()
                .unwrap()
                .insert(s.id.clone(), ms);
            let _ = app.emit("ping", PingEvent { id: s.id, ms });
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    let _ = app.emit("ping-done", ());
}
