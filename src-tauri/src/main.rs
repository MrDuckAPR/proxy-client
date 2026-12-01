#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod runner;
mod state;
mod sys;

use serde::Serialize;
use serde_json::{json, Value};
use state::*;
use std::time::Duration;
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, State, WindowEvent,
};
use vpn_core::{is_subscription_url, parse_text, Server, Settings};

// ───────────────────────── подписки ─────────────────────────

struct Fetched {
    text: String,
    title: Option<String>,
    upload: u64,
    download: u64,
    total: u64,
    expire: u64,
}

async fn fetch_subscription(url: &str) -> Result<Fetched, String> {
    let client = reqwest::Client::builder()
        .user_agent("v2rayN/7.0 ProxyClient/0.1")
        .timeout(Duration::from_secs(25))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client.get(url).send().await.map_err(|e| format!("не удалось скачать подписку: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("сервер подписки ответил {}", resp.status()));
    }
    let h = resp.headers().clone();
    let mut f = Fetched { text: String::new(), title: None, upload: 0, download: 0, total: 0, expire: 0 };
    if let Some(t) = h.get("profile-title").and_then(|v| v.to_str().ok()) {
        let t = t.trim();
        if !t.is_empty() && !t.starts_with("base64:") {
            f.title = Some(t.to_string());
        }
    }
    if let Some(info) = h.get("subscription-userinfo").and_then(|v| v.to_str().ok()) {
        for part in info.split(';') {
            if let Some((k, v)) = part.trim().split_once('=') {
                let n = v.trim().parse::<u64>().unwrap_or(0);
                match k.trim() {
                    "upload" => f.upload = n,
                    "download" => f.download = n,
                    "total" => f.total = n,
                    "expire" => f.expire = n,
                    _ => {}
                }
            }
        }
    }
    f.text = resp.text().await.map_err(|e| format!("не удалось прочитать ответ: {e}"))?;
    Ok(f)
}

fn host_of(url: &str) -> String {
    url.split("://").nth(1).unwrap_or(url).split(['/', '?']).next().unwrap_or(url).to_string()
}

#[derive(Serialize)]
struct ImportResult {
    added: usize,
    errors: Vec<String>,
    message: String,
}

/// Добавить серверы без дублей. Возвращает, сколько новых.
fn add_servers(st: &AppState, servers: Vec<Server>, sub: Option<String>) -> usize {
    let mut d = st.data.lock().unwrap();
    let mut n = 0;
    for mut s in servers {
        s.subscription = sub.clone();
        if !d.servers.iter().any(|x| x.id == s.id) {
            if d.selected.is_none() {
                d.selected = Some(s.id.clone());
            }
            d.servers.push(s);
            n += 1;
        }
    }
    n
}

async fn import_subscription(app: &AppHandle, url: &str, known_id: Option<String>) -> Result<ImportResult, String> {
    let f = fetch_subscription(url).await?;
    let rep = parse_text(&f.text);
    if rep.servers.is_empty() {
        let why = rep.errors.first().cloned().unwrap_or_else(|| "в подписке нет серверов".into());
        return Err(format!("Подписка не содержит подходящих серверов: {why}"));
    }
    let st = app.state::<AppState>();
    let id = known_id.unwrap_or_else(|| hash_id(url));
    let count = rep.servers.len();
    {
        let mut d = st.data.lock().unwrap();
        d.servers.retain(|s| s.subscription.as_deref() != Some(id.as_str()));
        let sel_ok = d.selected.as_ref().map(|sel| d.servers.iter().any(|s| &s.id == sel)).unwrap_or(false);
        if !sel_ok {
            d.selected = None;
        }
        let name = f.title.clone().or_else(|| d.subscriptions.iter().find(|s| s.id == id).map(|s| s.name.clone())).unwrap_or_else(|| host_of(url));
        let sub = Subscription {
            id: id.clone(),
            name,
            url: url.to_string(),
            updated: now(),
            upload: f.upload,
            download: f.download,
            total: f.total,
            expire: f.expire,
        };
        if let Some(x) = d.subscriptions.iter_mut().find(|s| s.id == id) {
            *x = sub;
        } else {
            d.subscriptions.push(sub);
        }
    }
    add_servers(&st, rep.servers, Some(id));
    st.save();
    Ok(ImportResult {
        added: count,
        errors: rep.errors,
        message: format!("Подписка обновлена: {count} серв."),
    })
}

// ───────────────────────── команды ─────────────────────────

#[tauri::command]
fn snapshot(st: State<'_, AppState>) -> Value {
    let d = st.data.lock().unwrap();
    let pings = st.pings.lock().unwrap();
    let servers: Vec<Value> = d
        .servers
        .iter()
        .map(|s| {
            json!({
                "id": s.id, "name": s.name, "protocol": s.protocol, "address": s.address,
                "port": s.port, "subscription": s.subscription,
                "ping": pings.get(&s.id).cloned().flatten(),
                "pinged": pings.contains_key(&s.id),
            })
        })
        .collect();
    json!({
        "servers": servers,
        "subscriptions": d.subscriptions,
        "selected": d.selected,
        "settings": d.settings,
        "status": *st.status.lock().unwrap(),
        "version": env!("CARGO_PKG_VERSION"),
        "core_version": sys::CORE_VERSION,
    })
}

#[tauri::command]
async fn import_text(app: AppHandle, text: String) -> Result<ImportResult, String> {
    let t = text.trim().to_string();
    if t.is_empty() {
        return Err("Вставьте ссылку на сервер, подписку или конфиг".into());
    }
    if is_subscription_url(&t) {
        return import_subscription(&app, &t, None).await;
    }
    let rep = parse_text(&t);
    let st = app.state::<AppState>();
    let n = add_servers(&st, rep.servers.clone(), None);
    st.save();
    if rep.servers.is_empty() {
        let why = rep.errors.first().cloned().unwrap_or_else(|| "ничего не распознано".into());
        return Err(format!("Не удалось добавить: {why}"));
    }
    let dup = rep.servers.len() - n;
    let mut message = format!("Добавлено серверов: {n}");
    if dup > 0 {
        message.push_str(&format!(" (уже были: {dup})"));
    }
    Ok(ImportResult { added: n, errors: rep.errors, message })
}

#[tauri::command]
fn add_manual_proxy(
    app: AppHandle,
    kind: String,
    host: String,
    port: u16,
    login: String,
    password: String,
    name: String,
) -> Result<String, String> {
    let server = vpn_core::manual_proxy(&kind, &host, port, login.trim(), &password, &name)?;
    let st = app.state::<AppState>();
    let n = add_servers(&st, vec![server], None);
    st.save();
    Ok(if n > 0 { "Прокси добавлен".into() } else { "Такой прокси уже есть в списке".into() })
}

#[tauri::command]
async fn refresh_subscription(app: AppHandle, id: String) -> Result<ImportResult, String> {
    let url = {
        let st = app.state::<AppState>();
        let d = st.data.lock().unwrap();
        d.subscriptions.iter().find(|s| s.id == id).map(|s| s.url.clone())
    };
    let url = url.ok_or("Подписка не найдена")?;
    import_subscription(&app, &url, Some(id)).await
}

#[tauri::command]
fn delete_subscription(st: State<'_, AppState>, id: String) {
    {
        let mut d = st.data.lock().unwrap();
        d.servers.retain(|s| s.subscription.as_deref() != Some(id.as_str()));
        d.subscriptions.retain(|s| s.id != id);
        let ok = d.selected.as_ref().map(|sel| d.servers.iter().any(|s| &s.id == sel)).unwrap_or(false);
        if !ok {
            d.selected = d.servers.first().map(|s| s.id.clone());
        }
    }
    st.save();
}

#[tauri::command]
fn delete_server(st: State<'_, AppState>, id: String) {
    {
        let mut d = st.data.lock().unwrap();
        d.servers.retain(|s| s.id != id);
        if d.selected.as_deref() == Some(id.as_str()) {
            d.selected = d.servers.first().map(|s| s.id.clone());
        }
    }
    st.pings.lock().unwrap().remove(&id);
    st.save();
}

#[tauri::command]
async fn select_server(app: AppHandle, id: String) -> Result<(), String> {
    let was_connected = {
        let st = app.state::<AppState>();
        {
            let mut d = st.data.lock().unwrap();
            if !d.servers.iter().any(|s| s.id == id) {
                return Err("Сервер не найден".into());
            }
            d.selected = Some(id);
        }
        st.save();
        let connected = st.status.lock().unwrap().state == "connected";
        connected
    };
    if was_connected {
        runner::disconnect(&app).await;
        runner::connect(&app).await?;
    }
    Ok(())
}

#[tauri::command]
async fn set_settings(app: AppHandle, settings: Settings) -> Result<(), String> {
    if settings.mixed_port < 1024 {
        return Err("Порт должен быть от 1024 до 65535".into());
    }
    let autostart_changed = {
        let st = app.state::<AppState>();
        let mut d = st.data.lock().unwrap();
        let ch = d.settings.autostart != settings.autostart;
        d.settings = settings.clone();
        ch
    };
    app.state::<AppState>().save();
    if autostart_changed {
        sys::set_autostart(settings.autostart)?;
    }
    Ok(())
}

#[tauri::command]
async fn connect(app: AppHandle) -> Result<(), String> {
    runner::connect(&app).await
}

#[tauri::command]
async fn disconnect(app: AppHandle) {
    runner::disconnect(&app).await
}

#[tauri::command]
async fn ping_all(app: AppHandle) {
    runner::ping_all(app).await
}

#[tauri::command]
fn get_logs(st: State<'_, AppState>) -> Vec<String> {
    st.logs.lock().unwrap().iter().cloned().collect()
}

#[tauri::command]
fn clear_logs(st: State<'_, AppState>) {
    st.logs.lock().unwrap().clear();
}

// ───────────────────────── окно, трей, запуск ─────────────────────────

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

fn toggle_connection(app: &AppHandle) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let connected = app.state::<AppState>().status.lock().unwrap().state == "connected";
        if connected {
            runner::disconnect(&app).await;
        } else {
            let _ = runner::connect(&app).await;
        }
    });
}

fn quit(app: &AppHandle) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        runner::disconnect(&app).await;
        app.exit(0);
    });
}

fn build_tray(app: &AppHandle) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "Открыть", true, None::<&str>)?;
    let toggle = MenuItem::with_id(app, "toggle", "Подключить / отключить", true, None::<&str>)?;
    let exit = MenuItem::with_id(app, "exit", "Выйти", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &toggle, &exit])?;
    let mut b = TrayIconBuilder::new()
        .tooltip("Proxy Client")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, ev| match ev.id.as_ref() {
            "open" => show_main(app),
            "toggle" => toggle_connection(app),
            "exit" => quit(app),
            _ => {}
        })
        .on_tray_icon_event(|tray, ev| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = ev {
                show_main(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        b = b.icon(icon.clone());
    }
    b.build(app)?;
    Ok(())
}

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            let dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&dir)?;
            app.manage(AppState::new(dir));
            build_tray(app.handle())?;

            let minimized = std::env::args().any(|a| a == "--minimized");
            if minimized {
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.hide();
                }
            }

            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                // обновить подписки в фоне
                let subs: Vec<String> = handle
                    .state::<AppState>()
                    .data
                    .lock()
                    .unwrap()
                    .subscriptions
                    .iter()
                    .map(|s| s.id.clone())
                    .collect();
                for id in subs {
                    let url = handle
                        .state::<AppState>()
                        .data
                        .lock()
                        .unwrap()
                        .subscriptions
                        .iter()
                        .find(|s| s.id == id)
                        .map(|s| s.url.clone());
                    if let Some(url) = url {
                        if import_subscription(&handle, &url, Some(id)).await.is_ok() {
                            let _ = handle.emit("changed", ());
                        }
                    }
                }
                let auto = handle.state::<AppState>().data.lock().unwrap().settings.connect_on_start;
                if auto {
                    let _ = runner::connect(&handle).await;
                }
            });
            Ok(())
        })
        .on_window_event(|w, ev| {
            // крестик прячет окно в трей; выход — через меню трея
            if let WindowEvent::CloseRequested { api, .. } = ev {
                api.prevent_close();
                let _ = w.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            snapshot,
            import_text,
            add_manual_proxy,
            refresh_subscription,
            delete_subscription,
            delete_server,
            select_server,
            set_settings,
            connect,
            disconnect,
            ping_all,
            get_logs,
            clear_logs
        ])
        .run(tauri::generate_context!())
        .expect("ошибка запуска приложения");
}
