mod runner;
mod state;
mod sys;
mod update;

#[cfg(target_os = "android")]
mod android;

#[cfg(windows)]
mod wfp;

use serde::Serialize;
use serde_json::{json, Value};
use state::*;
use std::time::Duration;
use update::{check_update, install_update, remember_update, take_update_changelog};
#[cfg(not(mobile))]
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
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
    #[cfg(windows)]
    let kill_switch_active = st.wfp.lock().unwrap().is_some();
    #[cfg(not(windows))]
    let kill_switch_active = false;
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
        "kill_switch_active": kill_switch_active,
        "version": env!("CARGO_PKG_VERSION"),
        "core_version": sys::CORE_VERSION,
        "platform": std::env::consts::OS,
        // Время установленной сборки: по нему UI понимает, применено ли
        // сохранённое обязательное обновление после перезапуска.
        "build_time": update::current_build_time(),
    })
}

/// Включить/выключить WFP kill switch. Ошибка возвращается в UI: настройка
/// не должна выглядеть включённой, если фильтры не встали.
#[cfg(windows)]
fn set_wfp_enabled(app: &AppHandle, st: &AppState, enable: bool) -> Result<(), String> {
    let mut guard = st.wfp.lock().unwrap();
    if enable {
        if guard.is_none() {
            *guard = Some(wfp::KillSwitch::enable()?);
            drop(guard);
            push_log(
                app,
                st,
                "Kill switch WFP: включён (разрешены Vela, loopback, TUN, DHCP и NDP)",
            );
        }
    } else if let Some(ks) = guard.take() {
        drop(ks);
        drop(guard);
        push_log(app, st, "Kill switch WFP: выключен");
    }
    Ok(())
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

/// P1 QR-импорт: декодировать QR-изображение и передать содержимое в обычный `import_text`.
#[tauri::command]
async fn import_qr_image(app: AppHandle, data: Vec<u8>) -> Result<ImportResult, String> {
    let text = decode_qr_image(&data)?;
    import_text(app, text).await
}

fn decode_qr_image(data: &[u8]) -> Result<String, String> {
    let img = image::load_from_memory(data).map_err(|e| format!("Изображение QR: {e}"))?;
    let mut prepared = rqrr::PreparedImage::prepare(img.to_luma8());
    for grid in prepared.detect_grids() {
        if let Ok((_, content)) = grid.decode() {
            let text = content.trim().to_string();
            if !text.is_empty() { return Ok(text); }
        }
    }
    Err("QR-код не найден".into())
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
#[allow(unused_mut)]
async fn set_settings(app: AppHandle, mut settings: Settings) -> Result<(), String> {
    // На не-Windows системного прокси нет: не сохраняем нерабочий режим.
    #[cfg(target_os = "android")]
    if settings.mode == vpn_core::Mode::System {
        // На Android системный прокси заменяет настоящий VPN.
        settings.mode = vpn_core::Mode::Tun;
    }
    #[cfg(all(not(windows), not(target_os = "android")))]
    if settings.mode != vpn_core::Mode::Proxy {
        settings.mode = vpn_core::Mode::Proxy;
    }
    settings.validate()?;
    let old_kill_switch = {
        let st = app.state::<AppState>();
        let value = st.data.lock().unwrap().settings.kill_switch;
        value
    };
    // Сначала применяем WFP, потом сохраняем настройку: если нет прав
    // администратора, UI не должен показывать включённый kill switch.
    #[cfg(windows)]
    if old_kill_switch != settings.kill_switch {
        let st = app.state::<AppState>();
        set_wfp_enabled(&app, &st, settings.kill_switch)?;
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

/// UI нашёл обязательное обновление: `runner::connect` блокирует подключение
/// (в том числе из трея), пока флаг не снят после установки новой сборки.
#[tauri::command]
fn set_update_required(state: State<AppState>, required: bool) {
    state
        .update_required
        .store(required, std::sync::atomic::Ordering::SeqCst);
}

/// Android per-app split tunneling: выбор пакетов.
#[cfg(target_os = "android")]
#[tauri::command]
fn installed_apps() -> Vec<android::AndroidApp> {
    android::installed_apps()
}

#[cfg(not(target_os = "android"))]
#[tauri::command]
fn installed_apps() -> Vec<serde_json::Value> {
    Vec::new()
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

/// Как часто обновлять подписки в фоне (дополнительно к обновлению при запуске и вручную).
const SUBSCRIPTION_UPDATE_INTERVAL_SECS: u64 = 3600;

async fn update_all_subscriptions(app: &AppHandle) {
    let subs: Vec<String> = app
        .state::<AppState>()
        .data
        .lock()
        .unwrap()
        .subscriptions
        .iter()
        .map(|s| s.id.clone())
        .collect();
    for id in subs {
        let url = app
            .state::<AppState>()
            .data
            .lock()
            .unwrap()
            .subscriptions
            .iter()
            .find(|s| s.id == id)
            .map(|s| s.url.clone());
        if let Some(url) = url {
            if import_subscription(app, &url, Some(id)).await.is_ok() {
                let _ = app.emit("changed", ());
            }
        }
    }
}

// ───────────────────────── окно, трей, запуск ─────────────────────────

#[cfg(not(mobile))]
fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        #[cfg(not(mobile))]
        {
            let _ = w.unminimize();
        }
        let _ = w.set_focus();
    }
}

#[cfg(not(mobile))]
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

#[cfg(not(mobile))]
fn quit(app: &AppHandle) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        runner::disconnect(&app).await;
        #[cfg(windows)]
        {
            let st = app.state::<AppState>();
            let ks = st.wfp.lock().unwrap().take();
            drop(ks);
        }
        app.exit(0);
    });
}

#[cfg(mobile)]
fn build_tray(_app: &AppHandle) -> tauri::Result<()> {
    // Android/iOS не используют Windows/system tray; статус показывать через UI/notifications.
    Ok(())
}

#[cfg(not(mobile))]
fn build_tray(app: &AppHandle) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "Открыть", true, None::<&str>)?;
    let toggle = MenuItem::with_id(app, "toggle", "Подключить / отключить", true, None::<&str>)?;
    let exit = MenuItem::with_id(app, "exit", "Выйти", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &toggle, &exit])?;
    let mut b = TrayIconBuilder::new()
        .tooltip("Vela")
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

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = tauri::Builder::default()
        .setup(|app| {
            let dir = state::data_dir(app.handle())?;
            std::fs::create_dir_all(&dir)?;
            // Android сам держит один процесс; блокировка файла мешала бы
            // открыть Activity заново, пока VPN-сервис живёт в фоне.
            #[cfg(not(target_os = "android"))]
            {
                let instance_lock = match sys::acquire_single_instance(&dir) {
                    Ok(f) => f,
                    Err(_) => {
                        // Второй процесс не может показать чужое окно. Просим
                        // уже запущенную копию сделать это и выходим.
                        sys::request_show_window(&dir);
                        app.handle().exit(0);
                        return Ok(());
                    }
                };
                app.manage(instance_lock);
                // Флаг от уже завершившейся копии не должен показывать окно
                // при автозапуске с --minimized.
                let _ = sys::take_show_window_request(&dir);
            }
            // Если прошлый запуск завершился аварийно, вернём прокси,
            // который был до Vela. Чужой прокси не трогаем.
            sys::recover_system_proxy(&dir);
            app.manage(AppState::new(dir));
            #[cfg(windows)]
            {
                let st = app.state::<AppState>();
                if st.data.lock().unwrap().settings.kill_switch {
                    if let Err(e) = set_wfp_enabled(app.handle(), &st, true) {
                        push_log(
                            app.handle(),
                            &st,
                            format!("Kill switch WFP не включён: {e}"),
                        );
                    }
                }
            }
            #[cfg(target_os = "android")]
            android::set_app(app.handle().clone());
            build_tray(app.handle())?;

            let minimized = std::env::args().any(|a| a == "--minimized");
            if minimized {
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.hide();
                }
            }

let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                // обновить подписки в фоне при запуске
                update_all_subscriptions(&handle).await;
                let auto = handle.state::<AppState>().data.lock().unwrap().settings.connect_on_start;
                if auto {
                    let _ = runner::connect(&handle).await;
                }
            });

            // периодическое автообновление подписок
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(SUBSCRIPTION_UPDATE_INTERVAL_SECS));
                interval.tick().await; // пропустить immediate-тик; стартовое обновление уже выше
                loop {
                    interval.tick().await;
                    update_all_subscriptions(&handle).await;
                }
            });

            // Второй запуск (например, ярлык при скрытом в трее окне) просит
            // показать окно через файл-флаг: окно принадлежит этому процессу.
            #[cfg(not(mobile))]
            {
                let handle = app.handle().clone();
                let show_dir = app.state::<AppState>().dir.clone();
                tauri::async_runtime::spawn(async move {
                    loop {
                        tokio::time::sleep(Duration::from_millis(700)).await;
                        if sys::take_show_window_request(&show_dir) {
                            show_main(&handle);
                        }
                    }
                });
            }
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
            import_qr_image,
            add_manual_proxy,
            refresh_subscription,
            delete_subscription,
            delete_server,
            select_server,
            set_settings,
            connect,
            disconnect,
            set_update_required,
            installed_apps,
            ping_all,
            get_logs,
            clear_logs,
            check_update,
            install_update,
            remember_update,
            take_update_changelog
        ])
        .build(tauri::generate_context!())
        .expect("ошибка запуска приложения");

    app.run(|_app, _event| {
        // Динамическая WFP-сессия и так исчезнет вместе с процессом, но при
        // штатном выходе снимаем фильтры сразу, не оставляя окно блокировки.
        #[cfg(windows)]
        if let tauri::RunEvent::Exit = _event {
            if let Some(st) = _app.try_state::<AppState>() {
                let ks = st.wfp.lock().unwrap().take();
                drop(ks);
            }
        }
    });
}
