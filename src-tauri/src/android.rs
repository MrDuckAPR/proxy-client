//! Мост Android ↔ Rust.
//!
//! VPN-сервис живёт в отдельном процессе `:vpn`: там создаётся TUN и работает
//! Rust-netstack. UI-процесс (Tauri) не держит TUN, поэтому может спокойно
//! завершаться и открываться заново. Состояние сервис пишет в общий файл,
//! а UI опрашивает его через `VpnBridge.status`.

#![cfg(target_os = "android")]

use crate::state::{set_status, AppState};
use jni::objects::{JClass, JObject, JString, JValue};
use jni::{JNIEnv, JavaVM};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, Manager};
use vpn_core::engine::{self, TunHandle};
use vpn_core::{Server, Settings};

static APP: OnceLock<AppHandle> = OnceLock::new();
/// TUN существует только в процессе `:vpn`.
static TUN: Mutex<Option<TunHandle>> = Mutex::new(None);
static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
/// Последний применённый снимок статуса: не дублируем события UI.
static LAST_SAMPLE: Mutex<Option<(u64, u64, u64)>> = Mutex::new(None);
static LAST_STATUS: Mutex<Option<(String, String)>> = Mutex::new(None);
static LAST_TRAFFIC: Mutex<Option<(u64, u64, Instant)>> = Mutex::new(None);
/// После явного disconnect игнорируем старый connected/connecting-heartbeat из `:vpn`.
static IGNORE_CONNECTED_UNTIL: Mutex<Option<Instant>> = Mutex::new(None);
/// Когда UI попросил запустить VPN. Нужен, чтобы старый файл `disconnected`
/// не перебивал «Подключаем…», пока сервис ещё не записал новый статус.
static STARTED_AT_MS: Mutex<u64> = Mutex::new(0);

/// Вызывается из Tauri setup в UI-процессе.
pub fn set_app(app: AppHandle) {
    if APP.set(app).is_ok() {
        spawn_status_poller();
    }
}

fn runtime() -> &'static tokio::runtime::Runtime {
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .thread_name("vpn-tun")
            .build()
            .expect("не удалось создать runtime для VPN")
    })
}

#[derive(Serialize)]
struct VpnConfig<'a> {
    server: &'a Server,
    settings: &'a Settings,
}

/// Попросить Kotlin запустить VpnService в процессе `:vpn` (при необходимости
/// показать системный запрос разрешения). Возвращается сразу; статус придёт
/// через общий файл.
pub fn start_vpn(server: &Server, settings: &Settings) -> Result<(), String> {
    let config = serde_json::to_string(&VpnConfig { server, settings })
        .map_err(|e| format!("конфиг VPN: {e}"))?;
    *IGNORE_CONNECTED_UNTIL.lock().unwrap() = None;
    *STARTED_AT_MS.lock().unwrap() = now_ms();
    call_kotlin(|env, context, class| {
        let jconfig = env.new_string(&config).map_err(|e| e.to_string())?;
        env.call_static_method(
            class,
            "start",
            "(Landroid/content/Context;Ljava/lang/String;)V",
            &[JValue::Object(context), JValue::Object(&jconfig)],
        )
        .map(|_| ())
        .map_err(|e| format!("VpnBridge.start: {e}"))
    })
}

/// Остановить VpnService. TUN и движок завершатся в процессе `:vpn`.
pub fn stop_vpn() {
    let _ = call_kotlin(|env, context, class| {
        env.call_static_method(
            class,
            "stop",
            "(Landroid/content/Context;)V",
            &[JValue::Object(context)],
        )
        .map(|_| ())
        .map_err(|e| e.to_string())
    });
    // Следующий опрос увидит disconnected, но интерфейс не должен ждать.
    *IGNORE_CONNECTED_UNTIL.lock().unwrap() = Some(Instant::now() + Duration::from_millis(2000));
    *STARTED_AT_MS.lock().unwrap() = 0;
    if let Some(app) = APP.get() {
        let st = app.state::<AppState>();
        set_status(app, &st, "disconnected", "");
    }
    *LAST_STATUS.lock().unwrap() = None;
    *LAST_SAMPLE.lock().unwrap() = None;
    *LAST_TRAFFIC.lock().unwrap() = None;
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AndroidApp {
    pub name: String,
    pub package: String,
}

/// Android per-app split tunneling: установленные приложения для выбора в UI.
pub fn installed_apps() -> Vec<AndroidApp> {
    let result = call_kotlin_value(|env, context, class| {
        let value = env
            .call_static_method(
                class,
                "installedApps",
                "(Landroid/content/Context;)Ljava/lang/String;",
                &[JValue::Object(context)],
            )
            .and_then(|v| v.l())
            .map_err(|e| format!("VpnBridge.installedApps: {e}"))?;
        if value.is_null() {
            return Ok(Vec::new());
        }
        let text: String = env
            .get_string(&JString::from(value))
            .map_err(|e| e.to_string())?
            .into();
        serde_json::from_str(&text).map_err(|e| e.to_string())
    });
    result.unwrap_or_default()
}

/// Открыть системный установщик скачанного APK.
pub fn install_apk(path: &str) -> Result<(), String> {
    call_kotlin(|env, context, class| {
        let jpath = env.new_string(path).map_err(|e| e.to_string())?;
        env.call_static_method(
            class,
            "installApk",
            "(Landroid/content/Context;Ljava/lang/String;)V",
            &[JValue::Object(context), JValue::Object(&jpath)],
        )
        .map(|_| ())
        .map_err(|e| format!("VpnBridge.installApk: {e}"))
    })
}

/// `lastUpdateTime` установленного APK в миллисекундах.
pub fn installed_at() -> u64 {
    let result = call_kotlin_value(|env, context, class| {
        env.call_static_method(
            class,
            "installedAt",
            "(Landroid/content/Context;)J",
            &[JValue::Object(context)],
        )
        .and_then(|v| v.j())
        .map(|v| v.max(0) as u64)
        .map_err(|e| format!("VpnBridge.installedAt: {e}"))
    });
    result.unwrap_or(0)
}

fn call_kotlin<F>(f: F) -> Result<(), String>
where
    F: FnOnce(&mut JNIEnv<'_>, &JObject<'_>, &JClass<'_>) -> Result<(), String>,
{
    call_kotlin_value(f)
}

fn call_kotlin_value<T, F>(f: F) -> Result<T, String>
where
    F: FnOnce(&mut JNIEnv<'_>, &JObject<'_>, &JClass<'_>) -> Result<T, String>,
{
    let ctx = ndk_context::android_context();
    let vm = unsafe { JavaVM::from_raw(ctx.vm().cast()) }
        .map_err(|e| format!("JavaVM: {e}"))?;
    let mut env = vm
        .attach_current_thread()
        .map_err(|e| format!("JNI attach: {e}"))?;
    let context = unsafe { JObject::from_raw(ctx.context().cast()) };
    let class = app_class(&mut env, &context, "dev.apostol.proxyclient.VpnBridge")?;
    f(&mut env, &context, &class)
}

/// Найти класс приложения с его classloader (FindClass из нативной нити
/// видит только системные классы).
fn app_class<'a>(env: &mut JNIEnv<'a>, context: &JObject<'a>, name: &str) -> Result<JClass<'a>, String> {
    let loader = env
        .call_method(context, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])
        .and_then(|v| v.l())
        .map_err(|e| format!("classloader: {e}"))?;
    let name = env.new_string(name).map_err(|e| e.to_string())?;
    let class = env
        .call_method(
            &loader,
            "loadClass",
            "(Ljava/lang/String;)Ljava/lang/Class;",
            &[JValue::Object(&name)],
        )
        .and_then(|v| v.l())
        .map_err(|e| format!("loadClass: {e}"))?;
    Ok(JClass::from(class))
}

// ───────────────────────── UI-процесс: статус ─────────────────────────

fn spawn_status_poller() {
    let _ = std::thread::Builder::new()
        .name("vpn-status".into())
        .spawn(|| loop {
            std::thread::sleep(Duration::from_millis(1000));
            if APP.get().is_none() {
                break;
            }
            if let Some(raw) = read_service_status() {
                apply_status(&raw);
            }
        });
}

fn read_service_status() -> Option<String> {
    let ctx = ndk_context::android_context();
    let vm = unsafe { JavaVM::from_raw(ctx.vm().cast()) }.ok()?;
    let mut env = vm.attach_current_thread().ok()?;
    let context = unsafe { JObject::from_raw(ctx.context().cast()) };
    let class = app_class(&mut env, &context, "dev.apostol.proxyclient.VpnBridge").ok()?;
    let value = env
        .call_static_method(
            class,
            "status",
            "(Landroid/content/Context;)Ljava/lang/String;",
            &[JValue::Object(&context)],
        )
        .ok()?
        .l()
        .ok()?;
    if value.is_null() {
        return None;
    }
    let text: String = env.get_string(&JString::from(value)).ok()?.into();
    Some(text)
}

#[derive(Deserialize)]
struct ServiceStatus {
    #[serde(default)]
    state: String,
    #[serde(default)]
    server: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    up: u64,
    #[serde(default)]
    down: u64,
    #[serde(default)]
    ts: u64,
}

fn apply_status(raw: &str) {
    let sample: ServiceStatus = match serde_json::from_str(raw) {
        Ok(s) => s,
        Err(_) => return,
    };
    let Some(app) = APP.get().cloned() else {
        return;
    };
    let st = app.state::<AppState>();

    // В режиме «Только порт» в UI-процессе работает локальный прокси.
    // Файл статуса от `:vpn` не должен перебивать его состояние — иначе
    // UI показывал «Отключено» при живом ядре и не давал переподключиться.
    if st.data.lock().unwrap().settings.mode != vpn_core::Mode::Tun {
        return;
    }

    {
        let mut last = LAST_SAMPLE.lock().unwrap();
        let key = (sample.ts, sample.up, sample.down);
        if *last == Some(key) {
            return;
        }
        *last = Some(key);
    }

    let mut state = sample.state.as_str();
    let mut message = if state == "connected" && !sample.server.is_empty() {
        sample.server.clone()
    } else {
        sample.message.clone()
    };

    // Пока сервис ещё стартует, в файле может лежать старый `disconnected`
    // с timestamp до нашего запуска. Не показываем его поверх «Подключаем…».
    if state == "disconnected" {
        let started = *STARTED_AT_MS.lock().unwrap();
        let starting = st.status.lock().unwrap().state == "connecting";
        if starting
            && started > 0
            && sample.ts < started
            && now_ms().saturating_sub(started) < 15_000
        {
            return;
        }
    }

    // Явный disconnect был только что отправлен. Старый connected/connecting
    // heartbeat из :vpn не должен вернуть UI в подключённое состояние.
    if matches!(state, "connected" | "connecting") {
        let suppress = IGNORE_CONNECTED_UNTIL
            .lock()
            .unwrap()
            .map(|until| Instant::now() < until)
            .unwrap_or(false);
        if suppress {
            return;
        }
    }

    // Сервис пишет heartbeat раз в секунду. Если файл давно не обновлялся,
    // значит процесс `:vpn` умер, а не «подключён».
    if state == "connected" && sample.ts > 0 && now_ms().saturating_sub(sample.ts) > 15_000 {
        state = "disconnected";
        message = "VPN-сервис остановлен".into();
    }

    let state: &'static str = match state {
        "connected" => "connected",
        "connecting" => "connecting",
        "error" => "error",
        _ => "disconnected",
    };

    let changed = {
        let mut last = LAST_STATUS.lock().unwrap();
        let next = (state.to_string(), message.clone());
        if *last == Some(next.clone()) {
            false
        } else {
            *last = Some(next);
            true
        }
    };
    if changed {
        set_status(&app, &st, state, message);
    }

    if state == "connected" {
        let now = Instant::now();
        let (up_speed, down_speed) = {
            let mut last = LAST_TRAFFIC.lock().unwrap();
            let speeds = match *last {
                Some((lu, ld, t)) => {
                    let dt = now.duration_since(t).as_secs_f64().max(0.2);
                    (
                        (sample.up.saturating_sub(lu) as f64 / dt) as u64,
                        (sample.down.saturating_sub(ld) as f64 / dt) as u64,
                    )
                }
                None => (0, 0),
            };
            *last = Some((sample.up, sample.down, now));
            speeds
        };
        let _ = app.emit(
            "traffic",
            Traffic {
                up_speed,
                down_speed,
                up_total: sample.up,
                down_total: sample.down,
            },
        );
    } else {
        let was_connected = LAST_TRAFFIC.lock().unwrap().take().is_some();
        if was_connected {
            let _ = app.emit(
                "traffic",
                Traffic { up_speed: 0, down_speed: 0, up_total: 0, down_total: 0 },
            );
        }
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Serialize, Clone)]
struct Traffic {
    up_speed: u64,
    down_speed: u64,
    up_total: u64,
    down_total: u64,
}

// ───────────────────── процесс `:vpn`: TUN и статистика ─────────────────────

fn start_native(fd: i32, config: &str) -> String {
    #[derive(Deserialize)]
    struct Cfg {
        server: Server,
        settings: Settings,
    }

    let cfg: Cfg = match serde_json::from_str(config) {
        Ok(c) => c,
        Err(e) => return format!("ERR:конфиг VPN: {e}"),
    };

    let log: engine::LogFn = Arc::new(|_| {});
    let rt = runtime();
    let handle = match rt.block_on(engine::start_tun(fd, cfg.server, cfg.settings, log)) {
        Ok(h) => h,
        Err(e) => return format!("ERR:{e}"),
    };

    let old = {
        let mut slot = TUN.lock().unwrap();
        slot.replace(handle)
    };
    if let Some(old) = old {
        rt.spawn(async move { old.stop().await });
    }
    "OK".into()
}

fn stop_native() {
    let handle = {
        let mut slot = TUN.lock().unwrap();
        slot.take()
    };
    if let Some(handle) = handle {
        let _ = runtime().block_on(handle.stop());
    }
}

fn stats_json() -> String {
    let (up, down) = match TUN.lock().unwrap().as_ref() {
        Some(handle) => (handle.stats.up(), handle.stats.down()),
        None => (0, 0),
    };
    format!("{{\"up\":{up},\"down\":{down}}}")
}

// ───────────────────────── JNI: Kotlin → Rust ─────────────────────────

#[no_mangle]
pub extern "system" fn Java_dev_apostol_proxyclient_VpnNative_startTun(
    mut env: JNIEnv<'_>,
    _this: JObject<'_>,
    fd: jni::sys::jint,
    config: JString<'_>,
) -> jni::sys::jstring {
    let config: String = match env.get_string(&config) {
        Ok(s) => s.into(),
        Err(e) => return env
            .new_string(format!("ERR:JNI config: {e}"))
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut()),
    };
    match env.new_string(start_native(fd, &config)) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_apostol_proxyclient_VpnNative_stopTun(
    _env: JNIEnv<'_>,
    _this: JObject<'_>,
) {
    stop_native();
}

#[no_mangle]
pub extern "system" fn Java_dev_apostol_proxyclient_VpnNative_stats(
    env: JNIEnv<'_>,
    _this: JObject<'_>,
) -> jni::sys::jstring {
    match env.new_string(stats_json()) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_apostol_proxyclient_VpnNative_setServiceStatus(
    mut env: JNIEnv<'_>,
    _this: JObject<'_>,
    json: JString<'_>,
) {
    if let Ok(text) = env.get_string(&json) {
        let text: String = text.into();
        apply_status(&text);
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_apostol_proxyclient_VpnNative_nativeError(
    mut env: JNIEnv<'_>,
    _this: JObject<'_>,
    message: JString<'_>,
) {
    if let Ok(text) = env.get_string(&message) {
        let text: String = text.into();
        eprintln!("Vela VPN: {text}");
    }
}
