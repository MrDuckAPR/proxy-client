//! Собственный сетевой движок на Rust.
//!
//! Локальный mixed-прокси (SOCKS5 + HTTP CONNECT) и outbound-протоколы
//! без sing-box, Xray и Go.

#[cfg(any(target_os = "android", windows, test))]
mod dns;
#[cfg(any(target_os = "android", windows, test))]
mod doh;
mod http;
mod netutil;
mod outbound;
mod relay;
mod routing;
mod socks5;
mod ss;
mod tls;
mod udp;
mod trojan;
mod vless;
mod vmess;
mod ws;

#[cfg(any(target_os = "android", windows))]
mod tun;
#[cfg(any(target_os = "android", windows))]
pub use tun::TunHandle;
#[cfg(target_os = "android")]
pub use tun::start_tun;
#[cfg(windows)]
pub use tun::start_tun_windows;

use crate::model::{Server, Settings};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

pub type LogFn = Arc<dyn Fn(String) + Send + Sync>;

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}
pub type BoxStream = Box<dyn AsyncStream>;

/// Счётчики трафика. Пишутся из relay-задач, читаются UI.
#[derive(Default)]
pub struct Stats {
    up: AtomicU64,
    down: AtomicU64,
    connections: AtomicU64,
}

impl Stats {
    pub fn up(&self) -> u64 {
        self.up.load(Ordering::Relaxed)
    }
    pub fn down(&self) -> u64 {
        self.down.load(Ordering::Relaxed)
    }
    pub fn connections(&self) -> u64 {
        self.connections.load(Ordering::Relaxed)
    }
    pub(crate) fn add_up(&self, n: usize) {
        self.up.fetch_add(n as u64, Ordering::Relaxed);
    }
    pub(crate) fn add_down(&self, n: usize) {
        self.down.fetch_add(n as u64, Ordering::Relaxed);
    }
}

pub struct EngineHandle {
    pub local_addr: SocketAddr,
    pub stats: Arc<Stats>,
    stop: Option<oneshot::Sender<()>>,
    kill: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl EngineHandle {
    /// Остановить приём и активные соединения.
    pub async fn stop(mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        let _ = self.kill.send(true);
        let _ = self.task.await;
    }
}

/// Запустить локальный прокси на `settings.mixed_port`.
pub async fn start(server: Server, settings: Settings, log: LogFn) -> Result<EngineHandle, String> {
    let bind = if settings.allow_lan { "0.0.0.0" } else { "127.0.0.1" };
    let listener = TcpListener::bind((bind, settings.mixed_port))
        .await
        .map_err(|e| format!("не удалось занять порт {}: {e}", settings.mixed_port))?;
    let local_addr = listener.local_addr().map_err(|e| e.to_string())?;
    let stats = Arc::new(Stats::default());
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let (kill_tx, kill_rx) = watch::channel(false);

    let server = Arc::new(server);
    let settings = Arc::new(settings);
    let task_stats = stats.clone();
    let task_log = log.clone();

    let task = tokio::spawn(async move {
        task_log(format!("Rust-ядро слушает {local_addr}"));
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, peer)) => {
                            task_stats.connections.fetch_add(1, Ordering::Relaxed);
                            let server = server.clone();
                            let settings = settings.clone();
                            let stats = task_stats.clone();
                            let log = task_log.clone();
                            let kill = kill_rx.clone();
                            tokio::spawn(async move {
                                if let Err(e) = handle(stream, peer, server, settings, stats, log.clone(), kill).await {
                                    log(format!("{peer}: {e}"));
                                }
                            });
                        }
                        Err(e) => task_log(format!("accept: {e}")),
                    }
                }
            }
        }
        task_log("Rust-ядро остановлено".into());
    });

    Ok(EngineHandle { local_addr, stats, stop: Some(stop_tx), kill: kill_tx, task })
}

async fn handle(
    stream: TcpStream,
    _peer: SocketAddr,
    server: Arc<Server>,
    settings: Arc<Settings>,
    stats: Arc<Stats>,
    log: LogFn,
    kill: watch::Receiver<bool>,
) -> Result<(), String> {
    let mut first = [0u8; 1];
    let n = stream.peek(&mut first).await.map_err(|e| e.to_string())?;
    if n == 0 {
        return Ok(());
    }
    if first[0] == 0x05 {
        socks5::serve(stream, server, settings, stats, log, kill).await
    } else {
        http::serve(stream, server, settings, stats, log, kill).await
    }
}
