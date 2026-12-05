//! Исходящие сокеты ядра.
//!
//! На Windows TUN весь трафик уходит в Wintun. Сокеты самого ядра (upstream
//! прокси, direct-соединения, прямой DNS) нужно принудительно привязать к
//! физическому интерфейсу, иначе они попадут в наш же TUN — петля.
//!
//! На Android это делает `VpnService.protect`/`addDisallowedApplication`.
//! На Windows используем `IP_UNICAST_IF`/`IPV6_UNICAST_IF`, а адрес прокси
//! резолвим до поднятия маршрутов и запоминаем, чтобы системный DNS,
//! перехваченный TUN, не вызвал рекурсию.

use std::io;
use std::net::SocketAddr;
#[cfg(windows)]
use std::net::IpAddr;
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

#[cfg(windows)]
use std::collections::HashMap;
#[cfg(windows)]
use std::sync::atomic::{AtomicU32, Ordering};
#[cfg(windows)]
use std::sync::{Mutex, OnceLock};

/// TCP-соединение с учётом физического интерфейса (Windows TUN).
pub(crate) async fn tcp_connect(host: &str, port: u16) -> io::Result<TcpStream> {
    let addrs = resolve(host, port).await?;
    let mut last = io::Error::new(
        io::ErrorKind::NotFound,
        format!("{host}:{port}: адрес не найден"),
    );
    for addr in addrs {
        let sock = match addr {
            SocketAddr::V4(_) => TcpSocket::new_v4()?,
            SocketAddr::V6(_) => TcpSocket::new_v6()?,
        };
        if let Err(e) = apply_egress(&sock, addr.is_ipv6()) {
            last = e;
            continue;
        }
        match sock.connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Резолв с учётом закреплённых адресов прокси.
pub(crate) async fn resolve_host(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    resolve(host, port).await
}

async fn resolve(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    #[cfg(windows)]
    if let Some(ips) = pinned(host) {
        return Ok(ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect());
    }
    Ok(tokio::net::lookup_host((host, port)).await?.collect())
}

fn apply_egress(sock: &TcpSocket, ipv6: bool) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        set_unicast_if(sock.as_raw_socket(), ipv6)?;
    }
    #[cfg(not(windows))]
    let _ = (sock, ipv6);
    Ok(())
}

/// UDP-сокет для исходящих пакетов (не для локального inbound-листенера).
pub(crate) async fn udp_bind(addr: SocketAddr) -> io::Result<UdpSocket> {
    let sock = UdpSocket::bind(addr).await?;
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        set_unicast_if(sock.as_raw_socket(), addr.is_ipv6())?;
    }
    Ok(sock)
}

#[cfg(windows)]
static PHYS_V4: AtomicU32 = AtomicU32::new(0);
#[cfg(windows)]
static PHYS_V6: AtomicU32 = AtomicU32::new(0);
#[cfg(windows)]
static PINNED: OnceLock<Mutex<HashMap<String, Vec<IpAddr>>>> = OnceLock::new();

/// Запомнить физические interface index до поднятия маршрутов TUN.
#[cfg(windows)]
pub(crate) fn set_windows_egress(v4: u32, v6: u32) {
    PHYS_V4.store(v4, Ordering::Relaxed);
    PHYS_V6.store(v6, Ordering::Relaxed);
}

#[cfg(windows)]
pub(crate) fn clear_windows_egress() {
    PHYS_V4.store(0, Ordering::Relaxed);
    PHYS_V6.store(0, Ordering::Relaxed);
    if let Some(map) = PINNED.get() {
        map.lock().unwrap().clear();
    }
}

/// Закрепить адреса прокси-сервера до того, как DNS начнёт указывать в TUN.
#[cfg(windows)]
pub(crate) fn pin_host(host: &str, ips: Vec<IpAddr>) {
    if ips.is_empty() {
        return;
    }
    let map = PINNED.get_or_init(Default::default);
    let mut map = map.lock().unwrap();
    let entry = map.entry(host.to_ascii_lowercase()).or_default();
    for ip in ips {
        if !entry.contains(&ip) {
            entry.push(ip);
        }
    }
}

#[cfg(windows)]
fn pinned(host: &str) -> Option<Vec<IpAddr>> {
    let map = PINNED.get()?.lock().unwrap();
    let mut ips = map.get(&host.to_ascii_lowercase())?.clone();
    if ips.is_empty() {
        return None;
    }
    // Если IPv4-маршрута нет (IPv6-only сеть) — сначала IPv6.
    if PHYS_V4.load(Ordering::Relaxed) == 0 {
        ips.sort_by_key(|ip| ip.is_ipv4());
    } else {
        ips.sort_by_key(|ip| ip.is_ipv6());
    }
    Some(ips)
}

#[cfg(windows)]
fn set_unicast_if(raw: std::os::windows::io::RawSocket, ipv6: bool) -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF, SOCKET,
    };
    let idx = if ipv6 {
        PHYS_V6.load(Ordering::Relaxed)
    } else {
        PHYS_V4.load(Ordering::Relaxed)
    };
    if idx == 0 {
        return Ok(());
    }
    let (level, name, value) = if ipv6 {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, idx)
    } else {
        // IP_UNICAST_IF ждёт interface index в network byte order.
        (IPPROTO_IP, IP_UNICAST_IF, idx.to_be())
    };
    let rc = unsafe {
        setsockopt(
            raw as SOCKET,
            level,
            name,
            &value as *const u32 as *const u8,
            std::mem::size_of::<u32>() as i32,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
