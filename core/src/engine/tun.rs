//! Android TUN: пакеты из VpnService превращаем в TCP-потоки и гоним через
//! обычный outbound-стек. UDP: DNS (порт 53) обрабатывается отдельно с кэшем
//! доменов для маршрутизации TCP; остальной UDP идёт через переиспользуемые
//! сессии (direct, SOCKS5, Shadowsocks), неизвестные upstream отклоняются
//! явной ошибкой в логе.

use super::dns::{self, DomainCache};
use super::{outbound, relay, BoxStream, LogFn, Stats};
use crate::model::{DnsMode, Server, Settings};
use futures_util::{SinkExt, StreamExt};
use netstack_smoltcp::{StackBuilder, TcpListener};
use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr};
#[cfg(target_os = "android")]
use std::os::fd::{AsRawFd, RawFd};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
#[cfg(target_os = "android")]
use std::task::ready;
use std::task::{Context, Poll};
#[cfg(target_os = "android")]
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Interest, ReadBuf};
#[cfg(windows)]
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{timeout, Duration};

const DNS_SERVERS: &[&str] = &["1.1.1.1", "2606:4700:4700::1111"];

/// MTU по умолчанию, если настройка не задана (старый data.json).
const DEFAULT_MTU: u16 = 1500;

fn mtu_of(settings: &Settings) -> usize {
    let mtu = if settings.mtu == 0 { DEFAULT_MTU } else { settings.mtu };
    mtu.clamp(1280, 1500) as usize
}

/// TUN-устройство, полученное из Android VpnService. Держит dup() дескриптора,
/// поэтому сервис может закрыть свой ParcelFileDescriptor независимо.
#[cfg(target_os = "android")]
struct Fd(RawFd);

#[cfg(target_os = "android")]
impl AsRawFd for Fd {
    fn as_raw_fd(&self) -> RawFd {
        self.0
    }
}

#[cfg(target_os = "android")]
impl Drop for Fd {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.0);
        }
    }
}

#[cfg(target_os = "android")]
struct TunDevice {
    inner: tokio::io::unix::AsyncFd<Fd>,
}

/// Windows Wintun device: blocking receive вынесен в blocking-поток, AsyncRead/Write поверх packet-очереди.
#[cfg(windows)]
struct WindowsTunDevice {
    session: Arc<wintun::Session>,
    _adapter: Arc<wintun::Adapter>,
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    read_pending: Vec<u8>,
    read_pos: usize,
}

#[cfg(windows)]
impl WindowsTunDevice {
    fn new(session: Arc<wintun::Session>, adapter: Arc<wintun::Adapter>) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let blocking_session = session.clone();
        tokio::task::spawn_blocking(move || {
            while let Ok(pkt) = blocking_session.receive_blocking() {
                let bytes = pkt.bytes().to_vec();
                if tx.send(bytes).is_err() { break; }
            }
        });
        Self { session, _adapter: adapter, rx, read_pending: Vec::new(), read_pos: 0 }
    }
}

#[cfg(windows)]
impl AsyncRead for WindowsTunDevice {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 { return Poll::Ready(Ok(())); }
        if self.read_pos < self.read_pending.len() {
            let n = buf.remaining().min(self.read_pending.len() - self.read_pos);
            let slice = &self.read_pending[self.read_pos..self.read_pos + n];
            buf.put_slice(slice);
            self.read_pos += n;
            if self.read_pos >= self.read_pending.len() { self.read_pending.clear(); self.read_pos = 0; }
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut self.rx).poll_recv(cx) {
            Poll::Ready(Some(pkt)) => {
                let n = buf.remaining().min(pkt.len());
                buf.put_slice(&pkt[..n]);
                if n < pkt.len() { self.read_pending = pkt[n..].to_vec(); self.read_pos = 0; }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())), // EOF
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(windows)]
impl AsyncWrite for WindowsTunDevice {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let len = buf.len().min(u16::MAX as usize);
        match self.session.allocate_send_packet(len as u16) {
            Ok(mut pkt) => { pkt.bytes_mut()[..len].copy_from_slice(&buf[..len]); self.session.send_packet(pkt); Poll::Ready(Ok(len)) }
            Err(e) => Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string()))),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> { Poll::Ready(Ok(())) }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> { Poll::Ready(Ok(())) }
}

#[cfg(windows)]
impl Drop for WindowsTunDevice {
    fn drop(&mut self) { let _ = self.session.shutdown(); }
}

/// Поток с уже прочитанными байтами впереди, чтобы SNI-сниффинг не терял префикс.
struct PrefixedStream {
    inner: BoxStream,
    prefix: VecDeque<u8>,
}

impl PrefixedStream {
    fn new(inner: BoxStream, prefix: Vec<u8>) -> Self {
        Self { inner, prefix: prefix.into_iter().collect() }
    }
}

impl AsyncRead for PrefixedStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 { return Poll::Ready(Ok(())); }
        if !self.prefix.is_empty() {
            let n = buf.remaining().min(self.prefix.len());
            let mut tmp = Vec::with_capacity(n);
            for _ in 0..n { if let Some(b) = self.prefix.pop_front() { tmp.push(b); } }
            buf.put_slice(&tmp);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(target_os = "android")]
impl TunDevice {
    fn new(raw: RawFd) -> io::Result<Self> {
        let fd = unsafe { libc::dup(raw) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            let e = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(e);
        }
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            let e = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(e);
        }
        // SAFETY: fd принадлежит Fd и не закрывается, пока живёт AsyncFd.
        Ok(Self {
            inner: unsafe {
                tokio::io::unix::AsyncFd::register_with_interest(
                    Fd(fd),
                    Interest::READABLE | Interest::WRITABLE,
                )
            }?,
        })
    }
}

#[cfg(target_os = "android")]
impl AsyncRead for TunDevice {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            let mut guard = match ready!(self.inner.poll_read_ready_mut(cx)) {
                Ok(g) => g,
                Err(e) => return Poll::Ready(Err(e)),
            };
            let dst = buf.initialize_unfilled();
            let res = guard.try_io(|inner| {
                let n = unsafe {
                    libc::read(inner.get_ref().0, dst.as_mut_ptr().cast(), dst.len())
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            });
            match res {
                Ok(Ok(0)) => return Poll::Ready(Ok(())),
                Ok(Ok(n)) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Ok(Err(e)) => return Poll::Ready(Err(e)),
                Err(_would_block) => continue,
            }
        }
    }
}

#[cfg(target_os = "android")]
impl AsyncWrite for TunDevice {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        loop {
            let mut guard = match ready!(self.inner.poll_write_ready_mut(cx)) {
                Ok(g) => g,
                Err(e) => return Poll::Ready(Err(e)),
            };
            let res = guard.try_io(|inner| {
                let n = unsafe {
                    libc::write(inner.get_ref().0, buf.as_ptr().cast(), buf.len())
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            });
            match res {
                Ok(r) => return Poll::Ready(r),
                Err(_would_block) => continue,
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

pub struct TunHandle {
    pub stats: Arc<Stats>,
    stop: Option<oneshot::Sender<()>>,
    kill: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    #[cfg(windows)]
    cleanup: Option<WindowsCleanup>,
}

impl TunHandle {
    pub async fn stop(mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        let _ = self.kill.send(true);
        let tasks = std::mem::take(&mut self.tasks);
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }
        #[cfg(windows)]
        {
            // Даём blocking-receive заметить shutdown сессии, затем удаляем
            // адаптер — вместе с ним Windows убирает маршруты, адреса и DNS.
            tokio::time::sleep(Duration::from_millis(120)).await;
            if let Some(mut cleanup) = self.cleanup.take() {
                cleanup.delete();
            }
            super::netutil::clear_windows_egress();
        }
    }
}

/// Запустить VPN-стек поверх raw TUN-fd (Android VpnService).
#[cfg(target_os = "android")]
pub async fn start_tun(
    raw_fd: RawFd,
    server: Server,
    settings: Settings,
    log: LogFn,
) -> Result<TunHandle, String> {
    let device = TunDevice::new(raw_fd).map_err(|e| format!("TUN: {e}"))?;
    start_tun_device(device, server, settings, log).await
}

/// Запустить VPN-стек поверх Windows Wintun.
///
/// `wintun.dll` ищется в `VELA_WINTUN_DLL`, рядом с exe, либо распаковывается
/// из встроенной в бинарь копии. Нужны права администратора.
#[cfg(windows)]
pub async fn start_tun_windows(
    server: Server,
    settings: Settings,
    log: LogFn,
) -> Result<TunHandle, String> {
    ensure_admin()?;
    let dll = wintun_dll_path()?;
    let wintun = unsafe { wintun::load_from_path(&dll) }
        .map_err(|e| format!("Wintun DLL {}: {e}", dll.display()))?;

    // Адаптер мог остаться после аварийного завершения — удаляем, чтобы
    // не тащить старые маршруты/DNS и не получить конфликт имени.
    if let Ok(old) = wintun::Adapter::open(&wintun, WINTUN_ADAPTER) {
        delete_adapter(old);
    }
    let adapter = wintun::Adapter::create(&wintun, WINTUN_ADAPTER, "Vela", None)
        .map_err(|e| format!("Wintun adapter (нужны права администратора): {e}"))?;

    // Физический выход и адреса прокси определяем ДО установки маршрутов TUN.
    super::netutil::clear_windows_egress();
    let v4 = best_interface(IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)));
    let v6 = best_interface(IpAddr::V6(std::net::Ipv6Addr::new(
        0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111,
    )));
    super::netutil::set_windows_egress(v4, v6);
    log(format!(
        "TUN: физический выход IPv4 if={v4}, IPv6 if={v6}"
    ));

    let proxy_host = outbound::text(&server.outbound, "server").unwrap_or(&server.address);
    match tokio::net::lookup_host((proxy_host, server.port)).await {
        Ok(addrs) => {
            let ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
            if !ips.is_empty() {
                super::netutil::pin_host(proxy_host, ips.clone());
                super::netutil::pin_host(&server.address, ips);
            }
        }
        Err(e) => log(format!(
            "TUN: не удалось заранее резолвить {proxy_host}: {e}; прямое соединение может не работать"
        )),
    }

    let index = adapter
        .get_adapter_index()
        .map_err(|e| format!("Wintun index: {e}"))?;
    let session = Arc::new(
        adapter
            .start_session(wintun::MAX_RING_CAPACITY)
            .map_err(|e| format!("Wintun session: {e}"))?,
    );

    if let Err(e) = configure_windows_tun(&adapter, index, v6 != 0, mtu_of(&settings)) {
        super::netutil::clear_windows_egress();
        delete_adapter(adapter);
        return Err(e);
    }
    log("TUN: адрес, маршруты и DNS настроены".into());

    let device = WindowsTunDevice::new(session, adapter.clone());
    match start_tun_device(device, server, settings, log).await {
        Ok(mut handle) => {
            handle.cleanup = Some(WindowsCleanup {
                adapter: Some(adapter),
            });
            Ok(handle)
        }
        Err(e) => {
            super::netutil::clear_windows_egress();
            delete_adapter(adapter);
            Err(e)
        }
    }
}

#[cfg(windows)]
const WINTUN_ADAPTER: &str = "Vela";#[cfg(windows)]
const EMBEDDED_WINTUN: &[u8] =
    include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../src-tauri/resources/wintun.dll"));

#[cfg(windows)]
fn wintun_dll_path() -> Result<std::path::PathBuf, String> {
    use sha2::{Digest, Sha256};

    if let Ok(p) = std::env::var("VELA_WINTUN_DLL") {
        let p = std::path::PathBuf::from(p);
        if p.is_file() {
            return Ok(p);
        }
        return Err(format!("VELA_WINTUN_DLL={} не найден", p.display()));
    }
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(std::path::Path::to_path_buf))
    {
        let p = dir.join("wintun.dll");
        if p.is_file() {
            return Ok(p);
        }
    }
    // Самодостаточный fallback: DLL вшита в бинарь. Имя по хэшу, чтобы
    // обновление exe не пыталось перезаписать уже загруженную DLL.
    let dir = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("Vela")
        .join("bin");
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("Wintun: создать {}: {e}", dir.display()))?;
    let hash = hex::encode(Sha256::digest(EMBEDDED_WINTUN));
    let path = dir.join(format!("wintun-{}.dll", &hash[..16]));
    if !path.is_file() {
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, EMBEDDED_WINTUN)
            .map_err(|e| format!("Wintun: записать {}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &path)
            .map_err(|e| format!("Wintun: переименовать {}: {e}", tmp.display()))?;
    }
    Ok(path)
}

#[cfg(windows)]
fn ensure_admin() -> Result<(), String> {
    if unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() } != 0 {
        Ok(())
    } else {
        Err("TUN на Windows требует прав администратора: закройте Vela и запустите exe через «Запуск от имени администратора».".into())
    }
}

#[cfg(windows)]
fn configure_windows_tun(
    adapter: &wintun::Adapter,
    index: u32,
    ipv6: bool,
    mtu: usize,
) -> Result<(), String> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    adapter
        .set_mtu(mtu)
        .map_err(|e| format!("TUN MTU: {e}"))?;

    // IPv4: /24 без auto-gateway. Маршрут по умолчанию добавляем сами,
    // иначе netsh создаст дубликат и CreateIpForwardEntry2 вернёт ошибку.
    adapter
        .set_network_addresses_tuple(
            IpAddr::V4(Ipv4Addr::new(10, 111, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(255, 255, 255, 0)),
            None,
        )
        .map_err(|e| format!("TUN IPv4: {e}"))?;

    if ipv6 {
        netsh(&[
            "interface",
            "ipv6",
            "add",
            "address",
            "interface=Vela",
            "address=fd00:111::2/64",
        ])
        .map_err(|e| format!("TUN IPv6: {e}"))?;
    }

    // DNS задаём отдельно по семействам: fallback внутри wintun вызывает
    // `netsh interface ipv4 add dns` для всех адресов, а IPv6-адрес там
    // приводит к ошибке «Параметр задан неверно».
    adapter
        .set_dns_servers(&[IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))])
        .map_err(|e| format!("TUN DNS IPv4: {e}"))?;
    if ipv6 {
        adapter
            .set_dns_servers(&[IpAddr::V6(Ipv6Addr::new(
                0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111,
            ))])
            .map_err(|e| format!("TUN DNS IPv6: {e}"))?;
    }

    add_route(
        index,
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        0,
        IpAddr::V4(Ipv4Addr::new(10, 111, 0, 1)),
    )?;
    if ipv6 {
        add_route(
            index,
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            0,
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0x111, 0, 0, 0, 0, 0, 1)),
        )?;
    }
    Ok(())
}

#[cfg(windows)]
fn netsh(args: &[&str]) -> Result<(), String> {
    let out = std::process::Command::new("netsh")
        .args(args)
        .output()
        .map_err(|e| format!("netsh: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        Err(format!(
            "netsh {}: {}",
            args.join(" "),
            err.trim()
        ))
    }
}

#[cfg(windows)]
fn add_route(
    index: u32,
    dest: IpAddr,
    prefix_len: u8,
    next_hop: IpAddr,
) -> Result<(), String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceIndexToLuid, CreateIpForwardEntry2, InitializeIpForwardEntry,
        MIB_IPFORWARD_ROW2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    unsafe {
        let mut luid: NET_LUID_LH = std::mem::zeroed();
        let rc = ConvertInterfaceIndexToLuid(index, &mut luid);
        if rc != 0 {
            return Err(format!("TUN route: LUID интерфейса {index}, код {rc}"));
        }
        let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
        InitializeIpForwardEntry(&mut row);
        row.InterfaceLuid = luid;
        row.InterfaceIndex = index;
        row.DestinationPrefix.Prefix = windows_sockaddr(dest);
        row.DestinationPrefix.PrefixLength = prefix_len;
        row.NextHop = windows_sockaddr(next_hop);
        row.Metric = 0;
        let rc = CreateIpForwardEntry2(&row);
        if rc != 0 && rc != 5010 {
            return Err(format!("TUN route {dest}/{prefix_len}: код {rc}"));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn windows_sockaddr(ip: IpAddr) -> windows_sys::Win32::Networking::WinSock::SOCKADDR_INET {
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET};

    unsafe {
        let mut sa: SOCKADDR_INET = std::mem::zeroed();
        match ip {
            IpAddr::V4(v4) => {
                sa.Ipv4.sin_family = AF_INET;
                sa.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
            }
            IpAddr::V6(v6) => {
                sa.Ipv6.sin6_family = AF_INET6;
                sa.Ipv6.sin6_addr.u.Byte = v6.octets();
            }
        }
        sa
    }
}

#[cfg(windows)]
fn best_interface(dest: IpAddr) -> u32 {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetBestRoute2, MIB_IPFORWARD_ROW2,
    };
    use windows_sys::Win32::Networking::WinSock::SOCKADDR_INET;

    unsafe {
        let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
        let mut src: SOCKADDR_INET = std::mem::zeroed();
        let sa = windows_sockaddr(dest);
        let rc = GetBestRoute2(
            std::ptr::null(),
            0,
            std::ptr::null(),
            &sa,
            0,
            &mut row,
            &mut src,
        );
        if rc == 0 {
            row.InterfaceIndex
        } else {
            0
        }
    }
}

#[cfg(windows)]
fn delete_adapter(adapter: Arc<wintun::Adapter>) {
    match Arc::try_unwrap(adapter) {
        Ok(adapter) => {
            let _ = adapter.delete();
        }
        Err(adapter) => {
            // Сессия ещё жива: хотя бы выключаем интерфейс, чтобы маршруты
            // и DNS перестали влиять на систему.
            let name = adapter
                .get_name()
                .unwrap_or_else(|_| WINTUN_ADAPTER.to_string());
            let _ = std::process::Command::new("netsh")
                .args([
                    "interface",
                    "set",
                    "interface",
                    &format!("name={name}"),
                    "admin=disable",
                ])
                .output();
        }
    }
}

#[cfg(windows)]
struct WindowsCleanup {
    adapter: Option<Arc<wintun::Adapter>>,
}

#[cfg(windows)]
impl WindowsCleanup {
    fn delete(&mut self) {
        if let Some(adapter) = self.adapter.take() {
            delete_adapter(adapter);
        }
    }
}

#[cfg(windows)]
impl Drop for WindowsCleanup {
    fn drop(&mut self) {
        self.delete();
    }
}

#[cfg(all(windows, test))]
mod windows_tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// Проверяет FFI-структуры GetBestRoute2 на реальной таблице маршрутов.
    #[test]
    fn best_route_returns_interface() {
        let index = best_interface(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(index != 0, "GetBestRoute2 не вернул физический интерфейс");
    }

    /// Встроенная wintun.dll должна распаковываться и загружаться без admin.
    #[test]
    fn embedded_wintun_loads() {
        let path = wintun_dll_path().expect("wintun.dll path");
        assert!(path.is_file(), "{}", path.display());
        unsafe { wintun::load_from_path(&path) }.expect("load wintun.dll");
    }
}

async fn start_tun_device<D>(device: D, server: Server, settings: Settings, log: LogFn) -> Result<TunHandle, String>
where D: AsyncRead + AsyncWrite + Unpin + Send + 'static
{

    let (stack, runner, udp, tcp) = StackBuilder::default()
        .enable_tcp(true)
        .enable_udp(true)
        .enable_icmp(true)
        .stack_buffer_size(1024)
        .tcp_buffer_size(1024)
        .udp_buffer_size(1024)
        .tcp_recv_buffer_size(1 << 20)
        .tcp_send_buffer_size(1 << 20)
        .mtu(mtu_of(&settings))
        .build()
        .map_err(|e| format!("netstack: {e}"))?;
    let runner = runner.ok_or("netstack: нет TCP-runner")?;
    let tcp = tcp.ok_or("netstack: нет TCP-listener")?;
    let udp = udp.ok_or("netstack: нет UDP-сокета")?;

    let stats = Arc::new(Stats::default());
    let dns_cache = Arc::new(Mutex::new(DomainCache::default()));
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let (kill_tx, kill_rx) = watch::channel(false);
    let mut tasks = Vec::new();

    let runner_log = log.clone();
    tasks.push(tokio::spawn(async move {
        if let Err(e) = runner.await {
            runner_log(format!("netstack остановлен: {e}"));
        }
    }));

    let (mut tun_read, mut tun_write) = tokio::io::split(device);
    let (mut stack_sink, mut stack_stream) = stack.split();

    let up_log = log.clone();
    tasks.push(tokio::spawn(async move {
        while let Some(pkt) = stack_stream.next().await {
            match pkt {
                Ok(pkt) => {
                    if let Err(e) = tun_write.write_all(&pkt).await {
                        up_log(format!("TUN запись: {e}"));
                        break;
                    }
                }
                Err(e) => up_log(format!("netstack: {e}")),
            }
        }
    }));

    let down_log = log.clone();
    tasks.push(tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        loop {
            match tun_read.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if stack_sink.send(buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    down_log(format!("TUN чтение: {e}"));
                    break;
                }
            }
        }
    }));

    let server = Arc::new(server);
    let settings = Arc::new(settings);

    // TCP: каждое соединение из TUN открываем через выбранный сервер.
    let tcp_server = server.clone();
    let tcp_settings = settings.clone();
    let tcp_stats = stats.clone();
    let tcp_cache = dns_cache.clone();
    let tcp_log = log.clone();
    tasks.push(tokio::spawn(async move {
        let mut tcp_listener: TcpListener = tcp;
        loop {
            let next = tokio::select! {
                _ = &mut stop_rx => break,
                next = tcp_listener.next() => next,
            };
            let Some((stream, local, remote)) = next else { break };
            let server = tcp_server.clone();
            let settings = tcp_settings.clone();
            let stats = tcp_stats.clone();
            let cache = tcp_cache.clone();
            let log = tcp_log.clone();
            let kill = kill_rx.clone();
            tokio::spawn(async move {
                let mut stream = stream;
                // SNI-сниффинг: домен можно маршрутизировать даже без нашего DNS / при DoH.
                // Прочитанные байты сохраняем и отдаём relay потом.
                let mut sniff_buf = vec![0u8; 8192];
                let sniff_n = match timeout(Duration::from_millis(250), stream.read(&mut sniff_buf)).await {
                    Ok(Ok(n)) => n,
                    _ => 0,
                };
                sniff_buf.truncate(sniff_n);
                let sni = super::routing::extract_sni(&sniff_buf);
                let stream = PrefixedStream::new(Box::new(stream), sniff_buf);

                // Приложение уже резолвило имя через наш DNS: берём домен из
                // кэша, чтобы direct/proxy-списки работали по имени, а не по IP.
                let ip = canonical_ip(remote.ip());
                let target = SocketAddr::new(ip, remote.port());
                let mut domains = cache.lock().unwrap().lookup_all(ip);
                if let Some(sni) = sni {
                    if !domains.iter().any(|d| d.eq_ignore_ascii_case(&sni)) {
                        domains.insert(0, sni);
                    }
                }
                let host = domains.first().cloned().unwrap_or_else(|| ip.to_string());
                let direct = if settings.kill_switch {
                    // Kill switch: не откатываться в direct, если прокси-путь не работает.
                    false
                } else if domains.iter().any(|d| super::routing::forced_proxy(d, &settings)) {
                    false
                } else if domains.iter().any(|d| super::routing::should_direct(d, &settings)) {
                    true
                } else {
                    // Локальную сеть не гоняем через удалённый прокси: иначе
                    // принтеры, роутер и каст перестанут открываться.
                    super::routing::should_direct(&host, &settings)
                };
                let opened: Result<BoxStream, String> = if direct {
                    match timeout(
                        Duration::from_secs(12),
                        outbound::direct(&target.ip().to_string(), target.port()),
                    ).await {
                        Ok(r) => r,
                        Err(_) => Err("таймаут".into()),
                    }
                } else {
                    match timeout(
                        Duration::from_secs(20),
                        outbound::open_force(&server, &host, remote.port(), &settings),
                    )
                    .await
                    {
                        Ok(r) => r,
                        Err(_) => Err("таймаут".into()),
                    }
                };
                match opened {
                    Ok(remote_stream) => {
                        relay::run(Box::new(stream), remote_stream, stats, kill).await;
                    }
                    Err(e) => log(format!("{local} → {remote}: {e}")),
                }
            });
        }
    }));

    // UDP: DNS обрабатывается отдельно (кэш доменов), остальной трафик идёт
    // через переиспользуемые сессии: direct, SOCKS5 или Shadowsocks.
    let (udp_read, udp_write) = udp.split();
    let (dns_tx, mut dns_rx) = mpsc::unbounded_channel::<(Vec<u8>, SocketAddr, SocketAddr)>();
    let dns_writer_log = log.clone();
    tasks.push(tokio::spawn(async move {
        let mut udp_write: netstack_smoltcp::udp::WriteHalf = udp_write;
        while let Some(item) = dns_rx.recv().await {
            if let Err(e) = udp_write.send(item).await {
                dns_writer_log(format!("DNS ответ: {e}"));
            }
        }
    }));

    let dns_server = server.clone();
    let dns_settings = settings.clone();
    let dns_cache = dns_cache.clone();
    let dns_log = log.clone();
    let udp_sessions = Arc::new(super::udp::UdpSessions::new(512, Duration::from_secs(120)));
    let udp_stats = stats.clone();
    // Ошибку открытия сессии логируем один раз на удалённый адрес (и не больше
    // 64 адресов), чтобы неподдерживаемый UDP не заливал журнал на каждый пакет.
    let udp_seen = Arc::new(Mutex::new(std::collections::HashSet::new()));
    tasks.push(tokio::spawn(async move {
        let mut udp_read: netstack_smoltcp::udp::ReadHalf = udp_read;
        while let Some((data, local, remote)) = udp_read.next().await {
            if remote.port() != 53 {
                let tx = dns_tx.clone();
                let server = dns_server.clone();
                let settings = dns_settings.clone();
                let sessions = udp_sessions.clone();
                let stats = udp_stats.clone();
                let seen = udp_seen.clone();
                let log = dns_log.clone();
                let target_host = remote.ip().to_string();
                let target_port = remote.port();
                tokio::spawn(async move {
                    match sessions
                        .get_or_create(
                            (local, remote),
                            &server,
                            &settings,
                            (&target_host, target_port),
                            tx,
                            stats,
                            log.clone(),
                        )
                        .await
                    {
                        // UDP допускает потери: переполненная очередь сессии
                        // не должна копить задачи.
                        Ok(sender) => {
                            let _ = sender.try_send(data);
                        }
                        Err(e) => {
                            let mut seen = seen.lock().unwrap();
                            if seen.len() < 64 && seen.insert(remote) {
                                log(format!("UDP {remote}: {e}"));
                            }
                        }
                    }
                });
                continue;
            }
            let tx = dns_tx.clone();
            let server = dns_server.clone();
            let settings = dns_settings.clone();
            let cache = dns_cache.clone();
            let log = dns_log.clone();
            tokio::spawn(async move {
                match dns_query(&server, &settings, &data, &cache).await {
                    Ok(resp) => {
                        let _ = tx.send((resp, remote, local));
                    }
                    Err(e) => log(format!("DNS {local} через {remote}: {e}")),
                }
            });
        }
    }));

    Ok(TunHandle {
        stats,
        stop: Some(stop_tx),
        kill: kill_tx,
        tasks,
        #[cfg(windows)]
        cleanup: None,
    })
}

/// netstack может отдать IPv4 как `::ffff:a.b.c.d`; кэш DNS хранит чистый IPv4.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

async fn dns_query(
    server: &Server,
    settings: &Settings,
    query: &[u8],
    cache: &Mutex<DomainCache>,
) -> Result<Vec<u8>, String> {
    let name = dns::query_name(query);

    // DoT/DoH никогда не откатываются в открытый DNS: ошибка шифрованного
    // канала возвращается приложению, а не превращается в утечку.
    let resp = match settings.dns_mode {
        DnsMode::Dot => timeout(Duration::from_secs(8), dns_dot(server, settings, query))
            .await
            .map_err(|_| "DNS: таймаут DoT".to_string())??,
        DnsMode::Doh => timeout(Duration::from_secs(8), dns_doh(server, settings, query))
            .await
            .map_err(|_| "DNS: таймаут DoH".to_string())??,
        DnsMode::Auto => {
            let direct = name
                .as_deref()
                .map(|n| super::routing::should_direct(n, settings))
                .unwrap_or(false)
                && !settings.kill_switch;

            // Для direct-доменов сначала спрашиваем напрямую, для остальных —
            // через прокси. Kill switch запрещает любой fallback в direct.
            if direct {
                match dns_udp_direct(query).await {
                    Ok(resp) => resp,
                    Err(_) => timeout(Duration::from_secs(6), dns_tcp(server, settings, query))
                        .await
                        .map_err(|_| "DNS: таймаут TCP".to_string())??,
                }
            } else if !settings.kill_switch {
                match timeout(Duration::from_secs(6), dns_tcp(server, settings, query)).await {
                    Ok(Ok(resp)) => resp,
                    _ => dns_udp_direct(query).await?,
                }
            } else {
                // Kill switch: DNS не должен утекать напрямую при падении proxy-пути.
                timeout(Duration::from_secs(6), dns_tcp(server, settings, query))
                    .await
                    .map_err(|_| "DNS: таймаут TCP".to_string())??
            }
        }
    };

    // Поздний или подменённый ответ не должен попасть ни к приложению,
    // ни в кэш маршрутизации.
    if !dns::validate_response(query, &resp) {
        return Err("DNS: ответ не соответствует запросу".into());
    }

    // Ответ мог прийти любым путём; в обоих случаях запоминаем IP → домен.
    if let Some(name) = name {
        let answers = dns::answers(&resp);
        if !answers.is_empty() {
            cache.lock().unwrap().insert(&name, &answers);
        }
    }
    Ok(resp)
}

async fn dns_tcp(server: &Server, settings: &Settings, query: &[u8]) -> Result<Vec<u8>, String> {
    if query.len() > 65_535 {
        return Err("DNS-запрос слишком большой".into());
    }
    let mut framed = Vec::with_capacity(query.len() + 2);
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(query);
    let mut last = "DNS: нет доступных серверов".to_string();
    // IPv4 + IPv6 DNS, включая IPv6-only сети.
    for dns in DNS_SERVERS {
        let mut stream = match outbound::open_force(server, dns, 53, settings).await {
            Ok(s) => s,
            Err(e) => { last = e; continue; }
        };
        if let Err(e) = stream.write_all(&framed).await {
            last = e.to_string();
            continue;
        }
        let mut len = [0u8; 2];
        if let Err(e) = stream.read_exact(&mut len).await {
            last = e.to_string();
            continue;
        }
        let n = u16::from_be_bytes(len) as usize;
        if n == 0 || n > 65_535 {
            last = "DNS: неверная длина ответа".into();
            continue;
        }
        let mut resp = vec![0u8; n];
        match stream.read_exact(&mut resp).await {
            Ok(_) => return Ok(resp),
            Err(e) => { last = e.to_string(); continue; }
        }
    }
    Err(last)
}

async fn dns_dot(server: &Server, settings: &Settings, query: &[u8]) -> Result<Vec<u8>, String> {
    if query.len() > 65_535 {
        return Err("DNS-запрос слишком большой".into());
    }
    let raw = settings.dns_server.trim();
    let (host, port) = split_host_port(if raw.is_empty() { "1.1.1.1:853" } else { raw }, 853)?;
    let mut stream = outbound::open_force(server, &host, port, settings).await?;
    let sni = dot_server_name(&host);
    let tls = serde_json::json!({ "tls": { "enabled": true, "server_name": sni } });
    stream = super::tls::maybe_wrap(stream, &tls, &host).await?;

    let mut framed = Vec::with_capacity(query.len() + 2);
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(query);
    stream
        .write_all(&framed)
        .await
        .map_err(|e| format!("DoT: {e}"))?;

    let mut len = [0u8; 2];
    stream
        .read_exact(&mut len)
        .await
        .map_err(|e| format!("DoT: {e}"))?;
    let n = u16::from_be_bytes(len) as usize;
    if n == 0 {
        return Err("DoT: пустой ответ".into());
    }
    let mut resp = vec![0u8; n];
    stream
        .read_exact(&mut resp)
        .await
        .map_err(|e| format!("DoT: {e}"))?;
    Ok(resp)
}

async fn dns_doh(server: &Server, settings: &Settings, query: &[u8]) -> Result<Vec<u8>, String> {
    let raw = settings.dns_server.trim();
    let url = if raw.is_empty() {
        "https://cloudflare-dns.com/dns-query"
    } else {
        raw
    };
    let rest = url
        .strip_prefix("https://")
        .ok_or("DoH: нужен https:// URL")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/dns-query"),
    };
    let (host, port) = split_host_port(authority, 443)?;
    if host.is_empty() {
        return Err("DoH: нет хоста".into());
    }
    // Bootstrap-IP: адрес DoH-сервера нельзя резолвить через наш же DNS.
    let bootstrap = doh_bootstrap(&host, &settings.dns_bootstrap)?;
    let mut stream = outbound::open_force(server, &bootstrap, port, settings).await?;
    let tls = serde_json::json!({ "tls": { "enabled": true, "server_name": host } });
    stream = super::tls::maybe_wrap(stream, &tls, &host).await?;
    super::doh::exchange(&mut stream, authority, path, query).await
}

/// SNI для DoT: у известных провайдеров IP не совпадает с именем в
/// сертификате, поэтому подставляем каноническое имя.
fn dot_server_name(host: &str) -> String {
    match host {
        "1.1.1.1" | "1.0.0.1" => "cloudflare-dns.com",
        "8.8.8.8" | "8.8.4.4" => "dns.google",
        "9.9.9.9" | "149.112.112.112" => "dns.quad9.net",
        _ => host,
    }
    .to_string()
}

/// IP для подключения к DoH-серверу. Для IP-хоста используем его самого,
/// для известных провайдеров — их адрес; иначе bootstrap нужно задать явно,
/// чтобы не отправить TLS с чужим SNI на первый попавшийся IP.
fn doh_bootstrap(host: &str, configured: &str) -> Result<String, String> {
    let configured = configured.trim();
    if !configured.is_empty() {
        return Ok(configured.to_string());
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok(host.to_string());
    }
    let name = host.to_ascii_lowercase();
    if name == "dns.google" || name.ends_with(".dns.google") {
        return Ok("8.8.8.8".into());
    }
    if name == "cloudflare-dns.com" || name.ends_with(".cloudflare-dns.com") {
        return Ok("1.1.1.1".into());
    }
    if name == "dns.quad9.net" || name.ends_with(".dns.quad9.net") {
        return Ok("9.9.9.9".into());
    }
    Err(format!(
        "DoH: для {host} укажите bootstrap IP в настройках"
    ))
}

fn split_host_port(s: &str, default_port: u16) -> Result<(String, u16), String> {
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']').ok_or("DNS: неверный IPv6-адрес")?;
        let host = &rest[..end];
        let port = rest[end + 1..]
            .strip_prefix(':')
            .map(|p| p.parse::<u16>().map_err(|_| "DNS: неверный порт".to_string()))
            .transpose()?
            .unwrap_or(default_port);
        return Ok((host.to_string(), port));
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        if !h.is_empty() && !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
            return Ok((h.to_string(), p.parse().map_err(|_| "DNS: неверный порт".to_string())?));
        }
    }
    Ok((s.to_string(), default_port))
}

async fn dns_udp_direct(query: &[u8]) -> Result<Vec<u8>, String> {
    let mut last = "DNS: нет доступных серверов".to_string();
    // IPv4 + IPv6 direct DNS, для IPv6-only сетей.
    for dns in DNS_SERVERS {
        let bind = if dns.contains(':') { "[::]:0" } else { "0.0.0.0:0" };
        let sock = match super::netutil::udp_bind(bind.parse().unwrap()).await {
            Ok(s) => s,
            Err(e) => { last = e.to_string(); continue; }
        };
        if let Err(e) = sock.connect((*dns, 53)).await {
            last = e.to_string();
            continue;
        }
        if let Err(e) = sock.send(query).await {
            last = e.to_string();
            continue;
        }
        let mut buf = vec![0u8; 65_535];
        // Игнорируем чужие/устаревшие датаграммы и ждём ответ на свой запрос.
        let recv = async {
            loop {
                let n = sock
                    .recv(&mut buf)
                    .await
                    .map_err(|e| e.to_string())?;
                if dns::validate_response(query, &buf[..n]) {
                    buf.truncate(n);
                    return Ok::<Vec<u8>, String>(buf);
                }
            }
        };
        match timeout(Duration::from_secs(4), recv).await {
            Ok(Ok(buf)) => return Ok(buf),
            Ok(Err(e)) => last = e,
            Err(_) => last = "DNS: таймаут".into(),
        }
    }
    Err(last)
}

#[cfg(test)]
mod dns_endpoint_tests {
    use super::{doh_bootstrap, dot_server_name, split_host_port};

    #[test]
    fn maps_dot_ips_to_certificate_names() {
        assert_eq!(dot_server_name("1.1.1.1"), "cloudflare-dns.com");
        assert_eq!(dot_server_name("8.8.4.4"), "dns.google");
        assert_eq!(dot_server_name("149.112.112.112"), "dns.quad9.net");
        assert_eq!(dot_server_name("dns.example"), "dns.example");
    }

    #[test]
    fn picks_doh_bootstrap_without_leaking_the_name() {
        assert_eq!(doh_bootstrap("dns.google", "").unwrap(), "8.8.8.8");
        assert_eq!(doh_bootstrap("cloudflare-dns.com", "").unwrap(), "1.1.1.1");
        assert_eq!(doh_bootstrap("dns.quad9.net", "").unwrap(), "9.9.9.9");
        assert_eq!(doh_bootstrap("9.9.9.9", "").unwrap(), "9.9.9.9");
        assert_eq!(doh_bootstrap("doh.example", "192.0.2.1").unwrap(), "192.0.2.1");
        assert!(doh_bootstrap("doh.example", "").is_err());
    }

    #[test]
    fn parses_dot_and_doh_endpoints() {
        assert_eq!(split_host_port("1.1.1.1:853", 853).unwrap(), ("1.1.1.1".into(), 853));
        assert_eq!(split_host_port("dns.example", 853).unwrap(), ("dns.example".into(), 853));
        assert_eq!(split_host_port("[2606:4700::1111]:853", 853).unwrap(), ("2606:4700::1111".into(), 853));
        assert_eq!(split_host_port("cloudflare-dns.com:443", 443).unwrap(), ("cloudflare-dns.com".into(), 443));
        assert_eq!(split_host_port("bad:port", 443).unwrap(), ("bad:port".into(), 443));
    }
}
