//! Android TUN: пакеты из VpnService превращаем в TCP-потоки и гоним через
//! обычный outbound-стек. UDP поддерживается только для DNS (порт 53):
//! DNS уходит через прокси или напрямую для direct-доменов, ответы кэшируются
//! для маршрутизации TCP по домену; остальной UDP отбрасывается.

use super::dns::{self, DomainCache};
use super::{outbound, relay, BoxStream, LogFn, Stats};
use crate::model::{Server, Settings};
use futures_util::{SinkExt, StreamExt};
use netstack_smoltcp::{StackBuilder, TcpListener};
use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr};
#[cfg(target_os = "android")]
use std::os::fd::{AsRawFd, RawFd};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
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

const MTU: usize = 1500;
const DNS_SERVERS: &[&str] = &["1.1.1.1", "2606:4700:4700::1111"];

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
/// `wintun.dll` ищется в `VELA_WINTUN_DLL` или рядом с exe; нужны права администратора.
#[cfg(windows)]
pub async fn start_tun_windows(
    server: Server,
    settings: Settings,
    log: LogFn,
) -> Result<TunHandle, String> {
    const ADAPTER_NAME: &str = "Vela";
    let dll = if let Ok(dll) = std::env::var("VELA_WINTUN_DLL") {
        dll
    } else {
        std::env::current_exe().ok()
            .and_then(|p| p.parent().map(|p| p.join("wintun.dll")))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "wintun.dll".into())
    };
    let wintun = unsafe { wintun::load_from_path(&dll) }.map_err(|e| format!("Wintun dll {dll}: {e}"))?;
    let adapter = match wintun::Adapter::open(&wintun, ADAPTER_NAME) {
        Ok(a) => a,
        Err(_) => wintun::Adapter::create(&wintun, ADAPTER_NAME, "Vela", None).map_err(|e| format!("Wintun adapter: {e}"))?,
    };
    let session = Arc::new(adapter.start_session(wintun::MAX_RING_CAPACITY).map_err(|e| format!("Wintun session: {e}"))?);
    apply_windows_tun_network(ADAPTER_NAME);
    let device = WindowsTunDevice::new(session, adapter);
    start_tun_device(device, server, settings, log).await
}

#[cfg(windows)]
fn apply_windows_tun_network(name: &str) {
    // На Windows routing/DNS отдаём системе netsh. Требуются права администратора.
    // P2 split tunneling на Android реализован через VPN-пакеты; Windows per-app routing здесь не включаем.
    let commands: Vec<Vec<String>> = vec![
        vec!["interface".into(), "ipv4".into(), "set".into(), "address".into(), format!("name={name}"), "static".into(), "10.111.0.2".into(), "255.255.255.255".into()],
        vec!["interface".into(), "ipv4".into(), "add".into(), "route".into(), "0.0.0.0/0".into(), name.into(), "10.111.0.1".into(), "store=active".into()],
        vec!["interface".into(), "ipv4".into(), "set".into(), "dns".into(), format!("name={name}"), "static".into(), "1.1.1.1".into(), "primary".into()],
        vec!["interface".into(), "ipv6".into(), "add".into(), "dnsservers".into(), format!("name={name}"), "address=2606:4700:4700::1111".into(), "index=2".into(), "no".into()],
        vec!["interface".into(), "ipv6".into(), "set".into(), "address".into(), format!("interface={name}"), "address=fd00:111::2".into()],
        vec!["interface".into(), "ipv6".into(), "add".into(), "route".into(), "::/0".into(), name.into(), "store=active".into()],
    ];
    for args in commands {
        let _ = std::process::Command::new("netsh").args(args).output();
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
        .mtu(MTU)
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
                    match timeout(Duration::from_secs(12), tokio::net::TcpStream::connect(target)).await {
                        Ok(Ok(s)) => Ok(Box::new(s)),
                        Ok(Err(e)) => Err(e.to_string()),
                        Err(_) => Err("таймаут".into()),
                    }
                } else {
                    match timeout(
                        Duration::from_secs(20),
                        outbound::open(&server, &host, remote.port(), &settings),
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

    // UDP: только DNS. Запрос уходит через прокси или напрямую (для
    // direct-доменов), при неудаче — вторым путём, чтобы приложение
    // не осталось без имён.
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
    let dropped = Arc::new(AtomicU64::new(0));
    tasks.push(tokio::spawn(async move {
        let mut udp_read: netstack_smoltcp::udp::ReadHalf = udp_read;
        while let Some((data, local, remote)) = udp_read.next().await {
            if remote.port() != 53 {
                let tx = dns_tx.clone();
                let server = dns_server.clone();
                let log = dns_log.clone();
                let target_host = remote.ip().to_string();
                let target_port = remote.port();
                let dropped = dropped.clone();
                tokio::spawn(async move {
                    // P2 UDP through SOCKS5 UDP ASSOCIATE.
                    if server.protocol == "socks" {
                        match outbound::open_udp(&server).await {
                            Ok(assoc) => {
                                if let Err(e) = assoc.send_to(&target_host, target_port, &data).await {
                                    log(format!("UDP {remote}: {e}"));
                                    return;
                                }
                                match assoc.recv_timeout(Duration::from_secs(4)).await {
                                    Ok((_, _, payload)) => { let _ = tx.send((payload, remote, local)); }
                                    Err(e) => log(format!("UDP {remote}: {e}")),
                                }
                            }
                            Err(e) => log(format!("UDP {remote}: {e}")),
                        }
                    } else {
                        let n = dropped.fetch_add(1, Ordering::Relaxed);
                        if n < 3 { log(format!("UDP {remote} не поддерживается для этого upstream")); }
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

    Ok(TunHandle { stats, stop: Some(stop_tx), kill: kill_tx, tasks })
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
    let direct = name
        .as_deref()
        .map(|n| super::routing::should_direct(n, settings))
        .unwrap_or(false)
        && !settings.kill_switch;

    // Для direct-доменов сначала спрашиваем напрямую, для остальных — через
    // прокси. Kill switch запрещает любой fallback в direct.
    let resp = if direct {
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
    };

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
        let mut stream = match outbound::open(server, dns, 53, settings).await {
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

async fn dns_udp_direct(query: &[u8]) -> Result<Vec<u8>, String> {
    let mut last = "DNS: нет доступных серверов".to_string();
    // IPv4 + IPv6 direct DNS, для IPv6-only сетей.
    for dns in DNS_SERVERS {
        let bind = if dns.contains(':') { "[::]:0" } else { "0.0.0.0:0" };
        let sock = match tokio::net::UdpSocket::bind(bind).await {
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
        match timeout(Duration::from_secs(4), sock.recv(&mut buf)).await {
            Ok(Ok(n)) => { buf.truncate(n); return Ok(buf); }
            Ok(Err(e)) => last = e.to_string(),
            Err(_) => last = "DNS: таймаут".into(),
        }
    }
    Err(last)
}
