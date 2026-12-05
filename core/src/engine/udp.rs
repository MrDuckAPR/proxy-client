use super::{outbound, ss, trojan, vless, vmess, LogFn, Stats};
use crate::model::{Server, Settings};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::Duration;

/// SOCKS5 UDP ASSOCIATE upstream. Control-TCP должен оставаться открытым.
pub type BoxedControl = Box<dyn super::AsyncStream + Send + Sync>;

pub struct UdpAssociation {
    pub _control: BoxedControl,
    pub sock: UdpSocket,
}

impl UdpAssociation {
    pub async fn open(server: &Server) -> Result<Self, String> {
        if server.protocol != "socks" {
            return Err("UDP через SOCKS5 UDP ASSOCIATE требует upstream-сервер типа socks".into());
        }
        let ob = &server.outbound;
        let host = outbound::text(ob, "server").unwrap_or(&server.address);
        let port = ob.get("server_port").and_then(|v| v.as_u64()).unwrap_or(server.port as u64) as u16;
        let user = outbound::text(ob, "username").map(str::to_string);
        let pass = outbound::text(ob, "password").unwrap_or("").to_string();

        let mut control = super::netutil::tcp_connect(host, port).await.map_err(|e| e.to_string())?;
        let _ = control.set_nodelay(true);
        socks_handshake(&mut control, user.as_deref(), &pass).await?;

        let mut req = vec![5, 3, 0];
        outbound::encode_addr(&mut req, "0.0.0.0")?;
        req.extend_from_slice(&0u16.to_be_bytes());
        control.write_all(&req).await.map_err(|e| e.to_string())?;

        let mut head = [0u8; 4];
        control.read_exact(&mut head).await.map_err(|e| e.to_string())?;
        if head[0] != 5 || head[1] != 0 { return Err(format!("SOCKS5 UDP ASSOCIATE отказал: код {}", head[1])); }
        let (relay_host, relay_port) = read_addr(&mut control, head[3]).await?;
        let mut relay = resolve(&relay_host, relay_port).await?;
        if relay.ip().is_unspecified() {
            // Некоторые сервера возвращают 0.0.0.0:port; брать IP сервера.
            if let Ok(mut addrs) = super::netutil::resolve_host(host, relay_port).await {
                if let Some(a) = addrs.drain(..).next() { relay = a; }
            }
        }

        let bind = if relay.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        let sock = super::netutil::udp_bind(bind.parse().unwrap()).await.map_err(|e| e.to_string())?;
        sock.connect(relay).await.map_err(|e| e.to_string())?;
        Ok(Self { _control: Box::new(control), sock })
    }

    pub async fn send_to(&self, host: &str, port: u16, data: &[u8]) -> Result<(), String> {
        let mut pkt = vec![0, 0, 0];
        outbound::encode_addr(&mut pkt, host)?;
        pkt.extend_from_slice(&port.to_be_bytes());
        pkt.extend_from_slice(data);
        self.sock.send(&pkt).await.map_err(|e| e.to_string())?;
        Ok(())
    }

    pub async fn recv(&self) -> Result<(String, u16, Vec<u8>), String> {
        let mut buf = vec![0u8; 65_536];
        let n = self.sock.recv(&mut buf).await.map_err(|e| e.to_string())?;
        parse_udp_packet(&buf[..n])
    }

    #[allow(dead_code)]
    pub async fn recv_timeout(&self, dur: Duration) -> Result<(String, u16, Vec<u8>), String> {
        tokio::time::timeout(dur, self.recv()).await.map_err(|_| "UDP таймаут".to_string())?
    }
}

async fn socks_handshake(control: &mut TcpStream, user: Option<&str>, pass: &str) -> Result<(), String> {
    if user.is_some() { control.write_all(&[5, 1, 2]).await.map_err(|e| e.to_string())?; }
    else { control.write_all(&[5, 1, 0]).await.map_err(|e| e.to_string())?; }
    let mut resp = [0u8; 2];
    control.read_exact(&mut resp).await.map_err(|e| e.to_string())?;
    if resp[0] != 5 { return Err("SOCKS5 неверный ответ".into()); }
    match resp[1] {
        0 => Ok(()),
        2 => {
            let u = user.ok_or("SOCKS5 сервер требует логин")?;
            if u.len() > 255 || pass.len() > 255 { return Err("SOCKS5 слишком длинный логин/пароль".into()); }
            let mut auth = vec![1u8, u.len() as u8]; auth.extend_from_slice(u.as_bytes()); auth.push(pass.len() as u8); auth.extend_from_slice(pass.as_bytes());
            control.write_all(&auth).await.map_err(|e| e.to_string())?;
            let mut r = [0u8; 2]; control.read_exact(&mut r).await.map_err(|e| e.to_string())?;
            if r[1] != 0 { Err("SOCKS5 неверный логин или пароль".into()) } else { Ok(()) }
        }
        _ => Err("SOCKS5 неподдерживаемая авторизация".into()),
    }
}

async fn read_addr<R: AsyncReadExt + Unpin>(stream: &mut R, atyp: u8) -> Result<(String, u16), String> {
    let host = match atyp {
        1 => { let mut b=[0u8;4]; stream.read_exact(&mut b).await.map_err(|e| e.to_string())?; IpAddr::V4(std::net::Ipv4Addr::from(b)).to_string() }
        3 => { let mut l=[0u8;1]; stream.read_exact(&mut l).await.map_err(|e| e.to_string())?; let mut b=vec![0u8;l[0] as usize]; stream.read_exact(&mut b).await.map_err(|e| e.to_string())?; String::from_utf8(b).map_err(|_| "домен не UTF-8".to_string())? }
        4 => { let mut b=[0u8;16]; stream.read_exact(&mut b).await.map_err(|e| e.to_string())?; IpAddr::V6(std::net::Ipv6Addr::from(b)).to_string() }
        _ => return Err("SOCKS5 неверный тип адреса".into()),
    };
    let mut p=[0u8;2]; stream.read_exact(&mut p).await.map_err(|e| e.to_string())?;
    Ok((host, u16::from_be_bytes(p)))
}

async fn resolve(host: &str, port: u16) -> Result<SocketAddr, String> {
    super::netutil::resolve_host(host, port).await.map_err(|e| e.to_string())?.into_iter().next().ok_or("не удалось резолвить UDP relay".into())
}

/// Разобрать `ATYP + адрес + порт` с позиции `pos`. Формат общий для SOCKS5
/// UDP и Shadowsocks UDP; отличается только префикс.
pub fn parse_addr_port(pkt: &[u8], mut pos: usize) -> Result<(String, u16, Vec<u8>), String> {
    let atyp = *pkt.get(pos).ok_or("UDP: нет ATYP")?;
    pos += 1;
    let host = match atyp {
        1 => {
            if pkt.len() < pos + 4 {
                return Err("UDP: короткий IPv4".into());
            }
            let ip = IpAddr::V4(std::net::Ipv4Addr::new(pkt[pos], pkt[pos + 1], pkt[pos + 2], pkt[pos + 3]));
            pos += 4;
            ip.to_string()
        }
        3 => {
            let l = *pkt.get(pos).ok_or("UDP: нет длины домена")? as usize;
            pos += 1;
            if pkt.len() < pos + l {
                return Err("UDP: короткий домен".into());
            }
            let s = String::from_utf8(pkt[pos..pos + l].to_vec())
                .map_err(|_| "UDP: домен не UTF-8".to_string())?;
            pos += l;
            s
        }
        4 => {
            if pkt.len() < pos + 16 {
                return Err("UDP: короткий IPv6".into());
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&pkt[pos..pos + 16]);
            pos += 16;
            IpAddr::V6(std::net::Ipv6Addr::from(b)).to_string()
        }
        _ => return Err("UDP: неверный ATYP".into()),
    };
    if pkt.len() < pos + 2 {
        return Err("UDP: нет порта".into());
    }
    let port = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    pos += 2;
    Ok((host, port, pkt[pos..].to_vec()))
}

pub fn parse_udp_packet(pkt: &[u8]) -> Result<(String, u16, Vec<u8>), String> {
    if pkt.len() < 4 {
        return Err("SOCKS5 UDP слишком короткий".into());
    }
    if pkt[2] != 0 {
        return Err("SOCKS5 UDP fragments не поддерживаются".into());
    }
    parse_addr_port(pkt, 3)
}

/// UDP-outbound одной сессии: direct, SOCKS5 ASSOCIATE или Shadowsocks.
pub enum UdpOutbound {
    Socks(UdpAssociation),
    Shadowsocks(ss::SsUdp),
    Trojan(trojan::TrojanUdp),
    Vless(vless::VlessUdp),
    Vmess(vmess::VmessUdp),
    Direct { sock: UdpSocket, target: (String, u16) },
}

impl UdpOutbound {
    pub async fn open(server: &Server, settings: &Settings, target: (&str, u16)) -> Result<Self, String> {
        if !settings.kill_switch && super::routing::should_direct(target.0, settings) {
            let bind = if target.0.contains(':') { "[::]:0" } else { "0.0.0.0:0" };
            let sock = super::netutil::udp_bind(bind.parse().unwrap())
                .await
                .map_err(|e| e.to_string())?;
            sock.connect((target.0, target.1))
                .await
                .map_err(|e| format!("UDP {}: {e}", target.0))?;
            return Ok(Self::Direct { sock, target: (target.0.to_string(), target.1) });
        }
        match server.protocol.as_str() {
            "socks" => Ok(Self::Socks(UdpAssociation::open(server).await?)),
            "shadowsocks" => Ok(Self::Shadowsocks(ss::SsUdp::open(server).await?)),
            "trojan" => Ok(Self::Trojan(trojan::TrojanUdp::open(server, target.0, target.1).await?)),
            "vless" => Ok(Self::Vless(vless::VlessUdp::open(server, target.0, target.1).await?)),
            "vmess" => Ok(Self::Vmess(vmess::VmessUdp::open(server, target.0, target.1).await?)),
            "http" => Err("UDP через HTTP-прокси не поддерживается".into()),
            other => Err(format!("UDP через {other} не поддерживается")),
        }
    }

    pub async fn send_to(&self, host: &str, port: u16, data: &[u8]) -> Result<(), String> {
        match self {
            Self::Socks(a) => a.send_to(host, port, data).await,
            Self::Shadowsocks(s) => s.send_to(host, port, data).await,
            Self::Trojan(t) => t.send_to(host, port, data).await,
            Self::Vless(v) => v.send_to(host, port, data).await,
            Self::Vmess(v) => v.send_to(host, port, data).await,
            Self::Direct { sock, .. } => {
                sock.send(data).await.map_err(|e| e.to_string())?;
                Ok(())
            }
        }
    }

    pub async fn recv(&self) -> Result<(String, u16, Vec<u8>), String> {
        match self {
            Self::Socks(a) => a.recv().await,
            Self::Shadowsocks(s) => s.recv().await,
            Self::Trojan(t) => t.recv().await,
            Self::Vless(v) => v.recv().await,
            Self::Vmess(v) => v.recv().await,
            Self::Direct { sock, target } => {
                let mut buf = vec![0u8; 65_536];
                let n = sock.recv(&mut buf).await.map_err(|e| e.to_string())?;
                Ok((target.0.clone(), target.1, buf[..n].to_vec()))
            }
        }
    }
}

struct SessionEntry {
    tx: mpsc::Sender<Vec<u8>>,
    last: Instant,
}

/// Таблица UDP-сессий по пятёрке (локальный, удалённый адрес). Ограничена по
/// размеру и времени жизни: один сокет/ассоциация на поток, а не на пакет.
pub struct UdpSessions {
    inner: Mutex<HashMap<(SocketAddr, SocketAddr), SessionEntry>>,
    max: usize,
    idle: Duration,
}

impl UdpSessions {
    pub fn new(max: usize, idle: Duration) -> Self {
        Self { inner: Mutex::new(HashMap::new()), max, idle }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn get_or_create(
        &self,
        key: (SocketAddr, SocketAddr),
        server: &Server,
        settings: &Settings,
        target: (&str, u16),
        replies: mpsc::UnboundedSender<(Vec<u8>, SocketAddr, SocketAddr)>,
        stats: Arc<Stats>,
        log: LogFn,
    ) -> Result<mpsc::Sender<Vec<u8>>, String> {
        {
            let mut map = self.inner.lock().unwrap();
            match map.get_mut(&key) {
                Some(e) if !e.tx.is_closed() => {
                    e.last = Instant::now();
                    return Ok(e.tx.clone());
                }
                Some(_) => {
                    map.remove(&key);
                }
                None => {}
            }
        }

        let out = UdpOutbound::open(server, settings, target).await?;
        let (tx, rx) = mpsc::channel(64);
        let (local, remote) = key;
        let target = (target.0.to_string(), target.1);
        tokio::spawn(run_session(out, rx, replies, local, remote, target, stats, log));

        let mut map = self.inner.lock().unwrap();
        if let Some(e) = map.get_mut(&key) {
            e.last = Instant::now();
            return Ok(e.tx.clone());
        }
        map.retain(|_, e| !e.tx.is_closed() && e.last.elapsed() < self.idle);
        if map.len() >= self.max {
            if let Some(oldest) = map.iter().min_by_key(|(_, e)| e.last).map(|(k, _)| *k) {
                map.remove(&oldest);
            }
        }
        map.insert(key, SessionEntry { tx: tx.clone(), last: Instant::now() });
        Ok(tx)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner.lock().unwrap().len()
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_session(
    out: UdpOutbound,
    mut rx: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::UnboundedSender<(Vec<u8>, SocketAddr, SocketAddr)>,
    local: SocketAddr,
    remote: SocketAddr,
    target: (String, u16),
    stats: Arc<Stats>,
    log: LogFn,
) {
    let out = Arc::new(out);
    let reader = {
        let out = out.clone();
        let replies = replies.clone();
        let stats = stats.clone();
        let log = log.clone();
        tokio::spawn(async move {
            loop {
                match out.recv().await {
                    Ok((_, _, payload)) => {
                        stats.add_down(payload.len());
                        if replies.send((payload, remote, local)).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        log(format!("UDP {remote}: {e}"));
                        break;
                    }
                }
            }
        })
    };
    while let Some(data) = rx.recv().await {
        if let Err(e) = out.send_to(&target.0, target.1, &data).await {
            log(format!("UDP {remote}: {e}"));
            break;
        }
        stats.add_up(data.len());
    }
    reader.abort();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_server() -> Server {
        Server {
            id: "direct".into(),
            name: "direct".into(),
            protocol: "http".into(),
            address: "127.0.0.1".into(),
            port: 1,
            outbound: serde_json::json!({}),
            subscription: None,
        }
    }

    async fn echo_server() -> SocketAddr {
        let echo = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                if echo.send_to(&buf[..n], peer).await.is_err() {
                    break;
                }
            }
        });
        addr
    }

    #[tokio::test]
    async fn direct_udp_roundtrip() {
        let addr = echo_server().await;
        let out = UdpOutbound::open(&test_server(), &Settings::default(), ("127.0.0.1", addr.port()))
            .await
            .unwrap();
        out.send_to("127.0.0.1", addr.port(), b"ping").await.unwrap();
        let (_, _, payload) = out.recv().await.unwrap();
        assert_eq!(payload, b"ping");
    }

    #[tokio::test]
    async fn sessions_reuse_and_evict() {
        let addr = echo_server().await;
        let sessions = UdpSessions::new(2, Duration::from_secs(60));
        let (replies, _rx) = mpsc::unbounded_channel();
        let stats = Arc::new(Stats::default());
        let log: LogFn = Arc::new(|_| {});
        let server = test_server();
        let settings = Settings::default();
        let local: SocketAddr = "127.0.0.1:1000".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:1001".parse().unwrap();

        let open = |remote: SocketAddr| {
            let sessions = &sessions;
            let server = &server;
            let settings = &settings;
            let replies = replies.clone();
            let stats = stats.clone();
            let log = log.clone();
            async move {
                sessions
                    .get_or_create(
                        (local, remote),
                        server,
                        settings,
                        ("127.0.0.1", addr.port()),
                        replies,
                        stats,
                        log,
                    )
                    .await
                    .unwrap()
            }
        };

        let a = open(remote).await;
        let b = open(remote).await;
        assert!(a.same_channel(&b));
        assert_eq!(sessions.len(), 1);

        let c = open("127.0.0.1:1002".parse().unwrap()).await;
        assert!(!a.same_channel(&c));
        assert_eq!(sessions.len(), 2);

        open("127.0.0.1:1003".parse().unwrap()).await;
        assert_eq!(sessions.len(), 2, "самая старая сессия вытесняется");
    }
}
