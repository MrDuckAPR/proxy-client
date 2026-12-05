use super::outbound;
use crate::model::Server;
use std::net::{IpAddr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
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

pub fn parse_udp_packet(pkt: &[u8]) -> Result<(String, u16, Vec<u8>), String> {
    if pkt.len() < 4 { return Err("SOCKS5 UDP слишком короткий".into()); }
    if pkt[2] != 0 { return Err("SOCKS5 UDP fragments не поддерживаются".into()); }
    let atyp = pkt[3];
    let mut pos = 4usize;
    let host = match atyp {
        1 => { if pkt.len() < pos+4 { return Err("...".into()); } let ip=IpAddr::V4(std::net::Ipv4Addr::new(pkt[pos],pkt[pos+1],pkt[pos+2],pkt[pos+3])); pos += 4; ip.to_string() }
        3 => { if pkt.len() < pos+1 { return Err("...".into()); } let l=pkt[pos] as usize; pos += 1; if pkt.len() < pos+l { return Err("...".into()); } let s=String::from_utf8(pkt[pos..pos+l].to_vec()).map_err(|_| "домен не UTF-8".to_string())?; pos += l; s }
        4 => { if pkt.len() < pos+16 { return Err("...".into()); } let mut b=[0u8;16]; b.copy_from_slice(&pkt[pos..pos+16]); pos += 16; IpAddr::V6(std::net::Ipv6Addr::from(b)).to_string() }
        _ => return Err("SOCKS5 UDP неверный ATYP".into()),
    };
    if pkt.len() < pos+2 { return Err("SOCKS5 UDP нет порта".into()); }
    let port = u16::from_be_bytes([pkt[pos], pkt[pos+1]]); pos += 2;
    Ok((host, port, pkt[pos..].to_vec()))
}
