use super::{ss, tls, trojan, vless, vmess, BoxStream};
use crate::model::{Server, Settings};
use serde_json::Value;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub fn text<'a>(ob: &'a Value, key: &str) -> Option<&'a str> {
    ob.get(key).and_then(Value::as_str).filter(|s| !s.is_empty())
}

/// TCP-соединение с самим прокси-сервером.
pub async fn dial(server: &Server) -> Result<BoxStream, String> {
    let ob = &server.outbound;
    let host = text(ob, "server").unwrap_or(&server.address);
    let port = ob
        .get("server_port")
        .and_then(Value::as_u64)
        .unwrap_or(server.port as u64) as u16;
    if host.is_empty() || port == 0 {
        return Err("в сервере нет адреса или порта".into());
    }
    let fut = super::netutil::tcp_connect(host, port);
    let stream = tokio::time::timeout(Duration::from_secs(15), fut)
        .await
        .map_err(|_| format!("таймаут подключения к {host}:{port}"))?
        .map_err(|e| format!("не удалось подключиться к {host}:{port}: {e}"))?;
    let _ = stream.set_nodelay(true);
    Ok(Box::new(stream))
}

/// Открыть соединение к цели через выбранный сервер.
pub async fn open(server: &Server, host: &str, port: u16, settings: &Settings) -> Result<BoxStream, String> {
    if super::routing::should_direct(host, settings) {
        return direct(host, port).await;
    }
    open_force(server, host, port, settings).await
}

/// Открыть соединение строго через прокси, без повторной проверки direct-правил.
///
/// Нужен TUN-пути: решение direct/proxy там уже принято с учётом kill switch
/// и всех доменов одного IP. Повторный `should_direct` внутри `open` мог
/// отменить это решение и увести трафик напрямую.
pub async fn open_force(
    server: &Server,
    host: &str,
    port: u16,
    _settings: &Settings,
) -> Result<BoxStream, String> {
    match server.protocol.as_str() {
        "vless" => vless::connect(server, host, port).await,
        "trojan" => trojan::connect(server, host, port).await,
        "shadowsocks" => ss::connect(server, host, port).await,
        "socks" => socks_upstream(server, host, port).await,
        "http" => http_upstream(server, host, port).await,
        "vmess" => vmess::connect(server, host, port).await,
        "hysteria2" | "tuic" => Err(format!("{} использует QUIC и пока не реализован в Rust-ядре", server.protocol)),
        other => Err(format!("протокол «{other}» пока не реализован в Rust-ядре")),
    }
}

pub async fn direct(host: &str, port: u16) -> Result<BoxStream, String> {
    let fut = super::netutil::tcp_connect(host, port);
    let stream = tokio::time::timeout(Duration::from_secs(15), fut)
        .await
        .map_err(|_| format!("таймаут подключения к {host}:{port}"))?
        .map_err(|e| format!("{host}:{port}: {e}"))?;
    let _ = stream.set_nodelay(true);
    Ok(Box::new(stream))
}

/// SOCKS5-адрес: 1 = IPv4, 3 = домен, 4 = IPv6.
pub fn encode_addr(out: &mut Vec<u8>, host: &str) -> Result<(), String> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        out.push(1);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<Ipv6Addr>() {
        out.push(4);
        out.extend_from_slice(&ip.octets());
    } else {
        let bytes = host.as_bytes();
        if bytes.is_empty() || bytes.len() > 255 {
            return Err("неверное имя хоста".into());
        }
        out.push(3);
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    Ok(())
}

async fn socks_upstream(server: &Server, host: &str, port: u16) -> Result<BoxStream, String> {
    let ob = &server.outbound;
    let user = text(ob, "username");
    let pass = text(ob, "password").unwrap_or("");
    let mut st = dial(server).await?;

    if user.is_some() {
        st.write_all(&[5, 1, 2]).await.map_err(|e| e.to_string())?;
    } else {
        st.write_all(&[5, 1, 0]).await.map_err(|e| e.to_string())?;
    }
    let mut resp = [0u8; 2];
    st.read_exact(&mut resp).await.map_err(|e| format!("SOCKS5: {e}"))?;
    if resp[0] != 5 {
        return Err("SOCKS5: неверный ответ".into());
    }
    match resp[1] {
        0 => {}
        2 => {
            let u = user.ok_or("SOCKS5: сервер требует логин")?;
            if u.len() > 255 || pass.len() > 255 {
                return Err("SOCKS5: слишком длинный логин или пароль".into());
            }
            let mut auth = vec![1u8, u.len() as u8];
            auth.extend_from_slice(u.as_bytes());
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass.as_bytes());
            st.write_all(&auth).await.map_err(|e| e.to_string())?;
            let mut r = [0u8; 2];
            st.read_exact(&mut r).await.map_err(|e| e.to_string())?;
            if r[1] != 0 {
                return Err("SOCKS5: неверный логин или пароль".into());
            }
        }
        _ => return Err("SOCKS5: неподдерживаемая авторизация".into()),
    }

    let mut req = vec![5, 1, 0];
    encode_addr(&mut req, host)?;
    req.extend_from_slice(&port.to_be_bytes());
    st.write_all(&req).await.map_err(|e| e.to_string())?;

    let mut head = [0u8; 4];
    st.read_exact(&mut head).await.map_err(|e| format!("SOCKS5: {e}"))?;
    if head[0] != 5 || head[1] != 0 {
        return Err(format!("SOCKS5: сервер отказал (код {})", head[1]));
    }
    match head[3] {
        1 => {
            let mut b = [0u8; 4];
            st.read_exact(&mut b).await.map_err(|e| e.to_string())?;
        }
        3 => {
            let mut l = [0u8; 1];
            st.read_exact(&mut l).await.map_err(|e| e.to_string())?;
            let mut b = vec![0u8; l[0] as usize];
            st.read_exact(&mut b).await.map_err(|e| e.to_string())?;
        }
        4 => {
            let mut b = [0u8; 16];
            st.read_exact(&mut b).await.map_err(|e| e.to_string())?;
        }
        _ => return Err("SOCKS5: неверный тип адреса в ответе".into()),
    }
    let mut p = [0u8; 2];
    st.read_exact(&mut p).await.map_err(|e| e.to_string())?;
    Ok(st)
}

async fn http_upstream(server: &Server, host: &str, port: u16) -> Result<BoxStream, String> {
    let ob = &server.outbound;
    let mut st = dial(server).await?;
    st = tls::maybe_wrap(st, ob, &server.address).await?;

    let authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n"
    );
    if let Some(u) = text(ob, "username") {
        use base64::Engine as _;
        let p = text(ob, "password").unwrap_or("");
        let cred = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
        req.push_str(&format!("Proxy-Authorization: Basic {cred}\r\n"));
    }
    req.push_str("\r\n");
    st.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;

    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = st.read(&mut tmp).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("HTTP-прокси закрыл соединение".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if buf.len() > 32 * 1024 {
            return Err("HTTP-прокси: слишком большой ответ".into());
        }
    }
    let head = String::from_utf8_lossy(&buf);
    let status = head.lines().next().unwrap_or("");
    if !status.contains(" 200") {
        return Err(format!("HTTP-прокси ответил: {status}"));
    }
    Ok(st)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn socks_server(port: u16) -> Server {
        Server {
            id: "test".into(),
            name: "test".into(),
            protocol: "socks".into(),
            address: "127.0.0.1".into(),
            port,
            outbound: serde_json::json!({"type": "socks"}),
            subscription: None,
        }
    }

    #[tokio::test]
    async fn open_force_ignores_direct_rules() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let target = listener.local_addr().unwrap().port();
        let settings = Settings::default();

        // loopback входит в bypass_lan, поэтому обычный open уходит напрямую.
        let stream = open(&socks_server(1), "127.0.0.1", target, &settings)
            .await
            .expect("обычный open должен подключиться напрямую");
        drop(stream);

        // open_force обязан идти через прокси: порт 1 закрыт, ошибка доказывает,
        // что direct-правило больше не может подменить решение TUN.
        let err = match open_force(&socks_server(1), "127.0.0.1", target, &settings).await {
            Ok(_) => panic!("open_force не должен уходить напрямую"),
            Err(e) => e,
        };
        assert!(err.contains("127.0.0.1:1"), "неожиданная ошибка: {err}");
    }
}
