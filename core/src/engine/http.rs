use super::outbound;
use super::{relay, BoxStream, LogFn, Stats};
use crate::model::{Server, Settings};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::watch;

pub async fn serve(
    mut stream: TcpStream,
    server: Arc<Server>,
    settings: Arc<Settings>,
    stats: Arc<Stats>,
    _log: LogFn,
    kill: watch::Receiver<bool>,
) -> Result<(), String> {
    let (head, leftover) = read_head(&mut stream).await?;
    let mut lines = head.split("\r\n");
    let first = lines.next().ok_or("HTTP: пустой запрос")?;
    let mut parts = first.split_whitespace();
    let method = parts.next().ok_or("HTTP: нет метода")?.to_string();
    let target = parts.next().ok_or("HTTP: нет цели")?.to_string();
    let version = parts.next().unwrap_or("HTTP/1.1").to_string();

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_host_port(&target)
            .ok_or_else(|| format!("CONNECT: неверный адрес «{target}»"))?;
        let remote = outbound::open(&server, &host, port, &settings).await?;
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;
        let client: BoxStream = Box::new(Prefixed {
            prefix: std::io::Cursor::new(leftover),
            inner: stream,
        });
        relay::run(client, remote, stats, kill).await;
        return Ok(());
    }

    let (host, port, path) = if target.starts_with("http://") || target.starts_with("https://") {
        let url = url::Url::parse(&target).map_err(|e| format!("HTTP: {e}"))?;
        let host = url.host_str().ok_or("HTTP: нет хоста")?.to_string();
        let port = url.port_or_known_default().ok_or("HTTP: нет порта")?;
        let mut path = url.path().to_string();
        if path.is_empty() {
            path.push('/');
        }
        if let Some(q) = url.query() {
            path.push('?');
            path.push_str(q);
        }
        (host, port, path)
    } else {
        let raw = header_value(&head, "host").ok_or("HTTP: нет заголовка Host")?;
        let (host, port) = split_host_port(&raw).unwrap_or((raw, 80));
        (host, port, target.clone())
    };

    let remote = outbound::open(&server, &host, port, &settings).await?;
    let rest = head.split_once("\r\n").map(|(_, r)| r).unwrap_or("");
    let mut rebuilt = format!("{method} {path} {version}\r\n");
    for line in rest.split("\r\n") {
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-connection:") || lower.starts_with("proxy-authorization:") {
            continue;
        }
        rebuilt.push_str(line);
        rebuilt.push_str("\r\n");
    }
    rebuilt.push_str("\r\n");

    let mut remote = remote;
    remote
        .write_all(rebuilt.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    if !leftover.is_empty() {
        remote
            .write_all(&leftover)
            .await
            .map_err(|e| e.to_string())?;
    }

    let client: BoxStream = Box::new(Prefixed {
        prefix: std::io::Cursor::new(Vec::new()),
        inner: stream,
    });
    relay::run(client, remote, stats, kill).await;
    Ok(())
}

async fn read_head(stream: &mut TcpStream) -> Result<(String, Vec<u8>), String> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(pos + 4);
            let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
            return Ok((head, rest));
        }
        if buf.len() > 64 * 1024 {
            return Err("HTTP: слишком большой заголовок".into());
        }
        let n = stream.read(&mut tmp).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("HTTP: соединение закрыто до конца заголовка".into());
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn header_value(head: &str, name: &str) -> Option<String> {
    head.split("\r\n").skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case(name) {
            Some(v.trim().to_string())
        } else {
            None
        }
    })
}

fn split_host_port(s: &str) -> Option<(String, u16)> {
    let s = s.trim();
    let (h, p) = s.rsplit_once(':')?;
    let port: u16 = p.parse().ok()?;
    let h = h.trim_matches(|c| c == '[' || c == ']');
    if h.is_empty() {
        return None;
    }
    Some((h.to_string(), port))
}

/// Поток, который сначала отдаёт уже прочитанные байты, затем читает из TCP.
struct Prefixed {
    prefix: std::io::Cursor<Vec<u8>>,
    inner: TcpStream,
}

impl AsyncRead for Prefixed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.prefix.position() < self.prefix.get_ref().len() as u64 {
            return Pin::new(&mut self.prefix).poll_read(cx, buf);
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Prefixed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
