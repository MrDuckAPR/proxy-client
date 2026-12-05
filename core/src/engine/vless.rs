use super::outbound::dial;
use super::{tls, ws, BoxStream};
use crate::model::Server;
use serde_json::Value;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

pub async fn connect(server: &Server, host: &str, port: u16) -> Result<BoxStream, String> {
    let ob = &server.outbound;
    let flow = ob.get("flow").and_then(Value::as_str).unwrap_or("");
    if !flow.is_empty() && flow != "none" {
        return Err(format!("VLESS flow «{flow}» (Vision) пока не реализован в Rust-ядре"));
    }
    let uuid = ob
        .get("uuid")
        .and_then(Value::as_str)
        .ok_or("VLESS: нет uuid")?;
    let uuid = parse_uuid(uuid)?;

    let mut st = dial(server).await?;
    st = tls::maybe_wrap(st, ob, &server.address).await?;
    st = ws::maybe_wrap(st, ob, &server.address).await?;

    let mut header = Vec::with_capacity(64);
    header.push(0); // version
    header.extend_from_slice(&uuid);
    header.push(0); // addons length
    header.push(1); // command: TCP
    header.extend_from_slice(&port.to_be_bytes());
    encode_vless_addr(&mut header, host)?;
    st.write_all(&header)
        .await
        .map_err(|e| format!("VLESS: {e}"))?;
    Ok(Box::new(VlessStream { inner: st, state: HeaderState::Base { buf: [0; 2], read: 0 } }))
}

/// Ответный заголовок VLESS (`version`, `addons length`, addons) приходит
/// перед данными. Читаем его лениво при первом чтении, чтобы не блокировать
/// connect() в ожидании ответа сервера.
enum HeaderState {
    Base { buf: [u8; 2], read: usize },
    Addons { left: usize },
    Done,
}

struct VlessStream {
    inner: BoxStream,
    state: HeaderState,
}

impl AsyncRead for VlessStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.state {
                HeaderState::Done => return Pin::new(&mut this.inner).poll_read(cx, buf),
                HeaderState::Base { buf: b, read } => {
                    let mut tmp = [0u8; 2];
                    let mut rb = ReadBuf::new(&mut tmp[*read..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(std::io::Error::new(
                                    std::io::ErrorKind::UnexpectedEof,
                                    "VLESS: нет ответного заголовка",
                                )));
                            }
                            *read += n;
                            if *read == 2 {
                                let addons = b[1] as usize;
                                this.state = if addons == 0 {
                                    HeaderState::Done
                                } else {
                                    HeaderState::Addons { left: addons }
                                };
                            }
                        }
                        other => return other,
                    }
                }
                HeaderState::Addons { left } => {
                    let mut tmp = [0u8; 64];
                    let n = (*left).min(tmp.len());
                    let mut rb = ReadBuf::new(&mut tmp[..n]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Ready(Ok(())) => {
                            let got = rb.filled().len();
                            if got == 0 {
                                return Poll::Ready(Err(std::io::Error::new(
                                    std::io::ErrorKind::UnexpectedEof,
                                    "VLESS: обрезанный ответный заголовок",
                                )));
                            }
                            *left -= got;
                            if *left == 0 {
                                this.state = HeaderState::Done;
                            }
                        }
                        other => return other,
                    }
                }
            }
        }
    }
}

impl AsyncWrite for VlessStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// VLESS UDP поверх TCP: заголовок с командой 2 и целью, далее пакеты
/// `LENGTH(2) PAYLOAD`.
pub(crate) struct VlessUdp {
    reader: Mutex<ReadHalf<BoxStream>>,
    writer: Mutex<WriteHalf<BoxStream>>,
    target: (String, u16),
    header_read: AtomicBool,
}

impl VlessUdp {
    pub(crate) async fn open(server: &Server, host: &str, port: u16) -> Result<Self, String> {
        let ob = &server.outbound;
        let flow = ob.get("flow").and_then(Value::as_str).unwrap_or("");
        if !flow.is_empty() && flow != "none" {
            return Err(format!("VLESS flow «{flow}» (Vision) пока не реализован в Rust-ядре"));
        }
        let uuid = ob
            .get("uuid")
            .and_then(Value::as_str)
            .ok_or("VLESS: нет uuid")?;
        let uuid = parse_uuid(uuid)?;

        let mut st = dial(server).await?;
        st = tls::maybe_wrap(st, ob, &server.address).await?;
        st = ws::maybe_wrap(st, ob, &server.address).await?;

        let mut header = Vec::with_capacity(64);
        header.push(0); // version
        header.extend_from_slice(&uuid);
        header.push(0); // addons length
        header.push(2); // command: UDP
        header.extend_from_slice(&port.to_be_bytes());
        encode_vless_addr(&mut header, host)?;
        st.write_all(&header)
            .await
            .map_err(|e| format!("VLESS: {e}"))?;

        let (reader, writer) = tokio::io::split(st);
        Ok(Self {
            reader: Mutex::new(reader),
            writer: Mutex::new(writer),
            target: (host.to_string(), port),
            header_read: AtomicBool::new(false),
        })
    }

    pub(crate) async fn send_to(&self, _host: &str, _port: u16, data: &[u8]) -> Result<(), String> {
        if data.len() > u16::MAX as usize {
            return Err("VLESS UDP: пакет больше 65535 байт".into());
        }
        let mut w = self.writer.lock().await;
        w.write_all(&(data.len() as u16).to_be_bytes())
            .await
            .map_err(|e| format!("VLESS UDP: {e}"))?;
        w.write_all(data)
            .await
            .map_err(|e| format!("VLESS UDP: {e}"))
    }

    pub(crate) async fn recv(&self) -> Result<(String, u16, Vec<u8>), String> {
        let mut r = self.reader.lock().await;
        if !self.header_read.swap(true, Ordering::SeqCst) {
            // Ответный заголовок VLESS: version + addons length + addons.
            let mut head = [0u8; 2];
            r.read_exact(&mut head)
                .await
                .map_err(|e| format!("VLESS UDP: {e}"))?;
            let addons = head[1] as usize;
            if addons > 0 {
                let mut skip = vec![0u8; addons];
                r.read_exact(&mut skip)
                    .await
                    .map_err(|e| format!("VLESS UDP: {e}"))?;
            }
        }
        let mut l = [0u8; 2];
        r.read_exact(&mut l)
            .await
            .map_err(|e| format!("VLESS UDP: {e}"))?;
        let len = u16::from_be_bytes(l) as usize;
        let mut data = vec![0u8; len];
        r.read_exact(&mut data)
            .await
            .map_err(|e| format!("VLESS UDP: {e}"))?;
        Ok((self.target.0.clone(), self.target.1, data))
    }
}

/// VLESS: 1 = IPv4, 2 = домен, 3 = IPv6.
fn encode_vless_addr(out: &mut Vec<u8>, host: &str) -> Result<(), String> {
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(1);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(3);
        out.extend_from_slice(&ip.octets());
    } else {
        let bytes = host.as_bytes();
        if bytes.is_empty() || bytes.len() > 255 {
            return Err("VLESS: неверное имя хоста".into());
        }
        out.push(2);
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    Ok(())
}

fn parse_uuid(s: &str) -> Result<[u8; 16], String> {
    let clean: String = s.chars().filter(|c| *c != '-').collect();
    if clean.len() != 32 || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("VLESS: UUID должен состоять из 32 hex-символов".into());
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
            .map_err(|_| "VLESS: неверный UUID".to_string())?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn uuid_and_addr() {
        let u = parse_uuid("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap();
        assert_eq!(u[0], 0xb8);
        assert_eq!(u[15], 0x11);

        let mut h = Vec::new();
        encode_vless_addr(&mut h, "example.com").unwrap();
        assert_eq!(h[0], 2);
        assert_eq!(h[1], 11);
        assert_eq!(&h[2..], b"example.com");
    }

    #[tokio::test]
    async fn vless_udp_roundtrip() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut head = [0u8; 18];
            tcp.read_exact(&mut head).await.unwrap();
            assert_eq!(head[0], 0);
            assert_eq!(head[17], 0);
            let mut cmd = [0u8; 1];
            tcp.read_exact(&mut cmd).await.unwrap();
            assert_eq!(cmd[0], 2);
            let mut p = [0u8; 2];
            tcp.read_exact(&mut p).await.unwrap();
            assert_eq!(u16::from_be_bytes(p), 443);
            let mut atyp = [0u8; 1];
            tcp.read_exact(&mut atyp).await.unwrap();
            assert_eq!(atyp[0], 2);
            let mut l = [0u8; 1];
            tcp.read_exact(&mut l).await.unwrap();
            let mut host = vec![0u8; l[0] as usize];
            tcp.read_exact(&mut host).await.unwrap();
            assert_eq!(host, b"example.com");

            let mut len = [0u8; 2];
            tcp.read_exact(&mut len).await.unwrap();
            let n = u16::from_be_bytes(len) as usize;
            let mut payload = vec![0u8; n];
            tcp.read_exact(&mut payload).await.unwrap();
            assert_eq!(payload, b"hello-udp");

            tcp.write_all(&[0, 0]).await.unwrap(); // ответный заголовок VLESS
            tcp.write_all(&4u16.to_be_bytes()).await.unwrap();
            tcp.write_all(b"pong").await.unwrap();
        });

        let server = Server {
            id: "vless-udp".into(),
            name: "vless-udp".into(),
            protocol: "vless".into(),
            address: "127.0.0.1".into(),
            port,
            outbound: serde_json::json!({
                "type": "vless",
                "server": "127.0.0.1",
                "server_port": port,
                "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"
            }),
            subscription: None,
        };
        let udp = VlessUdp::open(&server, "example.com", 443).await.unwrap();
        udp.send_to("example.com", 443, b"hello-udp").await.unwrap();
        let (host, p, payload) = udp.recv().await.unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(p, 443);
        assert_eq!(payload, b"pong");
    }
}
