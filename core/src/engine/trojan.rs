use super::outbound::{dial, encode_addr};
use super::{tls, ws, BoxStream};
use crate::model::Server;
use serde_json::Value;
use sha2::{Digest, Sha224};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

pub async fn connect(server: &Server, host: &str, port: u16) -> Result<BoxStream, String> {
    let ob = &server.outbound;
    let password = ob
        .get("password")
        .and_then(Value::as_str)
        .ok_or("Trojan: нет пароля")?;

    let mut st = dial(server).await?;
    st = tls::maybe_wrap(st, ob, &server.address).await?;
    st = ws::maybe_wrap(st, ob, &server.address).await?;

    let hash = hex::encode(Sha224::digest(password.as_bytes()));
    let mut header = Vec::with_capacity(128);
    header.extend_from_slice(hash.as_bytes());
    header.extend_from_slice(b"\r\n");
    header.push(1); // CONNECT
    encode_addr(&mut header, host)?;
    header.extend_from_slice(&port.to_be_bytes());
    header.extend_from_slice(b"\r\n");

    st.write_all(&header)
        .await
        .map_err(|e| format!("Trojan: {e}"))?;
    Ok(st)
}

/// Trojan UDP ASSOCIATE поверх одного TCP/TLS-потока. Кадр:
/// `ATYP ADDR PORT LENGTH(2) CRLF PAYLOAD`.
pub(crate) struct TrojanUdp {
    reader: Mutex<ReadHalf<BoxStream>>,
    writer: Mutex<WriteHalf<BoxStream>>,
}

impl TrojanUdp {
    pub(crate) async fn open(server: &Server, host: &str, port: u16) -> Result<Self, String> {
        let ob = &server.outbound;
        let password = ob
            .get("password")
            .and_then(Value::as_str)
            .ok_or("Trojan: нет пароля")?;
        let mut st = dial(server).await?;
        st = tls::maybe_wrap(st, ob, &server.address).await?;
        st = ws::maybe_wrap(st, ob, &server.address).await?;

        let hash = hex::encode(Sha224::digest(password.as_bytes()));
        let mut header = Vec::with_capacity(128);
        header.extend_from_slice(hash.as_bytes());
        header.extend_from_slice(b"\r\n");
        header.push(3); // UDP ASSOCIATE
        encode_addr(&mut header, host)?;
        header.extend_from_slice(&port.to_be_bytes());
        header.extend_from_slice(b"\r\n");
        st.write_all(&header)
            .await
            .map_err(|e| format!("Trojan: {e}"))?;

        let (reader, writer) = tokio::io::split(st);
        Ok(Self { reader: Mutex::new(reader), writer: Mutex::new(writer) })
    }

    pub(crate) async fn send_to(&self, host: &str, port: u16, data: &[u8]) -> Result<(), String> {
        if data.len() > u16::MAX as usize {
            return Err("Trojan UDP: пакет больше 65535 байт".into());
        }
        let mut frame = Vec::with_capacity(data.len() + 32);
        encode_addr(&mut frame, host)?;
        frame.extend_from_slice(&port.to_be_bytes());
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        frame.extend_from_slice(b"\r\n");
        frame.extend_from_slice(data);
        let mut w = self.writer.lock().await;
        w.write_all(&frame)
            .await
            .map_err(|e| format!("Trojan UDP: {e}"))
    }

    pub(crate) async fn recv(&self) -> Result<(String, u16, Vec<u8>), String> {
        let mut r = self.reader.lock().await;
        let atyp = r.read_u8().await.map_err(|e| format!("Trojan UDP: {e}"))?;
        let host = match atyp {
            1 => {
                let mut b = [0u8; 4];
                r.read_exact(&mut b).await.map_err(|e| e.to_string())?;
                IpAddr::V4(Ipv4Addr::from(b)).to_string()
            }
            3 => {
                let mut l = [0u8; 1];
                r.read_exact(&mut l).await.map_err(|e| e.to_string())?;
                let mut b = vec![0u8; l[0] as usize];
                r.read_exact(&mut b).await.map_err(|e| e.to_string())?;
                String::from_utf8(b).map_err(|_| "Trojan UDP: домен не UTF-8".to_string())?
            }
            4 => {
                let mut b = [0u8; 16];
                r.read_exact(&mut b).await.map_err(|e| e.to_string())?;
                IpAddr::V6(Ipv6Addr::from(b)).to_string()
            }
            _ => return Err("Trojan UDP: неверный ATYP".into()),
        };
        let mut p = [0u8; 2];
        r.read_exact(&mut p).await.map_err(|e| e.to_string())?;
        let port = u16::from_be_bytes(p);
        let mut l = [0u8; 2];
        r.read_exact(&mut l).await.map_err(|e| e.to_string())?;
        let len = u16::from_be_bytes(l) as usize;
        let mut crlf = [0u8; 2];
        r.read_exact(&mut crlf).await.map_err(|e| e.to_string())?;
        if &crlf != b"\r\n" {
            return Err("Trojan UDP: неверный разделитель".into());
        }
        let mut data = vec![0u8; len];
        r.read_exact(&mut data).await.map_err(|e| e.to_string())?;
        Ok((host, port, data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn trojan_udp_roundtrip() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut hash = [0u8; 56];
            tcp.read_exact(&mut hash).await.unwrap();
            let mut crlf = [0u8; 2];
            tcp.read_exact(&mut crlf).await.unwrap();
            assert_eq!(&crlf, b"\r\n");
            assert_eq!(tcp.read_u8().await.unwrap(), 3);

            let mut atyp = [0u8; 1];
            tcp.read_exact(&mut atyp).await.unwrap();
            assert_eq!(atyp[0], 3);
            let mut l = [0u8; 1];
            tcp.read_exact(&mut l).await.unwrap();
            let mut host = vec![0u8; l[0] as usize];
            tcp.read_exact(&mut host).await.unwrap();
            assert_eq!(host, b"example.com");
            let mut p = [0u8; 2];
            tcp.read_exact(&mut p).await.unwrap();
            assert_eq!(u16::from_be_bytes(p), 443);
            tcp.read_exact(&mut crlf).await.unwrap();

            tcp.read_exact(&mut atyp).await.unwrap();
            assert_eq!(atyp[0], 3);
            tcp.read_exact(&mut l).await.unwrap();
            let mut host = vec![0u8; l[0] as usize];
            tcp.read_exact(&mut host).await.unwrap();
            assert_eq!(host, b"example.com");
            tcp.read_exact(&mut p).await.unwrap();
            assert_eq!(u16::from_be_bytes(p), 443);
            let mut len = [0u8; 2];
            tcp.read_exact(&mut len).await.unwrap();
            let n = u16::from_be_bytes(len) as usize;
            tcp.read_exact(&mut crlf).await.unwrap();
            let mut payload = vec![0u8; n];
            tcp.read_exact(&mut payload).await.unwrap();
            assert_eq!(payload, b"hello-udp");

            let mut frame = vec![1u8];
            frame.extend_from_slice(&[93, 184, 216, 34]);
            frame.extend_from_slice(&443u16.to_be_bytes());
            frame.extend_from_slice(&4u16.to_be_bytes());
            frame.extend_from_slice(b"\r\n");
            frame.extend_from_slice(b"pong");
            tcp.write_all(&frame).await.unwrap();
        });

        let server = Server {
            id: "trojan-udp".into(),
            name: "trojan-udp".into(),
            protocol: "trojan".into(),
            address: "127.0.0.1".into(),
            port,
            outbound: serde_json::json!({
                "type": "trojan",
                "server": "127.0.0.1",
                "server_port": port,
                "password": "secret"
            }),
            subscription: None,
        };
        let udp = TrojanUdp::open(&server, "example.com", 443).await.unwrap();
        udp.send_to("example.com", 443, b"hello-udp").await.unwrap();
        let (host, p, payload) = udp.recv().await.unwrap();
        assert_eq!(host, "93.184.216.34");
        assert_eq!(p, 443);
        assert_eq!(payload, b"pong");
    }
}
