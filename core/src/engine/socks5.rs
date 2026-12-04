use super::outbound;
use super::{relay, BoxStream, LogFn, Stats};
use crate::model::{Server, Settings};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;

pub async fn serve(
    mut stream: TcpStream,
    server: Arc<Server>,
    settings: Arc<Settings>,
    stats: Arc<Stats>,
    _log: LogFn,
    kill: watch::Receiver<bool>,
) -> Result<(), String> {
    let mut hdr = [0u8; 2];
    stream
        .read_exact(&mut hdr)
        .await
        .map_err(|e| format!("SOCKS5: {e}"))?;
    if hdr[0] != 5 {
        return Err("SOCKS5: неверная версия".into());
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    stream
        .read_exact(&mut methods)
        .await
        .map_err(|e| format!("SOCKS5: {e}"))?;
    if !methods.contains(&0) {
        let _ = stream.write_all(&[5, 0xff]).await;
        return Err("SOCKS5: клиент не предложил метод без авторизации".into());
    }
    stream
        .write_all(&[5, 0])
        .await
        .map_err(|e| format!("SOCKS5: {e}"))?;

    let mut req = [0u8; 4];
    stream
        .read_exact(&mut req)
        .await
        .map_err(|e| format!("SOCKS5: {e}"))?;
    if req[0] != 5 {
        return Err("SOCKS5: неверная версия запроса".into());
    }
    if req[1] == 3 {
        // P2 local SOCKS5 UDP ASSOCIATE.
        return serve_udp(stream, server, settings, kill, req[3]).await;
    }
    if req[1] != 1 {
        let _ = stream.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        return Err("SOCKS5: поддерживается CONNECT и UDP ASSOCIATE".into());
    }

    let (host, port) = read_addr(&mut stream, req[3]).await?;
    match outbound::open(&server, &host, port, &settings).await {
        Ok(remote) => {
            stream
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .map_err(|e| e.to_string())?;
            let client: BoxStream = Box::new(stream);
            relay::run(client, remote, stats, kill).await;
            Ok(())
        }
        Err(e) => {
            let _ = stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            Err(e)
        }
    }
}

async fn serve_udp(
    mut stream: TcpStream,
    server: Arc<Server>,
    _settings: Arc<Settings>,
    mut kill: watch::Receiver<bool>,
    atyp: u8,
) -> Result<(), String> {
    // Клиентский advertised address можно игнорировать; ответы шлём `peer`, откуда пришёл UDP.
    let _ = read_addr(&mut stream, atyp).await;
    let udp = UdpSocket::bind("0.0.0.0:0").await.map_err(|e| e.to_string())?;
    let port = udp.local_addr().map_err(|e| e.to_string())?.port();
    stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, (port >> 8) as u8, port as u8]).await.map_err(|e| e.to_string())?;

    let mut assoc: Option<super::udp::UdpAssociation> = None;
    let mut tcp = [0u8; 1];
    let mut buf = vec![0u8; 65_535];
    loop {
        tokio::select! {
            _ = kill.changed() => break,
            r = stream.read(&mut tcp) => {
                match r { Ok(0) | Err(_) => break, Ok(_) => {} }
            }
            r = udp.recv_from(&mut buf) => {
                let Ok((n, peer)) = r else { continue };
                let Ok((host, target_port, data)) = super::udp::parse_udp_packet(&buf[..n]) else { continue };
                if server.protocol != "socks" { continue; }
                if assoc.is_none() {
                    match super::udp::UdpAssociation::open(&server).await {
                        Ok(a) => assoc = Some(a),
                        Err(_) => continue,
                    }
                }
                let Some(a) = assoc.as_ref() else { continue };
                if a.send_to(&host, target_port, &data).await.is_err() { continue; }
                if let Ok((rhost, rport, payload)) = a.recv_timeout(tokio::time::Duration::from_secs(4)).await {
                    let mut resp = vec![0, 0, 0];
                    let _ = outbound::encode_addr(&mut resp, &rhost);
                    resp.extend_from_slice(&rport.to_be_bytes());
                    resp.extend_from_slice(&payload);
                    let _ = udp.send_to(&resp, peer).await;
                }
            }
        }
    }
    Ok(())
}

async fn read_addr(stream: &mut TcpStream, atyp: u8) -> Result<(String, u16), String> {
    let host = match atyp {
        1 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            std::net::Ipv4Addr::from(b).to_string()
        }
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.map_err(|e| e.to_string())?;
            let mut b = vec![0u8; len[0] as usize];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            String::from_utf8(b).map_err(|_| "SOCKS5: домен не в UTF-8".to_string())?
        }
        4 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            std::net::Ipv6Addr::from(b).to_string()
        }
        _ => return Err("SOCKS5: неверный тип адреса".into()),
    };
    let mut p = [0u8; 2];
    stream.read_exact(&mut p).await.map_err(|e| e.to_string())?;
    Ok((host, u16::from_be_bytes(p)))
}
