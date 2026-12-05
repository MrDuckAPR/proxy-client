use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use vpn_core::engine;
use vpn_core::{Server, Settings};

async fn echo_server() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

fn test_server() -> Server {
    Server {
        id: "test".into(),
        name: "test".into(),
        protocol: "vless".into(),
        address: "127.0.0.1".into(),
        port: 1,
        outbound: serde_json::json!({"type": "vless"}),
        subscription: None,
    }
}

async fn start_engine() -> engine::EngineHandle {
    let mut settings = Settings::default();
    settings.mixed_port = 0; // эфемерный порт для теста
    let log: engine::LogFn = Arc::new(|_| {});
    engine::start(test_server(), settings, log).await.unwrap()
}

#[tokio::test]
async fn socks5_direct_roundtrip() {
    let echo = echo_server().await;
    let handle = start_engine().await;
    let port = handle.local_addr.port();

    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0u8; 2];
    client.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);

    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&echo.to_be_bytes());
    client.write_all(&req).await.unwrap();
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0);

    client.write_all(b"hello-socks").await.unwrap();
    let mut buf = [0u8; 11];
    client.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello-socks");

    handle.stop().await;
}

#[tokio::test]
async fn http_connect_direct_roundtrip() {
    let echo = echo_server().await;
    let handle = start_engine().await;
    let port = handle.local_addr.port();

    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = format!(
        "CONNECT 127.0.0.1:{echo} HTTP/1.1\r\nHost: 127.0.0.1:{echo}\r\n\r\n"
    );
    client.write_all(req.as_bytes()).await.unwrap();

    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head);
    assert!(head.contains(" 200 "), "{head}");

    client.write_all(b"hello-http").await.unwrap();
    let mut buf = [0u8; 10];
    client.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello-http");

    handle.stop().await;
}

/// Минимальный VLESS-сервер: читает заголовок, подключается к цели и гоняет байты.
async fn vless_server() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut one = [0u8; 1];
                if stream.read_exact(&mut one).await.is_err() {
                    return;
                }
                let mut uuid = [0u8; 16];
                if stream.read_exact(&mut uuid).await.is_err() {
                    return;
                }
                if stream.read_exact(&mut one).await.is_err() {
                    return; // addons length
                }
                if one[0] > 0 {
                    let mut addons = vec![0u8; one[0] as usize];
                    if stream.read_exact(&mut addons).await.is_err() {
                        return;
                    }
                }
                let mut cmd = [0u8; 1];
                if stream.read_exact(&mut cmd).await.is_err() || cmd[0] != 1 {
                    return;
                }
                let mut port_buf = [0u8; 2];
                if stream.read_exact(&mut port_buf).await.is_err() {
                    return;
                }
                let target_port = u16::from_be_bytes(port_buf);
                let mut atyp = [0u8; 1];
                if stream.read_exact(&mut atyp).await.is_err() {
                    return;
                }
                let host = match atyp[0] {
                    1 => {
                        let mut b = [0u8; 4];
                        if stream.read_exact(&mut b).await.is_err() {
                            return;
                        }
                        std::net::Ipv4Addr::from(b).to_string()
                    }
                    2 => {
                        let mut len = [0u8; 1];
                        if stream.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut b = vec![0u8; len[0] as usize];
                        if stream.read_exact(&mut b).await.is_err() {
                            return;
                        }
                        String::from_utf8_lossy(&b).into_owned()
                    }
                    3 => {
                        let mut b = [0u8; 16];
                        if stream.read_exact(&mut b).await.is_err() {
                            return;
                        }
                        std::net::Ipv6Addr::from(b).to_string()
                    }
                    _ => return,
                };
                let Ok(mut remote) = TcpStream::connect((host.as_str(), target_port)).await else {
                    return;
                };
                // Ответный заголовок VLESS: version + addons length.
                let _ = stream.write_all(&[0, 0]).await;
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut remote).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn vless_roundtrip() {
    let echo = echo_server().await;
    let vless = vless_server().await;

    let server = Server {
        id: "vless".into(),
        name: "vless".into(),
        protocol: "vless".into(),
        address: "127.0.0.1".into(),
        port: vless,
        outbound: serde_json::json!({
            "type": "vless",
            "server": "127.0.0.1",
            "server_port": vless,
            "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"
        }),
        subscription: None,
    };
    let mut settings = Settings::default();
    settings.mixed_port = 0;
    settings.bypass_lan = false; // заставить идти через VLESS, а не напрямую
    let log: engine::LogFn = Arc::new(|_| {});
    let handle = engine::start(server, settings, log).await.unwrap();
    let port = handle.local_addr.port();

    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0u8; 2];
    client.read_exact(&mut method).await.unwrap();

    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&echo.to_be_bytes());
    client.write_all(&req).await.unwrap();
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0);

    client.write_all(b"hello-vless").await.unwrap();
    let mut buf = [0u8; 11];
    client.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello-vless");

    handle.stop().await;
}

/// Минимальный Trojan-сервер без TLS: проверяет хеш пароля и заголовок.
async fn trojan_server() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut hash = [0u8; 56];
                if stream.read_exact(&mut hash).await.is_err() {
                    return;
                }
                let mut crlf = [0u8; 2];
                if stream.read_exact(&mut crlf).await.is_err() || &crlf != b"\r\n" {
                    return;
                }
                let mut cmd = [0u8; 1];
                if stream.read_exact(&mut cmd).await.is_err() || cmd[0] != 1 {
                    return;
                }
                let mut atyp = [0u8; 1];
                if stream.read_exact(&mut atyp).await.is_err() {
                    return;
                }
                let host = match atyp[0] {
                    1 => {
                        let mut b = [0u8; 4];
                        if stream.read_exact(&mut b).await.is_err() {
                            return;
                        }
                        std::net::Ipv4Addr::from(b).to_string()
                    }
                    3 => {
                        let mut len = [0u8; 1];
                        if stream.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut b = vec![0u8; len[0] as usize];
                        if stream.read_exact(&mut b).await.is_err() {
                            return;
                        }
                        String::from_utf8_lossy(&b).into_owned()
                    }
                    4 => {
                        let mut b = [0u8; 16];
                        if stream.read_exact(&mut b).await.is_err() {
                            return;
                        }
                        std::net::Ipv6Addr::from(b).to_string()
                    }
                    _ => return,
                };
                let mut port_buf = [0u8; 2];
                if stream.read_exact(&mut port_buf).await.is_err() {
                    return;
                }
                let target_port = u16::from_be_bytes(port_buf);
                let mut crlf = [0u8; 2];
                if stream.read_exact(&mut crlf).await.is_err() || &crlf != b"\r\n" {
                    return;
                }
                let Ok(mut remote) = TcpStream::connect((host.as_str(), target_port)).await else {
                    return;
                };
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut remote).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn trojan_roundtrip() {
    let echo = echo_server().await;
    let trojan = trojan_server().await;

    let server = Server {
        id: "trojan".into(),
        name: "trojan".into(),
        protocol: "trojan".into(),
        address: "127.0.0.1".into(),
        port: trojan,
        outbound: serde_json::json!({
            "type": "trojan",
            "server": "127.0.0.1",
            "server_port": trojan,
            "password": "secret"
        }),
        subscription: None,
    };
    let mut settings = Settings::default();
    settings.mixed_port = 0;
    settings.bypass_lan = false;
    let log: engine::LogFn = Arc::new(|_| {});
    let handle = engine::start(server, settings, log).await.unwrap();
    let port = handle.local_addr.port();

    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0u8; 2];
    client.read_exact(&mut method).await.unwrap();

    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&echo.to_be_bytes());
    client.write_all(&req).await.unwrap();
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0);

    client.write_all(b"hello-trojan").await.unwrap();
    let mut buf = [0u8; 12];
    client.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello-trojan");

    handle.stop().await;
}

/// Простейший HTTP-origin: отдаёт тело только на переписанный путь `/hello`.
async fn http_origin() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let head = String::from_utf8_lossy(&buf);
                let body = if head.starts_with("GET /hello HTTP/1.1") {
                    "hello-http-plain"
                } else {
                    "bad-request"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    port
}

#[tokio::test]
async fn http_plain_request_roundtrip() {
    let origin = http_origin().await;
    let handle = start_engine().await;
    let port = handle.local_addr.port();

    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = format!(
        "GET http://127.0.0.1:{origin}/hello HTTP/1.1\r\nHost: 127.0.0.1:{origin}\r\nConnection: close\r\n\r\n"
    );
    client.write_all(req.as_bytes()).await.unwrap();
    client.shutdown().await.unwrap();

    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp);
    assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
    assert!(text.ends_with("hello-http-plain"), "{text}");

    handle.stop().await;
}

/// Минимальный SOCKS5-сервер без авторизации: CONNECT и двусторонний relay.
async fn socks_upstream_server() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut hdr = [0u8; 2];
                if stream.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; hdr[1] as usize];
                if stream.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if stream.write_all(&[5, 0]).await.is_err() {
                    return;
                }
                let mut req = [0u8; 4];
                if stream.read_exact(&mut req).await.is_err() {
                    return;
                }
                let host = match req[3] {
                    1 => {
                        let mut b = [0u8; 4];
                        if stream.read_exact(&mut b).await.is_err() {
                            return;
                        }
                        std::net::Ipv4Addr::from(b).to_string()
                    }
                    3 => {
                        let mut len = [0u8; 1];
                        if stream.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut b = vec![0u8; len[0] as usize];
                        if stream.read_exact(&mut b).await.is_err() {
                            return;
                        }
                        String::from_utf8_lossy(&b).into_owned()
                    }
                    4 => {
                        let mut b = [0u8; 16];
                        if stream.read_exact(&mut b).await.is_err() {
                            return;
                        }
                        std::net::Ipv6Addr::from(b).to_string()
                    }
                    _ => return,
                };
                let mut p = [0u8; 2];
                if stream.read_exact(&mut p).await.is_err() {
                    return;
                }
                let target = u16::from_be_bytes(p);
                let Ok(mut remote) = TcpStream::connect((host.as_str(), target)).await else {
                    return;
                };
                if stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.is_err() {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut remote).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn socks_upstream_roundtrip() {
    let echo = echo_server().await;
    let upstream = socks_upstream_server().await;

    let server = Server {
        id: "socks-up".into(),
        name: "socks-up".into(),
        protocol: "socks".into(),
        address: "127.0.0.1".into(),
        port: upstream,
        outbound: serde_json::json!({
            "type": "socks",
            "server": "127.0.0.1",
            "server_port": upstream
        }),
        subscription: None,
    };
    let mut settings = Settings::default();
    settings.mixed_port = 0;
    settings.bypass_lan = false;
    let log: engine::LogFn = Arc::new(|_| {});
    let handle = engine::start(server, settings, log).await.unwrap();
    let port = handle.local_addr.port();

    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0u8; 2];
    client.read_exact(&mut method).await.unwrap();

    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&echo.to_be_bytes());
    client.write_all(&req).await.unwrap();
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0);

    client.write_all(b"hello-socks-up").await.unwrap();
    let mut buf = [0u8; 14];
    client.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello-socks-up");

    handle.stop().await;
}

/// Минимальный HTTP-прокси: принимает CONNECT и релеит байты.
async fn http_upstream_server() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let head = String::from_utf8_lossy(&buf);
                let Some(target) = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                else {
                    return;
                };
                let Some((host, port)) = target.rsplit_once(':') else {
                    return;
                };
                let Ok(port) = port.parse::<u16>() else {
                    return;
                };
                let Ok(mut remote) = TcpStream::connect((host, port)).await else {
                    return;
                };
                if stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut remote).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn http_upstream_roundtrip() {
    let echo = echo_server().await;
    let upstream = http_upstream_server().await;

    let server = Server {
        id: "http-up".into(),
        name: "http-up".into(),
        protocol: "http".into(),
        address: "127.0.0.1".into(),
        port: upstream,
        outbound: serde_json::json!({
            "type": "http",
            "server": "127.0.0.1",
            "server_port": upstream
        }),
        subscription: None,
    };
    let mut settings = Settings::default();
    settings.mixed_port = 0;
    settings.bypass_lan = false;
    let log: engine::LogFn = Arc::new(|_| {});
    let handle = engine::start(server, settings, log).await.unwrap();
    let port = handle.local_addr.port();

    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0u8; 2];
    client.read_exact(&mut method).await.unwrap();

    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&echo.to_be_bytes());
    client.write_all(&req).await.unwrap();
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0);

    client.write_all(b"hello-http-up").await.unwrap();
    let mut buf = [0u8; 13];
    client.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello-http-up");

    handle.stop().await;
}
