//! Живая проверка движка против реального upstream-сервера.
//! Запуск: cargo run -p vpn-core --example smoke -- <protocol> <host> <port> [user] [pass]
//!
//! Пример:
//!   cargo run -p vpn-core --example smoke -- http 185.73.181.82 8000 user pass

use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use vpn_core::engine;
use vpn_core::{Server, Settings};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let protocol = args.next().unwrap_or_else(|| "http".into());
    let host = args.next().ok_or("host")?;
    let port: u16 = args.next().ok_or("port")?.parse().map_err(|_| "port")?;
    let user = args.next();
    let pass = args.next();

    let mut ob = serde_json::json!({
        "type": protocol, "server": host, "server_port": port
    });
    if let Some(u) = &user {
        ob["username"] = serde_json::json!(u);
    }
    if let Some(p) = &pass {
        ob["password"] = serde_json::json!(p);
    }

    let server = Server {
        id: "smoke".into(),
        name: "smoke".into(),
        protocol: protocol.clone(),
        address: host.clone(),
        port,
        outbound: ob,
        subscription: None,
    };
    let mut settings = Settings::default();
    settings.mixed_port = 0;
    settings.bypass_lan = true;
    let log: engine::LogFn = Arc::new(|line| eprintln!("[core] {line}"));
    let handle = engine::start(server, settings, log).await?;
    let local = handle.local_addr.port();
    println!("engine on 127.0.0.1:{local}");

    // HTTP CONNECT через локальный inbound.
    let mut c = TcpStream::connect(("127.0.0.1", local)).await.map_err(|e| e.to_string())?;
    let req = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
    c.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    loop {
        let n = c.read(&mut b).await.map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        head.push(b[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&head);
    println!("CONNECT: {}", text.lines().next().unwrap_or(""));

    // TLS-запрос к example.com через туннель.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = rustls::pki_types::ServerName::try_from("example.com").map_err(|e| e.to_string())?;
    let mut tls = connector.connect(name, c).await.map_err(|e| format!("TLS: {e}"))?;
    tls.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        .await
        .map_err(|e| e.to_string())?;
    let mut resp = Vec::new();
    tls.read_to_end(&mut resp).await.map_err(|e| e.to_string())?;
    let status = String::from_utf8_lossy(&resp);
    println!("HTTPS: {}", status.lines().next().unwrap_or("empty"));
    if !status.starts_with("HTTP/1.1 200") {
        return Err("нет 200 от example.com".into());
    }

    handle.stop().await;
    println!("OK");
    Ok(())
}
