use super::outbound::dial;
use super::{tls, ws, BoxStream};
use crate::model::Server;
use serde_json::Value;
use tokio::io::AsyncWriteExt;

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
    Ok(st)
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
}
