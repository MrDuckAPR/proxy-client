use super::outbound::{dial, encode_addr};
use super::{tls, ws, BoxStream};
use crate::model::Server;
use serde_json::Value;
use sha2::{Digest, Sha224};
use tokio::io::AsyncWriteExt;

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
