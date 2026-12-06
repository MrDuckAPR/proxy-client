//! VMess AEAD: заголовок запроса/ответа и поток данных.
//!
//! Формат сверен с эталонной реализацией Xray (`proxy/vmess/aead`,
//! `proxy/vmess/encoding/client.go`). Поддерживается AEAD-заголовок и
//! данные AES-128-GCM (или ChaCha20-Poly1305); legacy-заголовок без AEAD
//! не поддерживается.

use super::outbound::dial;
use super::{tls, ws, BoxStream};
use crate::model::Server;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use chacha20poly1305::ChaCha20Poly1305;
use md5::{Digest, Md5};
use rand::RngCore;
use serde_json::Value;
use sha2::Sha256;
use std::cell::RefCell;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::rc::Rc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

const MAX_CHUNK: usize = 16 * 1024;

// ───────────────────────── KDF ─────────────────────────

#[derive(Clone)]
enum HashNode {
    Sha(Rc<RefCell<Sha256>>),
    Hmac(Rc<RefCell<HmacNode>>),
}

struct HmacNode {
    inner: HashNode,
    outer: HashNode,
}

fn node_write(node: &HashNode, data: &[u8]) {
    match node {
        HashNode::Sha(h) => {
            h.borrow_mut().update(data);
        }
        HashNode::Hmac(h) => {
            let inner = h.borrow().inner.clone();
            node_write(&inner, data);
        }
    }
}

/// `Sum` в Go не сбрасывает состояние хэша, поэтому финализируем копию.
fn node_sum(node: &HashNode) -> Vec<u8> {
    match node {
        HashNode::Sha(h) => h.borrow().clone().finalize().to_vec(),
        HashNode::Hmac(h) => {
            let (inner, outer) = {
                let b = h.borrow();
                (b.inner.clone(), b.outer.clone())
            };
            let inner_sum = node_sum(&inner);
            node_write(&outer, &inner_sum);
            node_sum(&outer)
        }
    }
}

fn sha_node() -> HashNode {
    HashNode::Sha(Rc::new(RefCell::new(Sha256::new())))
}

fn hmac_new(factory: impl Fn() -> HashNode, key: &[u8]) -> HashNode {
    let mut key = key.to_vec();
    if key.len() > 64 {
        let node = factory();
        node_write(&node, &key);
        key = node_sum(&node);
    }
    key.resize(64, 0);
    let mut ipad = key.clone();
    for b in &mut ipad {
        *b ^= 0x36;
    }
    let mut opad = key;
    for b in &mut opad {
        *b ^= 0x5c;
    }
    let inner = factory();
    node_write(&inner, &ipad);
    let outer = factory();
    node_write(&outer, &opad);
    HashNode::Hmac(Rc::new(RefCell::new(HmacNode { inner, outer })))
}

/// VMess AEAD KDF: вложенный HMAC-SHA256 от соли `VMess AEAD KDF`.
fn kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let mut current = hmac_new(sha_node, b"VMess AEAD KDF");
    for v in path {
        let prev = current.clone();
        current = hmac_new(|| prev.clone(), v);
    }
    node_write(&current, key);
    let out = node_sum(&current);
    let mut r = [0u8; 32];
    r.copy_from_slice(&out[..32]);
    r
}

fn kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let mut r = [0u8; 16];
    r.copy_from_slice(&kdf(key, path)[..16]);
    r
}

// ───────────────────────── заголовок ─────────────────────────

fn parse_uuid(s: &str) -> Result<[u8; 16], String> {
    let clean: String = s.chars().filter(|c| *c != '-').collect();
    if clean.len() != 32 || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("VMess: UUID должен состоять из 32 hex-символов".into());
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
            .map_err(|_| "VMess: неверный UUID".to_string())?;
    }
    Ok(out)
}

fn create_auth_id(uuid: &[u8; 16], time: i64) -> [u8; 16] {
    let mut plain = Vec::with_capacity(16);
    plain.extend_from_slice(&time.to_be_bytes());
    let mut rnd = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut rnd);
    plain.extend_from_slice(&rnd);
    let crc = crc32(&plain);
    plain.extend_from_slice(&crc.to_be_bytes());

    let key = kdf16(uuid, &[b"AES Auth ID Encryption"]);
    aes_ecb_encrypt(&key, &plain)
}

/// AES-128-ECB для одного 16-байтного блока (как `cipher.Block.Encrypt`).
fn aes_ecb_encrypt(key: &[u8; 16], block: &[u8]) -> [u8; 16] {
    use aes::cipher::{BlockEncrypt, KeyInit as _};
    use aes::Aes128;
    let cipher = Aes128::new(key.into());
    let mut b = [0u8; 16];
    b.copy_from_slice(block);
    cipher.encrypt_block((&mut b).into());
    b
}

/// CRC32 IEEE (как `crc32.ChecksumIEEE`).
fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

fn seal_header(uuid: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let auth_id = create_auth_id(uuid, now_secs());
    let mut nonce = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut nonce);

    let len_key = kdf16(uuid, &[b"VMess Header AEAD Key_Length", auth_id.as_slice(), nonce.as_slice()]);
    let len_nonce = kdf(uuid, &[b"VMess Header AEAD Nonce_Length", auth_id.as_slice(), nonce.as_slice()]);
    let len_cipher = Aes128Gcm::new_from_slice(&len_key).expect("16-byte key");
    let len_enc = len_cipher
        .encrypt(Nonce::from_slice(&len_nonce[..12]), &(data.len() as u16).to_be_bytes()[..])
        .expect("encrypt length");

    let key = kdf16(uuid, &[b"VMess Header AEAD Key", auth_id.as_slice(), nonce.as_slice()]);
    let aead_nonce = kdf(uuid, &[b"VMess Header AEAD Nonce", auth_id.as_slice(), nonce.as_slice()]);
    let cipher = Aes128Gcm::new_from_slice(&key).expect("16-byte key");
    let enc = cipher
        .encrypt(Nonce::from_slice(&aead_nonce[..12]), data)
        .expect("encrypt header");

    let mut out = Vec::with_capacity(16 + 18 + 8 + enc.len());
    out.extend_from_slice(&auth_id);
    out.extend_from_slice(&len_enc);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&enc);
    out
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn encode_addr(out: &mut Vec<u8>, host: &str) -> Result<(), String> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        out.push(1);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<Ipv6Addr>() {
        out.push(3);
        out.extend_from_slice(&ip.octets());
    } else {
        let bytes = host.as_bytes();
        if bytes.is_empty() || bytes.len() > 255 {
            return Err("VMess: неверное имя хоста".into());
        }
        out.push(2);
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    Ok(())
}

fn fnv1a32(data: &[u8]) -> u32 {
    let mut h = 0x811c9dc5u32;
    for &b in data {
        h ^= b as u32;
        h = h.wrapping_mul(0x01000193);
    }
    h
}

// ───────────────────────── тело ─────────────────────────

enum BodyCipher {
    Aes(Aes128Gcm),
    ChaCha(ChaCha20Poly1305),
}

/// Security-байт заголовка VMess. `auto` в Xray на десктопе означает
/// AES-128-GCM; ChaCha выбирается только явно.
fn vmess_security(ob: &Value) -> Result<u8, String> {
    let raw = ob
        .get("security")
        .and_then(Value::as_str)
        .unwrap_or("auto")
        .trim()
        .to_ascii_lowercase();
    match raw.as_str() {
        "" | "auto" | "aes-128-gcm" | "aes-128" => Ok(0x02),
        "chacha20-poly1305" | "chacha20" => Ok(0x03),
        "none" | "zero" => Err("VMess: security none/zero пока не поддерживается".into()),
        other => Err(format!("VMess: неизвестное шифрование «{other}»")),
    }
}

fn body_cipher(key: &[u8; 16], security: u8) -> Result<BodyCipher, String> {
    match security {
        0x02 => Ok(BodyCipher::Aes(
            Aes128Gcm::new_from_slice(key).map_err(|_| "VMess: неверный ключ".to_string())?,
        )),
        0x03 => {
            let k1 = Md5::digest(key);
            let k2 = Md5::digest(k1);
            let mut k = [0u8; 32];
            k[..16].copy_from_slice(&k1);
            k[16..].copy_from_slice(&k2);
            Ok(BodyCipher::ChaCha(
                ChaCha20Poly1305::new_from_slice(&k)
                    .map_err(|_| "VMess: неверный ключ".to_string())?,
            ))
        }
        _ => Err("VMess: неподдерживаемое шифрование данных".into()),
    }
}

fn chunk_nonce(iv: &[u8; 16], count: u16) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..2].copy_from_slice(&count.to_be_bytes());
    n[2..].copy_from_slice(&iv[2..12]);
    n
}

impl BodyCipher {
    fn seal(&self, iv: &[u8; 16], count: u16, data: &[u8]) -> Result<Vec<u8>, String> {
        let nonce = chunk_nonce(iv, count);
        let n = Nonce::from_slice(&nonce);
        match self {
            Self::Aes(c) => c.encrypt(n, data),
            Self::ChaCha(c) => c.encrypt(n, data),
        }
        .map_err(|_| "VMess: ошибка шифрования".to_string())
    }

    fn open(&self, iv: &[u8; 16], count: u16, data: &[u8]) -> Result<Vec<u8>, String> {
        let nonce = chunk_nonce(iv, count);
        let n = Nonce::from_slice(&nonce);
        match self {
            Self::Aes(c) => c.decrypt(n, data),
            Self::ChaCha(c) => c.decrypt(n, data),
        }
        .map_err(|_| "VMess: ошибка расшифровки".to_string())
    }
}

async fn read_chunk<R: AsyncRead + Unpin>(
    r: &mut R,
    cipher: &BodyCipher,
    iv: &[u8; 16],
    count: &mut u16,
) -> Result<Option<Vec<u8>>, String> {
    let mut l = [0u8; 2];
    match r.read_exact(&mut l).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.to_string()),
    }
    let len = u16::from_be_bytes(l) as usize;
    if !(16..=MAX_CHUNK + 16).contains(&len) {
        return Err("VMess: неверная длина чанка".into());
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
    let plain = cipher.open(iv, *count, &buf)?;
    *count = count.wrapping_add(1);
    Ok(Some(plain))
}

async fn write_chunk<W: AsyncWrite + Unpin>(
    w: &mut W,
    cipher: &BodyCipher,
    iv: &[u8; 16],
    count: &mut u16,
    data: &[u8],
) -> Result<(), String> {
    let enc = cipher.seal(iv, *count, data)?;
    *count = count.wrapping_add(1);
    w.write_all(&(enc.len() as u16).to_be_bytes())
        .await
        .map_err(|e| e.to_string())?;
    w.write_all(&enc).await.map_err(|e| e.to_string())
}

// ───────────────────────── соединение ─────────────────────────

struct Session {
    stream: BoxStream,
    body_key: [u8; 16],
    body_iv: [u8; 16],
    response_key: [u8; 16],
    response_iv: [u8; 16],
    security: u8,
}

async fn open_session(server: &Server, host: &str, port: u16, command: u8) -> Result<Session, String> {
    let ob = &server.outbound;
    let uuid = parse_uuid(
        ob.get("uuid")
            .and_then(Value::as_str)
            .ok_or("VMess: нет uuid")?,
    )?;

    let mut st = dial(server).await?;
    st = tls::maybe_wrap(st, ob, &server.address).await?;
    st = ws::maybe_wrap(st, ob, &server.address).await?;

    let mut body_key = [0u8; 16];
    let mut body_iv = [0u8; 16];
    let mut response_v = [0u8; 1];
    rand::thread_rng().fill_bytes(&mut body_key);
    rand::thread_rng().fill_bytes(&mut body_iv);
    rand::thread_rng().fill_bytes(&mut response_v);
    let security = vmess_security(ob)?;
    let opt = 0x01; // стандартный поток данных, без маскирования

    let mut cmd = Vec::with_capacity(80);
    cmd.push(1); // версия
    cmd.extend_from_slice(&body_iv);
    cmd.extend_from_slice(&body_key);
    cmd.push(response_v[0]);
    cmd.push(opt);
    cmd.push(security);
    cmd.push(0);
    cmd.push(command);
    cmd.extend_from_slice(&port.to_be_bytes());
    encode_addr(&mut cmd, host)?;
    let checksum = fnv1a32(&cmd);
    cmd.extend_from_slice(&checksum.to_be_bytes());

    let header = seal_header(&uuid, &cmd);
    st.write_all(&header)
        .await
        .map_err(|e| format!("VMess: {e}"))?;

    // Ответный заголовок.
    let response_key: [u8; 16] = Sha256::digest(body_key)[..16].try_into().unwrap();
    let response_iv: [u8; 16] = Sha256::digest(body_iv)[..16].try_into().unwrap();
    let len_key = kdf16(&response_key, &[b"AEAD Resp Header Len Key"]);
    let len_iv = kdf(&response_iv, &[b"AEAD Resp Header Len IV"]);
    let len_cipher = Aes128Gcm::new_from_slice(&len_key).expect("16-byte key");
    let mut len_enc = [0u8; 18];
    st.read_exact(&mut len_enc)
        .await
        .map_err(|e| format!("VMess: ответ: {e}"))?;
    let len_plain = len_cipher
        .decrypt(Nonce::from_slice(&len_iv[..12]), &len_enc[..])
        .map_err(|_| "VMess: не удалось расшифровать длину ответа".to_string())?;
    let len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;

    let key = kdf16(&response_key, &[b"AEAD Resp Header Key"]);
    let iv = kdf(&response_iv, &[b"AEAD Resp Header IV"]);
    let cipher = Aes128Gcm::new_from_slice(&key).expect("16-byte key");
    let mut enc = vec![0u8; len + 16];
    st.read_exact(&mut enc)
        .await
        .map_err(|e| format!("VMess: ответ: {e}"))?;
    let plain = cipher
        .decrypt(Nonce::from_slice(&iv[..12]), &enc[..])
        .map_err(|_| "VMess: не удалось расшифровать заголовок ответа".to_string())?;
    if plain.first() != Some(&response_v[0]) {
        return Err("VMess: неверный ответный заголовок".into());
    }

    Ok(Session { stream: st, body_key, body_iv, response_key, response_iv, security })
}

pub async fn connect(server: &Server, host: &str, port: u16) -> Result<BoxStream, String> {
    let Session { stream, body_key, body_iv, response_key, response_iv, security } =
        open_session(server, host, port, 1).await?;

    let (client, server_side) = tokio::io::duplex(128 * 1024);
    let (mut plain_rx, mut plain_tx) = tokio::io::split(server_side);
    let (mut tcp_rx, mut tcp_tx) = tokio::io::split(stream);

    tokio::spawn(async move {
        let cipher = match body_cipher(&body_key, security) {
            Ok(c) => c,
            Err(_) => return,
        };
        let mut count = 0u16;
        let mut buf = vec![0u8; MAX_CHUNK];
        loop {
            let n = match plain_rx.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            if write_chunk(&mut tcp_tx, &cipher, &body_iv, &mut count, &buf[..n]).await.is_err() {
                break;
            }
        }
        let _ = write_chunk(&mut tcp_tx, &cipher, &body_iv, &mut count, &[]).await;
    });

    tokio::spawn(async move {
        let cipher = match body_cipher(&response_key, security) {
            Ok(c) => c,
            Err(_) => return,
        };
        let mut count = 0u16;
        loop {
            match read_chunk(&mut tcp_rx, &cipher, &response_iv, &mut count).await {
                Ok(Some(chunk)) => {
                    if chunk.is_empty() || plain_tx.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                Ok(None) | Err(_) => break,
            }
        }
    });

    Ok(Box::new(client))
}

/// VMess UDP: один поток, адрес цели фиксирован в заголовке, каждый
/// датаграм — отдельный чанк.
pub(crate) struct VmessUdp {
    reader: Mutex<(ReadHalf<BoxStream>, BodyCipher, [u8; 16], u16)>,
    writer: Mutex<(WriteHalf<BoxStream>, BodyCipher, [u8; 16], u16)>,
    target: (String, u16),
}

impl VmessUdp {
    pub(crate) async fn open(server: &Server, host: &str, port: u16) -> Result<Self, String> {
        let Session { stream, body_key, body_iv, response_key, response_iv, security } =
            open_session(server, host, port, 2).await?;
        let reader_cipher = body_cipher(&response_key, security)?;
        let writer_cipher = body_cipher(&body_key, security)?;
        let (reader, writer) = tokio::io::split(stream);
        Ok(Self {
            reader: Mutex::new((reader, reader_cipher, response_iv, 0)),
            writer: Mutex::new((writer, writer_cipher, body_iv, 0)),
            target: (host.to_string(), port),
        })
    }

    pub(crate) async fn send_to(&self, _host: &str, _port: u16, data: &[u8]) -> Result<(), String> {
        if data.len() > MAX_CHUNK {
            return Err("VMess UDP: пакет больше 16 КБ".into());
        }
        let mut guard = self.writer.lock().await;
        let (w, cipher, iv, count) = &mut *guard;
        write_chunk(w, cipher, iv, count, data).await
    }

    pub(crate) async fn recv(&self) -> Result<(String, u16, Vec<u8>), String> {
        let mut guard = self.reader.lock().await;
        let (r, cipher, iv, count) = &mut *guard;
        match read_chunk(r, cipher, iv, count).await? {
            Some(data) => Ok((self.target.0.clone(), self.target.1, data)),
            None => Err("VMess UDP: поток закрыт".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf_matches_closed_form() {
        let key = b"demo key";
        let v = b"demo path";
        let s0 = b"VMess AEAD KDF";

        let mut k = [0u8; 64];
        k[..s0.len()].copy_from_slice(s0);
        let mut ipad = k;
        let mut opad = k;
        for b in &mut ipad {
            *b ^= 0x36;
        }
        for b in &mut opad {
            *b ^= 0x5c;
        }
        let mut vk = [0u8; 64];
        vk[..v.len()].copy_from_slice(v);
        let mut vipad = vk;
        let mut vopad = vk;
        for b in &mut vipad {
            *b ^= 0x36;
        }
        for b in &mut vopad {
            *b ^= 0x5c;
        }

        // Первый Sum даёт d1 = H(ipad || vipad || vopad || key) и дописывает
        // его в outer. Затем outer-дайджест D1 = H(opad || d1) уходит во
        // внутреннее состояние, второй Sum даёт d2, а итог — H(opad || d1 || d2).
        let mut inner = Sha256::new();
        inner.update(ipad);
        inner.update(vipad);
        inner.update(vopad);
        inner.update(key);
        let d1 = inner.finalize();

        let mut outer = Sha256::new();
        outer.update(opad);
        outer.update(&d1);
        let big_d1 = outer.finalize();

        let mut inner2 = Sha256::new();
        inner2.update(ipad);
        inner2.update(vipad);
        inner2.update(vopad);
        inner2.update(key);
        inner2.update(&big_d1);
        let d2 = inner2.finalize();

        let mut expected = Sha256::new();
        expected.update(opad);
        expected.update(&d1);
        expected.update(&d2);
        let expected = expected.finalize();

        assert_eq!(kdf(key, &[v]), expected.as_slice());
    }

    #[test]
    fn header_roundtrip() {
        let uuid = parse_uuid("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap();
        let data = b"command section";
        let sealed = seal_header(&uuid, data);
        assert_eq!(sealed.len(), 16 + 18 + 8 + data.len() + 16);

        let auth_id: [u8; 16] = sealed[..16].try_into().unwrap();
        let len_enc = &sealed[16..34];
        let nonce = &sealed[34..42];
        let enc = &sealed[42..];

        let len_key = kdf16(&uuid, &[b"VMess Header AEAD Key_Length", auth_id.as_slice(), nonce]);
        let len_nonce = kdf(&uuid, &[b"VMess Header AEAD Nonce_Length", auth_id.as_slice(), nonce]);
        let len_cipher = Aes128Gcm::new_from_slice(&len_key).unwrap();
        let len_plain = len_cipher
            .decrypt(Nonce::from_slice(&len_nonce[..12]), len_enc)
            .unwrap();
        assert_eq!(u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize, data.len());

        let key = kdf16(&uuid, &[b"VMess Header AEAD Key", auth_id.as_slice(), nonce]);
        let aead_nonce = kdf(&uuid, &[b"VMess Header AEAD Nonce", auth_id.as_slice(), nonce]);
        let cipher = Aes128Gcm::new_from_slice(&key).unwrap();
        let plain = cipher
            .decrypt(Nonce::from_slice(&aead_nonce[..12]), enc)
            .unwrap();
        assert_eq!(plain, data);
    }

    #[test]
    fn selects_vmess_security_from_config() {
        assert_eq!(vmess_security(&serde_json::json!({})).unwrap(), 0x02);
        assert_eq!(
            vmess_security(&serde_json::json!({"security": "auto"})).unwrap(),
            0x02
        );
        assert_eq!(
            vmess_security(&serde_json::json!({"security": "aes-128-gcm"})).unwrap(),
            0x02
        );
        assert_eq!(
            vmess_security(&serde_json::json!({"security": "chacha20-poly1305"})).unwrap(),
            0x03
        );
        assert!(vmess_security(&serde_json::json!({"security": "none"})).is_err());
        assert!(vmess_security(&serde_json::json!({"security": "unknown"})).is_err());
    }

    #[tokio::test]
    async fn body_chunk_roundtrip() {
        for security in [0x02u8, 0x03] {
            let key = [7u8; 16];
            let iv = [9u8; 16];
            let cipher = body_cipher(&key, security).unwrap();
            let (mut a, mut b) = tokio::io::duplex(4096);
            let mut wc = 0u16;
            write_chunk(&mut a, &cipher, &iv, &mut wc, b"hello vmess").await.unwrap();
            let mut rc = 0u16;
            let got = read_chunk(&mut b, &cipher, &iv, &mut rc).await.unwrap().unwrap();
            assert_eq!(got, b"hello vmess");
            assert_eq!(wc, rc);
        }
    }

    #[test]
    fn crc32_known_vector() {
        assert_eq!(crc32(b"123456789"), 0xcbf43926);
        assert_eq!(fnv1a32(b""), 0x811c9dc5);
        assert_eq!(fnv1a32(b"a"), 0xe40c292c);
    }
}
