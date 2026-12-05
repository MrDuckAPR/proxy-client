use super::outbound::{dial, encode_addr};
use super::BoxStream;
use crate::model::Server;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use md5::{Digest, Md5};
use rand::RngCore;
use serde_json::Value;
use sha1::Sha1;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAX_CHUNK: usize = 0x3fff;

#[derive(Clone, Copy)]
enum Method {
    Aes128,
    Aes256,
    ChaCha,
}

impl Method {
    fn parse(name: &str) -> Result<Self, String> {
        match name {
            "aes-128-gcm" => Ok(Self::Aes128),
            "aes-256-gcm" => Ok(Self::Aes256),
            "chacha20-ietf-poly1305" => Ok(Self::ChaCha),
            other => Err(format!("Shadowsocks: метод «{other}» пока не реализован")),
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128 => 16,
            Self::Aes256 | Self::ChaCha => 32,
        }
    }

    fn cipher(self, key: &[u8]) -> Result<Cipher, String> {
        let bad = || "Shadowsocks: неверный ключ".to_string();
        match self {
            Self::Aes128 => Aes128Gcm::new_from_slice(key)
                .map(Cipher::Aes128)
                .map_err(|_| bad()),
            Self::Aes256 => Aes256Gcm::new_from_slice(key)
                .map(Cipher::Aes256)
                .map_err(|_| bad()),
            Self::ChaCha => ChaCha20Poly1305::new_from_slice(key)
                .map(Cipher::ChaCha)
                .map_err(|_| bad()),
        }
    }
}

enum Cipher {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
    ChaCha(ChaCha20Poly1305),
}

impl Cipher {
    fn encrypt(&self, nonce: &[u8; 12], plain: &[u8]) -> Result<Vec<u8>, String> {
        let nonce = Nonce::from_slice(nonce);
        let res = match self {
            Self::Aes128(c) => c.encrypt(nonce, plain),
            Self::Aes256(c) => c.encrypt(nonce, plain),
            Self::ChaCha(c) => c.encrypt(nonce, plain),
        };
        res.map_err(|_| "Shadowsocks: ошибка шифрования".to_string())
    }

    fn decrypt(&self, nonce: &[u8; 12], cipher: &[u8]) -> Result<Vec<u8>, String> {
        let nonce = Nonce::from_slice(nonce);
        let res = match self {
            Self::Aes128(c) => c.decrypt(nonce, cipher),
            Self::Aes256(c) => c.decrypt(nonce, cipher),
            Self::ChaCha(c) => c.decrypt(nonce, cipher),
        };
        res.map_err(|_| "Shadowsocks: ошибка расшифровки".to_string())
    }
}

/// Разобрать метод и пароль Shadowsocks AEAD. Общая часть TCP и UDP.
fn aead_params(ob: &Value) -> Result<(Method, Vec<u8>), String> {
    let method_name = ob
        .get("method")
        .and_then(Value::as_str)
        .ok_or("Shadowsocks: нет метода")?;
    let password = ob
        .get("password")
        .and_then(Value::as_str)
        .ok_or("Shadowsocks: нет пароля")?;
    if method_name.starts_with("2022-") {
        return Err("Shadowsocks 2022 пока не реализован в Rust-ядре".into());
    }
    if ob.get("plugin").is_some() {
        return Err("плагины Shadowsocks (obfs/v2ray-plugin) пока не реализованы".into());
    }
    let method = Method::parse(method_name)?;
    let master = evp_bytes_to_key(password.as_bytes(), method.key_len());
    Ok((method, master))
}

pub async fn connect(server: &Server, host: &str, port: u16) -> Result<BoxStream, String> {
    let (method, master) = aead_params(&server.outbound)?;
    let key_len = method.key_len();

    let mut tcp = dial(server).await?;
    let mut salt = vec![0u8; key_len];
    rand::thread_rng().fill_bytes(&mut salt);
    tcp.write_all(&salt).await.map_err(|e| e.to_string())?;

    let subkey = derive_subkey(&master, &salt, key_len)?;
    let cipher = method.cipher(&subkey)?;

    let (client, server_side) = tokio::io::duplex(128 * 1024);
    let (mut plain_rx, mut plain_tx) = tokio::io::split(server_side);
    let (mut tcp_rx, mut tcp_tx) = tokio::io::split(tcp);

    tokio::spawn(async move {
        let mut nonce = [0u8; 12];
        let mut buf = vec![0u8; MAX_CHUNK];
        loop {
            let n = match plain_rx.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let enc_len = match cipher.encrypt(&nonce, &(n as u16).to_be_bytes()) {
                Ok(v) => v,
                Err(_) => break,
            };
            inc_nonce(&mut nonce);
            let enc = match cipher.encrypt(&nonce, &buf[..n]) {
                Ok(v) => v,
                Err(_) => break,
            };
            inc_nonce(&mut nonce);
            if tcp_tx.write_all(&enc_len).await.is_err() {
                break;
            }
            if tcp_tx.write_all(&enc).await.is_err() {
                break;
            }
        }
        let _ = tcp_tx.shutdown().await;
    });

    tokio::spawn(async move {
        let mut salt = vec![0u8; key_len];
        if tcp_rx.read_exact(&mut salt).await.is_err() {
            return;
        }
        let subkey = match derive_subkey(&master, &salt, key_len) {
            Ok(v) => v,
            Err(_) => return,
        };
        let cipher = match method.cipher(&subkey) {
            Ok(v) => v,
            Err(_) => return,
        };
        let mut nonce = [0u8; 12];
        loop {
            let mut len_buf = [0u8; 18];
            if tcp_rx.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            let len_plain = match cipher.decrypt(&nonce, &len_buf) {
                Ok(v) => v,
                Err(_) => break,
            };
            inc_nonce(&mut nonce);
            if len_plain.len() != 2 {
                break;
            }
            let len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
            if len == 0 || len > MAX_CHUNK {
                break;
            }
            let mut payload = vec![0u8; len + 16];
            if tcp_rx.read_exact(&mut payload).await.is_err() {
                break;
            }
            let plain = match cipher.decrypt(&nonce, &payload) {
                Ok(v) => v,
                Err(_) => break,
            };
            inc_nonce(&mut nonce);
            if plain_tx.write_all(&plain).await.is_err() {
                break;
            }
        }
    });

    let mut client = client;
    let mut header = Vec::new();
    encode_addr(&mut header, host)?;
    header.extend_from_slice(&port.to_be_bytes());
    client
        .write_all(&header)
        .await
        .map_err(|e| format!("Shadowsocks: {e}"))?;
    Ok(Box::new(client))
}

/// Shadowsocks AEAD UDP: каждый датаграм независимый пакет
/// `[salt][AEAD(addr + port + payload)]` с нулевым nonce.
pub(crate) struct SsUdp {
    sock: tokio::net::UdpSocket,
    method: Method,
    master: Vec<u8>,
    key_len: usize,
}

impl SsUdp {
    pub(crate) async fn open(server: &Server) -> Result<Self, String> {
        let (method, master) = aead_params(&server.outbound)?;
        let host = server
            .outbound
            .get("server")
            .and_then(Value::as_str)
            .unwrap_or(&server.address);
        let port = server
            .outbound
            .get("server_port")
            .and_then(Value::as_u64)
            .unwrap_or(server.port as u64) as u16;
        if host.is_empty() || port == 0 {
            return Err("Shadowsocks UDP: нет адреса сервера".into());
        }
        let bind = if host.contains(':') { "[::]:0" } else { "0.0.0.0:0" };
        let sock = super::netutil::udp_bind(bind.parse().unwrap())
            .await
            .map_err(|e| e.to_string())?;
        sock.connect((host, port))
            .await
            .map_err(|e| format!("Shadowsocks UDP: {e}"))?;
        Ok(Self { sock, method, master, key_len: method.key_len() })
    }

    fn encrypt_packet(&self, host: &str, port: u16, data: &[u8]) -> Result<Vec<u8>, String> {
        let mut salt = vec![0u8; self.key_len];
        rand::thread_rng().fill_bytes(&mut salt);
        let subkey = derive_subkey(&self.master, &salt, self.key_len)?;
        let cipher = self.method.cipher(&subkey)?;
        let mut plain = Vec::with_capacity(data.len() + 32);
        encode_addr(&mut plain, host)?;
        plain.extend_from_slice(&port.to_be_bytes());
        plain.extend_from_slice(data);
        let enc = cipher.encrypt(&[0u8; 12], &plain)?;
        salt.extend_from_slice(&enc);
        Ok(salt)
    }

    fn decrypt_packet(&self, pkt: &[u8]) -> Result<(String, u16, Vec<u8>), String> {
        if pkt.len() < self.key_len + 16 {
            return Err("Shadowsocks UDP: короткий пакет".into());
        }
        let (salt, enc) = pkt.split_at(self.key_len);
        let subkey = derive_subkey(&self.master, salt, self.key_len)?;
        let cipher = self.method.cipher(&subkey)?;
        let plain = cipher.decrypt(&[0u8; 12], enc)?;
        super::udp::parse_addr_port(&plain, 0)
    }

    pub(crate) async fn send_to(&self, host: &str, port: u16, data: &[u8]) -> Result<(), String> {
        let pkt = self.encrypt_packet(host, port, data)?;
        self.sock.send(&pkt).await.map_err(|e| e.to_string())?;
        Ok(())
    }

    pub(crate) async fn recv(&self) -> Result<(String, u16, Vec<u8>), String> {
        let mut buf = vec![0u8; 65_536];
        let n = self.sock.recv(&mut buf).await.map_err(|e| e.to_string())?;
        self.decrypt_packet(&buf[..n])
    }
}

/// EVP_BytesToKey (MD5) — как в классическом Shadowsocks.
fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::new();
    let mut prev = Vec::new();
    while key.len() < key_len {
        let mut hasher = Md5::new();
        if !prev.is_empty() {
            hasher.update(&prev);
        }
        hasher.update(password);
        prev = hasher.finalize().to_vec();
        key.extend_from_slice(&prev);
    }
    key.truncate(key_len);
    key
}

fn derive_subkey(master: &[u8], salt: &[u8], key_len: usize) -> Result<Vec<u8>, String> {
    let hk = Hkdf::<Sha1>::new(Some(salt), master);
    let mut out = vec![0u8; key_len];
    hk.expand(b"ss-subkey", &mut out)
        .map_err(|_| "Shadowsocks: HKDF".to_string())?;
    Ok(out)
}

fn inc_nonce(nonce: &mut [u8; 12]) {
    for b in nonce.iter_mut() {
        let (v, overflow) = b.overflowing_add(1);
        *b = v;
        if !overflow {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UdpSocket;

    #[test]
    fn evp_known_vector() {
        // MD5("password") = 5f4dcc3b5aa765d61d8327deb882cf99
        let k = evp_bytes_to_key(b"password", 16);
        assert_eq!(hex::encode(k), "5f4dcc3b5aa765d61d8327deb882cf99");
    }

    #[test]
    fn nonce_is_little_endian() {
        let mut n = [0u8; 12];
        inc_nonce(&mut n);
        assert_eq!(n[0], 1);
        n[0] = 255;
        inc_nonce(&mut n);
        assert_eq!(n[0], 0);
        assert_eq!(n[1], 1);
    }

    #[test]
    fn cipher_roundtrip() {
        for method in [Method::Aes128, Method::Aes256, Method::ChaCha] {
            let master = evp_bytes_to_key(b"secret", method.key_len());
            let salt = vec![7u8; method.key_len()];
            let sub = derive_subkey(&master, &salt, method.key_len()).unwrap();
            let cipher = method.cipher(&sub).unwrap();
            let nonce = [3u8; 12];
            let encrypted = cipher.encrypt(&nonce, b"hello shadowsocks").unwrap();
            let decrypted = cipher.decrypt(&nonce, &encrypted).unwrap();
            assert_eq!(decrypted, b"hello shadowsocks");
        }
    }

    async fn read_chunk<R: tokio::io::AsyncRead + Unpin>(
        r: &mut R,
        cipher: &Cipher,
        nonce: &mut [u8; 12],
    ) -> Option<Vec<u8>> {
        let mut len_buf = [0u8; 18];
        r.read_exact(&mut len_buf).await.ok()?;
        let len_plain = cipher.decrypt(nonce, &len_buf).ok()?;
        inc_nonce(nonce);
        if len_plain.len() != 2 {
            return None;
        }
        let len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
        if len == 0 || len > MAX_CHUNK {
            return None;
        }
        let mut payload = vec![0u8; len + 16];
        r.read_exact(&mut payload).await.ok()?;
        let plain = cipher.decrypt(nonce, &payload).ok()?;
        inc_nonce(nonce);
        Some(plain)
    }

    async fn write_chunk<W: tokio::io::AsyncWrite + Unpin>(
        w: &mut W,
        cipher: &Cipher,
        nonce: &mut [u8; 12],
        data: &[u8],
    ) -> bool {
        let enc_len = match cipher.encrypt(nonce, &(data.len() as u16).to_be_bytes()) {
            Ok(v) => v,
            Err(_) => return false,
        };
        inc_nonce(nonce);
        let enc = match cipher.encrypt(nonce, data) {
            Ok(v) => v,
            Err(_) => return false,
        };
        inc_nonce(nonce);
        w.write_all(&enc_len).await.is_ok() && w.write_all(&enc).await.is_ok()
    }

    #[tokio::test]
    async fn shadowsocks_roundtrip() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let method = Method::Aes128;
            let master = evp_bytes_to_key(b"secret", method.key_len());

            let mut client_salt = [0u8; 16];
            tcp.read_exact(&mut client_salt).await.unwrap();
            let sub = derive_subkey(&master, &client_salt, method.key_len()).unwrap();
            let client_cipher = method.cipher(&sub).unwrap();
            let mut client_nonce = [0u8; 12];

            // Заголовок цели: IPv4 (1 + 4) + порт (2).
            let mut plain = Vec::new();
            while plain.len() < 7 {
                plain.extend_from_slice(
                    &read_chunk(&mut tcp, &client_cipher, &mut client_nonce)
                        .await
                        .unwrap(),
                );
            }
            let mut rest = plain.split_off(7);

            let server_salt = [9u8; 16];
            tcp.write_all(&server_salt).await.unwrap();
            let ssub = derive_subkey(&master, &server_salt, method.key_len()).unwrap();
            let server_cipher = method.cipher(&ssub).unwrap();
            let mut server_nonce = [0u8; 12];
            if !rest.is_empty() {
                assert!(write_chunk(&mut tcp, &server_cipher, &mut server_nonce, &rest).await);
                rest.clear();
            }

            while let Some(chunk) = read_chunk(&mut tcp, &client_cipher, &mut client_nonce).await {
                if !write_chunk(&mut tcp, &server_cipher, &mut server_nonce, &chunk).await {
                    break;
                }
            }
        });

        let server = Server {
            id: "ss".into(),
            name: "ss".into(),
            protocol: "shadowsocks".into(),
            address: "127.0.0.1".into(),
            port,
            outbound: serde_json::json!({
                "type": "shadowsocks",
                "server": "127.0.0.1",
                "server_port": port,
                "method": "aes-128-gcm",
                "password": "secret"
            }),
            subscription: None,
        };
        let mut stream = connect(&server, "127.0.0.1", 9).await.unwrap();
        stream.write_all(b"hello-ss").await.unwrap();
        let mut buf = [0u8; 8];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello-ss");
    }

    #[tokio::test]
    async fn shadowsocks_udp_roundtrip() {
        let peer = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let port = peer.local_addr().unwrap().port();
        let method = Method::Aes128;
        let master = evp_bytes_to_key(b"secret", method.key_len());
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            let (n, from) = peer.recv_from(&mut buf).await.unwrap();
            let (salt, enc) = buf[..n].split_at(method.key_len());
            let sub = derive_subkey(&master, salt, method.key_len()).unwrap();
            let cipher = method.cipher(&sub).unwrap();
            let plain = cipher.decrypt(&[0u8; 12], enc).unwrap();
            let (host, target_port, payload) =
                super::super::udp::parse_addr_port(&plain, 0).unwrap();
            assert_eq!(host, "example.com");
            assert_eq!(target_port, 443);
            assert_eq!(payload, b"hello-udp");

            let mut salt = vec![3u8; method.key_len()];
            let sub = derive_subkey(&master, &salt, method.key_len()).unwrap();
            let cipher = method.cipher(&sub).unwrap();
            let mut reply = Vec::new();
            encode_addr(&mut reply, "93.184.216.34").unwrap();
            reply.extend_from_slice(&443u16.to_be_bytes());
            reply.extend_from_slice(b"pong");
            salt.extend_from_slice(&cipher.encrypt(&[0u8; 12], &reply).unwrap());
            peer.send_to(&salt, from).await.unwrap();
        });

        let server = Server {
            id: "ss-udp".into(),
            name: "ss-udp".into(),
            protocol: "shadowsocks".into(),
            address: "127.0.0.1".into(),
            port,
            outbound: serde_json::json!({
                "type": "shadowsocks",
                "server": "127.0.0.1",
                "server_port": port,
                "method": "aes-128-gcm",
                "password": "secret"
            }),
            subscription: None,
        };
        let udp = SsUdp::open(&server).await.unwrap();
        udp.send_to("example.com", 443, b"hello-udp").await.unwrap();
        let (host, port, payload) = udp.recv().await.unwrap();
        assert_eq!(host, "93.184.216.34");
        assert_eq!(port, 443);
        assert_eq!(payload, b"pong");
    }
}
