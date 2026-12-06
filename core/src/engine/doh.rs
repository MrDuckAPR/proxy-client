//! Минимальный DNS over HTTPS (RFC 8484) поверх уже установленного
//! TLS-потока: POST `application/dns-message` и разбор HTTP/1.1-ответа.

use super::BoxStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAX_RESPONSE: usize = 1024 * 1024;

pub async fn exchange(
    stream: &mut BoxStream,
    authority: &str,
    path: &str,
    query: &[u8],
) -> Result<Vec<u8>, String> {
    let mut req = Vec::with_capacity(query.len() + 160);
    req.extend_from_slice(format!("POST {path} HTTP/1.1\r\n").as_bytes());
    req.extend_from_slice(format!("Host: {authority}\r\n").as_bytes());
    req.extend_from_slice(b"Accept: application/dns-message\r\n");
    req.extend_from_slice(b"Content-Type: application/dns-message\r\n");
    req.extend_from_slice(format!("Content-Length: {}\r\n", query.len()).as_bytes());
    req.extend_from_slice(b"Connection: close\r\n\r\n");
    req.extend_from_slice(query);
    stream
        .write_all(&req)
        .await
        .map_err(|e| format!("DoH: {e}"))?;

    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).await.map_err(|e| format!("DoH: {e}"))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_RESPONSE {
            return Err("DoH: ответ слишком большой".into());
        }
    }
    parse_response(&buf)
}

pub fn parse_response(data: &[u8]) -> Result<Vec<u8>, String> {
    let head_end = find(data, b"\r\n\r\n").ok_or("DoH: нет заголовков ответа")?;
    let head = std::str::from_utf8(&data[..head_end]).map_err(|_| "DoH: заголовки не UTF-8")?;
    let mut lines = head.split("\r\n");
    let status = lines.next().ok_or("DoH: пустой ответ")?;
    let code: u16 = status
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or("DoH: нет HTTP-статуса")?;
    if code != 200 {
        return Err(format!("DoH: HTTP {code}"));
    }
    let mut len = None;
    let mut chunked = false;
    for line in lines {
        let Some((k, v)) = line.split_once(':') else { continue };
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim();
        if k == "content-length" {
            len = v.parse::<usize>().ok();
        } else if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
            chunked = true;
        }
    }
    let body = &data[head_end + 4..];
    if chunked {
        return dechunk(body);
    }
    match len {
        Some(n) => {
            if body.len() < n {
                return Err("DoH: ответ короче Content-Length".into());
            }
            Ok(body[..n].to_vec())
        }
        None => Ok(body.to_vec()),
    }
}

fn dechunk(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let pos = find(data, b"\r\n").ok_or("DoH: нет размера чанка")?;
        let line = std::str::from_utf8(&data[..pos]).map_err(|_| "DoH: чанк не UTF-8")?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or(line).trim(), 16)
            .map_err(|_| "DoH: неверный размер чанка")?;
        data = &data[pos + 2..];
        if size == 0 {
            return Ok(out);
        }
        if data.len() < size + 2 {
            return Err("DoH: короткий чанк".into());
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_content_length_response() {
        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 4\r\n\r\n\x00\x01\x02\x03extra";
        assert_eq!(parse_response(resp).unwrap(), vec![0, 1, 2, 3]);
    }

    #[test]
    fn parses_chunked_response() {
        let resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        assert_eq!(parse_response(resp).unwrap(), b"abcde");
    }

    #[test]
    fn rejects_http_error() {
        let resp = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n";
        assert!(parse_response(resp).is_err());
    }
}
