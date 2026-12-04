use crate::model::Settings;
use std::net::IpAddr;

const RU_SUFFIXES: &[&str] = &[
    "ru", "su", "xn--p1ai", "yandex.com", "yandex.net", "yastatic.net", "yandex.by", "yandex.kz",
    "vk.com", "vk.me", "vkuser.net", "userapi.com", "vk-cdn.net", "mycdn.me", "ok.ru", "mail.ru",
];

/// Идти ли к цели напрямую, мимо прокси.
pub fn should_direct(host: &str, s: &Settings) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if s.bypass_lan {
        if let Ok(ip) = host.parse::<IpAddr>() {
            if is_private(ip) {
                return true;
            }
        }
    }
    // Явные proxy-правила важнее direct-правил и RU-списка.
    if forced_proxy(host, s) {
        return false;
    }
    if matches_list(&s.direct_domains, host) {
        return true;
    }
    if s.bypass_ru && is_ru(host) {
        return true;
    }
    false
}

/// Домен явно закреплён за прокси. Нужен TUN-режиму: у одного IP может быть
/// несколько доменов, и proxy-правило должно победить direct-правило.
#[allow(dead_code)]
pub fn forced_proxy(host: &str, s: &Settings) -> bool {
    matches_list(&s.proxy_domains, host)
}

fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

fn is_ru(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    RU_SUFFIXES.iter().any(|suffix| h == *suffix || h.ends_with(&format!(".{suffix}")))
}

fn matches_list(list: &[String], host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    list.iter().any(|raw| {
        let raw = raw.trim();
        if raw.is_empty() {
            return false;
        }
        if let Some(x) = raw.strip_prefix("full:") {
            return h == x.trim().to_ascii_lowercase();
        }
        if let Some(x) = raw.strip_prefix("keyword:") {
            return h.contains(&x.trim().to_ascii_lowercase());
        }
        if let Some(x) = raw.strip_prefix("regexp:") {
            return regex::Regex::new(x).map(|r| r.is_match(&h)).unwrap_or(false);
        }
        let suffix = raw.trim_start_matches("*.").trim_start_matches('.').to_ascii_lowercase();
        h == suffix || h.ends_with(&format!(".{suffix}"))
    })
}

/// Достать SNI hostname из TLS ClientHello, если он есть в начале потока.
/// Нужно для роутинга по домену, когда приложение использует DoH/DoT или не резолвит имя через наш DNS.
pub fn extract_sni(data: &[u8]) -> Option<String> {
    if data.len() < 5 + 4 + 2 + 32 + 1 || data[0] != 22 || data[5] != 1 {
        return None;
    }
    let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if record_len < 38 || data.len() < 5 + record_len {
        return None;
    }
    let hs_len = ((data[6] as usize) << 16) | ((data[7] as usize) << 8) | data[8] as usize;
    if hs_len < 34 || 9 + hs_len > data.len() {
        return None;
    }

    let mut pos = 9 + 2 + 32;
    let session_len = *data.get(pos)? as usize;
    pos += 1 + session_len;
    let cipher_len = u16::from_be_bytes([*data.get(pos)?, *data.get(pos + 1)?]) as usize;
    pos += 2 + cipher_len;
    let comp_len = *data.get(pos)? as usize;
    pos += 1 + comp_len;
    let ext_len = u16::from_be_bytes([*data.get(pos)?, *data.get(pos + 1)?]) as usize;
    pos += 2;
    let ext_end = pos.checked_add(ext_len)?;
    if ext_end > data.len() || ext_end > 9 + hs_len {
        return None;
    }

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let ext_data_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_data_len > ext_end {
            return None;
        }
        if ext_type == 0 {
            return parse_sni_extension(&data[pos..pos + ext_data_len]);
        }
        pos += ext_data_len;
    }
    None
}

fn parse_sni_extension(ext: &[u8]) -> Option<String> {
    if ext.len() < 5 {
        return None;
    }
    let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
    if list_len + 2 > ext.len() || ext[2] != 0 {
        return None;
    }
    let name_len = u16::from_be_bytes([ext[3], ext[4]]) as usize;
    if 5 + name_len > ext.len() {
        return None;
    }
    let name = std::str::from_utf8(&ext[5..5 + name_len]).ok()?.trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() || name.contains('\0') { None } else { Some(name) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_and_rules() {
        let mut s = Settings::default();
        s.bypass_lan = true;
        assert!(should_direct("192.168.1.1", &s));
        assert!(should_direct("localhost", &s));
        assert!(!should_direct("example.com", &s));

        s.bypass_ru = true;
        assert!(should_direct("ya.ru", &s));
        assert!(should_direct("yandex.com", &s));
        assert!(!should_direct("google.com", &s));

        s.proxy_domains = vec!["full:ya.ru".into()];
        assert!(!should_direct("ya.ru", &s));
    }

    #[test]
    fn extracts_tls_sni() {
        // Minimal TLS1.2 ClientHello with one SNI extension `example.com`.
        let mut hs = vec![];
        hs.extend_from_slice(&[1, 0, 0, 0]); // placeholder handshake len
        hs.extend_from_slice(&[3, 3]); // client version
        hs.extend_from_slice(&[0u8; 32]); // random
        hs.push(0); // session id
        hs.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        hs.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        hs.extend_from_slice(&[1, 0]); // compression len + null
        let sni_name = b"example.com";
        let mut ext = vec![0, 0]; // server_name extension
        ext.extend_from_slice(&((2 + 1 + 2 + sni_name.len()) as u16).to_be_bytes()); // ext data len
        ext.extend_from_slice(&((1 + 2 + sni_name.len()) as u16).to_be_bytes()); // list len
        ext.push(0); // host_name
        ext.extend_from_slice(&(sni_name.len() as u16).to_be_bytes());
        ext.extend_from_slice(sni_name);
        hs.extend_from_slice(&(ext.len() as u16).to_be_bytes()); // extensions len
        hs.extend_from_slice(&ext);
        let hs_len = (hs.len() - 4) as u32;
        hs[1] = ((hs_len >> 16) & 0xff) as u8;
        hs[2] = ((hs_len >> 8) & 0xff) as u8;
        hs[3] = (hs_len & 0xff) as u8;

        let mut record = vec![22, 3, 1, 0, 0]; // TLS handshake record
        record.extend_from_slice(&hs);
        let rec_len = (record.len() - 5) as u16;
        record[3] = ((rec_len >> 8) & 0xff) as u8;
        record[4] = (rec_len & 0xff) as u8;

        assert_eq!(extract_sni(&record).as_deref(), Some("example.com"));
        assert_eq!(extract_sni(&record[..record.len() - 1]), None);
    }
}
