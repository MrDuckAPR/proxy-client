//! Разбор DNS-ответов для TUN-режима.
//!
//! Android отдаёт приложению только IP-пакеты, поэтому чтобы применять
//! правила `bypass_ru` / `direct_domains` / `proxy_domains`, запоминаем
//! соответствие «IP → домен» из DNS-ответов. Кэш живёт по TTL записи.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

const MAX_ENTRIES: usize = 4096;
const MAX_DOMAINS_PER_IP: usize = 8;
const MAX_TTL_SECS: u32 = 3600;

struct Entry {
    domain: String,
    expires: Instant,
}

/// Кэш «IP → домены», которые его получили.
#[derive(Default)]
pub struct DomainCache {
    entries: HashMap<IpAddr, Vec<Entry>>,
}

impl DomainCache {
    /// Запомнить A/AAAA-ответы для домена. Записи с TTL 0 не кэшируются.
    pub fn insert(&mut self, domain: &str, answers: &[(IpAddr, u32)]) {
        let now = Instant::now();
        for &(ip, ttl) in answers {
            if ttl == 0 {
                continue;
            }
            let expires = now + Duration::from_secs(ttl.min(MAX_TTL_SECS) as u64);
            let list = self.entries.entry(ip).or_default();
            // Свежий ответ важнее старого, дубликаты домена не копим.
            list.retain(|e| e.expires > now && !e.domain.eq_ignore_ascii_case(domain));
            list.insert(0, Entry { domain: domain.to_ascii_lowercase(), expires });
            list.truncate(MAX_DOMAINS_PER_IP);
        }
        if self.entries.len() > MAX_ENTRIES {
            self.entries.retain(|_, list| {
                list.retain(|e| e.expires > now);
                !list.is_empty()
            });
        }
    }

    /// Все живые домены, которые недавно резолвились в этот IP.
    pub fn lookup_all(&mut self, ip: IpAddr) -> Vec<String> {
        let now = Instant::now();
        let Some(list) = self.entries.get_mut(&ip) else {
            return Vec::new();
        };
        list.retain(|e| e.expires > now);
        if list.is_empty() {
            self.entries.remove(&ip);
            return Vec::new();
        }
        list.iter().map(|e| e.domain.clone()).collect()
    }
}

/// Похож ли ответ на запрос: тот же ID, это ответ (QR), совпадают имя
/// вопроса и qtype/qclass. Без этой проверки поздний ответ на другой запрос
/// мог попасть в кэш «IP → домен» и изменить маршрутизацию.
pub fn validate_response(query: &[u8], resp: &[u8]) -> bool {
    if query.len() < 12 || resp.len() < 12 {
        return false;
    }
    if resp[2] & 0x80 == 0 || query[..2] != resp[..2] {
        return false;
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    if qdcount == 0 || u16::from_be_bytes([resp[4], resp[5]]) == 0 {
        return false;
    }
    let (Some((qname, qnext)), Some((rname, rnext))) =
        (read_name(query, 12), read_name(resp, 12))
    else {
        return false;
    };
    if !qname.eq_ignore_ascii_case(&rname) {
        return false;
    }
    if query.len() < qnext + 4 || resp.len() < rnext + 4 {
        return false;
    }
    query[qnext..qnext + 4] == resp[rnext..rnext + 4]
}

/// Имя из вопроса DNS-запроса.
pub fn query_name(msg: &[u8]) -> Option<String> {
    if msg.len() < 12 || u16::from_be_bytes([msg[4], msg[5]]) == 0 {
        return None;
    }
    let (name, _) = read_name(msg, 12)?;
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

/// A/AAAA-записи из ответа DNS: (адрес, TTL).
pub fn answers(msg: &[u8]) -> Vec<(IpAddr, u32)> {
    let Some(mut pos) = skip_questions(msg) else {
        return Vec::new();
    };
    let ancount = u16::from_be_bytes([msg[6], msg[7]]);
    let mut out = Vec::new();
    for _ in 0..ancount {
        let Some((_, next)) = read_name(msg, pos) else {
            break;
        };
        pos = next;
        if pos + 10 > msg.len() {
            break;
        }
        let typ = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let class = u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]);
        let ttl = u32::from_be_bytes([msg[pos + 4], msg[pos + 5], msg[pos + 6], msg[pos + 7]]);
        let rdlen = u16::from_be_bytes([msg[pos + 8], msg[pos + 9]]) as usize;
        pos += 10;
        let end = pos.saturating_add(rdlen);
        if end > msg.len() {
            break;
        }
        if class == 1 {
            match (typ, rdlen) {
                (1, 4) => {
                    let ip = Ipv4Addr::new(msg[pos], msg[pos + 1], msg[pos + 2], msg[pos + 3]);
                    out.push((IpAddr::V4(ip), ttl));
                }
                (28, 16) => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&msg[pos..pos + 16]);
                    out.push((IpAddr::V6(Ipv6Addr::from(octets)), ttl));
                }
                _ => {}
            }
        }
        pos = end;
    }
    out
}

fn skip_questions(msg: &[u8]) -> Option<usize> {
    if msg.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    let mut pos = 12;
    for _ in 0..qdcount {
        let (_, next) = read_name(msg, pos)?;
        pos = next;
        if pos + 4 > msg.len() {
            return None;
        }
        pos += 4;
    }
    Some(pos)
}

/// Прочитать DNS-имя, включая сжатие указателями. Возвращает имя и позицию
/// после имени в исходном сообщении.
fn read_name(msg: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut next_pos = None;
    let mut jumps = 0u8;
    loop {
        let len = *msg.get(pos)?;
        if len & 0xC0 == 0xC0 {
            let low = *msg.get(pos + 1)?;
            let ptr = (((len & 0x3F) as usize) << 8) | low as usize;
            if next_pos.is_none() {
                next_pos = Some(pos + 2);
            }
            jumps += 1;
            if jumps > 32 {
                return None;
            }
            pos = ptr;
            continue;
        }
        if len & 0xC0 != 0 {
            return None;
        }
        pos += 1;
        if len == 0 {
            break;
        }
        let end = pos.checked_add(len as usize)?;
        if end > msg.len() {
            return None;
        }
        let label = std::str::from_utf8(&msg[pos..end]).ok()?;
        labels.push(label.to_ascii_lowercase());
        pos = end;
    }
    Some((labels.join("."), next_pos.unwrap_or(pos)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(answers: &[u8], qtype: u16, records: &[(u16, u32, &[u8])]) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&0x1234u16.to_be_bytes());
        msg.extend_from_slice(&0x8180u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&(records.len() as u16).to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(answers);
        msg.extend_from_slice(&qtype.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        for &(typ, ttl, rdata) in records {
            msg.extend_from_slice(&[0xC0, 0x0C]); // указатель на имя вопроса
            msg.extend_from_slice(&typ.to_be_bytes());
            msg.extend_from_slice(&1u16.to_be_bytes());
            msg.extend_from_slice(&ttl.to_be_bytes());
            msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            msg.extend_from_slice(rdata);
        }
        msg
    }

    #[test]
    fn parses_a_and_aaaa_answers() {
        let question = b"\x07example\x03com\x00";
        let v4 = [93, 184, 216, 34];
        let v6 = [0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let msg = response(question, 1, &[(1, 300, &v4), (28, 60, &v6)]);
        assert_eq!(query_name(&msg).as_deref(), Some("example.com"));
        let got = answers(&msg);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], (IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 300));
        assert!(matches!(got[1].0, IpAddr::V6(_)));
        assert_eq!(got[1].1, 60);
    }

    #[test]
    fn cache_keeps_live_domains_and_skips_zero_ttl() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let mut cache = DomainCache::default();
        cache.insert("example.com", &[(ip, 300)]);
        assert_eq!(cache.lookup_all(ip), vec!["example.com"]);

        cache.insert("zero.example", &[(ip, 0)]);
        assert_eq!(cache.lookup_all(ip), vec!["example.com"]);

        cache.insert("second.example", &[(ip, 300)]);
        assert_eq!(cache.lookup_all(ip), vec!["second.example", "example.com"]);
    }

    #[test]
    fn validates_transaction_and_question() {
        let question = b"\x07example\x03com\x00";
        let mut query = Vec::new();
        query.extend_from_slice(&0x1234u16.to_be_bytes());
        query.extend_from_slice(&0x0100u16.to_be_bytes());
        query.extend_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&0u16.to_be_bytes());
        query.extend_from_slice(&0u16.to_be_bytes());
        query.extend_from_slice(&0u16.to_be_bytes());
        query.extend_from_slice(question);
        query.extend_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&1u16.to_be_bytes());

        let resp = response(question, 1, &[(1, 60, &[192, 0, 2, 1])]);
        assert!(validate_response(&query, &resp));

        let mut wrong_id = resp.clone();
        wrong_id[0] ^= 0x01;
        assert!(!validate_response(&query, &wrong_id));

        let mut not_response = resp.clone();
        not_response[2] &= 0x7F;
        assert!(!validate_response(&query, &not_response));

        let mut wrong_name = resp.clone();
        wrong_name[13] = b'x';
        assert!(!validate_response(&query, &wrong_name));

        let mut wrong_type = resp.clone();
        wrong_type[query.len() - 4] = 28;
        assert!(!validate_response(&query, &wrong_type));
    }

    #[test]
    fn rejects_pointer_loops() {
        let mut msg = vec![0u8; 12];
        msg[4..6].copy_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&[0xC0, 0x0C]); // указатель сам на себя
        assert!(query_name(&msg).is_none());
    }
}
