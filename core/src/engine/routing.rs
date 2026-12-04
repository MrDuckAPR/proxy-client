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
}
