use crate::model::{Mode, Server, Settings};
use serde_json::{json, Map, Value};
use std::net::IpAddr;

pub struct ConfigOptions {
    /// Порт локального API ядра (статистика трафика)
    pub api_port: u16,
    pub api_secret: String,
}

const RU_SUFFIXES: &[&str] = &[
    "ru", "su", "xn--p1ai", "yandex.com", "yandex.net", "yastatic.net", "yandex.by", "yandex.kz",
    "vk.com", "vk.me", "vkuser.net", "userapi.com", "vk-cdn.net", "mycdn.me", "ok.ru", "mail.ru",
];

#[derive(Default)]
struct DomainSet {
    domain: Vec<String>,
    suffix: Vec<String>,
    keyword: Vec<String>,
    regex: Vec<String>,
}

impl DomainSet {
    fn from_list(list: &[String]) -> Self {
        let mut d = DomainSet::default();
        for raw in list {
            let s = raw.trim();
            if s.is_empty() {
                continue;
            }
            if let Some(x) = s.strip_prefix("full:") {
                d.domain.push(x.trim().into());
            } else if let Some(x) = s.strip_prefix("keyword:") {
                d.keyword.push(x.trim().into());
            } else if let Some(x) = s.strip_prefix("regexp:") {
                d.regex.push(x.trim().into());
            } else {
                d.suffix.push(s.trim_start_matches("*.").trim_start_matches('.').into());
            }
        }
        d
    }
    fn is_empty(&self) -> bool {
        self.domain.is_empty() && self.suffix.is_empty() && self.keyword.is_empty() && self.regex.is_empty()
    }
    /// Добавить условия в правило (логическое «или» между полями делает sing-box
    /// внутри одного правила, поэтому берём по одному правилу на поле — см. rules()).
    fn rules(&self, extra: Value) -> Vec<Value> {
        let mut out = vec![];
        for (key, vals) in [
            ("domain", &self.domain),
            ("domain_suffix", &self.suffix),
            ("domain_keyword", &self.keyword),
            ("domain_regex", &self.regex),
        ] {
            if !vals.is_empty() {
                let mut r = extra.clone();
                r[key] = json!(vals);
                out.push(r);
            }
        }
        out
    }
}

fn is_ip(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok()
}

fn clean_list(v: &[String]) -> Vec<String> {
    v.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}

pub fn build_config(server: &Server, s: &Settings, o: &ConfigOptions) -> Value {
    let direct = DomainSet::from_list(&s.direct_domains);
    let proxied = DomainSet::from_list(&s.proxy_domains);
    let ru = DomainSet::from_list(&RU_SUFFIXES.iter().map(|x| x.to_string()).collect::<Vec<_>>());
    let procs = clean_list(&s.direct_processes);

    // ── DNS ──
    let mut remote = json!({
        "type": "https", "tag": "dns-remote", "server": s.dns_remote, "detour": "proxy"
    });
    if !is_ip(&s.dns_remote) {
        remote["domain_resolver"] = json!("dns-local");
    }
    let mut dns_rules: Vec<Value> = vec![];
    // адрес самого прокси-сервера всегда резолвим напрямую
    if !is_ip(&server.address) && !server.address.is_empty() {
        dns_rules.push(json!({"domain": [server.address], "action": "route", "server": "dns-local"}));
    }
    for r in proxied.rules(json!({"action": "route", "server": "dns-remote"})) {
        dns_rules.push(r);
    }
    for r in direct.rules(json!({"action": "route", "server": "dns-local"})) {
        dns_rules.push(r);
    }
    if s.bypass_ru {
        for r in ru.rules(json!({"action": "route", "server": "dns-local"})) {
            dns_rules.push(r);
        }
    }
    let mut dns = json!({
        "servers": [remote, {"type": "udp", "tag": "dns-local", "server": s.dns_local}],
        "rules": dns_rules,
        "final": "dns-remote"
    });
    if !s.ipv6 {
        dns["strategy"] = json!("ipv4_only");
    }

    // ── Входящие ──
    let mut inbounds: Vec<Value> = vec![];
    if s.mode == Mode::Tun {
        let mut addr = vec!["172.19.0.1/30".to_string()];
        if s.ipv6 {
            addr.push("fdfe:dcba:9876::1/126".into());
        }
        inbounds.push(json!({
            "type": "tun", "tag": "tun-in", "interface_name": "ProxyClient",
            "address": addr, "auto_route": true, "strict_route": true, "stack": s.tun_stack
        }));
    }
    let mut mixed = Map::new();
    mixed.insert("type".into(), json!("mixed"));
    mixed.insert("tag".into(), json!("mixed-in"));
    mixed.insert("listen".into(), json!(if s.allow_lan { "0.0.0.0" } else { "127.0.0.1" }));
    mixed.insert("listen_port".into(), json!(s.mixed_port));
    if s.mode == Mode::System {
        mixed.insert("set_system_proxy".into(), json!(true));
    }
    inbounds.push(Value::Object(mixed));

    // ── Маршрутизация ──
    let mut rules: Vec<Value> = vec![
        json!({"action": "sniff"}),
        json!({"protocol": "dns", "action": "hijack-dns"}),
    ];
    if !procs.is_empty() {
        rules.push(json!({"process_name": procs, "action": "route", "outbound": "direct"}));
    }
    for r in proxied.rules(json!({"action": "route", "outbound": "proxy"})) {
        rules.push(r);
    }
    for r in direct.rules(json!({"action": "route", "outbound": "direct"})) {
        rules.push(r);
    }
    if s.bypass_lan {
        rules.push(json!({"ip_is_private": true, "action": "route", "outbound": "direct"}));
    }
    if s.bypass_ru {
        for r in ru.rules(json!({"action": "route", "outbound": "direct"})) {
            rules.push(r);
        }
    }
    let _ = (direct.is_empty(), proxied.is_empty());

    let mut proxy = server.outbound.clone();
    proxy["tag"] = json!("proxy");

    json!({
        "log": {"level": s.log_level, "timestamp": true},
        "dns": dns,
        "inbounds": inbounds,
        "outbounds": [proxy, {"type": "direct", "tag": "direct"}],
        "route": {
            "rules": rules,
            "final": "proxy",
            "auto_detect_interface": true,
            "default_domain_resolver": "dns-local"
        },
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{}", o.api_port),
                "secret": o.api_secret
            }
        }
    })
}
