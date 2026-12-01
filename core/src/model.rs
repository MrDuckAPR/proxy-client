use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Один сервер: готовый outbound для sing-box + данные для показа в списке.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Server {
    pub id: String,
    pub name: String,
    /// vless, vmess, trojan, shadowsocks, hysteria2, tuic, socks, http
    pub protocol: String,
    pub address: String,
    pub port: u16,
    /// sing-box outbound без поля "tag" (оно ставится при сборке конфига)
    pub outbound: Value,
    /// id подписки, из которой пришёл сервер (None — добавлен вручную)
    #[serde(default)]
    pub subscription: Option<String>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Виртуальный адаптер: весь трафик ПК
    Tun,
    /// Системный прокси Windows (только программы, которые его учитывают)
    System,
    /// Только локальный прокси 127.0.0.1:порт, ничего не меняем в системе
    Proxy,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Settings {
    pub mode: Mode,
    pub mixed_port: u16,
    pub allow_lan: bool,
    /// Российские домены (.ru, .рф, .su и популярные сервисы) идут напрямую
    pub bypass_ru: bool,
    /// Локальная сеть всегда напрямую
    pub bypass_lan: bool,
    pub direct_domains: Vec<String>,
    pub proxy_domains: Vec<String>,
    /// Имена процессов, которые идут мимо прокси (steam.exe, ...)
    pub direct_processes: Vec<String>,
    pub dns_remote: String,
    pub dns_local: String,
    /// mixed | system | gvisor
    pub tun_stack: String,
    pub ipv6: bool,
    pub autostart: bool,
    pub connect_on_start: bool,
    pub log_level: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            mode: Mode::Tun,
            mixed_port: 2080,
            allow_lan: false,
            bypass_ru: false,
            bypass_lan: true,
            direct_domains: vec![],
            proxy_domains: vec![],
            direct_processes: vec![],
            dns_remote: "1.1.1.1".into(),
            dns_local: "77.88.8.8".into(),
            tun_stack: "mixed".into(),
            ipv6: false,
            autostart: false,
            connect_on_start: false,
            log_level: "info".into(),
        }
    }
}
