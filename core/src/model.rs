use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Один сервер: JSON-описание outbound + данные для показа в списке.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Server {
    pub id: String,
    pub name: String,
    /// vless, vmess, trojan, shadowsocks, hysteria2, tuic, socks, http
    pub protocol: String,
    pub address: String,
    pub port: u16,
    /// Параметры outbound (type, server, server_port, uuid/password, tls, transport)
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

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum DnsMode {
    /// Обычный путь: direct UDP для direct-доменов, иначе TCP через прокси.
    #[default]
    Auto,
    /// DNS over TLS: шифрованный DNS, без fallback в открытый UDP.
    Dot,
    /// DNS over HTTPS: шифрованный DNS, без fallback в открытый UDP.
    Doh,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum SplitMode {
    /// Весь трафик идёт через VPN, кроме самого приложения Vela.
    #[default]
    Off,
    /// VPN только для выбранных пакетов (Android `addAllowedApplication`).
    Allow,
    /// VPN для всех, кроме выбранных пакетов (Android `addDisallowedApplication`).
    Disallow,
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
    pub autostart: bool,
    pub connect_on_start: bool,
    /// Новогоднее оформление: снег и гирлянда. Только интерфейс, на туннель не влияет.
    pub festive: bool,
    /// Kill switch: не откатываться в direct, если VPN/DNS не работает. Полный kill switch на Android требует system Always-on VPN + Block connections without VPN.
    pub kill_switch: bool,
    /// P2 health-check: перед подключением выбрать сервер с минимальной TCP-задержкой.
    pub auto_select_best: bool,
    /// Как отправлять DNS-запросы из TUN.
    pub dns_mode: DnsMode,
    /// DoT: `адрес:порт` (по умолчанию `1.1.1.1:853`); DoH: URL
    /// (по умолчанию `https://cloudflare-dns.com/dns-query`).
    pub dns_server: String,
    /// IP для подключения к DoH-серверу (чтобы не резолвить его через себя).
    pub dns_bootstrap: String,
    /// Android per-app split tunneling.
    pub split_mode: SplitMode,
    /// Android package names. Собственный пакет Vela всегда вне VPN.
    pub split_apps: Vec<String>,
    /// MTU виртуального адаптера TUN. 1500 по умолчанию; нижняя граница
    /// 1280 (минимум IPv6) помогает в сетях с фрагментацией.
    pub mtu: u16,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            mode: Mode::System,
            mixed_port: 2080,
            allow_lan: false,
            bypass_ru: false,
            bypass_lan: true,
            direct_domains: vec![],
            proxy_domains: vec![],
            autostart: false,
            connect_on_start: false,
            festive: true,
            kill_switch: false,
            auto_select_best: false,
            dns_mode: DnsMode::Auto,
            dns_server: String::new(),
            dns_bootstrap: String::new(),
            split_mode: SplitMode::Off,
            split_apps: vec![],
            mtu: 1500,
        }
    }
}

impl Settings {
    /// Проверить настройки перед применением. Не зависит от платформы (Windows/мобильные).
    pub fn validate(&self) -> Result<(), String> {
        if self.mixed_port < 1024 {
            return Err("Порт должен быть от 1024 до 65535".into());
        }
        if !(1280..=1500).contains(&self.mtu) {
            return Err("MTU должен быть от 1280 до 1500".into());
        }
        Ok(())
    }
}
