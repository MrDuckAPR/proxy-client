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
        }
    }
}

impl Settings {
    /// Проверить настройки перед применением. Не зависит от платформы (Windows/мобильные).
    pub fn validate(&self) -> Result<(), String> {
        if self.mixed_port < 1024 {
            return Err("Порт должен быть от 1024 до 65535".into());
        }
        Ok(())
    }
}
