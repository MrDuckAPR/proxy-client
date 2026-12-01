//! vpn-core: разбор ссылок/подписок и генерация конфига sing-box.
//! Не зависит от Tauri, поэтому тестируется на любой ОС.

pub mod config;
pub mod links;
pub mod model;

pub use config::{build_config, ConfigOptions};
pub use links::{is_subscription_url, manual_proxy, parse_bare, parse_link, parse_text, ParseReport};
pub use model::{Mode, Server, Settings};
