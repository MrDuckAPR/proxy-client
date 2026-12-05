//! vpn-core: разбор ссылок/подписок и собственный Rust-движок.
//! Не зависит от Tauri, поэтому тестируется на любой ОС.

pub mod engine;
pub mod links;
pub mod model;

pub use links::{is_subscription_url, manual_proxy, parse_bare, parse_link, parse_text, ParseReport};
pub use model::{DnsMode, Mode, Server, Settings};
