//! cargo run -p vpn-core --example dump -- '<ссылка>' [tun|system|proxy] > config.json
use vpn_core::*;
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let s = parse_link(&a[1]).expect("ссылка");
    let mut set = Settings::default();
    set.mode = match a.get(2).map(|x| x.as_str()) {
        Some("system") => Mode::System,
        Some("proxy") => Mode::Proxy,
        _ => Mode::Tun,
    };
    set.bypass_ru = true;
    set.direct_processes = vec!["steam.exe".into()];
    set.direct_domains = vec!["example.org".into(), "full:a.b.c".into(), "keyword:foo".into()];
    set.proxy_domains = vec!["openai.com".into()];
    let c = build_config(&s, &set, &ConfigOptions { api_port: 9097, api_secret: "secret".into() });
    println!("{}", serde_json::to_string_pretty(&c).unwrap());
}
