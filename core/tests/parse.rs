use base64::{engine::general_purpose::STANDARD, Engine as _};
use vpn_core::*;

#[test]
fn vless_reality() {
    let l = "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBKEY&sid=ab12&type=tcp#Мой%20сервер";
    let s = parse_link(l).unwrap();
    assert_eq!(s.protocol, "vless");
    assert_eq!(s.name, "Мой сервер");
    assert_eq!(s.port, 443);
    assert_eq!(s.outbound["flow"], "xtls-rprx-vision");
    assert_eq!(s.outbound["tls"]["reality"]["public_key"], "PUBKEY");
    assert_eq!(s.outbound["tls"]["utls"]["fingerprint"], "chrome");
}

#[test]
fn vless_ws_tls() {
    let l = "vless://uuid@1.2.3.4:8443?security=tls&sni=a.com&type=ws&path=%2Fws%3Fed%3D2048&host=a.com#ws";
    let s = parse_link(l).unwrap();
    assert_eq!(s.outbound["transport"]["type"], "ws");
    assert_eq!(s.outbound["transport"]["path"], "/ws");
    assert_eq!(s.outbound["transport"]["max_early_data"], 2048);
    assert_eq!(s.outbound["transport"]["headers"]["Host"], "a.com");
}

#[test]
fn vmess_json() {
    let j = r#"{"v":"2","ps":"vm","add":"vm.example.com","port":"443","id":"uuid","aid":"0","scy":"auto","net":"ws","type":"none","host":"vm.example.com","path":"/p","tls":"tls","sni":"vm.example.com"}"#;
    let l = format!("vmess://{}", STANDARD.encode(j));
    let s = parse_link(&l).unwrap();
    assert_eq!(s.protocol, "vmess");
    assert_eq!(s.name, "vm");
    assert_eq!(s.outbound["tls"]["enabled"], true);
    assert_eq!(s.outbound["transport"]["path"], "/p");
}

#[test]
fn trojan_default_tls() {
    let s = parse_link("trojan://pass@t.example.com:443?sni=t.example.com#tr").unwrap();
    assert_eq!(s.outbound["password"], "pass");
    assert_eq!(s.outbound["tls"]["enabled"], true);
}

#[test]
fn ss_sip002_and_legacy() {
    let ui = STANDARD.encode("aes-256-gcm:secret");
    let s = parse_link(&format!("ss://{}@h.example.com:8388#ss1", ui)).unwrap();
    assert_eq!(s.outbound["method"], "aes-256-gcm");
    assert_eq!(s.outbound["password"], "secret");
    let legacy = STANDARD.encode("chacha20-ietf-poly1305:pw@9.9.9.9:1234");
    let s = parse_link(&format!("ss://{}#old", legacy)).unwrap();
    assert_eq!(s.address, "9.9.9.9");
    assert_eq!(s.port, 1234);
}

#[test]
fn hysteria2_tuic_socks() {
    let s = parse_link("hy2://pw@h.example.com:443?sni=h.example.com&obfs=salamander&obfs-password=x&insecure=1#hy").unwrap();
    assert_eq!(s.protocol, "hysteria2");
    assert_eq!(s.outbound["obfs"]["password"], "x");
    assert_eq!(s.outbound["tls"]["insecure"], true);
    let s = parse_link("tuic://uuid:pw@t.example.com:443?congestion_control=bbr&alpn=h3#tu").unwrap();
    assert_eq!(s.outbound["password"], "pw");
    let s = parse_link("socks5://user:pass@10.0.0.1:1080#sk").unwrap();
    assert_eq!(s.outbound["type"], "socks");
    assert_eq!(s.outbound["username"], "user");
}

#[test]
fn unsupported_transport_is_error() {
    let e = parse_link("vless://u@h.com:443?type=xhttp&security=tls#x").unwrap_err();
    assert!(e.contains("xhttp"));
}

#[test]
fn subscription_base64_and_plain() {
    let a = "trojan://p@a.com:443#A";
    let b = "ss://YWVzLTI1Ni1nY206cHc@b.com:1#B";
    let plain = format!("{}\n{}\n", a, b);
    assert_eq!(parse_text(&plain).servers.len(), 2);
    let enc = STANDARD.encode(&plain);
    let r = parse_text(&enc);
    assert_eq!(r.servers.len(), 2, "{:?}", r.errors);
    // дубликаты схлопываются
    assert_eq!(parse_text(&format!("{}\n{}", a, a)).servers.len(), 1);
}

#[test]
fn singbox_json_import() {
    let j = r#"{"outbounds":[{"type":"direct","tag":"d"},{"type":"trojan","tag":"T","server":"x.com","server_port":443,"password":"p"}]}"#;
    let r = parse_text(j);
    assert_eq!(r.servers.len(), 1);
    assert_eq!(r.servers[0].name, "T");
    assert!(r.servers[0].outbound.get("tag").is_none());
}

#[test]
fn subscription_url_detection() {
    assert!(is_subscription_url("https://sub.example.com/api/v1/abc123"));
    assert!(is_subscription_url("https://example.com/?token=1"));
    assert!(!is_subscription_url("http://user:pass@1.2.3.4:8080"));
    assert!(!is_subscription_url("http://1.2.3.4:8080"));
    assert!(!is_subscription_url("vless://x@y:1"));
}

#[test]
fn manual_and_bare_proxy() {
    let s = manual_proxy("socks5", "1.2.3.4", 1080, "user", "p@ss", "").unwrap();
    assert_eq!(s.outbound["type"], "socks");
    assert_eq!(s.outbound["username"], "user");
    assert_eq!(s.outbound["password"], "p@ss");
    assert_eq!(s.name, "1.2.3.4:1080");
    let s = manual_proxy("https", "h.example.com", 443, "", "", "мой").unwrap();
    assert_eq!(s.outbound["type"], "http");
    assert_eq!(s.outbound["tls"]["enabled"], true);
    assert!(manual_proxy("socks5", "", 1, "", "", "").is_err());
    assert!(manual_proxy("socks5", "a", 0, "", "", "").is_err());
    for l in [
        "1.2.3.4:1080:user:pass",
        "user:pass@1.2.3.4:1080",
        "1.2.3.4:1080@user:pass",
        "1.2.3.4\t1080\tuser\tpass",
        "1.2.3.4 1080 user pass",
        "1.2.3.4;1080;user;pass",
    ] {
        let s = parse_bare(l, "socks5").unwrap_or_else(|e| panic!("{l}: {e}"));
        assert_eq!((s.address.as_str(), s.port), ("1.2.3.4", 1080), "{l}");
        assert_eq!(s.outbound["username"], "user", "{l}");
        assert_eq!(s.outbound["password"], "pass", "{l}");
    }
    let s = parse_bare("5.6.7.8:3128", "http").unwrap();
    assert!(s.outbound.get("username").is_none());
    // пароль с двоеточием
    let s = parse_bare("1.2.3.4:1080:user:pa:ss", "socks5").unwrap();
    assert_eq!(s.outbound["password"], "pa:ss");
    assert!(parse_bare("hello world", "socks5").is_err());
    // вставка таблицей из личного кабинета, несколько строк
    let r = parse_text("1.1.1.1\t1080\tu1\tp1\n2.2.2.2\t1081\tu2\tp2\n");
    assert_eq!(r.servers.len(), 2, "{:?}", r.errors);
}

#[test]
fn https_default_port_is_kept() {
    let s = parse_link("https://u:p@proxy.example.com:443#hs").unwrap();
    assert_eq!(s.port, 443);
    let s = parse_link("http://u:p@1.2.3.4:80#h").unwrap();
    assert_eq!(s.port, 80);
}

#[test]
fn truthy_is_case_insensitive() {
    let s = parse_link("hy2://pw@h.example.com:443?insecure=TRUE#hy").unwrap();
    assert_eq!(s.outbound["tls"]["insecure"], true);
    let s = parse_link("trojan://p@t.example.com:443?allowInsecure=1#tr").unwrap();
    assert_eq!(s.outbound["tls"]["insecure"], true);
}

#[test]
fn none_transport_is_plain_tcp() {
    let s = parse_link("vless://u@h.com:443?type=none&security=tls#x").unwrap();
    assert!(s.outbound.get("transport").is_none());
    assert_eq!(s.outbound["tls"]["enabled"], true);
}

#[test]
fn settings_validate() {
    let mut s = Settings::default();
    assert!(s.validate().is_ok());
    s.mixed_port = 80;
    assert!(s.validate().is_err());

    let mut s = Settings::default();
    s.mtu = 1279;
    assert!(s.validate().is_err());
    s.mtu = 1280;
    assert!(s.validate().is_ok());
    s.mtu = 1500;
    assert!(s.validate().is_ok());
    s.mtu = 1501;
    assert!(s.validate().is_err());
}
