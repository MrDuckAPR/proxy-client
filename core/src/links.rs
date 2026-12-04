use crate::model::Server;
use base64::{engine::general_purpose as b64, Engine as _};
use percent_encoding::percent_decode_str;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use url::Url;

type Q = HashMap<String, String>;

#[derive(Debug, Default)]
pub struct ParseReport {
    pub servers: Vec<Server>,
    pub errors: Vec<String>,
}

// ───────────────────────── общие помощники ─────────────────────────

fn fnv(s: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{:016x}", h)
}

fn dec(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

fn mk(protocol: &str, name: String, addr: &str, port: u16, outbound: Value) -> Server {
    let id = fnv(&format!("{}|{}", protocol, outbound));
    let name = if name.trim().is_empty() {
        format!("{}:{}", addr, port)
    } else {
        name.trim().to_string()
    };
    Server {
        id,
        name,
        protocol: protocol.into(),
        address: addr.into(),
        port,
        outbound,
        subscription: None,
    }
}

fn query(u: &Url) -> Q {
    u.query_pairs().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

fn get<'a>(q: &'a Q, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| q.get(*k))
        .map(|s| s.as_str())
        .filter(|s| !s.is_empty())
}

fn truthy(v: Option<&str>) -> bool {
    match v {
        Some(s) => s == "1" || s.eq_ignore_ascii_case("true"),
        None => false,
    }
}

fn url_host(u: &Url) -> Result<(String, u16), String> {
    let host = u
        .host_str()
        .ok_or("в ссылке нет адреса сервера")?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = u.port_or_known_default().ok_or("в ссылке нет порта")?;
    Ok((host, port))
}

fn name_of(u: &Url) -> String {
    u.fragment().map(dec).unwrap_or_default()
}

fn list(s: &str) -> Vec<String> {
    s.split(',')
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

// ───────────────────────── TLS и транспорт ─────────────────────────

fn tls_block(q: &Q, host: &str, default_on: bool) -> Result<Option<Value>, String> {
    let security = get(q, &["security"]).unwrap_or(if default_on { "tls" } else { "none" });
    if security == "none" {
        return Ok(None);
    }
    let sni = get(q, &["sni", "peer", "serverName"])
        .or_else(|| get(q, &["host"]))
        .unwrap_or(host);
    let mut t = Map::new();
    t.insert("enabled".into(), json!(true));
    t.insert("server_name".into(), json!(sni));
    if truthy(get(q, &["allowInsecure", "insecure", "allow_insecure"])) {
        t.insert("insecure".into(), json!(true));
    }
    if let Some(a) = get(q, &["alpn"]) {
        t.insert("alpn".into(), json!(list(&dec(a))));
    }
    let fp = get(q, &["fp", "fingerprint"]);
    if security == "reality" {
        let pbk = get(q, &["pbk", "publicKey"]).ok_or("Reality: нет параметра pbk")?;
        t.insert(
            "reality".into(),
            json!({
                "enabled": true,
                "public_key": pbk,
                "short_id": get(q, &["sid", "shortId"]).unwrap_or("")
            }),
        );
        t.insert(
            "utls".into(),
            json!({"enabled": true, "fingerprint": fp.unwrap_or("chrome")}),
        );
    } else if let Some(fp) = fp {
        t.insert("utls".into(), json!({"enabled": true, "fingerprint": fp}));
    }
    Ok(Some(Value::Object(t)))
}

fn transport_block(q: &Q, net: &str) -> Result<Option<Value>, String> {
    let path = get(q, &["path"]).map(dec);
    let host = get(q, &["host"]).map(dec);
    match net {
        "" | "tcp" | "raw" | "none" => Ok(None),
        "ws" | "websocket" => {
            let mut p = path.unwrap_or_else(|| "/".into());
            let mut t = Map::new();
            t.insert("type".into(), json!("ws"));
            if let Some((base, ed)) = p.split_once("?ed=") {
                if let Ok(n) = ed.parse::<u32>() {
                    t.insert("max_early_data".into(), json!(n));
                    t.insert("early_data_header_name".into(), json!("Sec-WebSocket-Protocol"));
                }
                p = base.to_string();
            }
            t.insert("path".into(), json!(p));
            if let Some(h) = host {
                t.insert("headers".into(), json!({ "Host": h }));
            }
            Ok(Some(Value::Object(t)))
        }
        "grpc" => {
            let name = get(q, &["serviceName", "service_name"])
                .map(dec)
                .or(path)
                .unwrap_or_default();
            Ok(Some(json!({"type": "grpc", "service_name": name})))
        }
        "h2" | "http" => {
            let mut t = json!({"type": "http", "path": path.unwrap_or_else(|| "/".into())});
            if let Some(h) = host {
                t["host"] = json!(list(&h));
            }
            Ok(Some(t))
        }
        "httpupgrade" => {
            let mut t = json!({"type": "httpupgrade", "path": path.unwrap_or_else(|| "/".into())});
            if let Some(h) = host {
                t["host"] = json!(h);
            }
            Ok(Some(t))
        }
        other => Err(format!(
            "неизвестный транспорт «{}» (поддерживаются tcp, ws, grpc, http, httpupgrade)",
            other
        )),
    }
}

fn finish(mut ob: Value, tls: Option<Value>, transport: Option<Value>) -> Value {
    if let Some(t) = tls {
        ob["tls"] = t;
    }
    if let Some(t) = transport {
        ob["transport"] = t;
    }
    ob
}

// ───────────────────────── протоколы ─────────────────────────

fn parse_vless(link: &str) -> Result<Server, String> {
    let u = Url::parse(link).map_err(|e| format!("vless: {e}"))?;
    let (host, port) = url_host(&u)?;
    let q = query(&u);
    let uuid = dec(u.username());
    if uuid.is_empty() {
        return Err("vless: нет UUID".into());
    }
    let net = get(&q, &["type"]).unwrap_or("tcp");
    let mut ob = json!({
        "type": "vless", "server": host, "server_port": port,
        "uuid": uuid, "packet_encoding": "xudp"
    });
    if let Some(f) = get(&q, &["flow"]) {
        ob["flow"] = json!(f);
    }
    let ob = finish(ob, tls_block(&q, &host, false)?, transport_block(&q, net)?);
    Ok(mk("vless", name_of(&u), &host, port, ob))
}

fn vstr(v: &Value, k: &str) -> String {
    match v.get(k) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let trimmed = cleaned.trim_end_matches('=');
    b64::STANDARD_NO_PAD
        .decode(trimmed)
        .or_else(|_| b64::URL_SAFE_NO_PAD.decode(trimmed))
        .ok()
}

fn parse_vmess(link: &str) -> Result<Server, String> {
    let body = link.trim_start_matches("vmess://");
    let raw = b64_decode(body.split('#').next().unwrap_or(body)).ok_or("vmess: не удалось раскодировать base64")?;
    let v: Value = serde_json::from_slice(&raw).map_err(|e| format!("vmess: неверный JSON ({e})"))?;
    let host = vstr(&v, "add");
    let port: u16 = vstr(&v, "port").parse().map_err(|_| "vmess: неверный порт")?;
    if host.is_empty() {
        return Err("vmess: нет адреса".into());
    }
    let net = {
        let n = vstr(&v, "net");
        if n.is_empty() { "tcp".to_string() } else { n }
    };
    let mut q: Q = HashMap::new();
    q.insert("host".into(), vstr(&v, "host"));
    q.insert("path".into(), vstr(&v, "path"));
    if net == "grpc" {
        q.insert("serviceName".into(), vstr(&v, "path"));
    }
    q.insert("sni".into(), vstr(&v, "sni"));
    q.insert("alpn".into(), vstr(&v, "alpn"));
    q.insert("fp".into(), vstr(&v, "fp"));
    q.insert("security".into(), if vstr(&v, "tls") == "tls" { "tls".into() } else { "none".into() });
    let scy = {
        let s = vstr(&v, "scy");
        if s.is_empty() { "auto".to_string() } else { s }
    };
    let ob = json!({
        "type": "vmess", "server": host, "server_port": port,
        "uuid": vstr(&v, "id"), "security": scy,
        "alter_id": vstr(&v, "aid").parse::<u32>().unwrap_or(0),
        "packet_encoding": "xudp"
    });
    let ob = finish(ob, tls_block(&q, &host, false)?, transport_block(&q, &net)?);
    Ok(mk("vmess", vstr(&v, "ps"), &host, port, ob))
}

fn parse_trojan(link: &str) -> Result<Server, String> {
    let u = Url::parse(link).map_err(|e| format!("trojan: {e}"))?;
    let (host, port) = url_host(&u)?;
    let q = query(&u);
    let net = get(&q, &["type"]).unwrap_or("tcp");
    let ob = json!({
        "type": "trojan", "server": host, "server_port": port,
        "password": dec(u.username())
    });
    let ob = finish(ob, tls_block(&q, &host, true)?, transport_block(&q, net)?);
    Ok(mk("trojan", name_of(&u), &host, port, ob))
}

fn parse_ss(link: &str) -> Result<Server, String> {
    let rest = link.trim_start_matches("ss://");
    let (rest, frag) = rest.split_once('#').unwrap_or((rest, ""));
    let (main, query_str) = rest.split_once('?').unwrap_or((rest, ""));
    let main = main.trim_end_matches('/');

    // SIP002: userinfo@host:port; старый формат: base64(method:pass@host:port)
    let (userinfo, hostport) = if let Some(i) = main.rfind('@') {
        (dec(&main[..i]), main[i + 1..].to_string())
    } else {
        let d = b64_decode(main).ok_or("ss: не удалось раскодировать ссылку")?;
        let d = String::from_utf8_lossy(&d).into_owned();
        let i = d.rfind('@').ok_or("ss: неверный формат")?;
        (d[..i].to_string(), d[i + 1..].to_string())
    };
    let userinfo = if userinfo.contains(':') {
        userinfo
    } else {
        let d = b64_decode(&userinfo).ok_or("ss: не удалось раскодировать метод и пароль")?;
        String::from_utf8_lossy(&d).into_owned()
    };
    let (method, password) = userinfo.split_once(':').ok_or("ss: нет метода или пароля")?;
    let i = hostport.rfind(':').ok_or("ss: нет порта")?;
    let host = hostport[..i].trim_matches(|c| c == '[' || c == ']').to_string();
    let port: u16 = hostport[i + 1..].trim_end_matches('/').parse().map_err(|_| "ss: неверный порт")?;

    let mut ob = json!({
        "type": "shadowsocks", "server": host, "server_port": port,
        "method": method, "password": password
    });
    let q: Q = Url::parse(&format!("x://h/?{}", query_str))
        .map(|u| query(&u))
        .unwrap_or_default();
    if let Some(p) = get(&q, &["plugin"]) {
        let p = dec(p);
        let (pname, opts) = p.split_once(';').unwrap_or((p.as_str(), ""));
        let pname = match pname {
            "simple-obfs" | "obfs-local" => "obfs-local",
            other => other,
        };
        ob["plugin"] = json!(pname);
        ob["plugin_opts"] = json!(opts);
    }
    Ok(mk("shadowsocks", dec(frag), &host, port, ob))
}

fn parse_hy2(link: &str) -> Result<Server, String> {
    let link = link.replacen("hy2://", "hysteria2://", 1);
    let u = Url::parse(&link).map_err(|e| format!("hysteria2: {e}"))?;
    let q = query(&u);
    let host = u.host_str().ok_or("hysteria2: нет адреса")?.trim_matches(|c| c == '[' || c == ']').to_string();
    let port = u.port().unwrap_or(443);
    let password = if let Some(p) = u.password() {
        format!("{}:{}", dec(u.username()), dec(p))
    } else {
        dec(u.username())
    };
    let mut ob = json!({
        "type": "hysteria2", "server": host, "server_port": port, "password": password
    });
    if let Some(m) = get(&q, &["mport"]) {
        ob["server_ports"] = json!(list(&m.replace('-', ":")));
        ob.as_object_mut().unwrap().remove("server_port");
    }
    if let Some(o) = get(&q, &["obfs"]) {
        ob["obfs"] = json!({"type": o, "password": get(&q, &["obfs-password"]).unwrap_or("")});
    }
    for (k, out) in [("up", "up_mbps"), ("down", "down_mbps")] {
        if let Some(n) = get(&q, &[k]).and_then(|s| s.trim_end_matches(|c: char| c.is_alphabetic()).trim().parse::<u32>().ok()) {
            ob[out] = json!(n);
        }
    }
    let mut tls = json!({
        "enabled": true,
        "server_name": get(&q, &["sni"]).unwrap_or(&host),
        "insecure": truthy(get(&q, &["insecure", "allowInsecure"]))
    });
    if let Some(a) = get(&q, &["alpn"]) {
        tls["alpn"] = json!(list(&dec(a)));
    }
    ob["tls"] = tls;
    Ok(mk("hysteria2", name_of(&u), &host, port, ob))
}

fn parse_tuic(link: &str) -> Result<Server, String> {
    let u = Url::parse(link).map_err(|e| format!("tuic: {e}"))?;
    let (host, port) = url_host(&u)?;
    let q = query(&u);
    let mut tls = json!({
        "enabled": true,
        "server_name": get(&q, &["sni"]).unwrap_or(&host),
        "insecure": truthy(get(&q, &["allow_insecure", "allowInsecure", "insecure"]))
    });
    tls["alpn"] = json!(list(&dec(get(&q, &["alpn"]).unwrap_or("h3"))));
    let ob = json!({
        "type": "tuic", "server": host, "server_port": port,
        "uuid": dec(u.username()), "password": dec(u.password().unwrap_or("")),
        "congestion_control": get(&q, &["congestion_control"]).unwrap_or("bbr"),
        "udp_relay_mode": get(&q, &["udp_relay_mode"]).unwrap_or("native"),
        "tls": tls
    });
    Ok(mk("tuic", name_of(&u), &host, port, ob))
}

fn parse_plain(link: &str, scheme: &str) -> Result<Server, String> {
    let u = Url::parse(link).map_err(|e| format!("{scheme}: {e}"))?;
    let (host, port) = url_host(&u)?;
    let mut ob = if scheme.starts_with("socks") {
        json!({"type": "socks", "version": "5", "server": host, "server_port": port})
    } else {
        json!({"type": "http", "server": host, "server_port": port})
    };
    if !u.username().is_empty() {
        ob["username"] = json!(dec(u.username()));
        ob["password"] = json!(dec(u.password().unwrap_or("")));
    }
    if scheme == "https" {
        ob["tls"] = json!({"enabled": true, "server_name": host});
    }
    let proto = if scheme.starts_with("socks") { "socks" } else { "http" };
    Ok(mk(proto, name_of(&u), &host, port, ob))
}

/// Разобрать одну ссылку.
pub fn parse_link(link: &str) -> Result<Server, String> {
    let link = link.trim();
    let scheme = link.split("://").next().unwrap_or("").to_lowercase();
    match scheme.as_str() {
        "vless" => parse_vless(link),
        "vmess" => parse_vmess(link),
        "trojan" => parse_trojan(link),
        "ss" => parse_ss(link),
        "hysteria2" | "hy2" => parse_hy2(link),
        "tuic" => parse_tuic(link),
        "socks" | "socks5" | "socks5h" | "http" | "https" => parse_plain(link, &scheme),
        "happ" => Err("зашифрованная ссылка Happ (happ://crypt…) не читается; возьмите у провайдера обычную ссылку подписки".into()),
        other => Err(format!("протокол «{other}» не поддерживается")),
    }
}

// ───────────────────────── текст, подписки, JSON ─────────────────────────

const OB_TYPES: &[&str] = &[
    "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "socks", "http", "wireguard", "anytls", "shadowtls", "ssh",
];

fn from_singbox_json(v: &Value, rep: &mut ParseReport) {
    let items: Vec<&Value> = if let Some(a) = v.get("outbounds").and_then(|x| x.as_array()) {
        a.iter().collect()
    } else if let Some(a) = v.as_array() {
        a.iter().collect()
    } else {
        vec![v]
    };
    for o in items {
        let t = o.get("type").and_then(|x| x.as_str()).unwrap_or("");
        if !OB_TYPES.contains(&t) {
            continue;
        }
        let mut ob = o.clone();
        let name = ob.get("tag").and_then(|x| x.as_str()).unwrap_or("").to_string();
        if let Some(m) = ob.as_object_mut() {
            m.remove("tag");
        }
        let host = o.get("server").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let port = o.get("server_port").and_then(|x| x.as_u64()).unwrap_or(0) as u16;
        rep.servers.push(mk(t, name, &host, port, ob));
    }
    if rep.servers.is_empty() {
        rep.errors.push("в JSON нет подходящих outbound-ов".into());
    }
}

fn looks_like_links(s: &str) -> bool {
    s.lines().any(|l| l.trim().contains("://"))
}

/// Принимает ссылку, список ссылок, base64-подписку или sing-box JSON.
pub fn parse_text(input: &str) -> ParseReport {
    let mut rep = ParseReport::default();
    let text = input.trim().trim_start_matches('\u{feff}');
    if text.is_empty() {
        rep.errors.push("пусто".into());
        return rep;
    }
    if text.starts_with('{') || text.starts_with('[') {
        match serde_json::from_str::<Value>(text) {
            Ok(v) => from_singbox_json(&v, &mut rep),
            Err(e) => rep.errors.push(format!("неверный JSON: {e}")),
        }
        return rep;
    }
    let decoded;
    let body: &str = if looks_like_links(text) {
        text
    } else if let Some(d) = b64_decode(text) {
        decoded = String::from_utf8_lossy(&d).into_owned();
        &decoded
    } else {
        text
    };
    let mut seen = std::collections::HashSet::new();
    // одна ссылка на строку (в имени допускаются пробелы);
    // если в строке несколько ссылок подряд — делим по пробелам
    let mut tokens: Vec<String> = Vec::new();
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.matches("://").count() > 1 {
            tokens.extend(line.split_whitespace().map(|t| t.to_string()));
        } else {
            tokens.push(line.to_string());
        }
    }
    for tok in tokens.iter().map(|t| t.as_str()) {
        if tok.starts_with('#') {
            continue;
        }
        if !tok.contains("://") {
            match parse_bare(tok, "socks5") {
                Ok(s) => {
                    if seen.insert(s.id.clone()) {
                        rep.servers.push(s);
                    }
                }
                Err(e) => rep.errors.push(e),
            }
            continue;
        }
        match parse_link(tok) {
            Ok(s) => {
                if seen.insert(s.id.clone()) {
                    rep.servers.push(s);
                }
            }
            Err(e) => rep.errors.push(format!("{}: {}", short(tok), e)),
        }
    }
    rep
}

fn short(s: &str) -> String {
    let t: String = s.chars().take(40).collect();
    if s.chars().count() > 40 { format!("{t}…") } else { t }
}

/// Похоже ли на ссылку подписки (а не на HTTP-прокси вида http://user:pass@host:port).
pub fn is_subscription_url(s: &str) -> bool {
    let s = s.trim();
    if s.contains(char::is_whitespace) || !(s.starts_with("http://") || s.starts_with("https://")) {
        return false;
    }
    match Url::parse(s) {
        Ok(u) => {
            let has_path = u.path().len() > 1 || u.query().is_some();
            u.username().is_empty() && has_path
        }
        Err(_) => false,
    }
}

/// Прокси, введённый руками: адрес, порт, логин, пароль.
/// kind: "socks5" | "http" | "https"
pub fn manual_proxy(kind: &str, host: &str, port: u16, user: &str, pass: &str, name: &str) -> Result<Server, String> {
    let host = host.trim().trim_matches(|c| c == '[' || c == ']');
    if host.is_empty() {
        return Err("Укажите адрес сервера".into());
    }
    if port == 0 {
        return Err("Укажите порт от 1 до 65535".into());
    }
    let socks = !matches!(kind, "http" | "https");
    let mut ob = if socks {
        json!({"type": "socks", "version": "5", "server": host, "server_port": port})
    } else {
        json!({"type": "http", "server": host, "server_port": port})
    };
    if !user.is_empty() {
        ob["username"] = json!(user);
        ob["password"] = json!(pass);
    }
    if kind == "https" {
        ob["tls"] = json!({"enabled": true, "server_name": host});
    }
    Ok(mk(if socks { "socks" } else { "http" }, name.to_string(), host, port, ob))
}

fn host_port(s: &str) -> Option<(String, u16)> {
    let (h, p) = s.trim().rsplit_once(':')?;
    let port: u16 = p.trim().parse().ok().filter(|p| *p > 0)?;
    let h = h.trim().trim_matches(|c| c == '[' || c == ']');
    if h.is_empty() || h.contains(char::is_whitespace) || h.contains('@') {
        return None;
    }
    Some((h.to_string(), port))
}

/// Строка без схемы: `ip:port:login:pass`, `ip:port`, `login:pass@ip:port`,
/// `ip:port@login:pass` или поля через пробел/табуляцию/запятую/точку с запятой.
pub fn parse_bare(line: &str, kind: &str) -> Result<Server, String> {
    let l = line.trim();
    let bad = || format!("«{}» не похоже на адрес прокси", short(l));
    let split_cred = |c: &str| -> (String, String) {
        match c.split_once(':') {
            Some((u, p)) => (u.to_string(), p.to_string()),
            None => (c.to_string(), String::new()),
        }
    };
    if let Some((a, b)) = l.rsplit_once('@') {
        let (hp, cred) = if let Some(hp) = host_port(b) { (hp, a) } else if let Some(hp) = host_port(a) { (hp, b) } else { return Err(bad()) };
        let (u, p) = split_cred(cred);
        return manual_proxy(kind, &hp.0, hp.1, &u, &p, "");
    }
    let toks: Vec<&str> = l.split(|c: char| c.is_whitespace() || c == ';' || c == ',').filter(|t| !t.is_empty()).collect();
    if toks.len() >= 2 {
        let port: u16 = toks[1].parse().ok().filter(|p| *p > 0).ok_or_else(bad)?;
        let user = toks.get(2).copied().unwrap_or("");
        let pass = toks.get(3..).map(|r| r.join(" ")).unwrap_or_default();
        return manual_proxy(kind, toks[0], port, user, &pass, "");
    }
    let parts: Vec<&str> = l.splitn(4, ':').collect();
    if parts.len() >= 2 {
        if let Some(port) = parts[1].trim().parse::<u16>().ok().filter(|p| *p > 0) {
            return manual_proxy(kind, parts[0], port, parts.get(2).copied().unwrap_or(""), parts.get(3).copied().unwrap_or(""), "");
        }
    }
    Err(bad())
}
