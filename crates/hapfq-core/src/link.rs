//! 分享链接解析：按 scheme 分发，
//! 每种协议一个独立解析函数，新增协议只加一个函数，不动主流程。
//! 解析失败返回 anyhow::Error，调用方决定跳过还是报错（订阅导入时跳过单条）。

use crate::node::{normalize_network, Node, Protocol};
use anyhow::{anyhow, Context, Result};
use base64::Engine as _;
use url::Url;

pub fn parse_link(link: &str) -> Result<Node> {
    let link = link.trim();
    let scheme = link.split("://").next().unwrap_or("").to_lowercase();
    match scheme.as_str() {
        "vmess" => parse_vmess(link),
        "vless" => parse_vless(link),
        "trojan" => parse_trojan(link),
        "ss" => parse_ss(link),
        "socks" | "socks5" => parse_socks(link),
        "http" | "https" => parse_http(link),
        "hysteria2" | "hy2" => parse_hysteria2(link),
        "tuic" => parse_tuic(link),
        "anytls" => parse_anytls(link),
        "juicity" => parse_juicity(link),
        "wg" | "wireguard" => parse_wireguard(link),
        other => Err(anyhow!("不支持的协议: {other}")),
    }
}

fn b64_decode(s: &str) -> Result<Vec<u8>> {
    // 订阅/链接里常用无 padding 的 URL-safe base64，先补齐再解
    let mut s = s.replace('-', "+").replace('_', "/");
    while s.len() % 4 != 0 {
        s.push('=');
    }
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .context("base64 解码失败")
}

fn remark(url: &Url) -> String {
    pct_decode(url.fragment().unwrap_or(""))
}

fn parse_vmess(link: &str) -> Result<Node> {
    let payload = link.strip_prefix("vmess://").unwrap_or(link);
    let json: serde_json::Value =
        serde_json::from_slice(&b64_decode(payload)?).context("vmess 不是合法 JSON")?;
    let get = |k: &str| json.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let get_num = |k: &str| -> u64 {
        json.get(k).and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok()))).unwrap_or(0)
    };
    let port: u16 = get_num("port") as u16;
    Ok(Node {
        name: non_empty(get("ps"), format!("{}:{}", get("add"), port)),
        protocol: Protocol::Vmess,
        address: get("add"),
        port,
        credential: get("id"),
        method: get("scy"),
        network: normalize_network(&get("net")),
        tls: get("tls") == "tls",
        security: if get("tls") == "tls" { "tls".into() } else { String::new() },
        sni: get("sni"),
        path: get("path"),
        host: get("host"),
        group: String::new(),
        alter_id: get_num("aid") as u16,
        ..Default::default()
    })
}

fn url_parse(link: &str) -> Result<Url> {
    Url::parse(link).context("URL 解析失败")
}

fn query(url: &Url, key: &str) -> String {
    url.query_pairs().find(|(k, _)| k == key).map(|(_, v)| v.to_string()).unwrap_or_default()
}

/// URL userinfo 是百分号编码的原始串，密码含特殊字符时必须解码再用
pub(crate) fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn insecure(url: &Url) -> bool {
    matches!(query(url, "allowInsecure").as_str(), "1" | "true")
        || matches!(query(url, "insecure").as_str(), "1" | "true")
        || matches!(query(url, "skip-cert-verify").as_str(), "1" | "true")
}

fn parse_vless(link: &str) -> Result<Node> {
    let url = url_parse(link)?;
    let security = query(&url, "security");
    // grpc 的 serviceName 存在 path 语义位；xhttp 的 path 同理
    let mut path = query(&url, "path");
    if path.is_empty() {
        path = query(&url, "serviceName");
    }
    Ok(Node {
        name: non_empty(remark(&url), format!("{}:{}", host(&url), url.port().unwrap_or(0))),
        protocol: Protocol::Vless,
        address: host(&url),
        port: url.port().unwrap_or(443),
        credential: pct_decode(url.username()),
        method: String::new(),
        network: normalize_network(&query(&url, "type")),
        tls: security == "tls" || security == "reality",
        sni: query(&url, "sni"),
        path,
        host: query(&url, "host"),
        group: String::new(),
        security,
        flow: query(&url, "flow"),
        public_key: query(&url, "pbk"),
        short_id: query(&url, "sid"),
        fingerprint: query(&url, "fp"),
        allow_insecure: insecure(&url),
        mode: query(&url, "mode"),
        ..Default::default()
    })
}

fn parse_trojan(link: &str) -> Result<Node> {
    let url = url_parse(link)?;
    let security_q = query(&url, "security");
    let security = if security_q == "reality" { "reality".to_string() } else { "tls".to_string() };
    let mut path = query(&url, "path");
    if path.is_empty() {
        path = query(&url, "serviceName");
    }
    Ok(Node {
        name: non_empty(remark(&url), format!("{}:{}", host(&url), url.port().unwrap_or(0))),
        protocol: Protocol::Trojan,
        address: host(&url),
        port: url.port().unwrap_or(443),
        credential: pct_decode(url.username()),
        method: String::new(),
        network: normalize_network(&query(&url, "type")),
        tls: true,
        sni: {
            let s = query(&url, "sni");
            if s.is_empty() { query(&url, "peer") } else { s }
        },
        path,
        host: query(&url, "host"),
        group: String::new(),
        security,
        fingerprint: query(&url, "fp"),
        public_key: query(&url, "pbk"),
        short_id: query(&url, "sid"),
        allow_insecure: insecure(&url),
        ..Default::default()
    })
}

fn parse_ss(link: &str) -> Result<Node> {
    // ss://base64(method:password)@host:port#name ，也兼容明文 method:password@…
    let rest = link.strip_prefix("ss://").unwrap_or(link);
    // 旧格式：ss://base64(method:password@host:port)#name，整段编码、无字面 @
    let rest_owned;
    let rest = if !rest.contains('@') {
        let (b64part, frag) = rest.split_once('#').unwrap_or((rest, ""));
        let decoded = String::from_utf8(b64_decode(b64part)?).context("ss 旧格式解码不是 UTF-8")?;
        rest_owned = if frag.is_empty() { decoded } else { format!("{decoded}#{frag}") };
        &rest_owned
    } else {
        rest
    };
    if rest.contains("plugin=") {
        return Err(anyhow!("ss plugin（obfs 等）暂不支持：Xray 原生不支持插件，请换无插件节点或等 sing-box 核心"));
    }
    let (userinfo_b64, after) = match rest.split_once('@') {
        Some((a, b)) => (a.to_string(), b.to_string()),
        None => return Err(anyhow!("ss 链接缺少 @")),
    };
    let userinfo = if userinfo_b64.contains(':') {
        userinfo_b64.clone()
    } else {
        String::from_utf8(b64_decode(&userinfo_b64)?).context("ss userinfo 不是 UTF-8")?
    };
    let (method, password) = userinfo.split_once(':').unwrap_or((userinfo.as_str(), ""));
    // after 可能是 host:port#name
    let after_url = format!("ss://{after}");
    let url = url_parse(&after_url)?;
    Ok(Node {
        name: non_empty(remark(&url), format!("{}:{}", host(&url), url.port().unwrap_or(0))),
        protocol: Protocol::Shadowsocks,
        address: host(&url),
        port: url.port().unwrap_or(0),
        credential: password.to_string(),
        method: method.to_string(),
        network: "tcp".into(),
        tls: false,
        sni: String::new(),
        path: String::new(),
        host: String::new(),
        group: String::new(),
        ..Default::default()
    })
}

fn parse_socks(link: &str) -> Result<Node> {
    let url = url_parse(link)?;
    Ok(Node {
        name: non_empty(remark(&url), format!("{}:{}", host(&url), url.port().unwrap_or(1080))),
        protocol: Protocol::Socks,
        address: host(&url),
        port: url.port().unwrap_or(1080),
        credential: pct_decode(url.password().unwrap_or("")),
        method: String::new(),
        network: "tcp".into(),
        tls: false,
        sni: String::new(),
        path: String::new(),
        host: String::new(),
        group: String::new(),
        username: pct_decode(url.username()),
        ..Default::default()
    })
}

fn parse_http(link: &str) -> Result<Node> {
    let url = url_parse(link)?;
    Ok(Node {
        name: non_empty(remark(&url), format!("{}:{}", host(&url), url.port().unwrap_or(8080))),
        protocol: Protocol::Http,
        address: host(&url),
        port: url.port().unwrap_or(8080),
        credential: pct_decode(url.password().unwrap_or("")),
        method: String::new(),
        network: "tcp".into(),
        tls: link.starts_with("https://"),
        sni: String::new(),
        path: String::new(),
        host: String::new(),
        group: String::new(),
        username: pct_decode(url.username()),
        ..Default::default()
    })
}

fn parse_hysteria2(link: &str) -> Result<Node> {
    // hysteria2://password@host:port?obfs=salamander&obfs-password=...&sni=...&insecure=1#name
    let url = url_parse(link)?;
    Ok(Node {
        name: non_empty(remark(&url), format!("{}:{}", host(&url), url.port().unwrap_or(443))),
        protocol: Protocol::Hysteria2,
        address: host(&url),
        port: url.port().unwrap_or(443),
        credential: {
            let pw = url.password().unwrap_or("");
            if pw.is_empty() { pct_decode(url.username()) } else { pct_decode(pw) }
        },
        method: String::new(),
        network: "udp".into(),
        tls: true,
        security: "tls".into(),
        sni: query(&url, "sni"),
        path: String::new(),
        host: String::new(),
        group: String::new(),
        allow_insecure: insecure(&url),
        fingerprint: query(&url, "fp"),
        obfs: query(&url, "obfs"),
        obfs_password: query(&url, "obfs-password"),
        ..Default::default()
    })
}

fn parse_tuic(link: &str) -> Result<Node> {
    // tuic://uuid:password@host:port?congestion_control=bbr&udp_relay_mode=native&sni=...&allow_insecure=1#name
    // tuic 的 uuid 存 username 字段，credential 存 password（见 node.rs 注释）
    let url = url_parse(link)?;
    let (username, credential) = match url.password() {
        Some(pw) if !pw.is_empty() => (pct_decode(url.username()), pct_decode(pw)),
        // 无密码段的老链接：整段当 uuid
        _ => (pct_decode(url.username()), String::new()),
    };
    Ok(Node {
        name: non_empty(remark(&url), format!("{}:{}", host(&url), url.port().unwrap_or(443))),
        protocol: Protocol::Tuic,
        address: host(&url),
        port: url.port().unwrap_or(443),
        credential,
        username,
        method: String::new(),
        network: "udp".into(),
        tls: true,
        security: "tls".into(),
        sni: query(&url, "sni"),
        path: String::new(),
        host: String::new(),
        group: String::new(),
        allow_insecure: insecure(&url) || query(&url, "allow_insecure") == "1",
        congestion_control: {
            let c = query(&url, "congestion_control");
            if c.is_empty() { query(&url, "congestion-controller") } else { c }
        },
        udp_relay_mode: query(&url, "udp_relay_mode"),
        ..Default::default()
    })
}

fn parse_anytls(link: &str) -> Result<Node> {
    // anytls://password@host:port?sni=...&insecure=1#name
    let url = url_parse(link)?;
    let password = url.password().map(|p| p.to_string()).filter(|p| !p.is_empty()).unwrap_or_else(|| url.username().to_string());
    Ok(Node {
        name: non_empty(remark(&url), format!("{}:{}", host(&url), url.port().unwrap_or(443))),
        protocol: Protocol::Anytls,
        address: host(&url),
        port: url.port().unwrap_or(443),
        credential: password,
        network: "tcp".into(),
        tls: true,
        sni: query(&url, "sni"),
        security: "tls".into(),
        fingerprint: query(&url, "fp"),
        allow_insecure: insecure(&url),
        ..Default::default()
    })
}

fn parse_juicity(link: &str) -> Result<Node> {
    // juicity://uuid:password@host:port?congestion_control=bbr&sni=...#name
    let url = url_parse(link)?;
    Ok(Node {
        name: non_empty(remark(&url), format!("{}:{}", host(&url), url.port().unwrap_or(443))),
        protocol: Protocol::Juicity,
        address: host(&url),
        port: url.port().unwrap_or(443),
        credential: pct_decode(url.password().unwrap_or("")),
        username: pct_decode(url.username()),
        network: "udp".into(),
        tls: true,
        sni: query(&url, "sni"),
        security: "tls".into(),
        allow_insecure: query(&url, "allow_insecure") == "1" || query(&url, "insecure") == "1",
        congestion_control: {
            let c = query(&url, "congestion_control");
            if c.is_empty() { query(&url, "congestion-controller") } else { c }
        },
        cert_pin: query(&url, "pinned_certchain_sha256"),
        ..Default::default()
    })
}

fn parse_wireguard(link: &str) -> Result<Node> {
    // wg://<privateKey>@<host>:<port>?publicKey=..&address=172.16.0.2/32&mtu=1280&reserved=1,2,3&presharedKey=..#名称
    // privateKey 是 base64（含 +/=），在 userinfo 里通常百分号编码，必须解码
    let url = url_parse(link)?;
    let private_key = pct_decode(url.username());
    if private_key.is_empty() {
        return Err(anyhow!("wg 链接缺少私钥（@ 前的 privateKey）"));
    }
    let public_key = {
        let k = query(&url, "publicKey");
        if k.is_empty() { query(&url, "publickey") } else { k }
    };
    if public_key.is_empty() {
        return Err(anyhow!("wg 链接缺少 publicKey 参数"));
    }
    let address = query(&url, "address");
    if address.is_empty() {
        return Err(anyhow!("wg 链接缺少 address 参数（本机隧道地址）"));
    }
    Ok(Node {
        name: non_empty(remark(&url), format!("{}:{}", host(&url), url.port().unwrap_or(51820))),
        protocol: Protocol::Wireguard,
        address: host(&url),
        port: url.port().unwrap_or(51820),
        network: "udp".into(),
        wg_private_key: private_key,
        wg_public_key: public_key,
        wg_address: address,
        wg_mtu: query(&url, "mtu").parse().unwrap_or(0),
        wg_reserved: query(&url, "reserved"),
        wg_preshared_key: {
            let k = query(&url, "presharedKey");
            if k.is_empty() { query(&url, "preSharedKey") } else { k }
        },
        ..Default::default()
    })
}

fn host(url: &Url) -> String {
    url.host_str().unwrap_or("").to_string()
}

fn non_empty(s: String, fallback: String) -> String {
    if s.trim().is_empty() { fallback } else { s }
}

/// 百分号编码：只保留 RFC 3986 unreserved（A-Za-z0-9-._~），其余全编码。
/// userinfo / query 值 / fragment 共用，保证生成链接能被 parse_link 原样读回。
fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(b as char),
            _ => out += &format!("%{b:02X}"),
        }
    }
    out
}

/// IPv6 地址进 URL 必须加方括号
fn hostport(node: &Node) -> String {
    if node.address.contains(':') && !node.address.starts_with('[') {
        format!("[{}]:{}", node.address, node.port)
    } else {
        format!("{}:{}", node.address, node.port)
    }
}

fn frag(node: &Node) -> String {
    if node.name.is_empty() { String::new() } else { format!("#{}", pct_encode(&node.name)) }
}

/// 节点 → 分享链接序列化（parse_link 的逆操作）。不支持的协议（Unknown）返回 None。
/// 目标：parse_link(node_to_link(n)) 与 n 的关键字段一致（单测往返锁死）。
pub fn node_to_link(node: &Node) -> Option<String> {
    let hp = hostport(node);
    let f = frag(node);
    let link = match node.protocol {
        Protocol::Vmess => {
            let json = serde_json::json!({
                "v": "2",
                "ps": node.name,
                "add": node.address,
                "port": node.port.to_string(),
                "id": node.credential,
                "aid": node.alter_id.to_string(),
                "scy": if node.method.is_empty() { "auto" } else { &node.method },
                "net": if node.network.is_empty() { "tcp" } else { &node.network },
                "type": "none",
                "host": node.host,
                "path": node.path,
                "tls": if node.tls { "tls" } else { "" },
                "sni": node.sni,
            });
            let payload = base64::engine::general_purpose::STANDARD.encode(json.to_string());
            format!("vmess://{payload}")
        }
        Protocol::Vless => {
            let security = if !node.security.is_empty() { node.security.as_str() } else if node.tls { "tls" } else { "none" };
            let mut q: Vec<String> = vec![
                "encryption=none".into(),
                format!("type={}", if node.network.is_empty() { "tcp" } else { &node.network }),
                format!("security={security}"),
            ];
            if !node.sni.is_empty() { q.push(format!("sni={}", pct_encode(&node.sni))); }
            if !node.host.is_empty() { q.push(format!("host={}", pct_encode(&node.host))); }
            if !node.path.is_empty() {
                if node.network == "grpc" {
                    q.push(format!("serviceName={}", pct_encode(&node.path)));
                } else {
                    q.push(format!("path={}", pct_encode(&node.path)));
                }
            }
            if !node.flow.is_empty() { q.push(format!("flow={}", pct_encode(&node.flow))); }
            if !node.mode.is_empty() { q.push(format!("mode={}", pct_encode(&node.mode))); }
            if security == "reality" {
                q.push(format!("pbk={}", pct_encode(&node.public_key)));
                if !node.short_id.is_empty() { q.push(format!("sid={}", pct_encode(&node.short_id))); }
            }
            if !node.fingerprint.is_empty() { q.push(format!("fp={}", pct_encode(&node.fingerprint))); }
            if node.allow_insecure { q.push("allowInsecure=1".into()); }
            format!("vless://{}@{}?{}{}", pct_encode(&node.credential), hp, q.join("&"), f)
        }
        Protocol::Trojan => {
            let mut q: Vec<String> = Vec::new();
            if !node.network.is_empty() && node.network != "tcp" { q.push(format!("type={}", node.network)); }
            if node.security == "reality" { q.push("security=reality".into()); }
            if !node.sni.is_empty() { q.push(format!("sni={}", pct_encode(&node.sni))); }
            if !node.host.is_empty() { q.push(format!("host={}", pct_encode(&node.host))); }
            if !node.path.is_empty() {
                if node.network == "grpc" {
                    q.push(format!("serviceName={}", pct_encode(&node.path)));
                } else {
                    q.push(format!("path={}", pct_encode(&node.path)));
                }
            }
            if node.security == "reality" {
                q.push(format!("pbk={}", pct_encode(&node.public_key)));
                if !node.short_id.is_empty() { q.push(format!("sid={}", pct_encode(&node.short_id))); }
            }
            if !node.fingerprint.is_empty() { q.push(format!("fp={}", pct_encode(&node.fingerprint))); }
            if node.allow_insecure { q.push("allowInsecure=1".into()); }
            let qs = if q.is_empty() { String::new() } else { format!("?{}", q.join("&")) };
            format!("trojan://{}@{}{}{}", pct_encode(&node.credential), hp, qs, f)
        }
        Protocol::Shadowsocks => {
            // SIP002：ss://base64url(method:password)@host:port#name（无 padding）
            let userinfo = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(format!("{}:{}", node.method, node.credential));
            format!("ss://{}@{}{}", userinfo, hp, f)
        }
        Protocol::Socks => {
            let auth = if node.username.is_empty() && node.credential.is_empty() {
                String::new()
            } else if node.credential.is_empty() {
                format!("{}@", pct_encode(&node.username))
            } else {
                format!("{}:{}@", pct_encode(&node.username), pct_encode(&node.credential))
            };
            format!("socks://{}{}{}", auth, hp, f)
        }
        Protocol::Http => {
            let scheme = if node.tls { "https" } else { "http" };
            let auth = if node.username.is_empty() && node.credential.is_empty() {
                String::new()
            } else if node.credential.is_empty() {
                format!("{}@", pct_encode(&node.username))
            } else {
                format!("{}:{}@", pct_encode(&node.username), pct_encode(&node.credential))
            };
            format!("{}://{}{}{}", scheme, auth, hp, f)
        }
        Protocol::Hysteria2 => {
            let mut q: Vec<String> = Vec::new();
            if !node.obfs.is_empty() {
                q.push(format!("obfs={}", pct_encode(&node.obfs)));
                if !node.obfs_password.is_empty() { q.push(format!("obfs-password={}", pct_encode(&node.obfs_password))); }
            }
            if !node.sni.is_empty() { q.push(format!("sni={}", pct_encode(&node.sni))); }
            if !node.fingerprint.is_empty() { q.push(format!("fp={}", pct_encode(&node.fingerprint))); }
            if node.allow_insecure { q.push("insecure=1".into()); }
            let qs = if q.is_empty() { String::new() } else { format!("?{}", q.join("&")) };
            format!("hysteria2://{}@{}{}{}", pct_encode(&node.credential), hp, qs, f)
        }
        Protocol::Tuic => {
            let mut q: Vec<String> = Vec::new();
            if !node.congestion_control.is_empty() { q.push(format!("congestion_control={}", pct_encode(&node.congestion_control))); }
            if !node.udp_relay_mode.is_empty() { q.push(format!("udp_relay_mode={}", pct_encode(&node.udp_relay_mode))); }
            if !node.sni.is_empty() { q.push(format!("sni={}", pct_encode(&node.sni))); }
            if node.allow_insecure { q.push("allow_insecure=1".into()); }
            let qs = if q.is_empty() { String::new() } else { format!("?{}", q.join("&")) };
            let userinfo = if node.credential.is_empty() {
                pct_encode(&node.username)
            } else {
                format!("{}:{}", pct_encode(&node.username), pct_encode(&node.credential))
            };
            format!("tuic://{}@{}{}{}", userinfo, hp, qs, f)
        }
        Protocol::Anytls => {
            let mut q: Vec<String> = Vec::new();
            if !node.sni.is_empty() { q.push(format!("sni={}", pct_encode(&node.sni))); }
            if !node.fingerprint.is_empty() { q.push(format!("fp={}", pct_encode(&node.fingerprint))); }
            if node.allow_insecure { q.push("insecure=1".into()); }
            let qs = if q.is_empty() { String::new() } else { format!("?{}", q.join("&")) };
            format!("anytls://{}@{}{}{}", pct_encode(&node.credential), hp, qs, f)
        }
        Protocol::Juicity => {
            let mut q: Vec<String> = Vec::new();
            if !node.congestion_control.is_empty() { q.push(format!("congestion_control={}", pct_encode(&node.congestion_control))); }
            if !node.sni.is_empty() { q.push(format!("sni={}", pct_encode(&node.sni))); }
            if node.allow_insecure { q.push("allow_insecure=1".into()); }
            if !node.cert_pin.is_empty() { q.push(format!("pinned_certchain_sha256={}", pct_encode(&node.cert_pin))); }
            let qs = if q.is_empty() { String::new() } else { format!("?{}", q.join("&")) };
            format!("juicity://{}:{}@{}{}{}", pct_encode(&node.username), pct_encode(&node.credential), hp, qs, f)
        }
        Protocol::Wireguard => {
            if node.wg_private_key.is_empty() || node.wg_public_key.is_empty() || node.wg_address.is_empty() {
                return None;
            }
            let mut q: Vec<String> = vec![
                format!("publicKey={}", pct_encode(&node.wg_public_key)),
                format!("address={}", pct_encode(&node.wg_address)),
            ];
            if node.wg_mtu > 0 { q.push(format!("mtu={}", node.wg_mtu)); }
            if !node.wg_reserved.is_empty() { q.push(format!("reserved={}", pct_encode(&node.wg_reserved))); }
            if !node.wg_preshared_key.is_empty() { q.push(format!("presharedKey={}", pct_encode(&node.wg_preshared_key))); }
            format!("wg://{}@{}?{}{}", pct_encode(&node.wg_private_key), hp, q.join("&"), f)
        }
        Protocol::Unknown => return None,
    };
    Some(link)
}

/// 生成分享链接（兼容旧调用点；新代码用 node_to_link 区分不支持协议）
pub fn to_link(node: &Node) -> String {
    node_to_link(node).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remark_percent_decoded() {
        let n = parse_link("vless://11111111-2222-3333-4444-555555555555@example.com:443#%E9%9F%A9%E5%9B%BD-01").unwrap();
        assert_eq!(n.name, "韩国-01");
        let n2 = parse_link("trojan://pw@example.com:443#%E9%A6%99%E6%B8%AF%C2%B7%E4%BC%98%E9%80%89-24").unwrap();
        assert_eq!(n2.name, "香港·优选-24");
    }

    #[test]
    fn vless_roundtrip() {
        let n = parse_link("vless://uuid-123@example.com:443?type=ws&security=tls&sni=example.com&path=%2Fws#HK-01").unwrap();
        assert_eq!(n.protocol, Protocol::Vless);
        assert_eq!(n.name, "HK-01");
        assert_eq!(n.port, 443);
        assert!(n.tls);
    }

    #[test]
    fn trojan_and_ss() {
        let t = parse_link("trojan://pass@example.com:443?sni=example.com#JP-01").unwrap();
        assert_eq!(t.protocol, Protocol::Trojan);
        assert_eq!(t.name, "JP-01");
        // ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@example.com:8388#SS-01
        let s = parse_link("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@example.com:8388#SS-01").unwrap();
        assert_eq!(s.protocol, Protocol::Shadowsocks);
        assert_eq!(s.method, "aes-256-gcm");
        assert_eq!(s.credential, "password");
    }

    #[test]
    fn vmess_json() {
        // {"v":"2","ps":"VM-01","add":"1.2.3.4","port":"10086","id":"uuid","aid":"0","net":"ws","type":"none","host":"","path":"/ws","tls":"tls"}
        let payload = "eyJ2IjoiMiIsInBzIjoiVk0tMDEiLCJhZGQiOiIxLjIuMy40IiwicG9ydCI6IjEwMDg2IiwiaWQiOiJ1dWlkIiwiYWlkIjoiMCIsIm5ldCI6IndzIiwidHlwZSI6Im5vbmUiLCJob3N0IjoiIiwicGF0aCI6Ii93cyIsInRscyI6InRscyJ9";
        let n = parse_link(&format!("vmess://{payload}")).unwrap();
        assert_eq!(n.name, "VM-01");
        assert_eq!(n.network, "ws");
        assert!(n.tls);
    }

    #[test]
    fn vless_reality_params() {
        let n = parse_link("vless://uuid-1@1.2.3.4:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=ABC123&sid=01ab&type=tcp#REAL-01").unwrap();
        assert_eq!(n.security, "reality");
        assert_eq!(n.flow, "xtls-rprx-vision");
        assert_eq!(n.public_key, "ABC123");
        assert_eq!(n.short_id, "01ab");
        assert_eq!(n.sni, "www.microsoft.com");
        let back = to_link(&n);
        assert!(back.contains("security=reality") && back.contains("pbk=ABC123"), "{back}");
    }

    #[test]
    fn ss_old_whole_base64_and_plugin_rejected() {
        // ss://base64(aes-256-gcm:password@example.com:8388)#SS-OLD
        let payload = "YWVzLTI1Ni1nY206cGFzc3dvcmRAZXhhbXBsZS5jb206ODM4OA==";
        let n = parse_link(&format!("ss://{payload}#SS-OLD")).unwrap();
        assert_eq!(n.method, "aes-256-gcm");
        assert_eq!(n.port, 8388);
        assert_eq!(n.name, "SS-OLD");
        assert!(parse_link("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@example.com:8388/?plugin=obfs-local#X").is_err());
    }

    #[test]
    fn trojan_pct_password_and_grpc() {
        let n = parse_link("trojan://p%40ss%3Aword@example.com:443?type=grpc&serviceName=grpc-svc&sni=example.com#TJ").unwrap();
        assert_eq!(n.credential, "p@ss:word");
        assert_eq!(n.path, "grpc-svc");
    }

    #[test]
    fn anytls_and_juicity_parse() {
        let a = parse_link("anytls://pass123@1.2.3.4:443?sni=example.com#AT-01").unwrap();
        assert_eq!(a.protocol, Protocol::Anytls);
        assert_eq!(a.credential, "pass123");
        let j = parse_link("juicity://uuid-1:pass123@1.2.3.4:443?congestion_control=bbr&sni=example.com#JU-01").unwrap();
        assert_eq!(j.protocol, Protocol::Juicity);
        assert_eq!(j.username, "uuid-1");
        assert_eq!(j.credential, "pass123");
        assert_eq!(j.congestion_control, "bbr");
        assert_eq!(j.sni, "example.com");
    }

    #[test]
    fn juicity_link_roundtrip() {
        let link = "juicity://00000000-0000-0000-0000-000000000001:p%40ss@ju.example.com:8443?congestion_control=cubic&sni=www.example.com&allow_insecure=1&pinned_certchain_sha256=abc123#JU%20Node";
        let n = parse_link(link).unwrap();
        assert_eq!(n.name, "JU Node");
        assert_eq!(n.credential, "p@ss");
        assert_eq!(n.port, 8443);
        assert!(n.allow_insecure);
        assert_eq!(n.cert_pin, "abc123");
        let back = parse_link(&node_to_link(&n).unwrap()).unwrap();
        assert_eq!(back.protocol, Protocol::Juicity);
        assert_eq!(back.username, n.username);
        assert_eq!(back.credential, n.credential);
        assert_eq!(back.address, n.address);
        assert_eq!(back.port, n.port);
        assert_eq!(back.congestion_control, "cubic");
        assert_eq!(back.sni, n.sni);
        assert!(back.allow_insecure);
        assert_eq!(back.cert_pin, "abc123");
        assert_eq!(back.name, n.name);
    }

    #[test]
    fn wireguard_link_parse_and_roundtrip() {
        // 私钥 base64 的 = 在 userinfo 里百分号编码为 %3D
        let n = parse_link("wg://BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc%3D@engage.cloudflareclient.com:2408?publicKey=CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk%3D&address=172.16.0.2/32,fd00::2/128&mtu=1280&reserved=1,2,3&presharedKey=AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM%3D#WG-01").unwrap();
        assert_eq!(n.protocol, Protocol::Wireguard);
        assert_eq!(n.name, "WG-01");
        assert_eq!(n.wg_private_key, "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=");
        assert_eq!(n.wg_public_key, "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=");
        assert_eq!(n.wg_addresses(), vec!["172.16.0.2/32".to_string(), "fd00::2/128".to_string()]);
        assert_eq!(n.wg_mtu, 1280);
        assert_eq!(n.wg_reserved_bytes(), vec![1u8, 2, 3]);
        assert_eq!(n.wg_preshared_key, "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=");
        assert!(!n.uses_singbox(), "WG 归 Xray 家族");
        let back = to_link(&n);
        let n2 = parse_link(&back).unwrap();
        assert_eq!(n2.wg_private_key, n.wg_private_key);
        assert_eq!(n2.wg_reserved, "1,2,3");
        // 缺 publicKey / address 明确报错
        assert!(parse_link("wg://BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc%3D@1.2.3.4:51820?address=10.0.0.2/32#X").is_err());
        assert!(parse_link("wg://BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc%3D@1.2.3.4:51820?publicKey=CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk%3D#X").is_err());
    }

    #[test]
    fn unknown_scheme_errors() {
        assert!(parse_link("unknown://x@y:1").is_err());
    }

    #[test]
    fn hysteria2_obfs_and_insecure() {
        let n = parse_link("hysteria2://pass123@1.2.3.4:443?obfs=salamander&obfs-password=obfspw&sni=example.com&insecure=1#HY2-01").unwrap();
        assert_eq!(n.protocol, Protocol::Hysteria2);
        assert_eq!(n.credential, "pass123");
        assert_eq!(n.obfs, "salamander");
        assert_eq!(n.obfs_password, "obfspw");
        assert_eq!(n.sni, "example.com");
        assert!(n.allow_insecure);
        assert!(n.uses_singbox());
        let n2 = parse_link("hy2://pass123@1.2.3.4:8443?sni=example.com#HY2-02").unwrap();
        assert_eq!(n2.obfs, "");
        assert!(!n2.allow_insecure);
    }

    #[test]
    fn tuic_uuid_password_and_params() {
        let n = parse_link("tuic://11111111-2222-3333-4444-555555555555:pass123@1.2.3.4:443?congestion_control=bbr&udp_relay_mode=native&sni=example.com&allow_insecure=1#TUIC-01").unwrap();
        assert_eq!(n.protocol, Protocol::Tuic);
        assert_eq!(n.username, "11111111-2222-3333-4444-555555555555");
        assert_eq!(n.credential, "pass123");
        assert_eq!(n.congestion_control, "bbr");
        assert_eq!(n.udp_relay_mode, "native");
        assert!(n.allow_insecure);
        assert!(n.uses_singbox());
    }

    #[test]
    fn anytls_insecure_and_fp() {
        let n = parse_link("anytls://pass123@1.2.3.4:443?sni=example.com&insecure=1&fp=firefox#AT-02").unwrap();
        assert!(n.allow_insecure);
        assert_eq!(n.fingerprint, "firefox");
    }

    #[test]
    fn node_to_link_roundtrip_all_protocols() {
        // 每种协议：parse → node_to_link → parse，关键字段一致
        let cases = [
            "vless://uuid-1@example.com:443?type=ws&security=tls&sni=example.com&path=%2Fws&host=cdn.example.com#HK%20WS",
            "vless://uuid-1@1.2.3.4:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=ABC123&sid=01ab&type=tcp#REAL",
            "vless://uuid-1@example.com:443?type=grpc&security=tls&sni=example.com&serviceName=grpc-svc#GRPC",
            "trojan://p%40ss%3Aword@example.com:443?type=ws&sni=example.com&path=%2Ftj&host=cdn.example.com#TJ%20WS",
            "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@example.com:8388#SS-01",
            "socks://user1:pass1@1.2.3.4:1080#SOCKS-01",
            "socks://1.2.3.4:1080#SOCKS-NOAUTH",
            "http://user1:pass1@1.2.3.4:8080#HTTP-01",
            "https://user1:pass1@1.2.3.4:8443#HTTPS-01",
            "hysteria2://pass123@1.2.3.4:443?obfs=salamander&obfs-password=obfspw&sni=example.com&insecure=1#HY2",
            "tuic://11111111-2222-3333-4444-555555555555:pass123@1.2.3.4:443?congestion_control=bbr&udp_relay_mode=native&sni=example.com&allow_insecure=1#TUIC",
            "anytls://pass123@1.2.3.4:443?sni=example.com&insecure=1&fp=firefox#AT",
            "wg://aGVsbG8%2Bd29ybGQ%3D@1.2.3.4:51820?publicKey=cHVi%2Ba2V5%3D&address=172.16.0.2%2F32&mtu=1280&reserved=1%2C2%2C3#WG-01",
        ];
        for c in cases {
            let n1 = parse_link(c).unwrap_or_else(|e| panic!("parse {c}: {e}"));
            let link = node_to_link(&n1).unwrap_or_else(|| panic!("node_to_link None for {c}"));
            let n2 = parse_link(&link).unwrap_or_else(|e| panic!("reparse {link} (from {c}): {e}"));
            assert_eq!(n1.protocol, n2.protocol, "{c}");
            assert_eq!(n1.name, n2.name, "{c}");
            assert_eq!(n1.address, n2.address, "{c}");
            assert_eq!(n1.port, n2.port, "{c}");
            assert_eq!(n1.credential, n2.credential, "{c}");
            assert_eq!(n1.method, n2.method, "{c}");
            assert_eq!(n1.network, n2.network, "{c}");
            assert_eq!(n1.tls, n2.tls, "{c}");
            assert_eq!(n1.sni, n2.sni, "{c}");
            assert_eq!(n1.path, n2.path, "{c}");
            assert_eq!(n1.host, n2.host, "{c}");
            assert_eq!(n1.security, n2.security, "{c}");
            assert_eq!(n1.flow, n2.flow, "{c}");
            assert_eq!(n1.public_key, n2.public_key, "{c}");
            assert_eq!(n1.short_id, n2.short_id, "{c}");
            assert_eq!(n1.fingerprint, n2.fingerprint, "{c}");
            assert_eq!(n1.allow_insecure, n2.allow_insecure, "{c}");
            assert_eq!(n1.username, n2.username, "{c}");
            assert_eq!(n1.obfs, n2.obfs, "{c}");
            assert_eq!(n1.obfs_password, n2.obfs_password, "{c}");
            assert_eq!(n1.congestion_control, n2.congestion_control, "{c}");
            assert_eq!(n1.udp_relay_mode, n2.udp_relay_mode, "{c}");
            assert_eq!(n1.wg_private_key, n2.wg_private_key, "{c}");
            assert_eq!(n1.wg_public_key, n2.wg_public_key, "{c}");
            assert_eq!(n1.wg_address, n2.wg_address, "{c}");
            assert_eq!(n1.wg_mtu, n2.wg_mtu, "{c}");
            assert_eq!(n1.wg_reserved, n2.wg_reserved, "{c}");
        }
        // vmess：base64 JSON 往返
        let payload = "eyJ2IjoiMiIsInBzIjoiVk0tMDEiLCJhZGQiOiIxLjIuMy40IiwicG9ydCI6IjEwMDg2IiwiaWQiOiJ1dWlkIiwiYWlkIjoiMCIsIm5ldCI6IndzIiwidHlwZSI6Im5vbmUiLCJob3N0IjoiY2RuLmV4YW1wbGUuY29tIiwicGF0aCI6Ii93cyIsInRscyI6InRscyIsInNuaSI6ImV4YW1wbGUuY29tIn0=";
        let n1 = parse_link(&format!("vmess://{payload}")).unwrap();
        let link = node_to_link(&n1).unwrap();
        let n2 = parse_link(&link).unwrap();
        assert_eq!(n1.name, n2.name);
        assert_eq!(n1.address, n2.address);
        assert_eq!(n1.port, n2.port);
        assert_eq!(n1.credential, n2.credential);
        assert_eq!(n1.network, n2.network);
        assert_eq!(n1.path, n2.path);
        assert_eq!(n1.host, n2.host);
        assert_eq!(n1.sni, n2.sni);
        assert!(n2.tls);
        // Unknown 协议返回 None；WG 缺字段返回 None
        assert!(node_to_link(&Node::default()).is_none());
        let mut wg = parse_link("wg://aGVsbG8%3D@1.2.3.4:51820?publicKey=cHVi&address=172.16.0.2%2F32#WG").unwrap();
        wg.wg_public_key.clear();
        assert!(node_to_link(&wg).is_none());
    }

    #[test]
    fn splithttp_normalized_to_xhttp() {
        let n = parse_link("vless://u1@1.2.3.4:443?type=splithttp&security=tls&path=/xh&host=cdn.example.com#XH").unwrap();
        assert_eq!(n.network, "xhttp");
        let t = parse_link("trojan://p1@1.2.3.4:443?type=splithttp&path=/xh#XH2").unwrap();
        assert_eq!(t.network, "xhttp");
    }
}
