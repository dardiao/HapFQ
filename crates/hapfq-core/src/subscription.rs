//! 订阅导入：base64 / Clash YAML / sing-box JSON 三种格式兼容。
//! 三路输入统一归一化为 Vec<Node>：
//!   1. 通用订阅：整段 base64，每行一个分享链接
//!   2. Clash YAML：proxies: 列表
//!   3. sing-box JSON：outbounds: 列表
//!
//! 单条解析失败只跳过该条，不让整个订阅作废（两家都是这么做的）。

use crate::link::parse_link;
use crate::node::{normalize_network, Node, Protocol};
use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};

/// 解析期节点上限（3.0.5）：恶意/异常订阅塞入海量行时截断，防内存爆涨。
pub const MAX_PARSE_NODES: usize = 10_000;
/// 跳过明细保留上限（3.0.5）：超过只计数，末尾汇总一条。
pub const MAX_SKIPPED_KEPT: usize = 50;

/// 跳过明细收集器：保留前 MAX_SKIPPED_KEPT 条，超出计数；
/// finish 时按需追加「另有 N 条跳过未逐条列出」与节点截断汇总。
#[derive(Default)]
struct SkippedCollector {
    kept: Vec<String>,
    overflow: usize,
}

impl SkippedCollector {
    fn push(&mut self, s: String) {
        if self.kept.len() < MAX_SKIPPED_KEPT {
            self.kept.push(s);
        } else {
            self.overflow += 1;
        }
    }

    fn finish(mut self, truncated: bool) -> Vec<String> {
        if self.overflow > 0 {
            self.kept.push(format!("另有 {} 条跳过未逐条列出", self.overflow));
        }
        if truncated {
            self.kept.push(format!("解析已达上限 {MAX_PARSE_NODES} 个节点，后续行已截断"));
        }
        self.kept
    }
}

/// 跳过条目真实总数（3.0.5）：明细保留上限外只计数，finish 把溢出数
/// 写进「另有 N 条跳过未逐条列出」汇总条；本函数还原真实总数
/// （普通条目数 + 溢出数），节点截断汇总条不计入跳过数。
pub fn skipped_total(skipped: &[String]) -> usize {
    let mut total = 0usize;
    for s in skipped {
        if let Some(rest) = s.strip_prefix("另有 ") {
            if let Some(n) = rest.split(' ').next().and_then(|x| x.parse::<usize>().ok()) {
                total += n;
            }
        } else if s.starts_with("解析已达上限") {
            // 节点截断汇总不是跳过条目
        } else {
            total += 1;
        }
    }
    total
}

/// 合并诊断与跳过明细（3.0.5）：去重保序，仍受 MAX_SKIPPED_KEPT 上限约束。
fn merge_skipped(diag: Vec<String>, skipped: Vec<String>) -> Vec<String> {
    let mut c = SkippedCollector::default();
    let mut seen = std::collections::HashSet::new();
    for s in diag.into_iter().chain(skipped) {
        if seen.insert(s.clone()) {
            c.push(s);
        }
    }
    c.finish(false)
}

/// 端口校验（3.0.5）：as_u64 后须在 1..=65535，不再 as u16 截断；
/// 缺失/0/越界返回带原因的 Err 文案（调用方记入 skipped）。
fn checked_port(raw: Option<u64>, name: &str) -> std::result::Result<u16, String> {
    match raw {
        Some(v) if (1..=65535).contains(&v) => Ok(v as u16),
        Some(v) => Err(format!("{name}: 端口 {v} 不合法（须在 1–65535 之间）")),
        None => Err(format!("{name}: 端口缺失或不合法")),
    }
}

pub fn parse_subscription_text(text: &str, group: &str) -> Vec<Node> {
    parse_subscription_report(text, group).0
}

/// 订阅内去重：按节点身份键（Node::identity_key）保留第一个出现的节点。
/// 返回 (去重后的节点列表, 去掉的个数)。
pub fn dedupe_nodes(nodes: Vec<Node>) -> (Vec<Node>, usize) {
    let mut seen = std::collections::HashSet::new();
    let mut out: Vec<Node> = Vec::with_capacity(nodes.len());
    let mut removed = 0;
    for n in nodes {
        if seen.insert(n.identity_key()) {
            out.push(n);
        } else {
            removed += 1;
        }
    }
    (out, removed)
}

/// 过滤关键词拆分：中英文逗号分隔、去空白、去空项、小写化（匹配大小写不敏感）。
pub fn filter_keywords(raw: &str) -> Vec<String> {
    // 中英文逗号与空白（含换行）都作分隔：用户按「日本 香港」填也生效
    raw.split(|c: char| c == ',' || c == '，' || c.is_whitespace())
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

/// 订阅节点过滤：按节点别名匹配关键词。保留为空 = 全留；排除优先于保留。
/// 返回 (过滤后的节点列表, 被过滤掉的个数)。
pub fn filter_nodes(nodes: Vec<Node>, include_raw: &str, exclude_raw: &str) -> (Vec<Node>, usize) {
    let include = filter_keywords(include_raw);
    let exclude = filter_keywords(exclude_raw);
    if include.is_empty() && exclude.is_empty() {
        return (nodes, 0);
    }
    let mut removed = 0;
    let out: Vec<Node> = nodes
        .into_iter()
        .filter(|n| {
            let name = n.name.to_lowercase();
            let keep = (include.is_empty() || include.iter().any(|k| name.contains(k.as_str())))
                && !exclude.iter().any(|k| name.contains(k.as_str()));
            if !keep {
                removed += 1;
            }
            keep
        })
        .collect();
    (out, removed)
}

/// 与 parse_subscription_text 相同，但同时返回被跳过的节点及原因，
/// 让导入结果对用户可见（不再静默丢节点）。
pub fn parse_subscription_report(text: &str, group: &str) -> (Vec<Node>, Vec<String>) {
    let trimmed = text.trim();
    // WireGuard 标准 .conf（[Interface] + [Peer]）：WARP 等服务下发的就是这种文本，
    // 多行结构不能按链接逐行解析，必须整段识别
    if is_wg_conf(trimmed) {
        return match parse_wg_conf(trimmed) {
            Ok(mut n) => {
                n.group = group.to_string();
                (vec![n], Vec::new())
            }
            Err(e) => (Vec::new(), vec![format!("WireGuard 配置跳过: {e}")]),
        };
    }
    // 先试 base64 通用订阅（兼容 URL-safe 与无 padding）
    let b64_try = {
        let mut t = trimmed.replace(['\n', '\r', ' '], "").replace('-', "+").replace('_', "/");
        while t.len() % 4 != 0 { t.push('='); }
        STANDARD.decode(t)
    };
    if let Ok(decoded) = b64_try {
        if let Ok(s) = String::from_utf8(decoded) {
            let (nodes, skipped) = parse_link_lines_report(&s, group);
            if !nodes.is_empty() {
                return (nodes, skipped);
            }
        }
    }
    // 再试 Clash YAML / sing-box JSON。结构化尝试的失败原因与跳过明细
    // 先记入 diag：最终 0 节点时与链接行跳过明细合并返回，诊断不丢（3.0.5）。
    let looks_structured = trimmed.starts_with('{') || trimmed.contains("proxies:");
    let mut diag: Vec<String> = Vec::new();
    if trimmed.starts_with('{') {
        match parse_singbox_json_report(trimmed, group) {
            Ok((nodes, skipped)) => {
                if !nodes.is_empty() {
                    return (nodes, skipped);
                }
                diag.extend(skipped);
            }
            Err(e) => {
                if looks_structured {
                    diag.push(format!("sing-box JSON 解析失败: {e}"));
                }
            }
        }
    }
    match parse_clash_yaml_report(trimmed, group) {
        Ok((nodes, skipped)) => {
            if !nodes.is_empty() {
                return (nodes, skipped);
            }
            diag.extend(skipped);
        }
        Err(e) => {
            if looks_structured {
                diag.push(format!("Clash YAML 解析失败: {e}"));
            }
        }
    }
    // 最后当作明文链接列表；0 节点时把结构化诊断一并带出
    let (nodes, skipped) = parse_link_lines_report(trimmed, group);
    if nodes.is_empty() && !diag.is_empty() {
        (nodes, merge_skipped(diag, skipped))
    } else {
        (nodes, skipped)
    }
}

fn is_wg_conf(text: &str) -> bool {
    let lower = text.to_lowercase();
    lower.contains("[interface]") && lower.contains("[peer]")
}

/// 解析 WireGuard 标准 .conf：[Interface] 的 PrivateKey/Address/MTU 与
/// [Peer] 的 PublicKey/PresharedKey/Endpoint。DNS、AllowedIPs、PersistentKeepalive
/// 由生成器按 HapFQ 语义处理（全通 + keepalive 25），此处忽略；
/// 非标准的 Reserved（WARP 工具在 Interface 或 Peer 段写入）两段都认。
/// 多个 [Peer] 只取第一个（客户端配置通常只有一个）。
fn parse_wg_conf(text: &str) -> Result<Node> {
    let mut section = String::new();
    let mut peer_seen = false;
    let (mut private_key, mut address, mut mtu, mut reserved) = (String::new(), String::new(), 0u16, String::new());
    let (mut public_key, mut preshared_key, mut endpoint) = (String::new(), String::new(), String::new());
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = name.trim().to_lowercase();
            if section == "peer" {
                if peer_seen {
                    break; // 只取第一个 Peer，后面的段落不再读
                }
                peer_seen = true;
            }
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        let key = k.trim().to_lowercase();
        // 值后可能带行内注释（密钥是 base64 不含 #/;，可安全截断）
        let value = v.split(['#', ';']).next().unwrap_or("").trim().to_string();
        match (section.as_str(), key.as_str()) {
            ("interface", "privatekey") => private_key = value,
            ("interface", "address") => address = value.replace(' ', ""),
            ("interface", "mtu") => mtu = value.parse().unwrap_or(0),
            ("interface", "reserved") | ("peer", "reserved") => reserved = value.replace([' ', '[', ']'], ""),
            ("peer", "publickey") => public_key = value,
            ("peer", "presharedkey") => preshared_key = value,
            ("peer", "endpoint") => endpoint = value,
            _ => {}
        }
    }
    if private_key.is_empty() {
        return Err(anyhow::anyhow!("[Interface] 缺少 PrivateKey"));
    }
    if address.is_empty() {
        return Err(anyhow::anyhow!("[Interface] 缺少 Address（本机隧道地址）"));
    }
    if public_key.is_empty() {
        return Err(anyhow::anyhow!("[Peer] 缺少 PublicKey"));
    }
    // Endpoint 形如 host:port，IPv6 为 [addr]:port。端口解析失败或为 0
    // 直接报错（3.0.5），不再静默默认 51820——错端口的节点连不上还难排查。
    let parse_endpoint_port = |p: &str| -> Result<u16> {
        match p.trim().parse::<u16>() {
            Ok(v) if v > 0 => Ok(v),
            _ => Err(anyhow::anyhow!("[Peer] Endpoint 端口不合法: {endpoint}")),
        }
    };
    let (host, port) = if let Some(rest) = endpoint.strip_prefix('[') {
        match rest.split_once("]:") {
            Some((h, p)) if !h.is_empty() => (h.to_string(), parse_endpoint_port(p)?),
            _ => return Err(anyhow::anyhow!("[Peer] Endpoint 格式不正确: {endpoint}")),
        }
    } else {
        match endpoint.rsplit_once(':') {
            Some((h, p)) if !h.is_empty() => (h.to_string(), parse_endpoint_port(p)?),
            _ => return Err(anyhow::anyhow!("[Peer] 缺少或 Endpoint 格式不正确: {endpoint}")),
        }
    };
    Ok(Node {
        name: format!("WG {host}"),
        protocol: Protocol::Wireguard,
        address: host,
        port,
        network: "udp".into(),
        wg_private_key: private_key,
        wg_public_key: public_key,
        wg_address: address,
        wg_mtu: mtu,
        wg_reserved: reserved,
        wg_preshared_key: preshared_key,
        ..Default::default()
    })
}

fn parse_link_lines_report(text: &str, group: &str) -> (Vec<Node>, Vec<String>) {
    let mut nodes: Vec<Node> = Vec::new();
    let mut skipped = SkippedCollector::default();
    let mut truncated = false;
    for (i, raw) in text.lines().enumerate() {
        let l = raw.trim();
        if l.is_empty() {
            continue;
        }
        // 节点达上限即停（3.0.5）：后续行不再解析，防海量行爆内存
        if nodes.len() >= MAX_PARSE_NODES {
            truncated = true;
            break;
        }
        let ln = i + 1;
        match parse_link(l) {
            Ok(mut n) => {
                // 产出节点再校验（3.0.5）：端口 0 或地址空的节点不可用，跳过记原因
                if n.port == 0 {
                    skipped.push(format!("第 {ln} 行：{} 节点端口为 0，已跳过", n.name));
                    continue;
                }
                if n.address.trim().is_empty() {
                    skipped.push(format!("第 {ln} 行：{} 节点服务器地址为空，已跳过", n.name));
                    continue;
                }
                n.group = group.to_string();
                nodes.push(n);
            }
            Err(e) => {
                let scheme = l.split("://").next().unwrap_or("?").chars().take(16).collect::<String>();
                skipped.push(format!("第 {ln} 行：{scheme} 链接跳过: {e}"));
            }
        }
    }
    (nodes, skipped.finish(truncated))
}

fn parse_clash_yaml_report(text: &str, group: &str) -> Result<(Vec<Node>, Vec<String>)> {
    let v: serde_yaml::Value = serde_yaml::from_str(text).context("YAML 解析失败")?;
    let proxies = v
        .get("proxies")
        .and_then(|p| p.as_sequence())
        .cloned()
        .unwrap_or_default();
    let mut out: Vec<Node> = Vec::new();
    let mut skipped = SkippedCollector::default();
    let mut truncated = false;
    for p in proxies {
        // 节点达上限即停（3.0.5），与链接行解析同口径
        if out.len() >= MAX_PARSE_NODES {
            truncated = true;
            break;
        }
        let get = |k: &str| p.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let proto = match get("type").as_str() {
            "vmess" => Protocol::Vmess,
            "vless" => Protocol::Vless,
            "trojan" => Protocol::Trojan,
            "ss" => Protocol::Shadowsocks,
            "socks5" => Protocol::Socks,
            "http" => Protocol::Http,
            "hysteria2" => Protocol::Hysteria2,
            "tuic" => Protocol::Tuic,
            "anytls" => Protocol::Anytls,
            "juicity" => Protocol::Juicity,
            "wireguard" => Protocol::Wireguard,
            _ => Protocol::Unknown,
        };
        if proto == Protocol::Unknown {
            skipped.push(format!("{}: 不支持的协议 {}", get("name"), get("type")));
            continue;
        }
        // 字段校验（3.0.5）：服务器地址为空、端口缺失/0/越界一律跳过记原因，
        // 端口不再 as u16 截断（70000 会被截成 4464 悄悄连错端口）
        if get("server").trim().is_empty() {
            skipped.push(format!("{}: 服务器地址为空", get("name")));
            continue;
        }
        let port = match checked_port(p.get("port").and_then(|x| x.as_u64()), &get("name")) {
            Ok(v) => v,
            Err(e) => {
                skipped.push(e);
                continue;
            }
        };
        // Clash Meta 的 ws-opts / grpc-opts / h2-opts 嵌套结构与旧版平铺字段都要认
        let nested_str = |opts: &str, key: &str| -> String {
            p.get(opts).and_then(|o| o.get(key)).and_then(|x| x.as_str()).unwrap_or("").to_string()
        };
        let ws_host = {
            let h = p.get("ws-opts").and_then(|o| o.get("headers")).and_then(|h| h.get("Host")).and_then(|x| x.as_str()).unwrap_or("").to_string();
            if !h.is_empty() { h } else {
                p.get("ws-headers").and_then(|h| h.get("Host")).and_then(|x| x.as_str()).unwrap_or("").to_string()
            }
        };
        let is_tls = p.get("tls").and_then(|x| x.as_bool()).unwrap_or(false)
            || p.get("reality-opts").is_some()
            || matches!(proto, Protocol::Trojan | Protocol::Anytls | Protocol::Juicity | Protocol::Hysteria2 | Protocol::Tuic); // 这些协议在 Clash 里常省略 tls 字段，但协议本身强制 TLS
        // hysteria2 的 up/down 可能是数字，也可能是 "100 Mbps" 字符串，取数字部分
        let mbps = |k: &str| -> u32 {
            match p.get(k) {
                Some(v) => v
                    .as_u64()
                    .map(|n| n as u32)
                    .or_else(|| v.as_str().and_then(|s| s.split_whitespace().next().and_then(|d| d.parse().ok())))
                    .unwrap_or(0),
                None => 0,
            }
        };
        out.push(Node {
            name: get("name"),
            protocol: proto,
            address: get("server"),
            port,
            credential: if get("password").is_empty() { get("uuid") } else { get("password") },
            method: {
                let c = get("cipher");
                if c.is_empty() { get("method") } else { c }
            },
            network: {
                let n = get("network");
                if n.is_empty() {
                    if matches!(proto, Protocol::Wireguard | Protocol::Juicity) { "udp".into() } else { "tcp".into() }
                } else { normalize_network(&n) }
            },
            tls: is_tls,
            sni: {
                let s = get("sni");
                if s.is_empty() { get("servername") } else { s }
            },
            path: {
                let w = get("ws-path");
                if !w.is_empty() { w }
                else if !nested_str("ws-opts", "path").is_empty() { nested_str("ws-opts", "path") }
                else if !nested_str("grpc-opts", "grpc-service-name").is_empty() { nested_str("grpc-opts", "grpc-service-name") }
                else if !nested_str("h2-opts", "path").is_empty() { nested_str("h2-opts", "path") }
                else if !nested_str("xhttp-opts", "path").is_empty() { nested_str("xhttp-opts", "path") }
                else { nested_str("http-opts", "path") }
            },
            host: {
                if !ws_host.is_empty() { ws_host }
                else if !nested_str("xhttp-opts", "host").is_empty() { nested_str("xhttp-opts", "host") }
                else {
                    // h2-opts.host 是数组，取第一个
                    p.get("h2-opts").and_then(|o| o.get("host")).and_then(|h| h.as_sequence()).and_then(|a| a.first()).and_then(|x| x.as_str()).unwrap_or("").to_string()
                }
            },
            group: group.to_string(),
            security: if p.get("reality-opts").is_some() { "reality".into() } else if is_tls { "tls".into() } else { String::new() },
            flow: get("flow"),
            public_key: p.get("reality-opts").and_then(|r| r.get("public-key")).and_then(|x| x.as_str()).unwrap_or("").to_string(),
            short_id: p.get("reality-opts").and_then(|r| r.get("short-id")).map(|x| x.as_str().map(|s| s.to_string()).unwrap_or_else(|| x.as_u64().map(|n| n.to_string()).unwrap_or_default())).unwrap_or_default(),
            fingerprint: get("client-fingerprint"),
            alter_id: p.get("alterId").and_then(|x| x.as_u64()).unwrap_or(0) as u16,
            allow_insecure: p.get("skip-cert-verify").and_then(|x| x.as_bool()).unwrap_or(false),
            // tuic/juicity 的 uuid 存 username（credential 存 password，见 node.rs 注释）
            username: if matches!(proto, Protocol::Tuic | Protocol::Juicity) { get("uuid") } else { get("username") },
            mode: nested_str("xhttp-opts", "mode"),
            obfs: get("obfs"),
            obfs_password: get("obfs-password"),
            up_mbps: mbps("up"),
            down_mbps: mbps("down"),
            congestion_control: get("congestion-controller"),
            udp_relay_mode: get("udp-relay-mode"),
            padding_scheme: {
                // anytls 的 padding-scheme 在 Clash 里是多行字符串，也兼容数组写法
                match p.get("padding-scheme") {
                    Some(v) => v
                        .as_str()
                        .map(|s| s.to_string())
                        .or_else(|| v.as_sequence().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join("\n")))
                        .unwrap_or_default(),
                    None => String::new(),
                }
            },
            wg_private_key: get("private-key"),
            wg_public_key: get("public-key"),
            wg_address: {
                // Clash wireguard 的本机地址在 ip / ipv6 字段（裸 IP，生成时补 CIDR 前缀）
                let mut addrs = Vec::new();
                for k in ["ip", "ipv6"] {
                    let v = get(k);
                    if !v.is_empty() { addrs.push(v); }
                }
                addrs.join(",")
            },
            wg_mtu: p.get("mtu").and_then(|x| x.as_u64()).unwrap_or(0) as u16,
            wg_reserved: {
                // reserved 可能是 "1,2,3" 字符串，也可能是 [1,2,3] 数组（Clash Meta）
                match p.get("reserved") {
                    Some(v) => v
                        .as_str()
                        .map(|s| s.to_string())
                        .or_else(|| v.as_sequence().map(|a| a.iter().filter_map(|x| x.as_u64()).map(|n| n.to_string()).collect::<Vec<_>>().join(",")))
                        .unwrap_or_default(),
                    None => String::new(),
                }
            },
            wg_preshared_key: get("preshared-key"),
            ..Default::default()
        });
    }
    Ok((out, skipped.finish(truncated)))
}

fn parse_singbox_json_report(text: &str, group: &str) -> Result<(Vec<Node>, Vec<String>)> {
    let v: serde_json::Value = serde_json::from_str(text).context("JSON 解析失败")?;
    let outbounds = v
        .get("outbounds")
        .and_then(|o| o.as_array())
        .cloned()
        .unwrap_or_default();
    let mut out: Vec<Node> = Vec::new();
    let mut skipped = SkippedCollector::default();
    let mut truncated = false;
    for o in outbounds {
        // 节点达上限即停（3.0.5），与链接行解析同口径
        if out.len() >= MAX_PARSE_NODES {
            truncated = true;
            break;
        }
        let ty = o.get("type").and_then(|x| x.as_str()).unwrap_or("");
        let proto = match ty {
            "vmess" => Protocol::Vmess,
            "vless" => Protocol::Vless,
            "trojan" => Protocol::Trojan,
            "shadowsocks" => Protocol::Shadowsocks,
            "socks" => Protocol::Socks,
            "http" => Protocol::Http,
            "hysteria2" => Protocol::Hysteria2,
            "tuic" => Protocol::Tuic,
            "anytls" => Protocol::Anytls,
            "juicity" => Protocol::Juicity,
            "wireguard" => Protocol::Wireguard,
            _ => continue, // selector / urltest / direct / block 等不是节点，跳过
        };
        // 字段校验（3.0.5）：与 Clash 同口径，地址为空/端口不合法跳过记原因
        let tag = o.get("tag").and_then(|x| x.as_str()).unwrap_or("").to_string();
        if o.get("server").and_then(|x| x.as_str()).unwrap_or("").trim().is_empty() {
            skipped.push(format!("{tag}: 服务器地址为空"));
            continue;
        }
        let port = match checked_port(o.get("server_port").and_then(|x| x.as_u64()), &tag) {
            Ok(v) => v,
            Err(e) => {
                skipped.push(e);
                continue;
            }
        };
        out.push(Node {
            name: tag,
            protocol: proto,
            address: o.get("server").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            port,
            // tuic/juicity 的 uuid 存 username、password 存 credential；其余协议 uuid/password 二选一进 credential
            credential: if matches!(proto, Protocol::Tuic | Protocol::Juicity) {
                o.get("password").and_then(|x| x.as_str()).unwrap_or("").to_string()
            } else {
                o.get("uuid").or_else(|| o.get("password")).and_then(|x| x.as_str()).unwrap_or("").to_string()
            },
            method: o.get("method").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            network: if matches!(proto, Protocol::Wireguard | Protocol::Juicity) { "udp".into() } else { normalize_network(o.get("transport").and_then(|t| t.get("type")).and_then(|x| x.as_str()).unwrap_or("tcp")) },
            // trojan/anytls/hysteria2/tuic 协议本身强制 TLS，订阅省略 tls 块也按 TLS 处理
            tls: o.get("tls").and_then(|x| x.get("enabled")).and_then(|x| x.as_bool()).unwrap_or(false)
                || matches!(proto, Protocol::Trojan | Protocol::Anytls | Protocol::Hysteria2 | Protocol::Tuic | Protocol::Juicity),
            sni: o
                .get("tls")
                .and_then(|x| x.get("server_name"))
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            path: {
                let pth = o.get("transport").and_then(|t| t.get("path")).and_then(|x| x.as_str()).unwrap_or("").to_string();
                if pth.is_empty() {
                    o.get("transport").and_then(|t| t.get("service_name")).and_then(|x| x.as_str()).unwrap_or("").to_string()
                } else { pth }
            },
            host: o.get("transport").and_then(|t| t.get("headers")).and_then(|h| h.get("Host")).and_then(|x| x.as_str()).unwrap_or("").to_string(),
            group: group.to_string(),
            security: if o.get("tls").and_then(|t| t.get("reality")).and_then(|r| r.get("enabled")).and_then(|x| x.as_bool()).unwrap_or(false) { "reality".into() } else if o.get("tls").and_then(|t| t.get("enabled")).and_then(|x| x.as_bool()).unwrap_or(false) || matches!(proto, Protocol::Trojan | Protocol::Anytls | Protocol::Hysteria2 | Protocol::Tuic | Protocol::Juicity) { "tls".into() } else { String::new() },
            flow: o.get("flow").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            public_key: o.get("tls").and_then(|t| t.get("reality")).and_then(|r| r.get("public_key")).and_then(|x| x.as_str()).unwrap_or("").to_string(),
            short_id: o.get("tls").and_then(|t| t.get("reality")).and_then(|r| r.get("short_id")).and_then(|x| x.as_str()).unwrap_or("").to_string(),
            fingerprint: o.get("tls").and_then(|t| t.get("utls")).and_then(|u| u.get("fingerprint")).and_then(|x| x.as_str()).unwrap_or("").to_string(),
            alter_id: o.get("alter_id").and_then(|x| x.as_u64()).unwrap_or(0) as u16,
            allow_insecure: o.get("tls").and_then(|t| t.get("insecure")).and_then(|x| x.as_bool()).unwrap_or(false),
            username: if matches!(proto, Protocol::Tuic | Protocol::Juicity) {
                o.get("uuid").and_then(|x| x.as_str()).unwrap_or("").to_string()
            } else {
                o.get("username").and_then(|x| x.as_str()).unwrap_or("").to_string()
            },
            mode: o.get("transport").and_then(|t| t.get("mode")).and_then(|x| x.as_str()).unwrap_or("").to_string(),
            obfs: o.get("obfs").and_then(|x| x.get("type")).and_then(|x| x.as_str()).unwrap_or("").to_string(),
            obfs_password: o.get("obfs").and_then(|x| x.get("password")).and_then(|x| x.as_str()).unwrap_or("").to_string(),
            up_mbps: o.get("up_mbps").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
            down_mbps: o.get("down_mbps").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
            congestion_control: o.get("congestion_control").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            udp_relay_mode: o.get("udp_relay_mode").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            padding_scheme: o
                .get("padding_scheme")
                .and_then(|x| x.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join("\n"))
                .unwrap_or_default(),
            wg_private_key: o.get("private_key").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            wg_public_key: o.get("peer_public_key").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            wg_address: json_addr_list(o.get("local_address")),
            wg_mtu: o.get("mtu").and_then(|x| x.as_u64()).unwrap_or(0) as u16,
            wg_reserved: json_reserved(o.get("reserved")),
            wg_preshared_key: o.get("pre_shared_key").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            ..Default::default()
        });
    }
    // sing-box 1.14 的 wireguard 在 endpoints 数组（peers 数组形态），一并识别
    let endpoints = v
        .get("endpoints")
        .and_then(|o| o.as_array())
        .cloned()
        .unwrap_or_default();
    for e in endpoints {
        if out.len() >= MAX_PARSE_NODES {
            truncated = true;
            break;
        }
        if e.get("type").and_then(|x| x.as_str()) != Some("wireguard") {
            continue;
        }
        // 节点模型是单 peer，取 peers[0]；无 peer 的 endpoint 不是可用节点，跳过
        let Some(peer) = e.get("peers").and_then(|p| p.as_array()).and_then(|a| a.first()) else {
            continue;
        };
        // 字段校验（3.0.5）：peer 地址为空/端口不合法跳过记原因，不再默认 51820
        let tag = e.get("tag").and_then(|x| x.as_str()).unwrap_or("").to_string();
        if peer.get("address").and_then(|x| x.as_str()).unwrap_or("").trim().is_empty() {
            skipped.push(format!("{tag}: 服务器地址为空"));
            continue;
        }
        let port = match checked_port(peer.get("port").and_then(|x| x.as_u64()), &tag) {
            Ok(v) => v,
            Err(err) => {
                skipped.push(err);
                continue;
            }
        };
        out.push(Node {
            name: tag,
            protocol: Protocol::Wireguard,
            address: peer.get("address").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            port,
            network: "udp".into(),
            group: group.to_string(),
            wg_private_key: e.get("private_key").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            wg_public_key: peer.get("public_key").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            wg_address: json_addr_list(e.get("address")),
            wg_mtu: e.get("mtu").and_then(|x| x.as_u64()).unwrap_or(0) as u16,
            wg_reserved: json_reserved(peer.get("reserved")),
            wg_preshared_key: peer.get("pre_shared_key").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            ..Default::default()
        });
    }
    Ok((out, skipped.finish(truncated)))
}

/// sing-box JSON 的地址字段可能是字符串或字符串数组，统一成逗号分隔串
fn json_addr_list(v: Option<&serde_json::Value>) -> String {
    match v {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Array(a)) => a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(","),
        _ => String::new(),
    }
}

/// sing-box JSON 的 reserved 可能是 [1,2,3] 数组或 "1,2,3" 字符串，统一成逗号串
fn json_reserved(v: Option<&serde_json::Value>) -> String {
    match v {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Array(a)) => a.iter().filter_map(|x| x.as_u64()).map(|n| n.to_string()).collect::<Vec<_>>().join(","),
        _ => String::new(),
    }
}

/// 订阅流量/到期信息（subscription-userinfo 响应头解析结果）。
/// 形如 "upload=1024; download=2048; total=107374182400; expire=1893456000"，
/// 流量单位字节、expire 为 Unix 秒。字段缺失保持 None（面板不一定全给）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct SubUserInfo {
    #[serde(default)]
    pub upload: Option<u64>,
    #[serde(default)]
    pub download: Option<u64>,
    #[serde(default)]
    pub total: Option<u64>,
    #[serde(default)]
    pub expire: Option<i64>,
}

impl SubUserInfo {
    /// 已用流量（upload+download）；两者都缺失时 None
    pub fn used(&self) -> Option<u64> {
        match (self.upload, self.download) {
            (None, None) => None,
            (u, d) => Some(u.unwrap_or(0).saturating_add(d.unwrap_or(0))),
        }
    }
    /// 剩余流量；total 缺失或已用缺失时 None
    pub fn remaining(&self) -> Option<u64> {
        Some(self.total?.saturating_sub(self.used()?))
    }
    /// 是否已过期（expire 早于 now）；无 expire 时 false
    pub fn expired(&self, now: i64) -> bool {
        self.expire.is_some_and(|e| e > 0 && e < now)
    }
    /// 剩余占比 <10%（含已用尽）；total 为 0 或缺失时 false（0 常表示不限量）
    pub fn low_remaining(&self) -> bool {
        match (self.total, self.remaining()) {
            (Some(t), Some(r)) if t > 0 => r * 10 < t,
            _ => false,
        }
    }
    /// 字段级合并（2.5.0 审计 M1）：新响应带了的字段（Some）覆盖，
    /// 没带的字段保留旧值——面板某次只回部分字段时流量条不消失。
    /// 显式 0 是 Some，照常覆盖（显示层对 0 有守卫）。
    pub fn merge_from(&mut self, newer: &SubUserInfo) {
        if newer.upload.is_some() {
            self.upload = newer.upload;
        }
        if newer.download.is_some() {
            self.download = newer.download;
        }
        if newer.total.is_some() {
            self.total = newer.total;
        }
        if newer.expire.is_some() {
            self.expire = newer.expire;
        }
    }
}

/// 解析 subscription-userinfo 头。无任何可识别字段时返回 None
/// （调用方据此保留旧值，不把无头响应误判成流量清零）。
pub fn parse_subscription_userinfo(s: &str) -> Option<SubUserInfo> {
    let mut info = SubUserInfo::default();
    let mut seen = false;
    for kv in s.split(';') {
        let Some((k, v)) = kv.split_once('=') else { continue };
        let v = v.trim();
        // 个别面板给浮点写法（123.0），整数解析失败时退 f64 取整
        let num = v.parse::<u64>().ok().or_else(|| v.parse::<f64>().ok().filter(|f| f.is_finite() && *f >= 0.0).map(|f| f as u64));
        // 字段级容错（2.5.0 审计 M1）：只有值可解析时才写字段并置 seen——
        // 键存在但值不可解析（如 total=unlimited）或重复键后值坏掉时，
        // 不能把先前的好值清成 None。显式数字 0 是可解析值，照常写入
        // （显示层对 total=0/expire=0 已有守卫，不会误显示）。
        let Some(num) = num else { continue };
        match k.trim().to_ascii_lowercase().as_str() {
            "upload" => {
                info.upload = Some(num);
                seen = true;
            }
            "download" => {
                info.download = Some(num);
                seen = true;
            }
            "total" => {
                info.total = Some(num);
                seen = true;
            }
            "expire" => {
                info.expire = Some(num as i64);
                seen = true;
            }
            _ => {}
        }
    }
    seen.then_some(info)
}

/// profile-title 头解码：面板常把含中文的标题 base64 编码后放进响应头
/// （HTTP 头只能放 ASCII）。仅当解码结果是合法 UTF-8 且（含非 ASCII 或
/// 原文带 base64 填充 '='）时才采用解码结果，避免把恰好形似 base64 的
/// 纯 ASCII 标题（如 "Test"）误解码成乱码。
pub fn decode_profile_title(raw: &str) -> String {
    let raw = raw.trim();
    if raw.is_empty() {
        return String::new();
    }
    let decoded = STANDARD
        .decode(raw)
        .ok()
        .or_else(|| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(raw).ok())
        .and_then(|b| String::from_utf8(b).ok());
    if let Some(d) = decoded {
        let d = d.trim().to_string();
        if !d.is_empty() && d != raw && (d.chars().any(|c| !c.is_ascii()) || raw.ends_with('=')) {
            return d;
        }
    }
    raw.to_string()
}

/// 订阅响应头汇总：原始 userinfo 串（兼容旧显示）、解析后的流量信息、
/// profile-title（已解码）与 profile-web-page-url（仅认 http/https）。
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SubHeaders {
    pub userinfo_raw: String,
    pub userinfo: Option<SubUserInfo>,
    pub profile_title: String,
    pub profile_url: String,
}

/// 由三个原始头值组装 SubHeaders（纯函数，守护端从响应头按字节 lossy 取值后调用）。
pub fn sub_headers_from(userinfo_raw: &str, profile_title_raw: &str, profile_url_raw: &str) -> SubHeaders {
    let url = profile_url_raw.trim();
    SubHeaders {
        userinfo_raw: userinfo_raw.trim().to_string(),
        userinfo: parse_subscription_userinfo(userinfo_raw),
        profile_title: decode_profile_title(profile_title_raw),
        profile_url: if url.starts_with("http://") || url.starts_with("https://") { url.to_string() } else { String::new() },
    }
}

/// 从 reqwest 响应头提取订阅头（按字节 lossy 解码，保住未编码的 UTF-8 标题）。
pub fn sub_headers_from_map(headers: &reqwest::header::HeaderMap) -> SubHeaders {
    let get = |k: &str| headers.get(k).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).unwrap_or_default();
    sub_headers_from(&get("subscription-userinfo"), &get("profile-title"), &get("profile-web-page-url"))
}

/// 拉取订阅，返回 (正文, 订阅响应头)。
pub async fn fetch_subscription(url: &str) -> Result<(String, SubHeaders)> {
    let client = reqwest::Client::builder()
        .user_agent(concat!("hapfq/", env!("CARGO_PKG_VERSION")))
        .timeout(std::time::Duration::from_secs(30))
        .build()?;
    let resp = client.get(url).send().await?.error_for_status()?;
    let headers = sub_headers_from_map(resp.headers());
    Ok((resp.text().await?, headers))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clash_yaml() {
        let yaml = "proxies:\n  - {name: HK-01, type: vless, server: example.com, port: 443, uuid: u1, tls: true, sni: example.com}\n  - {name: JP-01, type: trojan, server: jp.example.com, port: 443, password: p1}\n";
        let nodes = parse_subscription_text(yaml, "test");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].protocol, Protocol::Vless);
        assert_eq!(nodes[1].credential, "p1");
    }

    #[test]
    fn base64_subscription() {
        let links = "vless://u1@example.com:443#HK-01\ntrojan://p1@jp.example.com:443#JP-01\n";
        let encoded = STANDARD.encode(links);
        let nodes = parse_subscription_text(&encoded, "sub");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].group, "sub");
    }

    #[test]
    fn clash_meta_ws_opts_and_trojan_tls() {
        let yaml = "proxies:\n  - {name: WS-01, type: vmess, server: example.com, port: 443, uuid: u1, alterId: 2, cipher: auto, network: ws, tls: true, servername: example.com, ws-opts: {path: /ws-path, headers: {Host: cdn.example.com}}}\n  - {name: TJ-01, type: trojan, server: tj.example.com, port: 443, password: p1, sni: tj.example.com, skip-cert-verify: true}\n";
        let nodes = parse_subscription_text(yaml, "meta");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].path, "/ws-path");
        assert_eq!(nodes[0].host, "cdn.example.com");
        assert_eq!(nodes[0].alter_id, 2);
        assert!(nodes[1].tls, "trojan 省略 tls 字段也必须按 TLS 生成");
        assert_eq!(nodes[1].security, "tls");
        assert!(nodes[1].allow_insecure);
    }

    #[test]
    fn urlsafe_nopad_base64_subscription() {
        let links = "vless://u1@example.com:443#HK-01\ntrojan://p1@jp.example.com:443#JP-01\n";
        let enc = STANDARD.encode(links).replace('+', "-").replace('/', "_").trim_end_matches('=').to_string();
        let nodes = parse_subscription_text(&enc, "sub");
        assert_eq!(nodes.len(), 2);
    }

    #[test]
    fn clash_xhttp_opts() {
        let yaml = "proxies:\n  - {name: XH-01, type: vless, server: example.com, port: 443, uuid: u1, tls: true, network: xhttp, xhttp-opts: {path: /xh, host: cdn.example.com, mode: stream-one}}\n";
        let nodes = parse_subscription_text(yaml, "t");
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].path, "/xh");
        assert_eq!(nodes[0].host, "cdn.example.com");
        assert_eq!(nodes[0].mode, "stream-one");
    }

    #[test]
    fn report_counts_skipped() {
        let links = "vless://u1@example.com:443#HK-01\nfoo://bar\nss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388?plugin=obfs-local#SS-01\n";
        let (nodes, skipped) = parse_subscription_report(links, "t");
        assert_eq!(nodes.len(), 1);
        assert_eq!(skipped.len(), 2, "{skipped:?}");
        // 跳过明细带行号（3.0.5）
        assert!(skipped[0].contains("第 2 行"), "{skipped:?}");
        assert!(skipped[1].contains("第 3 行"), "{skipped:?}");
    }

    #[test]
    fn parse_limits_truncate_huge_input() {
        // 200k 行极小链接：节点截断在上限且有截断汇总，不爆内存
        let mut text = String::new();
        for i in 0..200_000 {
            text.push_str(&format!("vless://u@example.com:443#n{i}\n"));
        }
        let (nodes, skipped) = parse_link_lines_report(&text, "t");
        assert_eq!(nodes.len(), MAX_PARSE_NODES);
        assert!(skipped.iter().any(|s| s.contains("解析已达上限 10000")), "{skipped:?}");
        // 跳过明细超上限只保留前 50 条 + 汇总
        let mut bad = String::new();
        for i in 0..200 {
            bad.push_str(&format!("foo{i}://bar\n"));
        }
        let (nodes2, skipped2) = parse_link_lines_report(&bad, "t");
        assert!(nodes2.is_empty());
        assert_eq!(skipped2.len(), MAX_SKIPPED_KEPT + 1, "{skipped2:?}");
        assert!(skipped2[0].contains("第 1 行"), "{skipped2:?}");
        assert!(skipped2.last().unwrap().contains("另有 150 条跳过未逐条列出"), "{skipped2:?}");
        // skipped_total 还原真实总数（50 明细 + 150 溢出 = 200）
        assert_eq!(skipped_total(&skipped2), 200);
        assert_eq!(skipped_total(&skipped), 0, "截断汇总不计入跳过数");
        // 恰好等于上限且无后续行：不误报截断
        let mut exact = String::new();
        for i in 0..MAX_PARSE_NODES {
            exact.push_str(&format!("vless://u@example.com:443#n{i}\n"));
        }
        let (nodes3, skipped3) = parse_link_lines_report(&exact, "t");
        assert_eq!(nodes3.len(), MAX_PARSE_NODES);
        assert!(!skipped3.iter().any(|s| s.contains("截断")), "{skipped3:?}");
    }

    #[test]
    fn clash_and_singbox_port_and_server_validation() {
        // Clash 端口 70000 不再截断成 4464，跳过并记原因；空 server 同样跳过
        let yaml = "proxies:\n  - {name: BAD-PORT, type: vless, server: example.com, port: 70000, uuid: u1}\n  - {name: NO-SERVER, type: vless, server: '', port: 443, uuid: u1}\n  - {name: ZERO-PORT, type: vless, server: example.com, port: 0, uuid: u1}\n  - {name: OK-01, type: vless, server: example.com, port: 443, uuid: u1}\n";
        let (nodes, skipped) = parse_clash_yaml_report(yaml, "t").unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].name, "OK-01");
        assert_eq!(skipped.len(), 3, "{skipped:?}");
        assert!(skipped.iter().any(|s| s.contains("70000")), "{skipped:?}");
        assert!(skipped.iter().any(|s| s.contains("服务器地址为空")), "{skipped:?}");
        // 经订阅入口同样能看到端口诊断（0 节点时结构化诊断保留）
        let yaml_bad_only = "proxies:\n  - {name: BAD-PORT, type: vless, server: example.com, port: 70000, uuid: u1}\n";
        let (nodes2, skipped2) = parse_subscription_report(yaml_bad_only, "t");
        assert!(nodes2.is_empty());
        assert!(skipped2.iter().any(|s| s.contains("70000")), "{skipped2:?}");
        // sing-box JSON 同口径
        let json = r#"{"outbounds":[{"type":"vless","tag":"BAD","server":"example.com","server_port":70000,"uuid":"u1"},{"type":"vless","tag":"OK","server":"example.com","server_port":443,"uuid":"u1"}]}"#;
        let (nodes3, skipped3) = parse_singbox_json_report(json, "t").unwrap();
        assert_eq!(nodes3.len(), 1);
        assert!(skipped3.iter().any(|s| s.contains("70000")), "{skipped3:?}");
        // 结构化文本解析失败时诊断保留（坏 JSON 以 { 开头）
        let (nodes4, skipped4) = parse_subscription_report("{not json", "t");
        assert!(nodes4.is_empty());
        assert!(skipped4.iter().any(|s| s.contains("sing-box JSON 解析失败")), "{skipped4:?}");
    }

    #[test]
    fn wg_conf_bad_endpoint_port_errors() {
        let conf = "[Interface]\nPrivateKey = BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=\nAddress = 172.16.0.2/32\n\n[Peer]\nPublicKey = CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=\nEndpoint = engage.cloudflareclient.com:2408\n";
        assert!(parse_wg_conf(conf).is_ok());
        // 端口非数字 / 0 / 越界：Err，不再默认 51820
        for bad_port in ["abc", "0", "70000", ""] {
            let bad = conf.replace(":2408", &format!(":{bad_port}"));
            let e = parse_wg_conf(&bad).unwrap_err().to_string();
            assert!(e.contains("Endpoint"), "{bad_port}: {e}");
            let (nodes, skipped) = parse_subscription_report(&bad, "t");
            assert!(nodes.is_empty());
            assert!(skipped[0].contains("Endpoint"), "{skipped:?}");
        }
        // IPv6 endpoint 坏端口同样 Err
        let bad6 = conf.replace("engage.cloudflareclient.com:2408", "[2606:4700:d0::a29f:c001]:xyz");
        assert!(parse_wg_conf(&bad6).is_err());
    }

    #[test]
    fn wg_conf_standard_and_warp_style() {
        // WARP 风格：含 DNS/AllowedIPs/PersistentKeepalive 与非标准 Reserved
        let conf = "[Interface]\nPrivateKey = BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=\nAddress = 172.16.0.2/32, fd00::2/128\nDNS = 1.1.1.1\nMTU = 1280\nReserved = 1, 2, 3\n\n[Peer]\nPublicKey = CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=\nPresharedKey = AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = engage.cloudflareclient.com:2408\nPersistentKeepalive = 25\n";
        let (nodes, skipped) = parse_subscription_report(conf, "t");
        assert_eq!(nodes.len(), 1, "{skipped:?}");
        let n = &nodes[0];
        assert_eq!(n.protocol, Protocol::Wireguard);
        assert_eq!(n.address, "engage.cloudflareclient.com");
        assert_eq!(n.port, 2408);
        assert_eq!(n.wg_private_key, "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=");
        assert_eq!(n.wg_public_key, "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=");
        assert_eq!(n.wg_addresses(), vec!["172.16.0.2/32".to_string(), "fd00::2/128".to_string()]);
        assert_eq!(n.wg_mtu, 1280);
        assert_eq!(n.wg_reserved_bytes(), vec![1u8, 2, 3]);
        assert_eq!(n.wg_preshared_key, "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=");
        // IPv6 endpoint
        let conf6 = conf.replace("engage.cloudflareclient.com:2408", "[2606:4700:d0::a29f:c001]:2408");
        let (nodes6, _) = parse_subscription_report(&conf6, "t");
        assert_eq!(nodes6[0].address, "2606:4700:d0::a29f:c001");
        assert_eq!(nodes6[0].port, 2408);
        // 缺 PrivateKey 明确报错、不产出节点
        let bad = conf.replace("PrivateKey = BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=\n", "");
        let (nodes_bad, skipped_bad) = parse_subscription_report(&bad, "t");
        assert!(nodes_bad.is_empty());
        assert!(skipped_bad[0].contains("PrivateKey"), "{skipped_bad:?}");
    }

    #[test]
    fn clash_wireguard_fields() {
        let yaml = "proxies:\n  - {name: WG-01, type: wireguard, server: engage.cloudflareclient.com, port: 2408, private-key: BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=, public-key: CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=, ip: 172.16.0.2, ipv6: fd00::2, mtu: 1280, reserved: [1, 2, 3], preshared-key: AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=}\n";
        let nodes = parse_subscription_text(yaml, "t");
        assert_eq!(nodes.len(), 1);
        let n = &nodes[0];
        assert_eq!(n.protocol, Protocol::Wireguard);
        assert_eq!(n.network, "udp");
        // Clash 的 ip 是裸 IP，生成时补 /32、/128
        assert_eq!(n.wg_addresses(), vec!["172.16.0.2/32".to_string(), "fd00::2/128".to_string()]);
        assert_eq!(n.wg_mtu, 1280);
        assert_eq!(n.wg_reserved_bytes(), vec![1u8, 2, 3]);
        assert_eq!(n.wg_preshared_key, "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=");
    }

    #[test]
    fn singbox_wireguard_outbound_and_endpoint() {
        // 旧 outbound 形态
        let json = r#"{"outbounds":[{"type":"wireguard","tag":"WG-OLD","server":"1.2.3.4","server_port":51820,"private_key":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=","peer_public_key":"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=","local_address":["172.16.0.2/32"],"mtu":1280,"reserved":[1,2,3]}]}"#;
        let nodes = parse_subscription_text(json, "sb");
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].wg_private_key, "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=");
        assert_eq!(nodes[0].wg_public_key, "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=");
        assert_eq!(nodes[0].wg_reserved_bytes(), vec![1u8, 2, 3]);
        // 1.14 endpoints 形态
        let json2 = r#"{"endpoints":[{"type":"wireguard","tag":"WG-EP","address":["172.16.0.2/32"],"private_key":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=","mtu":1280,"peers":[{"address":"engage.cloudflareclient.com","port":2408,"public_key":"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=","pre_shared_key":"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=","reserved":[1,2,3]}]}],"outbounds":[{"type":"direct","tag":"direct"}]}"#;
        let nodes2 = parse_subscription_text(json2, "sb");
        assert_eq!(nodes2.len(), 1, "{nodes2:?}");
        let n = &nodes2[0];
        assert_eq!(n.name, "WG-EP");
        assert_eq!(n.address, "engage.cloudflareclient.com");
        assert_eq!(n.port, 2408);
        assert_eq!(n.wg_preshared_key, "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=");
    }

    #[test]
    fn singbox_json_skips_selector() {
        let json = r#"{"outbounds":[{"type":"selector","tag":"auto"},{"type":"vless","tag":"HK-01","server":"example.com","server_port":443,"uuid":"u1"}]}"#;
        let nodes = parse_subscription_text(json, "sb");
        assert_eq!(nodes.len(), 1);
    }

    #[test]
    fn clash_hy2_tuic_anytls_fields() {
        let yaml = "proxies:\n  - {name: HY2-01, type: hysteria2, server: 1.2.3.4, port: 443, password: p1, obfs: salamander, obfs-password: obfspw, up: \"50 Mbps\", down: 200, sni: example.com, skip-cert-verify: true}\n  - {name: TUIC-01, type: tuic, server: 1.2.3.4, port: 443, uuid: 11111111-2222-3333-4444-555555555555, password: p2, congestion-controller: bbr, udp-relay-mode: native, sni: example.com}\n  - {name: AT-01, type: anytls, server: 1.2.3.4, port: 443, password: p3, sni: example.com, padding-scheme: \"stop=8\\n0=30-30\"}\n";
        let nodes = parse_subscription_text(yaml, "t");
        assert_eq!(nodes.len(), 3);
        let hy2 = &nodes[0];
        assert_eq!(hy2.obfs, "salamander");
        assert_eq!(hy2.obfs_password, "obfspw");
        assert_eq!(hy2.up_mbps, 50);
        assert_eq!(hy2.down_mbps, 200);
        assert!(hy2.tls && hy2.allow_insecure);
        let tuic = &nodes[1];
        assert_eq!(tuic.username, "11111111-2222-3333-4444-555555555555");
        assert_eq!(tuic.credential, "p2");
        assert_eq!(tuic.congestion_control, "bbr");
        assert_eq!(tuic.udp_relay_mode, "native");
        let at = &nodes[2];
        assert_eq!(at.padding_scheme, "stop=8\n0=30-30");
    }

    #[test]
    fn singbox_json_hy2_tuic_anytls_fields() {
        let json = r#"{"outbounds":[
          {"type":"hysteria2","tag":"HY2-01","server":"1.2.3.4","server_port":443,"password":"p1","obfs":{"type":"salamander","password":"obfspw"},"up_mbps":50,"down_mbps":200,"tls":{"enabled":true,"server_name":"example.com","insecure":true}},
          {"type":"tuic","tag":"TUIC-01","server":"1.2.3.4","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555","password":"p2","congestion_control":"bbr","udp_relay_mode":"quic","tls":{"enabled":true,"server_name":"example.com"}},
          {"type":"anytls","tag":"AT-01","server":"1.2.3.4","server_port":443,"password":"p3","padding_scheme":["stop=8","0=30-30"],"tls":{"enabled":true,"server_name":"example.com"}}
        ]}"#;
        let nodes = parse_subscription_text(json, "sb");
        assert_eq!(nodes.len(), 3);
        assert_eq!(nodes[0].obfs_password, "obfspw");
        assert_eq!(nodes[0].up_mbps, 50);
        assert!(nodes[0].allow_insecure);
        assert_eq!(nodes[1].username, "11111111-2222-3333-4444-555555555555");
        assert_eq!(nodes[1].credential, "p2");
        assert_eq!(nodes[1].udp_relay_mode, "quic");
        assert_eq!(nodes[2].padding_scheme, "stop=8\n0=30-30");
    }

    #[test]
    fn dedupe_by_identity_keeps_first() {
        let mk = |name: &str, addr: &str, port: u16, cred: &str, net: &str| Node {
            name: name.into(), protocol: Protocol::Vless, address: addr.into(), port,
            credential: cred.into(), network: net.into(), security: "tls".into(), tls: true, ..Default::default()
        };
        let nodes = vec![
            mk("日本-01", "JP.Example.com", 443, "u1", "ws"),
            mk("日本-01 副本", "jp.example.com", 443, "u1", "ws"), // 同身份（域名大小写不敏感）-> 去掉
            mk("日本-02", "jp.example.com", 8443, "u1", "ws"),       // 端口不同 -> 保留
            mk("日本-03", "jp.example.com", 443, "u2", "ws"),        // 凭据不同 -> 保留
            mk("日本-04", "jp.example.com", 443, "u1", "tcp"),       // 传输不同 -> 保留
        ];
        let (out, removed) = dedupe_nodes(nodes);
        assert_eq!(removed, 1);
        let names: Vec<&str> = out.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, vec!["日本-01", "日本-02", "日本-03", "日本-04"]);
        // 无重复时原样返回
        let (out, removed) = dedupe_nodes(out);
        assert_eq!(removed, 0);
        assert_eq!(out.len(), 4);
        // 安全语义不同的同址节点不得合并：allow_insecure / tls 不同保留
        let mut insecure = mk("日本-01 不校验证书", "jp.example.com", 443, "u1", "ws");
        insecure.allow_insecure = true;
        let mut plain = mk("日本-01 明文", "jp.example.com", 443, "u1", "ws");
        plain.tls = false;
        plain.security = String::new();
        let (out, removed) = dedupe_nodes(vec![mk("日本-01", "jp.example.com", 443, "u1", "ws"), insecure, plain]);
        assert_eq!((out.len(), removed), (3, 0));
        // WireGuard reserved 不同不得合并
        let wg = |name: &str, reserved: &str| Node {
            name: name.into(), protocol: Protocol::Wireguard, address: "1.2.3.4".into(), port: 51820,
            wg_private_key: "k1".into(), wg_public_key: "k2".into(), wg_reserved: reserved.into(), ..Default::default()
        };
        let (out, removed) = dedupe_nodes(vec![wg("wg-a", "1,2,3"), wg("wg-b", "4,5,6"), wg("wg-a 副本", "1,2,3")]);
        assert_eq!((out.len(), removed), (2, 1));
    }

    #[test]
    fn filter_include_exclude_case_insensitive() {
        let mk = |name: &str| Node { name: name.into(), protocol: Protocol::Vless, address: "1.2.3.4".into(), port: 443, ..Default::default() };
        let nodes = vec![mk("日本-01"), mk("Japan-02"), mk("香港-03"), mk("日本-过期"), mk("美国-05")];
        // 保留为空 = 全留
        let (out, removed) = filter_nodes(nodes.clone(), "", "");
        assert_eq!((out.len(), removed), (5, 0));
        // 保留关键词（中文逗号 + 大小写不敏感）
        let (out, removed) = filter_nodes(nodes.clone(), "日本，japan", "");
        assert_eq!(removed, 2);
        let names: Vec<&str> = out.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, vec!["日本-01", "Japan-02", "日本-过期"]);
        // 排除优先于保留
        let (out, removed) = filter_nodes(nodes.clone(), "日本", "过期");
        assert_eq!(removed, 4);
        assert_eq!(out[0].name, "日本-01");
        // 只排除
        let (out, _) = filter_nodes(nodes.clone(), "", "香港,美国");
        assert_eq!(out.len(), 3);
        // 空白分隔同样生效
        let (out, _) = filter_nodes(nodes, "日本 香港", "");
        assert_eq!(out.len(), 3);
        // 全过滤掉时返回空（调用方负责保留旧列表）
        let (out, removed) = filter_nodes(vec![mk("日本-01")], "火星", "");
        assert!(out.is_empty());
        assert_eq!(removed, 1);
    }

    #[test]
    fn userinfo_parse_full_and_partial() {
        let i = parse_subscription_userinfo("upload=1024; download=2048; total=107374182400; expire=1893456000").unwrap();
        assert_eq!(i.used(), Some(3072));
        assert_eq!(i.remaining(), Some(107374182400 - 3072));
        assert_eq!(i.expire, Some(1893456000));
        assert!(!i.expired(1700000000));
        assert!(i.expired(1900000000));
        assert!(!i.low_remaining());
        // 缺字段、空格、大小写、浮点写法
        let p = parse_subscription_userinfo(" Download=95.0 ;TOTAL=100").unwrap();
        assert_eq!(p.download, Some(95));
        assert_eq!(p.upload, None);
        assert_eq!(p.used(), Some(95));
        assert!(p.low_remaining(), "剩余 5% 应判低余量");
        // total=0 表示不限量：不判低余量
        let z = parse_subscription_userinfo("upload=1; total=0").unwrap();
        assert!(!z.low_remaining());
        // 无可识别字段 → None（保留旧值语义）
        assert!(parse_subscription_userinfo("").is_none());
        assert!(parse_subscription_userinfo("foo=bar; baz=1").is_none());
        // expire=0 不算过期
        assert!(!parse_subscription_userinfo("expire=0").unwrap().expired(1900000000));
    }

    /// 审计 M1 回归：不可解析字段不得清掉已有值（解析层 + 合并层）。
    #[test]
    fn userinfo_unparsable_fields_never_clobber() {
        // total=unlimited：该字段不可解析 → 整体无可识别字段 → None（保留旧值）
        assert!(parse_subscription_userinfo("total=unlimited").is_none());
        // 重复键后值坏掉：先前的好值保留
        let i = parse_subscription_userinfo("upload=100; upload=abc; download=5").unwrap();
        assert_eq!(i.upload, Some(100), "坏掉的重复键不得清掉好值");
        assert_eq!(i.used(), Some(105));
        // 重复键后值可解析：后值覆盖（面板最新口径）
        let i = parse_subscription_userinfo("upload=100; upload=200").unwrap();
        assert_eq!(i.upload, Some(200));
        // 部分字段响应经字段级合并：缺的字段保留旧值，带的字段更新
        let mut old = parse_subscription_userinfo("upload=10; download=20; total=1000; expire=1893456000").unwrap();
        let partial = parse_subscription_userinfo("download=55").unwrap();
        old.merge_from(&partial);
        assert_eq!(old.upload, Some(10), "响应缺 upload 时保留旧值");
        assert_eq!(old.download, Some(55));
        assert_eq!(old.total, Some(1000));
        assert_eq!(old.expire, Some(1893456000));
        // 显式 0 是可解析值：照常覆盖（显示层对 0 有守卫）
        let zero = parse_subscription_userinfo("total=0; expire=0").unwrap();
        old.merge_from(&zero);
        assert_eq!(old.total, Some(0));
        assert_eq!(old.expire, Some(0));
        assert_eq!(old.upload, Some(10), "0 覆盖只影响带的字段");
        // 全部字段不可解析的响应合并后旧值全保留
        let mut old2 = parse_subscription_userinfo("upload=7; total=70").unwrap();
        if let Some(none_info) = parse_subscription_userinfo("total=unlimited; expire=never") {
            old2.merge_from(&none_info);
        }
        assert_eq!(old2.total, Some(70));
        assert_eq!(old2.upload, Some(7));
    }

    #[test]
    fn profile_title_decode() {
        assert_eq!(decode_profile_title("My Airport"), "My Airport");
        // base64 中文标题
        let enc = STANDARD.encode("我的机场");
        assert_eq!(decode_profile_title(&enc), "我的机场");
        // 恰好形似 base64 的纯 ASCII 标题不误解码
        assert_eq!(decode_profile_title("Test"), "Test");
        assert_eq!(decode_profile_title(""), "");
        assert_eq!(decode_profile_title("  spaced  "), "spaced");
    }

    #[test]
    fn sub_headers_from_shapes() {
        let h = sub_headers_from("upload=1; total=10", &STANDARD.encode("机场A"), "https://panel.example.com/");
        assert_eq!(h.userinfo.unwrap().total, Some(10));
        assert_eq!(h.profile_title, "机场A");
        assert_eq!(h.profile_url, "https://panel.example.com/");
        // 非 http(s) 的 profile_url 丢弃
        assert_eq!(sub_headers_from("", "", "javascript:alert(1)").profile_url, "");
        assert_eq!(sub_headers_from("", "", "ftp://x").profile_url, "");
    }
}
