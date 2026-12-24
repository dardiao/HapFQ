//! sing-box 配置生成：与 xray_gen 同形状——socks/http 全局口直达 proxy，
//! 规则口走 pac_mode 预设（whitelist/gfwlist/global）。
//! 核心选择策略：anytls/hysteria2/tuic 走 sing-box，其余走 Xray（见 Node::uses_singbox）；
//! 本生成器也能生成 vmess/vless/trojan/ss/socks/http 出站，但 xhttp 传输只有 Xray 支持，
//! 遇到 xhttp 直接报错让调用方走 Xray。juicity 两边都未接入，明确报错。
//!
//! 规则集用本地 .srs 文件（route.rule_set type=local format=binary），路径由调用方传入
//! rules_dir（data_dir/rules）：geosite-cn.srs / geoip-cn.srs / geosite-gfw.srs。
//! 文件不存在就不引用对应规则集（降级：whitelist 靠 final=proxy 兜底；gfwlist 缺
//! geosite-gfw 时 final 降级为 proxy），保证不生成 sing-box 拒收的配置。
//!
//! DNS 用 sing-box 1.12+ 新格式：dns-local（223.5.5.5 直连）+ dns-remote（8.8.8.8 经 proxy），
//! 国内域名走本地、其余走远程，避免污染；route.default_domain_resolver=dns-local
//! 保证代理服务器域名本身能直连解析（引导不回环）。

use crate::chain::{ChainContext, Family, GenCtx};
use crate::node::{normalize_network, Node, Protocol};
use crate::rules::{effective_rules_from, process_name_variants, process_rules, referenced_rulesets, GeoAvailability, ExtOutbound, RuleKind, Rules};
use crate::setting::{Ports, Setting};
use crate::xray_gen::listen_addr;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;

/// sing-box log.level 只认固定枚举；Setting 里是自由串（Xray 侧取值不同），非法值回退 info，
/// 否则 sing-box check 会拒收整份配置。
fn sb_log_level(setting: &Setting) -> &'static str {
    match setting.log_level.as_str() {
        "trace" => "trace",
        "debug" => "debug",
        "info" => "info",
        "warn" => "warn",
        "error" => "error",
        "fatal" => "fatal",
        "panic" => "panic",
        _ => "info",
    }
}

/// 三个入站（socks/http 全局口 + rule-http 规则口）：listen 随 port_sharing。
fn inbounds_json(setting: &Setting, ports: &Ports) -> Value {
    let listen = listen_addr(setting);
    json!([
        {"type": "socks", "tag": "socks", "listen": listen, "listen_port": ports.socks5},
        {"type": "http", "tag": "http", "listen": listen, "listen_port": ports.http},
        {"type": "http", "tag": "rule-http", "listen": listen, "listen_port": ports.http_with_pac}
    ])
}

/// inbound_sniffing 设置是否开启（逗号串非空即开，与 xray_gen 的 sniffing() 同判据）。
fn sniffing_on(setting: &Setting) -> bool {
    setting.inbound_sniffing.split(',').any(|s| !s.trim().is_empty())
}

/// TCP Fast Open 落到代理 outbound，唯独 anytls 除外：sing-box 1.14.9 实测
/// anytls 出站写 tcp_fast_open 会被拒收（"tcp_fast_open is not supported with
/// anytls outbound"）；其余协议（含 QUIC 的 hy2/tuic，字段被解码但不生效）均接受。
fn apply_tfo(ob: &mut Value, node: &Node, setting: &Setting) {
    if setting.tcp_fast_open == "yes" && node.protocol != Protocol::Anytls {
        ob["tcp_fast_open"] = json!(true);
    }
}

pub const RULESET_GEOSITE_CN: &str = "geosite-cn.srs";
pub const RULESET_GEOIP_CN: &str = "geoip-cn.srs";
pub const RULESET_GEOSITE_GFW: &str = "geosite-gfw.srs";
pub const RULESET_GEOSITE_ADS: &str = "geosite-category-ads-all.srs";

fn tls_block(node: &Node) -> Value {
    let sni = if node.sni.is_empty() { &node.address } else { &node.sni };
    let fingerprint = if node.fingerprint.is_empty() { "chrome" } else { &node.fingerprint };
    let mut tls = json!({
        "enabled": true,
        "server_name": sni,
        "insecure": node.allow_insecure
    });
    // uTLS 是 TCP TLS 指纹伪装，QUIC 协议（hysteria2/tuic）带上会在拨号时被 sing-box
    // 以 "unsupported usage for uTLS" 拒绝（check 能过、连接全失败）；只给 TCP 类协议写
    if !matches!(node.protocol, Protocol::Hysteria2 | Protocol::Tuic) {
        tls["utls"] = json!({"enabled": true, "fingerprint": fingerprint});
    }
    if node.security == "reality" {
        tls["reality"] = json!({"enabled": true, "public_key": node.public_key, "short_id": node.short_id});
    }
    tls
}

/// 传输层 → sing-box transport。tcp/空返回 None（不写 transport 字段）。
fn transport_block(node: &Node) -> Result<Option<Value>> {
    let network = normalize_network(&node.network);
    let path = if node.path.is_empty() { "/" } else { &node.path };
    let t = match network.as_str() {
        "" | "tcp" => return Ok(None),
        "ws" => {
            let mut ws = json!({"type": "ws", "path": path});
            if !node.host.is_empty() {
                ws["headers"] = json!({"Host": node.host});
            }
            ws
        }
        "grpc" => json!({"type": "grpc", "service_name": node.path}),
        "h2" | "http" => {
            let mut h = json!({"type": "http", "path": path});
            if !node.host.is_empty() {
                h["host"] = json!([node.host]);
            }
            h
        }
        "httpupgrade" => json!({"type": "httpupgrade", "path": path, "host": node.host}),
        "xhttp" => return Err(anyhow!("xhttp 传输只有 Xray 支持，sing-box 无此传输；该节点请走 Xray 核心")),
        other => return Err(anyhow!("sing-box 不支持的传输层: {other}")),
    };
    Ok(Some(t))
}

pub fn outbound_json(node: &Node, tag: &str) -> Result<Value> {
    let mut ob = match node.protocol {
        Protocol::Vmess => {
            let mut o = json!({"type": "vmess", "tag": tag, "server": node.address, "server_port": node.port,
                "uuid": node.credential,
                "security": if matches!(node.method.as_str(), "auto"|"aes-128-gcm"|"chacha20-poly1305"|"none") { node.method.as_str() } else { "auto" },
                "alter_id": node.alter_id});
            if node.tls {
                o["tls"] = tls_block(node);
            }
            if let Some(t) = transport_block(node)? {
                o["transport"] = t;
            }
            o
        }
        Protocol::Vless => {
            let mut o = json!({"type": "vless", "tag": tag, "server": node.address, "server_port": node.port, "uuid": node.credential});
            // vision flow 只在 tcp 传输合法，与 xray_gen 同一净化规则
            if matches!(normalize_network(&node.network).as_str(), "" | "tcp") && !node.flow.is_empty() {
                o["flow"] = json!(node.flow);
            }
            if node.tls {
                o["tls"] = tls_block(node);
            }
            if let Some(t) = transport_block(node)? {
                o["transport"] = t;
            }
            o
        }
        Protocol::Trojan => {
            let mut o = json!({"type": "trojan", "tag": tag, "server": node.address, "server_port": node.port,
                "password": node.credential, "tls": tls_block(node)});
            if let Some(t) = transport_block(node)? {
                o["transport"] = t;
            }
            o
        }
        Protocol::Shadowsocks => {
            // sing-box 的 shadowsocks 出站没有 transport 字段（写了会被拒收），ss+ws 等节点走 Xray
            if !matches!(normalize_network(&node.network).as_str(), "" | "tcp") {
                return Err(anyhow!("ss+{} 节点 sing-box 不支持传输层，请走 Xray 核心", normalize_network(&node.network)));
            }
            json!({"type": "shadowsocks", "tag": tag, "server": node.address, "server_port": node.port,
                "method": node.method, "password": node.credential})
        }
        Protocol::Socks => {
            let mut o = json!({"type": "socks", "tag": tag, "server": node.address, "server_port": node.port, "version": "5"});
            if !node.username.is_empty() {
                o["username"] = json!(node.username);
                o["password"] = json!(node.credential);
            }
            o
        }
        Protocol::Http => {
            let mut o = json!({"type": "http", "tag": tag, "server": node.address, "server_port": node.port});
            if !node.username.is_empty() {
                o["username"] = json!(node.username);
                o["password"] = json!(node.credential);
            }
            if node.tls {
                o["tls"] = tls_block(node);
            }
            o
        }
        Protocol::Hysteria2 => {
            let mut o = json!({"type": "hysteria2", "tag": tag, "server": node.address, "server_port": node.port,
                "password": node.credential, "tls": tls_block(node)});
            if !node.obfs.is_empty() {
                o["obfs"] = json!({"type": node.obfs, "password": node.obfs_password});
            }
            if node.up_mbps > 0 {
                o["up_mbps"] = json!(node.up_mbps);
            }
            if node.down_mbps > 0 {
                o["down_mbps"] = json!(node.down_mbps);
            }
            o
        }
        Protocol::Tuic => {
            // tuic 的 uuid 存 username 字段，credential 存 password（见 node.rs 注释）
            let mut tls = tls_block(node);
            tls["alpn"] = json!(["h3"]);
            let mut o = json!({"type": "tuic", "tag": tag, "server": node.address, "server_port": node.port,
                "uuid": node.username, "password": node.credential, "tls": tls});
            if !node.congestion_control.is_empty() {
                o["congestion_control"] = json!(node.congestion_control);
            }
            if !node.udp_relay_mode.is_empty() {
                o["udp_relay_mode"] = json!(node.udp_relay_mode);
            }
            o
        }
        Protocol::Anytls => {
            // padding_scheme 不进出站配置：sing-box 的 anytls 出站没有该字段
            // （scheme 由服务端下发，写进去会被 sing-box 以 unknown field 拒收）。
            // Node.padding_scheme 只做解析保留。
            json!({"type": "anytls", "tag": tag, "server": node.address, "server_port": node.port,
                "password": node.credential, "tls": tls_block(node)})
        }
        // WireGuard 在 sing-box 1.14 不是 outbound 而是 endpoint，单节点路径走
        // endpoint_json；outbound_json 收到 WG 说明调用方选错了生成路径
        Protocol::Wireguard => return Err(anyhow!("wireguard 在 sing-box 中是 endpoint 不是 outbound，请走 endpoint 生成（单节点 generate_singbox 已处理；自动组请走 Xray 家族）")),
        Protocol::Juicity => return Err(anyhow!("juicity 节点须先经链式转换（juicity::chain_transform）再生成配置")),
        p => return Err(anyhow!("sing-box 生成器不支持 {} 协议", p.as_str())),
    };
    ob["tag"] = json!(tag);
    Ok(ob)
}

struct RuleSets {
    geosite_cn: bool,
    geoip_cn: bool,
    geosite_gfw: bool,
    geosite_ads: bool,
}

/// .srs 文件是否可用：二进制规则集以 "SRS" 魔数开头。下载中断留下的残缺文件
/// 若只按「存在」判断会被引用进配置，sing-box check 必挂、TUN 永远开不起来。
pub fn srs_file_valid(path: &Path) -> bool {
    use std::io::Read;
    let Ok(mut f) = std::fs::File::open(path) else { return false };
    let mut head = [0u8; 4];
    if f.read_exact(&mut head).is_err() {
        return false;
    }
    head[..3] == *b"SRS" && f.metadata().map(|m| m.len() > 100).unwrap_or(false)
}

fn probe_rulesets(rules_dir: &Path) -> RuleSets {
    RuleSets {
        geosite_cn: srs_file_valid(&rules_dir.join(RULESET_GEOSITE_CN)),
        geoip_cn: srs_file_valid(&rules_dir.join(RULESET_GEOIP_CN)),
        geosite_gfw: srs_file_valid(&rules_dir.join(RULESET_GEOSITE_GFW)),
        geosite_ads: srs_file_valid(&rules_dir.join(RULESET_GEOSITE_ADS)),
    }
}

fn ruleset_entries(rules_dir: &Path, rs: &RuleSets) -> Vec<Value> {
    let mut out = Vec::new();
    let mut push = |tag: &str, file: &str| {
        out.push(json!({"type": "local", "tag": tag, "format": "binary", "path": rules_dir.join(file).to_string_lossy()}));
    };
    if rs.geosite_cn {
        push("geosite-cn", RULESET_GEOSITE_CN);
    }
    if rs.geoip_cn {
        push("geoip-cn", RULESET_GEOIP_CN);
    }
    if rs.geosite_gfw {
        push("geosite-gfw", RULESET_GEOSITE_GFW);
    }
    if rs.geosite_ads {
        push("geosite-category-ads-all", RULESET_GEOSITE_ADS);
    }
    out
}

/// 自定义出口声明 → sing-box outbounds 条目（socks/http）。
fn ext_outbounds_json(ext_outbounds: &[ExtOutbound]) -> Vec<Value> {
    ext_outbounds
        .iter()
        .map(|e| {
            let mut v = json!({"type": e.protocol, "tag": e.name, "server": e.address, "server_port": e.port});
            if !e.user.is_empty() {
                v["username"] = json!(e.user);
                v["password"] = json!(e.pass);
            }
            v
        })
        .collect()
}

/// 把自定义规则翻译成 sing-box route 规则，返回 (规则列表, final 出口)。
/// geosite/geoip 只引用随附且可用的规则集（geosite-cn / geosite-gfw / geoip-cn），
/// 未随附的规则集名跳过该条规则——引用不存在的 rule_set 会让 sing-box 拒收整份配置；
/// geoip:private 用 sing-box 原生 ip_is_private 表达。
fn rules_to_singbox(rules: &Rules, rs: &RuleSets, inbound: Option<&str>, ctx: &GenCtx) -> (Vec<Value>, String) {
    let mut out: Vec<Value> = Vec::new();
    for r in &rules.rules {
        // 进程规则不进普通 route 翻译：只在 TUN 生成里单独前置（优先级高于域名/IP）
        if r.kind == RuleKind::Process {
            continue;
        }
        let mut v = json!({"action": "route", "outbound": r.outbound});
        if let Some(tag) = inbound {
            v["inbound"] = json!([tag]);
        }
        match r.kind {
            RuleKind::Domain => v["domain"] = json!([r.value.clone()]),
            RuleKind::Suffix => v["domain_suffix"] = json!([r.value.clone()]),
            RuleKind::Keyword => v["domain_keyword"] = json!([r.value.clone()]),
            RuleKind::Ip => v["ip_cidr"] = json!([r.value.clone()]),
            RuleKind::GeoSite => {
                let avail = match r.value.as_str() {
                    "cn" => rs.geosite_cn.then_some("geosite-cn"),
                    // 黑名单预设的 geolocation-!cn 在 sing-box 侧用随附的 geosite-gfw 规则集表达
                    "gfw" | "geolocation-!cn" => rs.geosite_gfw.then_some("geosite-gfw"),
                    "category-ads-all" => rs.geosite_ads.then_some("geosite-category-ads-all"),
                    _ => None,
                };
                match avail {
                    Some(tag) => v["rule_set"] = json!(tag),
                    None => continue,
                }
            }
            RuleKind::GeoIp => match r.value.as_str() {
                "private" => v["ip_is_private"] = json!(true),
                "cn" if rs.geoip_cn => v["rule_set"] = json!("geoip-cn"),
                _ => continue,
            },
            RuleKind::Port => {
                if let Some((a, b)) = r.value.split_once('-') {
                    v["port_range"] = json!([format!("{a}:{b}")]);
                } else {
                    v["port"] = json!([r.value.parse::<u16>().unwrap_or(0)]);
                }
            }
            RuleKind::Ruleset => {
                // 规则集订阅：有本地文件才引用（无文件跳过，守护另行警告）
                match ctx.rulesets.iter().find(|x| x.name == r.value) {
                    Some(rs2) if rs2.file.is_some() => v["rule_set"] = json!(rs2.tag),
                    _ => continue,
                }
            }
            RuleKind::Process => unreachable!(),
        }
        out.push(v);
    }
    (out, rules.default_outbound.clone())
}

/// 被生效规则引用且有本地文件的用户规则集的 rule_set 条目（本地文件引用）。
fn user_ruleset_entries(eff: &Rules, ctx: &GenCtx) -> Vec<Value> {
    let mut out = Vec::new();
    for name in referenced_rulesets(eff) {
        if let Some(rs) = ctx.rulesets.iter().find(|x| x.name == name) {
            if let Some(entry) = rs.singbox_entry() {
                out.push(entry);
            }
        }
    }
    out
}

/// TUN 进程规则翻译（3.0.32）：独立存储的进程规则 → process_name 规则
/// （大小写/.exe 变体展开），所有分流模式统一注入，不再随规则文本在
/// 预设模式下消失。文本里残留的 process: 行（迁移前的旧调用/单测）并入
/// 其后、同名以独立存储为准。出口在当前配置不存在的条目跳过并记日志，
/// 不让一条坏规则拖垮整份 TUN 配置。顺序：防回环排除之后、域名/IP 之前。
fn tun_process_rules(ctx: &GenCtx, custom_rules: &Rules, valid_outbounds: &[String]) -> Vec<Value> {
    let mut merged: Vec<crate::rules::ProcessRule> = ctx.process_rules.to_vec();
    for r in process_rules(custom_rules) {
        let key = crate::rules::normalize_process_name(&r.value);
        if !merged.iter().any(|p| crate::rules::normalize_process_name(&p.name) == key) {
            merged.push(crate::rules::ProcessRule { name: r.value, outbound: r.outbound });
        }
    }
    merged
        .iter()
        .filter(|r| {
            let ok = valid_outbounds.is_empty() || valid_outbounds.iter().any(|v| v == &r.outbound);
            if !ok {
                eprintln!("hapfq: 进程规则 {} 的出口「{}」在当前配置不存在，已跳过", r.name, r.outbound);
            }
            ok
        })
        .map(|r| {
            json!({
                "inbound": ["tun-in"],
                "process_name": process_name_variants(&r.name),
                "action": "route",
                "outbound": r.outbound
            })
        })
        .collect()
}

/// 配置里已有的出口 tag（outbounds + endpoints，WireGuard 的 proxy 是 endpoint）。
fn cfg_outbound_tags(cfg: &Value) -> Vec<String> {
    let mut tags = Vec::new();
    for key in ["outbounds", "endpoints"] {
        if let Some(arr) = cfg.get(key).and_then(|v| v.as_array()) {
            for o in arr {
                if let Some(t) = o.get("tag").and_then(|v| v.as_str()) {
                    tags.push(t.to_string());
                }
            }
        }
    }
    tags
}

/// 规则集可用性（供连接页规则求值与生成器共用同一探针结果）。
pub fn geo_availability(rules_dir: &Path) -> GeoAvailability {
    let rs = probe_rulesets(rules_dir);
    GeoAvailability { geosite_cn: rs.geosite_cn, geosite_gfw: rs.geosite_gfw, geoip_cn: rs.geoip_cn, geosite_ads: rs.geosite_ads }
}

/// geosite 类别在 sing-box 侧的支持情况（3.0.5）：保存规则时逐类校验用。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeositeSupport {
    /// 有对应表达（规则集就绪或原生表达），规则可生效
    Mapped,
    /// 类别已知但对应 .srs 文件缺失/损坏，规则会被跳过
    MissingFile,
    /// 类别未知，sing-box 侧无表达
    Unknown,
}

pub fn geosite_category_support(cat: &str, avail: &GeoAvailability) -> GeositeSupport {
    match cat {
        "cn" => {
            if avail.geosite_cn {
                GeositeSupport::Mapped
            } else {
                GeositeSupport::MissingFile
            }
        }
        "gfw" | "geolocation-!cn" => {
            if avail.geosite_gfw {
                GeositeSupport::Mapped
            } else {
                GeositeSupport::MissingFile
            }
        }
        "category-ads-all" => {
            if avail.geosite_ads {
                GeositeSupport::Mapped
            } else {
                GeositeSupport::MissingFile
            }
        }
        // private 用 sing-box 原生 ip_is_private 表达，不依赖规则集文件
        "private" => GeositeSupport::Mapped,
        _ => GeositeSupport::Unknown,
    }
}

/// 网关 DNS 上游地址（3.0.5）：规范化为 "ip:port"（IPv6 带方括号）。
/// 优先 setting.gateway_dns_upstream（可解析时）；否则取 dns_server_entries
/// 中第一个纯 IP 条目补 53；再否则回退 223.5.5.5:53。
pub fn gateway_dns_upstream_addr(setting: &Setting) -> String {
    fn fmt_addr(ip: std::net::IpAddr, port: u16) -> String {
        if ip.is_ipv6() {
            format!("[{ip}]:{port}")
        } else {
            format!("{ip}:{port}")
        }
    }
    if let Some((ip, port)) = crate::setting::parse_ip_port(&setting.gateway_dns_upstream) {
        return fmt_addr(ip, port);
    }
    for e in setting.dns_server_entries() {
        if let Ok(ip) = e.trim().parse::<std::net::IpAddr>() {
            return fmt_addr(ip, 53);
        }
    }
    "223.5.5.5:53".to_string()
}

/// 规则里是否含靠 geosite-gfw 规则集表达的境外识别规则（gfw / geolocation-!cn）。
fn rules_have_gfw_geosite(rules: &Rules) -> bool {
    rules.rules.iter().any(|r| r.kind == RuleKind::GeoSite && matches!(r.value.as_str(), "gfw" | "geolocation-!cn"))
}

/// blacklist/gfwlist 降级：缺 geosite-gfw 规则集时无法识别境外域名，
/// 降级为「国内直连 + 其余代理」，宁可多代理不可把境外流量误直连。
/// 预设路径与 rules_text 路径（GFWList 文本含 geosite:gfw 时）共用，避免两份逻辑漂移。
fn apply_gfw_degrade(pac_mode: &str, parsed: &Rules, rs: &RuleSets, inbound: Option<&str>, rules: &mut Vec<Value>, fin: &mut String) {
    if matches!(pac_mode, "blacklist" | "gfwlist") && !rs.geosite_gfw && rules_have_gfw_geosite(parsed) {
        let mut push_direct = |mut v: Value| {
            if let Some(tag) = inbound {
                v["inbound"] = json!([tag]);
            }
            rules.push(v);
        };
        if rs.geosite_cn {
            push_direct(json!({"rule_set": "geosite-cn", "action": "route", "outbound": "direct"}));
        }
        if rs.geoip_cn {
            push_direct(json!({"rule_set": "geoip-cn", "action": "route", "outbound": "direct"}));
        }
        *fin = "proxy".to_string();
    }
}

/// 生效规则的 sing-box 翻译：规则来源判定与连接页规则求值共用
/// rules::effective_rules_from（rules_text 适用取其解析结果，否则取预设），
/// 再经 rules_to_singbox 翻译（geolocation-!cn 已映射到 geosite-gfw 规则集）；
/// blacklist/gfwlist 缺 geosite-gfw 时降级为「国内直连 + 其余代理」。
fn effective_singbox_rules(setting: &Setting, rs: &RuleSets, custom_rules: &Rules, inbound: Option<&str>, ctx: &GenCtx) -> (Vec<Value>, String) {
    let eff = effective_rules_from(&setting.pac_mode, custom_rules);
    let (mut rules, mut fin) = rules_to_singbox(&eff, rs, inbound, ctx);
    apply_gfw_degrade(&setting.pac_mode, &eff, rs, inbound, &mut rules, &mut fin);
    (rules, fin)
}

fn route_block(setting: &Setting, rs: &RuleSets, rules_dir: &Path, custom_rules: &Rules, ctx: &GenCtx) -> Value {
    // 全局口（socks/http）直达 proxy；规则口按 pac_mode 分流
    let mut rules: Vec<Value> = Vec::new();
    // 入站嗅探：sing-box 1.13 起入站 sniff 字段已移除（写了 check 直接拒收），
    // 改用 route 的 sniff 动作，作用于三个入站，与 Xray 侧每入站 sniffing 等价；
    // 规则口的域名分流靠它拿到域名，必须排在所有 route 规则之前。
    if sniffing_on(setting) {
        rules.push(json!({"inbound": ["socks", "http", "rule-http"], "action": "sniff"}));
    }
    rules.push(json!({"inbound": ["socks", "http"], "action": "route", "outbound": "proxy"}));
    let (eff_rules, final_out) = effective_singbox_rules(setting, rs, custom_rules, Some("rule-http"), ctx);
    rules.extend(eff_rules);
    let mut entries = ruleset_entries(rules_dir, rs);
    entries.extend(user_ruleset_entries(&effective_rules_from(&setting.pac_mode, custom_rules), ctx));
    json!({
        "rules": rules,
        "rule_set": entries,
        "final": final_out,
        "default_domain_resolver": "dns-local",
        // TUN 下 direct 出口必须绑物理网卡，否则直连流量（含 dns-local 的 UDP 查询）
        // 会按默认路由再进 TUN 成环：表现为国内域名解析失败、国外经代理正常
        "auto_detect_interface": true
    })
}

/// 把一条 custom DNS 条目建成 sing-box DNS server：纯 IP → udp；https:// → https（DoH）。
/// 其余写法返回 None（调用方过滤）。detour=proxy 表示该服务器的查询经代理出口。
fn sb_dns_server(tag: &str, entry: &str, detour_proxy: bool) -> Option<Value> {
    let mut v = if let Some(rest) = entry.strip_prefix("https://") {
        let (hostport, path) = match rest.split_once('/') {
            Some((h, p)) => (h, format!("/{p}")),
            None => (rest, "/dns-query".to_string()),
        };
        if hostport.is_empty() || hostport.chars().any(|c| c.is_whitespace()) {
            return None;
        }
        let (host, port) = if let Some(stripped) = hostport.strip_prefix('[') {
            let (h, rest) = stripped.split_once(']')?;
            (h.to_string(), rest.strip_prefix(':').and_then(|p| p.parse::<u16>().ok()))
        } else if let Some((h, p)) = hostport.rsplit_once(':') {
            match p.parse::<u16>() {
                Ok(port) => (h.to_string(), Some(port)),
                Err(_) => (hostport.to_string(), None),
            }
        } else {
            (hostport.to_string(), None)
        };
        let mut s = json!({"type": "https", "tag": tag, "server": host, "path": path});
        if let Some(port) = port {
            s["server_port"] = json!(port);
        }
        s
    } else if let Ok(ip) = entry.parse::<std::net::IpAddr>() {
        json!({"type": "udp", "tag": tag, "server": ip.to_string()})
    } else if let Ok(sa) = entry.parse::<std::net::SocketAddr>() {
        json!({"type": "udp", "tag": tag, "server": sa.ip().to_string(), "server_port": sa.port()})
    } else {
        return None;
    };
    if detour_proxy {
        v["detour"] = json!("proxy");
    }
    Some(v)
}

/// 按 dns_mode 建 DNS servers，返回 (servers, final tag)。
/// system：非 TUN 用系统解析（type=local）；TUN 下改用 223.5.5.5 + 8.8.8.8 防污染对
/// （系统解析在 TUN 里会回环/污染，防污染语义优先）。
/// remote：dns-local 223.5.5.5 直连 + dns-remote Google DoH 经 proxy。
/// custom：条目逐个建 server，首条为 dns-local（直连），第二条为 dns-remote（经 proxy），
/// 其余 dns-custom-N；空/全非法回退默认防污染对。
pub fn sb_dns_servers(setting: &Setting, tun: bool) -> (Vec<Value>, String) {
    match setting.dns_mode.as_str() {
        "remote" => (
            vec![
                json!({"type": "udp", "tag": "dns-local", "server": "223.5.5.5"}),
                json!({"type": "https", "tag": "dns-remote", "server": "dns.google", "path": "/dns-query", "detour": "proxy"}),
            ],
            "dns-remote".to_string(),
        ),
        "custom" => {
            let entries = setting.dns_server_entries();
            let mut servers: Vec<Value> = Vec::new();
            for e in &entries {
                let (tag, detour) = match servers.len() {
                    0 => ("dns-local".to_string(), false),
                    1 => ("dns-remote".to_string(), true),
                    n => (format!("dns-custom-{}", n + 1), false),
                };
                if let Some(s) = sb_dns_server(&tag, e, detour) {
                    servers.push(s);
                }
            }
            if servers.is_empty() {
                return (
                    vec![
                        json!({"type": "udp", "tag": "dns-local", "server": "223.5.5.5"}),
                        json!({"type": "tcp", "tag": "dns-remote", "server": "8.8.8.8", "detour": "proxy"}),
                    ],
                    "dns-remote".to_string(),
                );
            }
            let fin = if servers.len() > 1 { "dns-remote" } else { "dns-local" }.to_string();
            (servers, fin)
        }
        _ if tun => (
            vec![
                json!({"type": "udp", "tag": "dns-local", "server": "223.5.5.5"}),
                json!({"type": "tcp", "tag": "dns-remote", "server": "8.8.8.8", "detour": "proxy"}),
            ],
            "dns-remote".to_string(),
        ),
        _ => (vec![json!({"type": "local", "tag": "dns-local"})], "dns-local".to_string()),
    }
}

/// 自定义 DNS hosts → sing-box hosts 类型 DNS server（predefined 预置应答）。
/// 无 hosts（或解析失败，保存入口已校验）返回 None，生成结果与旧版一致。
fn hosts_dns_server(setting: &Setting) -> Option<Value> {
    let hosts = setting.dns_hosts_entries().unwrap_or_default();
    if hosts.is_empty() {
        return None;
    }
    let mut predefined = serde_json::Map::new();
    for (d, ips) in &hosts {
        predefined.insert(d.clone(), json!(ips));
    }
    Some(json!({"type": "hosts", "tag": "dns-hosts", "predefined": predefined}))
}

/// hosts 域名规则：命中自定义 hosts 的域名走 dns-hosts，须排在其他 DNS 规则之前。
fn hosts_dns_rule(setting: &Setting) -> Option<Value> {
    let hosts = setting.dns_hosts_entries().unwrap_or_default();
    if hosts.is_empty() {
        return None;
    }
    let domains: Vec<&str> = hosts.iter().map(|(d, _)| d.as_str()).collect();
    Some(json!({"domain": domains, "server": "dns-hosts"}))
}

fn dns_block(setting: &Setting, rs: &RuleSets) -> Value {
    let (mut servers, fin) = sb_dns_servers(setting, false);
    let mut dns_rules = Vec::new();
    if let Some(hs) = hosts_dns_server(setting) {
        servers.insert(0, hs);
        if let Some(r) = hosts_dns_rule(setting) {
            dns_rules.push(r);
        }
    }
    if rs.geosite_cn {
        dns_rules.push(json!({"rule_set": "geosite-cn", "server": "dns-local"}));
    }
    json!({
        "servers": servers,
        "rules": dns_rules,
        "final": fin,
        "strategy": "prefer_ipv4"
    })
}

/// TUN 场景的 DNS 块：防污染语义——国内域名 dns-local、其余 dns-remote（system 模式亦然，
/// 见 sb_dns_servers 的 tun 分支）。
fn tun_dns_block(setting: &Setting, rs: &RuleSets) -> Value {
    let (mut servers, fin) = sb_dns_servers(setting, true);
    let mut dns_rules = Vec::new();
    if let Some(hs) = hosts_dns_server(setting) {
        servers.insert(0, hs);
        if let Some(r) = hosts_dns_rule(setting) {
            dns_rules.push(r);
        }
    }
    if rs.geosite_cn {
        dns_rules.push(json!({"rule_set": "geosite-cn", "server": "dns-local"}));
    }
    json!({
        "servers": servers,
        "rules": dns_rules,
        "final": fin,
        "strategy": "prefer_ipv4"
    })
}

/// sing-box clash_api 监听端口（流量统计采集 /connections）。固定 20174，避开用户端口段。
pub const CLASH_API_PORT: u16 = 20174;

fn experimental_block() -> Value {
    json!({"clash_api": {"external_controller": format!("127.0.0.1:{CLASH_API_PORT}")}})
}

/// WireGuard → sing-box endpoint（1.14 形态：peers 数组、reserved 三字节数组、
/// persistent_keepalive_interval 秒数）。route 的 final/规则可按 tag 指向 endpoint。
pub fn endpoint_json(node: &Node, tag: &str) -> Result<Value> {
    if node.protocol != Protocol::Wireguard {
        return Err(anyhow!("endpoint_json 只处理 wireguard 节点"));
    }
    let mut peer = json!({
        "address": node.address,
        "port": node.port,
        "public_key": node.wg_public_key,
        "allowed_ips": ["0.0.0.0/0", "::/0"],
        "persistent_keepalive_interval": 25
    });
    if !node.wg_preshared_key.is_empty() {
        peer["pre_shared_key"] = json!(node.wg_preshared_key);
    }
    let reserved = node.wg_reserved_bytes();
    if !reserved.is_empty() {
        peer["reserved"] = json!(reserved);
    }
    let mut ep = json!({
        "type": "wireguard",
        "tag": tag,
        "address": node.wg_addresses(),
        "private_key": node.wg_private_key,
        "peers": [peer]
    });
    if node.wg_mtu > 0 {
        ep["mtu"] = json!(node.wg_mtu);
    }
    Ok(ep)
}

/// 链式实体构建器（sing-box）：递归把实体图生成 outbounds/endpoints。
/// 同家族前置用 detour 内联（WG endpoint 同样带 detour，真核心 check 已验），
/// 跨家族前置生成指向 provider 本地 SOCKS 的 socks outbound。
struct SbBuild<'a> {
    ctx: &'a ChainContext,
    setting: &'a Setting,
    rr_index: usize,
    memo: HashMap<String, String>,
    counter: usize,
}

impl<'a> SbBuild<'a> {
    fn fresh_tag(&mut self) -> String {
        self.counter += 1;
        format!("chain{}", self.counter)
    }

    /// 建实体出口，返回 (outbounds, endpoints)：本实体在前、前置实体在后，
    /// 保证主出口仍是 outbounds[0]（与旧版产出同序）。已建实体返回空集
    /// （tag 已在 memo，调用方直接引用）。
    fn build_entity(&mut self, key: &str, tag: &str) -> Result<(Vec<Value>, Vec<Value>)> {
        if self.memo.contains_key(key) {
            return Ok((Vec::new(), Vec::new()));
        }
        if let Some(port) = self.ctx.provider_port(key, Family::Singbox) {
            self.memo.insert(key.to_string(), tag.to_string());
            return Ok((vec![json!({"type": "socks", "tag": tag, "server": "127.0.0.1", "server_port": port, "version": "5"})], Vec::new()));
        }
        let entity = self.ctx.graph.entities.get(key).cloned().ok_or_else(|| anyhow!("链式实体不存在: {key}"))?;
        let (obs, eps) = if entity.is_auto {
            let prefix = if tag == "proxy" { "proxy-".to_string() } else { format!("{tag}p") };
            let mut cand_tags: Vec<String> = Vec::new();
            let mut cand_obs: Vec<Value> = Vec::new();
            let mut cand_eps: Vec<Value> = Vec::new();
            for (i, (node, dialer)) in entity.nodes.iter().zip(entity.node_dialers.iter()).enumerate() {
                let ct = format!("{prefix}{}", i + 1);
                cand_tags.push(ct.clone());
                let (o, e) = self.build_node(node, &ct, dialer.as_deref())?;
                cand_obs.extend(o);
                cand_eps.extend(e);
            }
            // 组在前、候选在后（与旧版 auto 产出同序）
            let mut obs = vec![auto_group_json(&cand_tags, self.setting, self.rr_index, tag)];
            obs.extend(cand_obs);
            (obs, cand_eps)
        } else {
            self.build_node(&entity.nodes[0], tag, entity.dialer.as_deref())?
        };
        self.memo.insert(key.to_string(), tag.to_string());
        Ok((obs, eps))
    }

    /// 建单个节点出口：本节点在前，其前置实体递归追加在后。
    fn build_node(&mut self, node: &Node, tag: &str, dialer: Option<&str>) -> Result<(Vec<Value>, Vec<Value>)> {
        let dialer_tag = dialer.map(|dk| self.memo.get(dk).cloned().unwrap_or_else(|| self.fresh_tag()));
        let mut obs: Vec<Value> = Vec::new();
        let mut eps: Vec<Value> = Vec::new();
        if node.protocol == Protocol::Wireguard {
            let mut ep = endpoint_json(node, tag)?;
            if let Some(dt) = &dialer_tag {
                ep["detour"] = json!(dt);
            }
            eps.push(ep);
        } else {
            let mut ob = outbound_json(node, tag)?;
            apply_tfo(&mut ob, node, self.setting);
            if let Some(dt) = &dialer_tag {
                ob["detour"] = json!(dt);
            }
            obs.push(ob);
        }
        if let (Some(dk), Some(dt)) = (dialer, dialer_tag) {
            let (o, e) = self.build_entity(dk, &dt)?;
            obs.extend(o);
            eps.extend(e);
        }
        Ok((obs, eps))
    }
}

pub fn generate_singbox(node: &Node, setting: &Setting, ports: &Ports, rules_dir: &Path, custom_rules: &Rules, ext_outbounds: &[ExtOutbound]) -> Result<Value> {
    generate_singbox_inner(std::slice::from_ref(node), false, setting, ports, rules_dir, custom_rules, ext_outbounds, &GenCtx::default(), 0)
}

/// 带生成上下文版（规则集引用 + 链式代理）：守护启动核心走这条。
pub fn generate_singbox_ctx(node: &Node, setting: &Setting, ports: &Ports, rules_dir: &Path, custom_rules: &Rules, ext_outbounds: &[ExtOutbound], ctx: &GenCtx) -> Result<Value> {
    generate_singbox_inner(std::slice::from_ref(node), false, setting, ports, rules_dir, custom_rules, ext_outbounds, ctx, 0)
}

fn generate_singbox_inner(nodes: &[Node], is_auto: bool, setting: &Setting, ports: &Ports, rules_dir: &Path, custom_rules: &Rules, ext_outbounds: &[ExtOutbound], ctx: &GenCtx, rr_index: usize) -> Result<Value> {
    let rs = probe_rulesets(rules_dir);
    let (mut outbounds, endpoints) = match ctx.chain {
        Some(chain) => {
            let mut b = SbBuild {
                ctx: chain,
                setting,
                rr_index,
                memo: HashMap::new(),
                counter: 0,
            };
            b.build_entity(&chain.graph.main_key.clone(), "proxy")?
        }
        None => {
            if is_auto {
                let tags: Vec<String> = (0..nodes.len()).map(|i| format!("proxy-{}", i + 1)).collect();
                let mut obs: Vec<Value> = vec![auto_group_json(&tags, setting, rr_index, "proxy")];
                for (i, n) in nodes.iter().enumerate() {
                    let mut ob = outbound_json(n, &format!("proxy-{}", i + 1))?;
                    apply_tfo(&mut ob, n, setting);
                    obs.push(ob);
                }
                (obs, Vec::new())
            } else if nodes[0].protocol == Protocol::Wireguard {
                // WireGuard 单节点：proxy 是 endpoint 不是 outbound，route 按 tag 指向它
                (Vec::new(), vec![endpoint_json(&nodes[0], "proxy")?])
            } else {
                let mut proxy_ob = outbound_json(&nodes[0], "proxy")?;
                apply_tfo(&mut proxy_ob, &nodes[0], setting);
                (vec![proxy_ob], Vec::new())
            }
        }
    };
    outbounds.push(json!({"type": "direct", "tag": "direct"}));
    outbounds.push(json!({"type": "block", "tag": "block"}));
    outbounds.extend(ext_outbounds_json(ext_outbounds));
    let mut cfg = json!({
        "log": {"level": sb_log_level(setting)},
        "dns": dns_block(setting, &rs),
        "inbounds": inbounds_json(setting, ports),
        "outbounds": outbounds,
        "route": route_block(setting, &rs, rules_dir, custom_rules, ctx),
        // clash_api 与其他 sing-box 配置一致：流量统计与连接查看靠它
        "experimental": experimental_block()
    });
    if !endpoints.is_empty() {
        cfg["endpoints"] = json!(endpoints);
    }
    Ok(cfg)
}

/// 链式临时测速配置（sing-box）：本地 SOCKS → 主实体整链出口。
pub fn build_singbox_temp_chain(ctx: &ChainContext, port: u16, setting: &Setting) -> Result<Value> {
    build_singbox_provider(ctx, &ctx.graph.main_key.clone(), port, setting)
}

/// 跨家族 provider 的 sing-box 配置：本地 SOCKS 入站 → 前置实体出口。
pub fn build_singbox_provider(ctx: &ChainContext, entity_key: &str, port: u16, setting: &Setting) -> Result<Value> {
    let mut b = SbBuild {
        ctx,
        setting,
        rr_index: 0,
        memo: HashMap::new(),
        counter: 0,
    };
    let (mut outbounds, endpoints) = b.build_entity(entity_key, "proxy")?;
    outbounds.push(json!({"type": "direct", "tag": "direct"}));
    outbounds.push(json!({"type": "block", "tag": "block"}));
    // DNS 与主配置同源（3.0.5）：按 setting 的 dns_mode 建服务器，final 指其返回 tag；
    // default_domain_resolver 保持 dns-local（sb_dns_servers 恒含该 tag，
    // 与主生成路径一致，避免经 detour 的 dns-remote 解析出站域名成环）
    let (dns_servers, dns_final) = sb_dns_servers(setting, false);
    let mut cfg = json!({
        "log": {"level": sb_log_level(setting)},
        "dns": {"servers": dns_servers, "final": dns_final},
        "inbounds": [{"type": "socks", "tag": "socks", "listen": "127.0.0.1", "listen_port": port}],
        "outbounds": outbounds,
        "route": {"final": "proxy", "default_domain_resolver": "dns-local", "auto_detect_interface": true}
    });
    if !endpoints.is_empty() {
        cfg["endpoints"] = json!(endpoints);
    }
    Ok(cfg)
}

/// roundRobin 轮换计数（进程内内存计数）：每次生成 auto 配置（即每次启动/重启核心）
/// 轮换到下一个候选。守护进程重启后从 0 重新计，语义是「每次启动核心换一个出口」。
static RR_COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// 自动组出口组（tag=proxy）：按 auto_strategy 生成 urltest 或 selector。
/// - leastPing/leastLoad → urltest（sing-box 无连接数感知，leastLoad 近似为 urltest 最快）
/// - random → selector，生成时随机选一个候选作 default
/// - roundRobin → selector，按内存计数轮换 default（rr_index 由调用方给出便于测试）
fn auto_group_json(tags: &[String], setting: &Setting, rr_index: usize, tag: &str) -> Value {
    match setting.normalized_auto_strategy() {
        "random" => {
            let n = tags.len().max(1);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos() as usize)
                .unwrap_or(0);
            let pick = (nanos ^ (nanos >> 16)) % n;
            json!({
                "type": "selector", "tag": tag, "outbounds": tags,
                "default": tags[pick], "interrupt_exist_connections": false
            })
        }
        "roundRobin" => {
            let pick = if tags.is_empty() { 0 } else { rr_index % tags.len() };
            json!({
                "type": "selector", "tag": tag, "outbounds": tags,
                "default": tags[pick], "interrupt_exist_connections": false
            })
        }
        _ => json!({
            "type": "urltest", "tag": tag, "outbounds": tags,
            "url": setting.node_probe_url, "interval": "3m", "tolerance": 50, "idle_timeout": "30m"
        }),
    }
}

/// urltest/selector 自动组：按负载策略在候选出口间选路（见 auto_group_json）。
/// roundRobin 轮转计数（守护调用 ctx 入口时取下一个）。
pub fn next_rr_index() -> usize {
    RR_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

pub fn generate_singbox_auto(nodes: &[Node], setting: &Setting, ports: &Ports, rules_dir: &Path, custom_rules: &Rules, ext_outbounds: &[ExtOutbound]) -> Result<Value> {
    let rr = next_rr_index();
    generate_singbox_auto_with_index(nodes, setting, ports, rules_dir, custom_rules, ext_outbounds, rr)
}

/// 同 generate_singbox_auto，但 roundRobin 的轮换索引由调用方传入（测试可复现）。
pub fn generate_singbox_auto_with_index(nodes: &[Node], setting: &Setting, ports: &Ports, rules_dir: &Path, custom_rules: &Rules, ext_outbounds: &[ExtOutbound], rr_index: usize) -> Result<Value> {
    generate_singbox_auto_ctx(nodes, setting, ports, rules_dir, custom_rules, ext_outbounds, &GenCtx::default(), rr_index)
}

/// 带生成上下文版自动组（规则集引用 + 链式代理）。
pub fn generate_singbox_auto_ctx(nodes: &[Node], setting: &Setting, ports: &Ports, rules_dir: &Path, custom_rules: &Rules, ext_outbounds: &[ExtOutbound], ctx: &GenCtx, rr_index: usize) -> Result<Value> {
    if nodes.is_empty() && ctx.chain.is_none() {
        anyhow::bail!("自动组没有候选节点");
    }
    generate_singbox_inner(nodes, true, setting, ports, rules_dir, custom_rules, ext_outbounds, ctx, rr_index)
}

/// TUN 入站（macOS 需 root 运行核心，由守护进程的特权 helper 拉起）。
/// strict_route 关闭：v1 先求稳，路由由 sing-box 在退出时自动恢复。
pub fn tun_inbound() -> Value {
    tun_inbound_excluding(&[])
}

/// 带路由排除的 TUN 入站：exclude_cidrs 内的目标不进 TUN（auto_route 不为其加路由），
/// 链式模式下节点服务器地址靠它绕开 TUN，避免 Xray 拨节点被捕获成环路——
/// 比「进 TUN 后再按 ip_cidr 规则直连」更靠前一层，域名解析出新 IP 时也不依赖规则命中。
pub fn tun_inbound_excluding(exclude_cidrs: &[String]) -> Value {
    let mut v = json!({
        "type": "tun", "tag": "tun-in",
        "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
        "auto_route": true, "strict_route": false,
        "stack": "system"
    });
    // Windows 的 TUN 网卡固定命名，守护靠网卡名对账 TUN 是否真起来（wintun 驱动）
    #[cfg(target_os = "windows")]
    {
        v["interface_name"] = json!("HapFQ");
    }
    if !exclude_cidrs.is_empty() {
        v["route_exclude_address"] = json!(exclude_cidrs);
    }
    v
}

/// 给 sing-box 原生配置（anytls/hysteria2/tuic 节点或 sing-box 自动组）加 TUN 入站与分流规则。
/// 分流语义与规则口一致：whitelist=私有+国内直连其余代理；gfwlist=名单内代理其余直连；global=全代理。
pub fn add_tun_inbound(cfg: Value, setting: &Setting, rules_dir: &Path, custom_rules: &Rules) -> Value {
    add_tun_inbound_ctx(cfg, setting, rules_dir, custom_rules, &GenCtx::default())
}

/// 带生成上下文版（规则集引用 + 进程规则）：守护启动 TUN 走这条。
/// TUN 规则顺序：sniff → DNS → 核心进程防回环排除 → 用户进程规则 →
/// 生效域名/IP 规则 → final。进程规则优先于域名/IP 规则，
/// 但核心进程防回环排除在最前，不被用户规则覆盖。
pub fn add_tun_inbound_ctx(mut cfg: Value, setting: &Setting, rules_dir: &Path, custom_rules: &Rules, ctx: &GenCtx) -> Value {
    let rs = probe_rulesets(rules_dir);
    if let Some(inb) = cfg.get_mut("inbounds").and_then(|v| v.as_array_mut()) {
        inb.push(tun_inbound());
    }
    // TUN 下 DNS 走防污染块（国内 dns-local、其余 dns-remote），替换非 TUN 的 dns_block
    cfg["dns"] = tun_dns_block(setting, &rs);
    // sniff 必须在最前：TUN 流量是裸 IP 包，protocol/domain 匹配靠嗅探出的元数据，
    // 没有它 hijack-dns 与域名规则都可能不命中。dns_hijack=no 时不劫持，
    // DNS 流量直连到原解析器（系统 DNS 语义）。
    let mut tun_rules: Vec<Value> = vec![json!({"inbound": ["tun-in"], "action": "sniff"})];
    if setting.dns_hijack == "no" {
        tun_rules.push(json!({"inbound": ["tun-in"], "protocol": "dns", "action": "route", "outbound": "direct"}));
    } else {
        tun_rules.push(json!({"inbound": ["tun-in"], "protocol": "dns", "action": "hijack-dns"}));
    }
    // 防双跳：临时测速核心（xray/sing-box）拨节点的流量直连，不再被 TUN 捕获二次转发；
    // 用户 TUN 排除进程同样追加。须在分流规则之前命中
    let mut tun_process_names: Vec<String> = vec!["xray".to_string(), "xray.exe".to_string(), "sing-box".to_string(), "sing-box.exe".to_string(), "hapfq-sing-box".to_string(), "hapfq-sing-box.exe".to_string()];
    for p in setting.tun_exclude_processes.split(',') {
        let p = p.trim();
        if !p.is_empty() && !tun_process_names.iter().any(|x| x == p) {
            tun_process_names.push(p.to_string());
        }
    }
    tun_rules.push(json!({"inbound": ["tun-in"], "process_name": tun_process_names, "action": "route", "outbound": "direct"}));
    // juicity 链式节点：juicity-client 拨节点服务器的流量直连（防 TUN 捕获成环），
    // 与链式模式的 process_name 防线一致；无 juicity 时此规则无命中、无副作用
    tun_rules.push(json!({"process_name": ["juicity-client", "juicity-client.exe"], "action": "route", "outbound": "direct"}));
    // 用户进程规则（2.5.0）：防回环排除之后、域名/IP 规则之前，优先级高于域名/IP
    tun_rules.extend(tun_process_rules(ctx, custom_rules, &cfg_outbound_tags(&cfg)));
    let (eff_rules, fin) = effective_singbox_rules(setting, &rs, custom_rules, Some("tun-in"), ctx);
    tun_rules.extend(eff_rules);
    tun_rules.push(json!({"inbound": ["tun-in"], "action": "route", "outbound": fin}));
    if let Some(rules) = cfg.get_mut("route").and_then(|r| r.get_mut("rules")).and_then(|v| v.as_array_mut()) {
        // TUN 规则放最前（DNS 劫持必须先于其他匹配）
        let mut merged = tun_rules;
        merged.append(rules);
        *rules = merged;
    }
    // 显式开启进程识别（与链式 TUN 同口径）：进程规则与连接页进程列靠它
    if let Some(route) = cfg.get_mut("route").and_then(|r| r.as_object_mut()) {
        route.insert("find_process".into(), json!(true));
    }
    cfg
}

/// Xray 家族节点的 TUN 链式配置：sing-box 只做 TUN 捕获与分流，出口经本地 SOCKS 交给 Xray 核心。
/// exclude_cidrs / exclude_domains = 节点服务器地址，必须直连，否则 Xray 拨节点会被 TUN 捕获形成环路。
// 配置生成参数较多但各有独立语义，拆参数结构体收益不大且会波及多处调用，保留直传
#[allow(clippy::too_many_arguments)]
pub fn generate_singbox_tun_chain(
    setting: &Setting,
    socks_port: u16,
    exclude_cidrs: &[String],
    exclude_domains: &[String],
    node_hosts: &[(String, Vec<String>)],
    rules_dir: &Path,
    custom_rules: &Rules,
    ext_outbounds: &[ExtOutbound],
) -> Value {
    generate_singbox_tun_chain_ctx(setting, socks_port, exclude_cidrs, exclude_domains, node_hosts, rules_dir, custom_rules, ext_outbounds, &GenCtx::default())
}

/// 带生成上下文版链式 TUN（规则集引用 + 进程规则）。
/// TUN 规则顺序：sniff → DNS → 核心进程防回环排除 → 用户进程规则 →
/// 节点 IP/域名排除 → 生效域名/IP 规则 → final。
#[allow(clippy::too_many_arguments)]
pub fn generate_singbox_tun_chain_ctx(
    setting: &Setting,
    socks_port: u16,
    exclude_cidrs: &[String],
    exclude_domains: &[String],
    node_hosts: &[(String, Vec<String>)],
    rules_dir: &Path,
    custom_rules: &Rules,
    ext_outbounds: &[ExtOutbound],
    ctx: &GenCtx,
) -> Value {
    let rs = probe_rulesets(rules_dir);
    let mut dns_rules: Vec<Value> = Vec::new();
    // 节点域名优先用 TUN 启动前解析好的 IP 快照应答（hosts 预置）：dns-local（223.5.5.5）
    // 对个别节点域名会回 NXDOMAIN/超时，Xray 重连拨号时解析不到节点域名就整链断。
    // 快照在 TUN 启动前直连解析，与 route_exclude_address 用同一份结果。
    let hosted: Vec<&str> = node_hosts.iter().map(|(d, _)| d.as_str()).collect();
    // 用户自定义 hosts 与节点快照共用 dns-node 预置应答；同域名时节点快照优先
    // （防环路优先于用户映射，节点拨号不能被用户 hosts 改道）
    let user_hosts = setting.dns_hosts_entries().unwrap_or_default();
    let mut hosted_all: Vec<String> = hosted.iter().map(|d| d.to_string()).collect();
    for (d, _) in &user_hosts {
        if !hosted_all.contains(d) {
            hosted_all.push(d.clone());
        }
    }
    if !hosted_all.is_empty() {
        dns_rules.push(json!({"domain": hosted_all, "server": "dns-node"}));
    }
    let unhosted: Vec<&str> = exclude_domains.iter().map(|d| d.as_str()).filter(|d| !hosted.contains(d)).collect();
    if !unhosted.is_empty() {
        dns_rules.push(json!({"domain": unhosted, "server": "dns-local"}));
    }
    if rs.geosite_cn {
        dns_rules.push(json!({"rule_set": "geosite-cn", "server": "dns-local"}));
    }
    // sniff 在最前：域名排除与 hijack-dns 的 protocol 匹配都依赖嗅探元数据
    // process_name 是防环路的主防线：Xray 拨节点服务器的流量一律直连。
    // 只靠 IP 快照排除不够——CDN 节点域名会轮换 IP，且 Reality 的 TLS SNI 是伪装域名、
    // 不是节点域名，域名规则也命中不了；按进程排除与 IP/SNI 无关。
    // 放在 hijack-dns 之后：Xray 的 DNS 查询仍被劫持由 sing-box 应答（节点域名走 dns-local）。
    // 用户在设置里填的 TUN 排除进程（tun_exclude_processes）追加在 xray 之后，去空去重。
    // Windows 上进程名带 .exe 后缀，两个都列（防环路主防线在 Windows 上同样生效）
    // juicity-client 同理：它拨节点服务器的 QUIC 流量必须直连，否则被 TUN 捕获经自身链式出口成环
    // sing-box 一并排除：测速等临时 sing-box 核心拨节点的流量若再被 TUN 捕获，
    // 会形成 TUN->临时核心->TUN 的双跳环路；hapfq-sing-box 是 TUN helper 内的副本名
    let mut process_names: Vec<String> = vec!["xray".to_string(), "xray.exe".to_string(), "sing-box".to_string(), "sing-box.exe".to_string(), "hapfq-sing-box".to_string(), "hapfq-sing-box.exe".to_string(), "juicity-client".to_string(), "juicity-client.exe".to_string()];
    for p in setting.tun_exclude_processes.split(',') {
        let p = p.trim();
        if !p.is_empty() && !process_names.iter().any(|x| x == p) {
            process_names.push(p.to_string());
        }
    }
    let mut rules: Vec<Value> = vec![json!({"action": "sniff"})];
    if setting.dns_hijack == "no" {
        // 不劫持：DNS 直连原解析器（系统 DNS 语义）
        rules.push(json!({"protocol": "dns", "action": "route", "outbound": "direct"}));
    } else {
        rules.push(json!({"protocol": "dns", "action": "hijack-dns"}));
    }
    rules.push(json!({"process_name": process_names, "action": "route", "outbound": "direct"}));
    // 用户进程规则（2.5.0）：防回环排除之后、节点排除与域名/IP 规则之前；
    // 进程→代理进链式 socks 出口，进程→直连在 TUN 层直出
    let valid_outs: Vec<String> = ["proxy", "direct", "block"].iter().map(|s| s.to_string()).chain(ext_outbounds.iter().map(|e| e.name.clone())).collect();
    rules.extend(tun_process_rules(ctx, custom_rules, &valid_outs));
    if !exclude_cidrs.is_empty() {
        rules.push(json!({"ip_cidr": exclude_cidrs, "action": "route", "outbound": "direct"}));
    }
    if !exclude_domains.is_empty() {
        rules.push(json!({"domain": exclude_domains, "action": "route", "outbound": "direct"}));
    }
    let (eff_rules, final_out) = effective_singbox_rules(setting, &rs, custom_rules, None, ctx);
    rules.extend(eff_rules);
    let mut dns_servers: Vec<Value> = Vec::new();
    if !node_hosts.is_empty() || !user_hosts.is_empty() {
        let mut predefined = serde_json::Map::new();
        for (d, ips) in &user_hosts {
            predefined.insert(d.clone(), json!(ips));
        }
        for (d, ips) in node_hosts {
            predefined.insert(d.clone(), json!(ips));
        }
        dns_servers.push(json!({"type": "hosts", "tag": "dns-node", "predefined": predefined}));
    }
    // dns-local/dns-remote 按 dns_mode 建（custom 时 dns-local 用首选服务器）；防污染语义不变
    let (mode_servers, dns_final) = sb_dns_servers(setting, true);
    dns_servers.extend(mode_servers);
    let mut chain_outbounds = vec![
        json!({"type": "socks", "tag": "proxy", "server": "127.0.0.1", "server_port": socks_port, "version": "5"}),
        json!({"type": "direct", "tag": "direct"}),
        json!({"type": "block", "tag": "block"}),
    ];
    chain_outbounds.extend(ext_outbounds_json(ext_outbounds));
    let mut route_entries = ruleset_entries(rules_dir, &rs);
    route_entries.extend(user_ruleset_entries(&effective_rules_from(&setting.pac_mode, custom_rules), ctx));
    json!({
        "log": {"level": sb_log_level(setting)},
        "dns": {
            "servers": dns_servers,
            "rules": dns_rules,
            "final": dns_final,
            "strategy": "prefer_ipv4"
        },
        "inbounds": [tun_inbound_excluding(exclude_cidrs)],
        "outbounds": chain_outbounds,
        // clash_api 供连接页取 TUN 层逐连接字节（与 Xray access 事件匹配合并）；
        // 流量历史采样仍走 Xray StatsService（TrafficSource::Xray），不会双计
        "experimental": experimental_block(),
        "route": {
            "rules": rules,
            "rule_set": route_entries,
            "final": final_out,
            "default_domain_resolver": "dns-local",
            "auto_detect_interface": true,
            // 显式开启进程识别：process_name 规则（防回环排除+用户进程规则）与
            // 连接页进程列都靠它，不依赖 sing-box 按规则自动推断开关
            "find_process": true
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::Protocol;

    fn rules_dir_with(files: &[&str]) -> std::path::PathBuf {
        // 每次调用独立目录：并行测试共用目录会互相截断假 .srs 文件，probe 读到半成品判无效
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("hapfq-sb-test-{}-{}", std::process::id(), n));
        let _ = std::fs::create_dir_all(&dir);
        for f in files {
            // 带 SRS 魔数的假规则集（probe_rulesets 按魔数+长度校验，残缺文件应被判无效）
            let mut fake = b"SRS\x01".to_vec();
            fake.resize(200, 0);
            std::fs::write(dir.join(f), fake).unwrap();
        }
        dir
    }

    fn anytls_node() -> Node {
        Node { name: "AT-01".into(), protocol: Protocol::Anytls, address: "1.2.3.4".into(), port: 443, credential: "pass123".into(), tls: true, security: "tls".into(), sni: "example.com".into(), allow_insecure: true, padding_scheme: "stop=8\n0=30-30".into(), ..Default::default() }
    }

    fn wg_node() -> Node {
        Node {
            name: "WG-01".into(), protocol: Protocol::Wireguard,
            address: "engage.cloudflareclient.com".into(), port: 2408, network: "udp".into(),
            wg_private_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=".into(),
            wg_public_key: "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=".into(),
            wg_address: "172.16.0.2/32".into(), wg_mtu: 1280, wg_reserved: "1,2,3".into(),
            wg_preshared_key: "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=".into(),
            ..Default::default()
        }
    }

    #[test]
    fn wireguard_endpoint_shape_and_single_generation() {
        let ep = endpoint_json(&wg_node(), "proxy").unwrap();
        assert_eq!(ep["type"], "wireguard");
        assert_eq!(ep["address"][0], "172.16.0.2/32");
        assert_eq!(ep["private_key"], "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=");
        assert_eq!(ep["mtu"], 1280);
        let peer = &ep["peers"][0];
        assert_eq!(peer["address"], "engage.cloudflareclient.com");
        assert_eq!(peer["port"], 2408);
        assert_eq!(peer["public_key"], "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=");
        assert_eq!(peer["allowed_ips"], json!(["0.0.0.0/0", "::/0"]));
        assert_eq!(peer["persistent_keepalive_interval"], 25);
        assert_eq!(peer["reserved"], json!([1, 2, 3]));
        assert_eq!(peer["pre_shared_key"], "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=");
        // outbound_json 对 WG 明确报错（走 endpoint 路径）
        assert!(outbound_json(&wg_node(), "proxy").is_err());
        // 单节点生成：proxy 是 endpoint，outbounds 无 proxy 条目，route final 指向 proxy
        let dir = rules_dir_with(&[]);
        let v = generate_singbox(&wg_node(), &Setting::default(), &Ports::default(), &dir, &crate::rules::parse_rules(crate::rules::DEFAULT_RULES).unwrap(), &[]).unwrap();
        assert_eq!(v["endpoints"][0]["tag"], "proxy");
        let tags: Vec<&str> = v["outbounds"].as_array().unwrap().iter().filter_map(|o| o["tag"].as_str()).collect();
        assert!(!tags.contains(&"proxy"), "{tags:?}");
        assert_eq!(v["route"]["final"], "proxy");
    }

    #[test]
    fn anytls_outbound_shape() {
        let dir = rules_dir_with(&[RULESET_GEOSITE_CN, RULESET_GEOIP_CN]);
        let v = generate_singbox(&anytls_node(), &Setting::default(), &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        let ob = &v["outbounds"][0];
        assert_eq!(ob["type"], "anytls");
        assert_eq!(ob["password"], "pass123");
        assert_eq!(ob["tls"]["server_name"], "example.com");
        assert_eq!(ob["tls"]["insecure"], true);
        assert_eq!(ob["tls"]["utls"]["fingerprint"], "chrome");
        // sing-box anytls 出站没有 padding_scheme 字段，绝不能输出（会被拒收）
        assert!(ob.get("padding_scheme").is_none());
        let inbounds = v["inbounds"].as_array().unwrap();
        assert_eq!(inbounds[0]["listen_port"], 19490);
        assert_eq!(inbounds[2]["listen_port"], 19492);
    }

    #[test]
    fn hy2_and_tuic_outbound_shape() {
        let dir = rules_dir_with(&[]);
        let hy2 = crate::parse_link("hysteria2://pass123@1.2.3.4:443?obfs=salamander&obfs-password=obfspw&sni=example.com#HY2").unwrap();
        let v = generate_singbox(&hy2, &Setting::default(), &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        let ob = &v["outbounds"][0];
        assert_eq!(ob["type"], "hysteria2");
        assert_eq!(ob["obfs"]["type"], "salamander");
        assert_eq!(ob["obfs"]["password"], "obfspw");
        assert!(ob.get("up_mbps").is_none(), "未设置带宽不生成字段");

        let tuic = crate::parse_link("tuic://11111111-2222-3333-4444-555555555555:pass123@1.2.3.4:443?congestion_control=bbr&udp_relay_mode=native&sni=example.com#TUIC").unwrap();
        let v = generate_singbox(&tuic, &Setting::default(), &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        let ob = &v["outbounds"][0];
        assert_eq!(ob["type"], "tuic");
        assert_eq!(ob["uuid"], "11111111-2222-3333-4444-555555555555");
        assert_eq!(ob["password"], "pass123");
        assert_eq!(ob["congestion_control"], "bbr");
        assert_eq!(ob["udp_relay_mode"], "native");
    }

    #[test]
    fn vless_reality_and_ss_shape() {
        let dir = rules_dir_with(&[]);
        let vless = crate::parse_link("vless://u1@1.2.3.4:443?flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&pbk=PK&sid=01&type=tcp#R").unwrap();
        let v = generate_singbox(&vless, &Setting::default(), &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        let ob = &v["outbounds"][0];
        assert_eq!(ob["tls"]["reality"]["public_key"], "PK");
        assert_eq!(ob["tls"]["reality"]["short_id"], "01");
        assert_eq!(ob["flow"], "xtls-rprx-vision");

        let ss = crate::parse_link("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@example.com:8388#SS").unwrap();
        let v = generate_singbox(&ss, &Setting::default(), &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        assert_eq!(v["outbounds"][0]["type"], "shadowsocks");
        assert_eq!(v["outbounds"][0]["method"], "aes-256-gcm");
    }

    #[test]
    fn whitelist_route_and_dns() {
        let dir = rules_dir_with(&[RULESET_GEOSITE_CN, RULESET_GEOIP_CN, RULESET_GEOSITE_GFW]);
        let s = Setting { dns_mode: "remote".into(), ..Default::default() };
        let v = generate_singbox(&anytls_node(), &s, &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        let route = &v["route"];
        assert_eq!(route["final"], "proxy");
        assert_eq!(route["rule_set"].as_array().unwrap().len(), 3);
        let rules = route["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r["rule_set"] == "geosite-cn" && r["outbound"] == "direct"));
        assert!(rules.iter().any(|r| r["rule_set"] == "geoip-cn" && r["outbound"] == "direct"));
        // remote DNS：dns-remote 是 Google DoH 经 proxy，国内域名走 dns-local
        assert_eq!(v["dns"]["servers"][1]["type"], "https");
        assert_eq!(v["dns"]["servers"][1]["server"], "dns.google");
        assert_eq!(v["dns"]["servers"][1]["detour"], "proxy");
        assert_eq!(v["dns"]["rules"][0]["server"], "dns-local");
        assert_eq!(v["dns"]["final"], "dns-remote");
    }

    #[test]
    fn dns_hosts_server_and_rule() {
        let dir = rules_dir_with(&[RULESET_GEOSITE_CN, RULESET_GEOIP_CN, RULESET_GEOSITE_GFW]);
        let s = Setting { dns_hosts: "example.com=1.2.3.4,5.6.7.8\nnas.home=192.168.1.10".into(), ..Default::default() };
        let v = generate_singbox(&anytls_node(), &s, &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        // hosts server 在最前，predefined 带两条映射
        assert_eq!(v["dns"]["servers"][0]["type"], "hosts");
        assert_eq!(v["dns"]["servers"][0]["tag"], "dns-hosts");
        assert_eq!(v["dns"]["servers"][0]["predefined"]["example.com"][1], "5.6.7.8");
        assert_eq!(v["dns"]["servers"][0]["predefined"]["nas.home"][0], "192.168.1.10");
        // hosts 域名规则排在 geosite-cn 规则之前
        assert_eq!(v["dns"]["rules"][0]["server"], "dns-hosts");
        assert_eq!(v["dns"]["rules"][0]["domain"][0], "example.com");
        assert_eq!(v["dns"]["rules"][1]["server"], "dns-local");
        // 无 hosts：servers/rules 与旧版一致（回归）
        let v = generate_singbox(&anytls_node(), &Setting::default(), &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        assert!(v["dns"]["servers"].as_array().unwrap().iter().all(|x| x["tag"] != "dns-hosts"));
        assert_eq!(v["dns"]["rules"][0]["server"], "dns-local");
        // TUN 原生：tun_dns_block 同样带 hosts
        let v = add_tun_inbound(v, &s, &dir, &Rules::default());
        assert_eq!(v["dns"]["servers"][0]["tag"], "dns-hosts");
        assert_eq!(v["dns"]["rules"][0]["server"], "dns-hosts");
        // TUN 链式：用户 hosts 并入 dns-node，节点快照同域名优先
        let v = generate_singbox_tun_chain(
            &s, 19490, &[], &[],
            &[("example.com".into(), vec!["203.0.113.7".into()])],
            &dir, &Rules::default(), &[],
        );
        let node_srv = v["dns"]["servers"].as_array().unwrap().iter().find(|x| x["tag"] == "dns-node").expect("dns-node");
        assert_eq!(node_srv["predefined"]["example.com"][0], "203.0.113.7");
        assert_eq!(node_srv["predefined"]["nas.home"][0], "192.168.1.10");
        let domains: Vec<&str> = v["dns"]["rules"][0]["domain"].as_array().unwrap().iter().filter_map(|x| x.as_str()).collect();
        assert!(domains.contains(&"example.com") && domains.contains(&"nas.home"));
        // 自定义端口：入站 listen_port 跟随 Ports
        let custom = Ports { socks5: 11080, http: 11081, http_with_pac: 11082, api: 0, ui_port: 1949 };
        let v = generate_singbox(&anytls_node(), &Setting::default(), &custom, &dir, &Rules::default(), &[]).unwrap();
        let inbounds = v["inbounds"].as_array().unwrap();
        assert_eq!(inbounds[0]["listen_port"], 11080);
        assert_eq!(inbounds[1]["listen_port"], 11081);
        assert_eq!(inbounds[2]["listen_port"], 11082);
    }

    #[test]
    fn dns_modes_and_blacklist_preset() {
        let dir = rules_dir_with(&[RULESET_GEOSITE_CN, RULESET_GEOIP_CN, RULESET_GEOSITE_GFW]);
        // system（默认）：系统解析 type=local，final=dns-local
        let v = generate_singbox(&anytls_node(), &Setting::default(), &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        assert_eq!(v["dns"]["servers"][0]["type"], "local");
        assert_eq!(v["dns"]["final"], "dns-local");
        // custom：首条 IP → dns-local udp，第二条 DoH → dns-remote https 经 proxy
        let mut s = Setting { dns_mode: "custom".into(), dns_servers: "119.29.29.29, https://dns.google/dns-query".into(), ..Default::default() };
        let v = generate_singbox(&anytls_node(), &s, &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        assert_eq!(v["dns"]["servers"][0]["type"], "udp");
        assert_eq!(v["dns"]["servers"][0]["server"], "119.29.29.29");
        assert_eq!(v["dns"]["servers"][1]["type"], "https");
        assert_eq!(v["dns"]["servers"][1]["path"], "/dns-query");
        assert_eq!(v["dns"]["servers"][1]["detour"], "proxy");
        assert_eq!(v["dns"]["final"], "dns-remote");
        // custom 只有一条：final 回到 dns-local；空回退默认防污染对
        s.dns_servers = "223.5.5.5".into();
        let v = generate_singbox(&anytls_node(), &s, &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        assert_eq!(v["dns"]["servers"].as_array().unwrap().len(), 1);
        assert_eq!(v["dns"]["final"], "dns-local");
        s.dns_servers = String::new();
        let v = generate_singbox(&anytls_node(), &s, &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        assert_eq!(v["dns"]["servers"][0]["server"], "223.5.5.5");
        assert_eq!(v["dns"]["servers"][1]["type"], "tcp");
        // blacklist 预设：geolocation-!cn 映射 geosite-gfw → proxy，其余 direct
        let mut s = Setting { pac_mode: "blacklist".into(), ..Default::default() };
        let v = generate_singbox(&anytls_node(), &s, &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        let rules = v["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r["rule_set"] == "geosite-gfw" && r["outbound"] == "proxy"));
        assert!(rules.iter().any(|r| r["ip_is_private"] == true && r["outbound"] == "direct"));
        assert_eq!(v["route"]["final"], "direct");
        // 自定义规则里的 geolocation-!cn 同样映射 geosite-gfw
        s.pac_mode = "rules".into();
        let custom = crate::rules::parse_rules("geosite:geolocation-!cn -> proxy\ndefault -> direct\n").unwrap();
        let v = generate_singbox(&anytls_node(), &s, &Ports::default(), &dir, &custom, &[]).unwrap();
        assert!(v["route"]["rules"].as_array().unwrap().iter().any(|r| r["rule_set"] == "geosite-gfw" && r["outbound"] == "proxy"));
        // TUN 链式 custom：dns-local 用首选服务器；hijack 关时 DNS 直连不劫持
        let s = Setting { dns_mode: "custom".into(), dns_servers: "119.29.29.29, 223.5.5.5".into(), dns_hijack: "no".into(), ..Default::default() };
        let v = generate_singbox_tun_chain(&s, 19490, &[], &[], &[], &dir, &Rules::default(), &[]);
        let local = v["dns"]["servers"].as_array().unwrap().iter().find(|x| x["tag"] == "dns-local").unwrap();
        assert_eq!(local["server"], "119.29.29.29");
        let rules = v["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().all(|r| r["action"] != "hijack-dns"));
        assert_eq!(rules[1]["protocol"], "dns");
        assert_eq!(rules[1]["outbound"], "direct");
        // 链式 TUN 防双跳：xray 与 sing-box（含 .exe）进程流量直连
        let pn = rules.iter().find(|r| r.get("process_name").is_some()).expect("process_name rule");
        let names: Vec<&str> = pn["process_name"].as_array().unwrap().iter().filter_map(|x| x.as_str()).collect();
        for want in ["xray", "xray.exe", "sing-box", "sing-box.exe"] {
            assert!(names.contains(&want), "missing {want}");
        }
        assert_eq!(pn["outbound"], "direct");
        // 原生 TUN 同样有 process_name 直连规则覆盖临时核心
        let base = generate_singbox(&anytls_node(), &Setting::default(), &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        let v = add_tun_inbound(base, &Setting::default(), &dir, &Rules::default());
        let rules = v["route"]["rules"].as_array().unwrap();
        let pn = rules.iter().find(|r| r.get("process_name").is_some()).expect("native process_name rule");
        let names: Vec<&str> = pn["process_name"].as_array().unwrap().iter().filter_map(|x| x.as_str()).collect();
        for want in ["xray", "sing-box", "sing-box.exe"] {
            assert!(names.contains(&want), "native missing {want}");
        }
        assert_eq!(pn["outbound"], "direct");
        // TUN 链式 remote：dns-remote 为 DoH
        let s = Setting { dns_mode: "remote".into(), ..Default::default() };
        let v = generate_singbox_tun_chain(&s, 19490, &[], &[], &[], &dir, &Rules::default(), &[]);
        let remote = v["dns"]["servers"].as_array().unwrap().iter().find(|x| x["tag"] == "dns-remote").unwrap();
        assert_eq!(remote["type"], "https");
        assert_eq!(v["dns"]["final"], "dns-remote");
    }

    #[test]
    fn missing_rulesets_degrade() {
        let dir = rules_dir_with(&[]);
        // whitelist 缺规则集：不引用任何 rule_set，final=proxy 兜底
        let v = generate_singbox(&anytls_node(), &Setting::default(), &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        assert_eq!(v["route"]["rule_set"].as_array().unwrap().len(), 0);
        assert_eq!(v["route"]["final"], "proxy");
        assert_eq!(v["dns"]["rules"].as_array().unwrap().len(), 0);
        // gfwlist 缺 geosite-gfw：final 降级 proxy，不生成引用缺失规则集的规则
        let mut s = Setting { pac_mode: "gfwlist".into(), ..Default::default() };
        let v = generate_singbox(&anytls_node(), &s, &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        assert_eq!(v["route"]["final"], "proxy");
        // gfwlist 有规则集：gfw→proxy，其余 direct
        let dir2 = rules_dir_with(&[RULESET_GEOSITE_GFW]);
        let v = generate_singbox(&anytls_node(), &s, &Ports::default(), &dir2, &Rules::default(), &[]).unwrap();
        assert_eq!(v["route"]["final"], "direct");
        assert!(v["route"]["rules"].as_array().unwrap().iter().any(|r| r["rule_set"] == "geosite-gfw" && r["outbound"] == "proxy"));
        // global：私有 IP 直连，其余 final=proxy
        s.pac_mode = "global".into();
        let v = generate_singbox(&anytls_node(), &s, &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        assert_eq!(v["route"]["final"], "proxy");
        assert!(v["route"]["rules"].as_array().unwrap().iter().any(|r| r["inbound"][0] == "rule-http" && r["ip_is_private"] == true && r["outbound"] == "direct"));
        // blacklist 缺 geosite-gfw：降级国内直连 + 其余 proxy（不把境外流量误直连）
        s.pac_mode = "blacklist".into();
        let dir3 = rules_dir_with(&[RULESET_GEOSITE_CN]);
        let v = generate_singbox(&anytls_node(), &s, &Ports::default(), &dir3, &Rules::default(), &[]).unwrap();
        assert_eq!(v["route"]["final"], "proxy");
        assert!(v["route"]["rules"].as_array().unwrap().iter().any(|r| r["rule_set"] == "geosite-cn" && r["outbound"] == "direct"));
    }

    fn rules_dir_tagged(tag: &str, files: &[&str]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("hapfq-sb-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for f in files {
            let mut fake = b"SRS\x01".to_vec();
            fake.resize(200, 0);
            std::fs::write(dir.join(f), fake).unwrap();
        }
        dir
    }

    #[test]
    fn gfwlist_text_rules_reach_route_and_tun_chain() {
        // GFWList 下载清单在 rules_text 里：route_block 与 TUN chain 都必须用清单而不是预设
        let dir = rules_dir_tagged("gfwlist-text", &[RULESET_GEOSITE_CN, RULESET_GEOIP_CN, RULESET_GEOSITE_GFW]);
        let s = Setting { pac_mode: "gfwlist".into(), ..Default::default() };
        let downloaded = crate::rules::parse_rules("suffix:example-gfw.com -> proxy\ndefault -> direct\n").unwrap();
        let v = generate_singbox(&anytls_node(), &s, &Ports::default(), &dir, &downloaded, &[]).unwrap();
        let rules = v["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r["domain_suffix"][0] == "example-gfw.com" && r["outbound"] == "proxy" && r["inbound"][0] == "rule-http"), "{rules:?}");
        assert_eq!(v["route"]["final"], "direct");
        // TUN chain 同样带清单域名
        let v = generate_singbox_tun_chain(&s, 19490, &[], &[], &[], &dir, &downloaded, &[]);
        let rules = v["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r["domain_suffix"][0] == "example-gfw.com" && r["outbound"] == "proxy"), "{rules:?}");
        assert_eq!(v["route"]["final"], "direct");
        // 原生 TUN（add_tun_inbound）同样
        let base = generate_singbox(&anytls_node(), &s, &Ports::default(), &dir, &downloaded, &[]).unwrap();
        let v = add_tun_inbound(base, &s, &dir, &downloaded);
        let rules = v["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r["domain_suffix"][0] == "example-gfw.com" && r["inbound"][0] == "tun-in"), "{rules:?}");
        // rules_text 无规则条目时回退预设：geosite-gfw → proxy
        let v = generate_singbox(&anytls_node(), &s, &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        assert!(v["route"]["rules"].as_array().unwrap().iter().any(|r| r["rule_set"] == "geosite-gfw" && r["outbound"] == "proxy"));
        assert_eq!(v["route"]["final"], "direct");
    }

    #[test]
    fn gfwlist_text_geosite_gfw_degrades_without_ruleset() {
        // GFWList 文本含 geosite:gfw 但 geosite-gfw 规则集不可用：降级国内直连 + 其余代理
        let dir = rules_dir_tagged("gfwlist-degrade", &[RULESET_GEOSITE_CN, RULESET_GEOIP_CN]);
        let s = Setting { pac_mode: "gfwlist".into(), ..Default::default() };
        let text = crate::rules::parse_rules("geosite:gfw -> proxy\nsuffix:example-gfw.com -> proxy\ndefault -> direct\n").unwrap();
        let v = generate_singbox(&anytls_node(), &s, &Ports::default(), &dir, &text, &[]).unwrap();
        let rules = v["route"]["rules"].as_array().unwrap();
        assert_eq!(v["route"]["final"], "proxy");
        assert!(rules.iter().all(|r| r["rule_set"] != "geosite-gfw"));
        assert!(rules.iter().any(|r| r["rule_set"] == "geosite-cn" && r["outbound"] == "direct"));
        assert!(rules.iter().any(|r| r["rule_set"] == "geoip-cn" && r["outbound"] == "direct"));
        // 清单里的 suffix 规则仍在（降级只补 cn 直连 + 改 final）
        assert!(rules.iter().any(|r| r["domain_suffix"][0] == "example-gfw.com"));
        // TUN chain 同样降级
        let v = generate_singbox_tun_chain(&s, 19490, &[], &[], &[], &dir, &text, &[]);
        assert_eq!(v["route"]["final"], "proxy");
        assert!(v["route"]["rules"].as_array().unwrap().iter().any(|r| r["rule_set"] == "geosite-cn" && r["outbound"] == "direct"));
        // 规则集可用时不降级：geosite-gfw → proxy，final 保持文本的 direct
        let dir2 = rules_dir_tagged("gfwlist-nodegrade", &[RULESET_GEOSITE_GFW]);
        let v = generate_singbox(&anytls_node(), &s, &Ports::default(), &dir2, &text, &[]).unwrap();
        assert_eq!(v["route"]["final"], "direct");
        assert!(v["route"]["rules"].as_array().unwrap().iter().any(|r| r["rule_set"] == "geosite-gfw" && r["outbound"] == "proxy"));
    }

    #[test]
    fn tun_chain_excludes_node_and_hijacks_dns() {
        let setting = Setting::default();
        let dir = std::path::Path::new("/nonexistent-rules");
        let v = generate_singbox_tun_chain(&setting, 19490, &["203.0.113.7/32".into()], &["node.example.com".into()], &[("node.example.com".into(), vec!["203.0.113.7".into()])], dir, &Rules::default(), &[]);
        assert_eq!(v["inbounds"][0]["type"], "tun");
        assert_eq!(v["inbounds"][0]["auto_route"], true);
        assert_eq!(v["inbounds"][0]["route_exclude_address"][0], "203.0.113.7/32");
        assert_eq!(v["outbounds"][0]["type"], "socks");
        assert_eq!(v["outbounds"][0]["server_port"], 19490);
        assert!(v["dns"]["servers"].as_array().unwrap().iter().any(|x| x["tag"] == "dns-remote" && x["type"] == "tcp"));
        let rules = v["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["action"], "sniff");
        assert_eq!(rules[1]["action"], "hijack-dns");
        // 防环路主防线：Xray 进程流量直连（在 DNS 劫持之后、IP 排除之前）
        let pnames: Vec<&str> = rules[2]["process_name"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
        assert!(pnames.contains(&"xray"), "process_name 须含 xray: {pnames:?}");
        assert!(pnames.contains(&"juicity-client"), "process_name 须含 juicity-client: {pnames:?}");
        assert_eq!(rules[2]["outbound"], "direct");
        assert_eq!(rules[3]["ip_cidr"][0], "203.0.113.7/32");
        assert_eq!(rules[3]["outbound"], "direct");
        assert_eq!(rules[4]["domain"][0], "node.example.com");
        assert_eq!(v["dns"]["rules"][0]["domain"][0], "node.example.com");
        // direct 出口绑物理网卡：缺了它 TUN 下国内 DNS（dns-local UDP）会成环解析失败
        assert_eq!(v["route"]["auto_detect_interface"], true);
        assert_eq!(v["dns"]["rules"][0]["server"], "dns-node");
        assert_eq!(v["dns"]["rules"][0]["domain"][0], "node.example.com");
        let servers = v["dns"]["servers"].as_array().unwrap();
        let hosts = servers.iter().find(|x| x["tag"] == "dns-node").expect("dns-node server");
        assert_eq!(hosts["predefined"]["node.example.com"][0], "203.0.113.7");
        assert_eq!(v["route"]["final"], "proxy");
    }

    #[test]
    fn corrupt_ruleset_is_ignored_not_referenced() {
        // 下载中断留下的残缺 .srs：配置不得引用它（引用必让 sing-box check 失败、TUN 开不起来）
        let dir = std::env::temp_dir().join(format!("raya-sb-corrupt-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        std::fs::write(dir.join(RULESET_GEOSITE_CN), b"partial-download").unwrap();
        assert!(!srs_file_valid(&dir.join(RULESET_GEOSITE_CN)));
        let v = generate_singbox_tun_chain(&Setting::default(), 19490, &[], &[], &[], &dir, &Rules::default(), &[]);
        assert_eq!(v["route"]["rule_set"].as_array().unwrap().len(), 0);
        assert!(v["route"]["rules"].as_array().unwrap().iter().all(|r| r["rule_set"] != "geosite-cn"));
    }

    #[test]
    fn geosite_ads_ruleset_mapped_when_file_present() {
        // 广告规则集文件就绪时：rule_set 声明 + geosite:category-ads-all 规则都进配置
        let dir = rules_dir_tagged("ads", &[RULESET_GEOSITE_CN, RULESET_GEOIP_CN, RULESET_GEOSITE_ADS]);
        let avail = geo_availability(&dir);
        assert!(avail.geosite_ads);
        let v = generate_singbox(&anytls_node(), &Setting::default(), &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        let sets = v["route"]["rule_set"].as_array().unwrap();
        assert!(sets.iter().any(|r| r["tag"] == "geosite-category-ads-all"), "{sets:?}");
        let rules = v["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r["rule_set"] == "geosite-category-ads-all" && r["outbound"] == "block"), "{rules:?}");
        // 文件缺失时不声明、不引用（不生成 sing-box 拒收的配置）
        let dir2 = rules_dir_tagged("ads-missing", &[RULESET_GEOSITE_CN]);
        assert!(!geo_availability(&dir2).geosite_ads);
        let v2 = generate_singbox(&anytls_node(), &Setting::default(), &Ports::default(), &dir2, &Rules::default(), &[]).unwrap();
        assert!(v2["route"]["rule_set"].as_array().unwrap().iter().all(|r| r["tag"] != "geosite-category-ads-all"));
        assert!(v2["route"]["rules"].as_array().unwrap().iter().all(|r| r["rule_set"] != "geosite-category-ads-all"));
    }

    #[test]
    fn geosite_support_and_gateway_dns() {
        let all = GeoAvailability { geosite_cn: true, geosite_gfw: true, geoip_cn: true, geosite_ads: true };
        let none = GeoAvailability::default();
        assert_eq!(geosite_category_support("cn", &all), GeositeSupport::Mapped);
        assert_eq!(geosite_category_support("cn", &none), GeositeSupport::MissingFile);
        assert_eq!(geosite_category_support("gfw", &all), GeositeSupport::Mapped);
        assert_eq!(geosite_category_support("geolocation-!cn", &none), GeositeSupport::MissingFile);
        assert_eq!(geosite_category_support("category-ads-all", &all), GeositeSupport::Mapped);
        assert_eq!(geosite_category_support("category-ads-all", &none), GeositeSupport::MissingFile);
        // private 用 ip_is_private 原生表达，不依赖文件
        assert_eq!(geosite_category_support("private", &none), GeositeSupport::Mapped);
        assert_eq!(geosite_category_support("netflix", &all), GeositeSupport::Unknown);
        assert_eq!(geosite_category_support("", &all), GeositeSupport::Unknown);
        // 网关 DNS 上游：显式设置优先（无端口补 53、IPv6 带方括号）
        let mut s = Setting::default();
        assert_eq!(gateway_dns_upstream_addr(&s), "223.5.5.5:53");
        s.gateway_dns_upstream = "1.1.1.1".into();
        assert_eq!(gateway_dns_upstream_addr(&s), "1.1.1.1:53");
        s.gateway_dns_upstream = "1.1.1.1:5353".into();
        assert_eq!(gateway_dns_upstream_addr(&s), "1.1.1.1:5353");
        s.gateway_dns_upstream = "2001:db8::1".into();
        assert_eq!(gateway_dns_upstream_addr(&s), "[2001:db8::1]:53");
        s.gateway_dns_upstream = "[2001:db8::1]:5353".into();
        assert_eq!(gateway_dns_upstream_addr(&s), "[2001:db8::1]:5353");
        // 显式设置不可解析：回退 dns_servers 首个纯 IP 条目（跳过 DoH URL）
        s.gateway_dns_upstream = "not-an-ip".into();
        s.dns_servers = "https://dns.google/dns-query, 119.29.29.29, 223.5.5.5".into();
        assert_eq!(gateway_dns_upstream_addr(&s), "119.29.29.29:53");
        // 无纯 IP 条目：回退默认
        s.dns_servers = "https://dns.google/dns-query".into();
        assert_eq!(gateway_dns_upstream_addr(&s), "223.5.5.5:53");
        // dns_servers 里的 IPv6 条目同样带方括号
        s.gateway_dns_upstream = String::new();
        s.dns_servers = "2400:3200::1".into();
        assert_eq!(gateway_dns_upstream_addr(&s), "[2400:3200::1]:53");
    }

    #[test]
    fn provider_dns_follows_setting() {
        // provider 的 DNS 与主配置同源：custom 模式用自定义服务器，final 指其返回 tag
        let mut a = hy2_named("主", "a.example.com");
        a.dialer = "auto:sub:1".into();
        let mut st = crate::state::State::default();
        st.servers = vec![a];
        st.subscriptions.push(crate::state::Subscription {
            address: "https://example.com/sub".into(),
            servers: vec![Node { name: "候选1".into(), protocol: Protocol::Vless, address: "c1.example.com".into(), port: 443, credential: "u1".into(), tls: true, sni: "c1.example.com".into(), ..Default::default() }],
            ..Default::default()
        });
        let ctx = sb_chain_ctx(&st, "server:1");
        let s = Setting { dns_mode: "custom".into(), dns_servers: "119.29.29.29".into(), ..Default::default() };
        let v = build_singbox_provider(&ctx, "auto:sub:1", 21001, &s).unwrap();
        assert_eq!(v["dns"]["servers"][0]["server"], "119.29.29.29");
        assert_eq!(v["dns"]["final"], "dns-local");
        assert_eq!(v["route"]["final"], "proxy");
        assert_eq!(v["route"]["default_domain_resolver"], "dns-local");
        // remote 模式：final 为 dns-remote（与 sb_dns_servers 返回一致）
        let s2 = Setting { dns_mode: "remote".into(), ..Default::default() };
        let v2 = build_singbox_provider(&ctx, "auto:sub:1", 21001, &s2).unwrap();
        assert_eq!(v2["dns"]["final"], "dns-remote");
        assert!(v2["dns"]["servers"].as_array().unwrap().iter().any(|x| x["tag"] == "dns-local"));
    }

    #[test]
    fn tun_native_adds_inbound_and_rules_first() {
        let setting = Setting::default();
        let ports = Ports::default();
        let dir = std::path::Path::new("/nonexistent-rules");
        let base = generate_singbox(&anytls_node(), &setting, &ports, dir, &Rules::default(), &[]).unwrap();
        let v = add_tun_inbound(base, &setting, dir, &Rules::default());
        let inb = v["inbounds"].as_array().unwrap();
        assert_eq!(inb.len(), 4);
        assert_eq!(inb[3]["type"], "tun");
        let rules = v["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["action"], "sniff");
        assert_eq!(rules[1]["action"], "hijack-dns");
        assert_eq!(rules[1]["inbound"][0], "tun-in");
        let last_tun = rules.iter().filter(|r| r["inbound"][0] == "tun-in").next_back().unwrap();
        assert_eq!(last_tun["outbound"], "proxy");
    }

    #[test]
    fn custom_rules_translate_to_singbox() {
        let dir = rules_dir_with(&[RULESET_GEOSITE_CN, RULESET_GEOIP_CN, RULESET_GEOSITE_GFW]);
        let setting = Setting { pac_mode: "rules".into(), ..Default::default() };
        let rules = crate::rules::parse_rules(
            "suffix:cn -> direct\ngeoip:private -> direct\ngeosite:gfw -> proxy\nkeyword:ads -> block\nport:8000-9000 -> office\ngeosite:category-ads-all -> block\ndefault -> direct\n",
        )
        .unwrap();
        let ext = crate::rules::parse_ext_outbounds("outbound office = socks(address: 192.168.1.10, port: 1080)\n").unwrap();
        let v = generate_singbox(&anytls_node(), &setting, &Ports::default(), &dir, &rules, &ext).unwrap();
        let route_rules = v["route"]["rules"].as_array().unwrap();
        assert!(route_rules.iter().any(|r| r["domain_suffix"][0] == "cn" && r["outbound"] == "direct"));
        assert!(route_rules.iter().any(|r| r["ip_is_private"] == true));
        assert!(route_rules.iter().any(|r| r["rule_set"] == "geosite-gfw" && r["outbound"] == "proxy"));
        assert!(route_rules.iter().any(|r| r["domain_keyword"][0] == "ads" && r["outbound"] == "block"));
        assert!(route_rules.iter().any(|r| r["port_range"][0] == "8000:9000" && r["outbound"] == "office"));
        // 未随附的 geosite:category-ads-all 被跳过，不引用不存在的 rule_set
        assert!(route_rules.iter().all(|r| r.get("rule_set").and_then(|x| x.as_str()) != Some("geosite-category-ads-all")));
        assert_eq!(v["route"]["final"], "direct");
        // ext outbound 出现在 outbounds 里
        let obs = v["outbounds"].as_array().unwrap();
        assert!(obs.iter().any(|o| o["tag"] == "office" && o["type"] == "socks" && o["server_port"] == 1080));
    }

    #[test]
    fn auto_urltest_shape() {
        let dir = rules_dir_with(&[]);
        let n1 = crate::parse_link("anytls://pw@1.2.3.4:443?sni=x.com#A1").unwrap();
        let n2 = crate::parse_link("anytls://pw@5.6.7.8:443?sni=x.com#A2").unwrap();
        let v = generate_singbox_auto(&[n1, n2], &Setting::default(), &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        let obs = v["outbounds"].as_array().unwrap();
        assert_eq!(obs[0]["type"], "urltest");
        assert_eq!(obs[0]["tag"], "proxy");
        assert_eq!(obs[0]["outbounds"][0], "proxy-1");
        assert_eq!(obs[0]["outbounds"][1], "proxy-2");
        assert_eq!(obs[1]["tag"], "proxy-1");
        assert_eq!(obs[2]["tag"], "proxy-2");
    }

    #[test]
    fn auto_strategy_selector_and_round_robin() {
        let dir = rules_dir_with(&[]);
        let mk = || {
            vec![
                crate::parse_link("anytls://pw@1.2.3.4:443?sni=x.com#A1").unwrap(),
                crate::parse_link("anytls://pw@5.6.7.8:443?sni=x.com#A2").unwrap(),
                crate::parse_link("anytls://pw@9.9.9.9:443?sni=x.com#A3").unwrap(),
            ]
        };
        // leastLoad 与 leastPing 同为 urltest
        let s = Setting { auto_strategy: "leastLoad".into(), ..Default::default() };
        let v = generate_singbox_auto_with_index(&mk(), &s, &Ports::default(), &dir, &Rules::default(), &[], 0).unwrap();
        assert_eq!(v["outbounds"][0]["type"], "urltest");
        // random → selector，default 必在候选内
        let s = Setting { auto_strategy: "random".into(), ..Default::default() };
        let v = generate_singbox_auto_with_index(&mk(), &s, &Ports::default(), &dir, &Rules::default(), &[], 0).unwrap();
        let g = &v["outbounds"][0];
        assert_eq!(g["type"], "selector");
        assert_eq!(g["tag"], "proxy");
        let def = g["default"].as_str().unwrap();
        assert!(["proxy-1", "proxy-2", "proxy-3"].contains(&def), "{def}");
        // roundRobin → selector，索引轮换 default
        let s = Setting { auto_strategy: "roundRobin".into(), ..Default::default() };
        for (idx, want) in [(0usize, "proxy-1"), (1, "proxy-2"), (2, "proxy-3"), (3, "proxy-1")] {
            let v = generate_singbox_auto_with_index(&mk(), &s, &Ports::default(), &dir, &Rules::default(), &[], idx).unwrap();
            assert_eq!(v["outbounds"][0]["type"], "selector");
            assert_eq!(v["outbounds"][0]["default"], want, "idx={idx}");
        }
    }

    #[test]
    fn xhttp_and_juicity_rejected() {
        let dir = rules_dir_with(&[]);
        let xh = crate::parse_link("vless://u1@1.2.3.4:443?type=xhttp&security=tls&path=/xh#XH").unwrap();
        let err = generate_singbox(&xh, &Setting::default(), &Ports::default(), &dir, &Rules::default(), &[]).unwrap_err().to_string();
        assert!(err.contains("xhttp"), "{err}");
        let ju = crate::parse_link("juicity://uuid-1:pass123@1.2.3.4:443?sni=example.com#JU").unwrap();
        let err = generate_singbox(&ju, &Setting::default(), &Ports::default(), &dir, &Rules::default(), &[]).unwrap_err().to_string();
        assert!(err.contains("juicity"), "{err}");
    }

    #[test]
    fn log_level_validated() {
        let dir = rules_dir_with(&[]);
        // 合法值透传
        let mut s = Setting { log_level: "debug".into(), ..Default::default() };
        let v = generate_singbox(&anytls_node(), &s, &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        assert_eq!(v["log"]["level"], "debug");
        // 非法值回退 info（sing-box 不认会拒收整份配置）
        s.log_level = "verbose".into();
        let v = generate_singbox(&anytls_node(), &s, &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        assert_eq!(v["log"]["level"], "info");
        s.log_level = String::new();
        let v = generate_singbox_auto(&[anytls_node()], &s, &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        assert_eq!(v["log"]["level"], "info");
        // TUN 链式同规则
        s.log_level = "error".into();
        let v = generate_singbox_tun_chain(&s, 19490, &[], &[], &[], &dir, &Rules::default(), &[]);
        assert_eq!(v["log"]["level"], "error");
    }

    #[test]
    fn clash_api_present_for_traffic_stats() {
        let dir = rules_dir_with(&[]);
        let v = generate_singbox(&anytls_node(), &Setting::default(), &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        assert_eq!(v["experimental"]["clash_api"]["external_controller"], "127.0.0.1:20174");
        let v = generate_singbox_auto(&[anytls_node()], &Setting::default(), &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        assert_eq!(v["experimental"]["clash_api"]["external_controller"], "127.0.0.1:20174");
        // TUN 链式带 clash_api：连接页取 TUN 层逐连接字节与 Xray access 事件合并；
        // 流量历史仍走 Xray StatsService 采样，不双计
        let v = generate_singbox_tun_chain(&Setting::default(), 19490, &[], &[], &[], &dir, &Rules::default(), &[]);
        assert_eq!(v["experimental"]["clash_api"]["external_controller"], "127.0.0.1:20174");
        // hysteria2/tuic（QUIC）不得带 utls：sing-box 拨号时以 unsupported usage for uTLS 拒绝
        let hy2 = Node { protocol: Protocol::Hysteria2, address: "1.2.3.4".into(), port: 443, credential: "pw".into(), sni: "example.com".into(), ..Default::default() };
        let ob = outbound_json(&hy2, "proxy").unwrap();
        assert!(ob["tls"].get("utls").is_none(), "hy2 出站不得带 utls");
        let tuic = Node { protocol: Protocol::Tuic, address: "1.2.3.4".into(), port: 443, credential: "pw".into(), username: "11111111-2222-3333-4444-555555555555".into(), sni: "example.com".into(), ..Default::default() };
        let ob = outbound_json(&tuic, "proxy").unwrap();
        assert!(ob["tls"].get("utls").is_none(), "tuic 出站不得带 utls");
        // anytls（TCP）保留 utls
        let ob = outbound_json(&anytls_node(), "proxy").unwrap();
        assert_eq!(ob["tls"]["utls"]["fingerprint"], "chrome");
        // WireGuard 单节点同样带 clash_api（2.0.0 补：此前 WG 模式流量统计与连接查看无数据）
        let wg = Node { protocol: Protocol::Wireguard, address: "wg.example.com".into(), port: 51820, wg_private_key: "aGVsbG8=".into(), wg_public_key: "d29ybGQ=".into(), wg_address: "10.0.0.2/32".into(), ..Default::default() };
        let v = generate_singbox(&wg, &Setting::default(), &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        assert_eq!(v["experimental"]["clash_api"]["external_controller"], "127.0.0.1:20174");
    }

    #[test]
    fn port_sharing_and_sniff_on_inbounds() {
        let dir = rules_dir_with(&[]);
        // 默认：仅本机 + 嗅探开（inbound_sniffing 默认非空）。
        // sing-box 1.13 起入站 sniff 字段已移除，嗅探走 route 的 sniff 动作且排第一
        let v = generate_singbox(&anytls_node(), &Setting::default(), &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        for ib in v["inbounds"].as_array().unwrap() {
            assert_eq!(ib["listen"], "127.0.0.1");
            assert!(ib.get("sniff").is_none(), "入站不得写已移除的 sniff 字段");
        }
        let rules = v["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["action"], "sniff");
        assert_eq!(rules[0]["inbound"][2], "rule-http");
        // port_sharing 开 → 0.0.0.0；嗅探串清空 → 无 sniff 动作
        let s = Setting { port_sharing: true, inbound_sniffing: String::new(), ..Default::default() };
        let v = generate_singbox(&anytls_node(), &s, &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        for ib in v["inbounds"].as_array().unwrap() {
            assert_eq!(ib["listen"], "0.0.0.0");
        }
        assert!(v["route"]["rules"].as_array().unwrap().iter().all(|r| r["action"] != "sniff"));
        // auto 组同规则
        let v = generate_singbox_auto(&[anytls_node()], &s, &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        for ib in v["inbounds"].as_array().unwrap() {
            assert_eq!(ib["listen"], "0.0.0.0");
        }
    }

    #[test]
    fn tcp_fast_open_on_proxy_only() {
        let dir = rules_dir_with(&[]);
        let vless = crate::parse_link("vless://u1@1.2.3.4:443?security=tls&sni=x.com#V").unwrap();
        // 默认不写
        let v = generate_singbox(&vless, &Setting::default(), &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        assert!(v["outbounds"][0].get("tcp_fast_open").is_none());
        // yes：代理 outbound 写，direct/block 不写
        let s = Setting { tcp_fast_open: "yes".into(), ..Default::default() };
        let v = generate_singbox(&vless, &s, &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        assert_eq!(v["outbounds"][0]["tcp_fast_open"], true);
        assert!(v["outbounds"][1].get("tcp_fast_open").is_none());
        assert!(v["outbounds"][2].get("tcp_fast_open").is_none());
        // anytls 例外：sing-box 1.14.9 实测拒收 anytls 的 tcp_fast_open
        let v = generate_singbox(&anytls_node(), &s, &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        assert!(v["outbounds"][0].get("tcp_fast_open").is_none());
        // auto 成员同样落（anytls 成员跳过、vless 成员写）
        let a1 = crate::parse_link("anytls://pw@1.2.3.4:443?sni=x.com#A1").unwrap();
        let v = generate_singbox_auto(&[a1, vless], &s, &Ports::default(), &dir, &Rules::default(), &[]).unwrap();
        assert!(v["outbounds"][1].get("tcp_fast_open").is_none());
        assert_eq!(v["outbounds"][2]["tcp_fast_open"], true);
    }

    #[test]
    fn tun_chain_exclude_processes_appended() {
        let dir = std::path::Path::new("/nonexistent-rules");
        let s = Setting { tun_exclude_processes: "WeChat, QQ,,WeChat, xray ".into(), ..Default::default() };
        let v = generate_singbox_tun_chain(&s, 19490, &[], &[], &[], dir, &Rules::default(), &[]);
        let rules = v["route"]["rules"].as_array().unwrap();
        let pnames: Vec<&str> = rules[2]["process_name"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
        // xray 恒在首位，用户进程去空、去空格、去重追加
        assert_eq!(pnames, vec!["xray", "xray.exe", "sing-box", "sing-box.exe", "hapfq-sing-box", "hapfq-sing-box.exe", "juicity-client", "juicity-client.exe", "WeChat", "QQ"]);
        // 默认空串：xray + juicity-client 防环路名单
        let v = generate_singbox_tun_chain(&Setting::default(), 19490, &[], &[], &[], dir, &Rules::default(), &[]);
        let pnames: Vec<&str> = v["route"]["rules"][2]["process_name"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
        assert_eq!(pnames, vec!["xray", "xray.exe", "sing-box", "sing-box.exe", "hapfq-sing-box", "hapfq-sing-box.exe", "juicity-client", "juicity-client.exe"]);
    }

    fn hy2_named(name: &str, addr: &str) -> Node {
        Node { name: name.into(), protocol: Protocol::Hysteria2, address: addr.into(), port: 443, credential: format!("pw-{name}"), tls: true, sni: addr.into(), ..Default::default() }
    }

    fn sb_chain_ctx(st: &crate::state::State, locator: &str) -> crate::chain::ChainContext {
        let graph = crate::chain::build_chain_graph(st, locator).unwrap();
        let providers = crate::chain::plan_providers(&graph);
        let mut ports = HashMap::new();
        for (i, k) in providers.iter().enumerate() {
            ports.insert(k.clone(), 21000 + i as u16);
        }
        crate::chain::ChainContext { graph, provider_ports: ports }
    }

    #[test]
    fn chain_detour_same_family() {
        let mut a = hy2_named("主", "a.example.com");
        let b = hy2_named("前置", "b.example.com");
        a.dialer = crate::chain::node_entity_key(&b);
        let mut st = crate::state::State::default();
        st.servers = vec![a.clone(), b];
        let ctx = sb_chain_ctx(&st, "server:1");
        let gctx = GenCtx { rulesets: &[], chain: Some(&ctx), process_rules: &[] };
        let dir = std::path::Path::new("/nonexistent-rules");
        let v = generate_singbox_ctx(&a, &Setting::default(), &Ports::default(), dir, &Rules::default(), &[], &gctx).unwrap();
        let obs = v["outbounds"].as_array().unwrap();
        assert_eq!(obs[0]["tag"], "proxy");
        assert_eq!(obs[0]["detour"], "chain1");
        assert_eq!(obs[1]["tag"], "chain1");
        assert_eq!(obs[1]["type"], "hysteria2");
    }

    #[test]
    fn chain_auto_dialer_urltest_and_cross_family() {
        // 主 hy2 前置为 Xray 家族自动组 → provider SOCKS（urltest 在 provider 内）
        let mut a = hy2_named("主", "a.example.com");
        a.dialer = "auto:sub:1".into();
        let mut st = crate::state::State::default();
        st.servers = vec![a.clone()];
        st.subscriptions.push(crate::state::Subscription {
            address: "https://example.com/sub".into(),
            servers: vec![
                Node { name: "候选1".into(), protocol: Protocol::Vless, address: "c1.example.com".into(), port: 443, credential: "u1".into(), tls: true, sni: "c1.example.com".into(), ..Default::default() },
                Node { name: "候选2".into(), protocol: Protocol::Vless, address: "c2.example.com".into(), port: 443, credential: "u2".into(), tls: true, sni: "c2.example.com".into(), ..Default::default() },
            ],
            ..Default::default()
        });
        let ctx = sb_chain_ctx(&st, "server:1");
        let gctx = GenCtx { rulesets: &[], chain: Some(&ctx), process_rules: &[] };
        let dir = std::path::Path::new("/nonexistent-rules");
        let v = generate_singbox_ctx(&a, &Setting::default(), &Ports::default(), dir, &Rules::default(), &[], &gctx).unwrap();
        let obs = v["outbounds"].as_array().unwrap();
        assert_eq!(obs[0]["detour"], "chain1");
        assert_eq!(obs[1]["type"], "socks");
        assert_eq!(obs[1]["server_port"], 21000);
        // Xray provider 内含 balancer
        let pv = crate::xray_gen::build_xray_provider(&ctx, "auto:sub:1", 21000, &Setting::default()).unwrap();
        assert_eq!(pv["routing"]["balancers"][0]["tag"], "proxy");
        assert_eq!(pv["outbounds"][0]["tag"], "proxy-1");
        // 同家族自动组前置（sing-box 候选）：urltest tag chain1，候选 chain1pN
        let mut st2 = crate::state::State::default();
        let mut a2 = hy2_named("主", "a.example.com");
        a2.dialer = "auto:sub:1".into();
        st2.servers = vec![a2.clone()];
        st2.subscriptions.push(crate::state::Subscription {
            address: "https://example.com/sub".into(),
            servers: vec![hy2_named("候选1", "c1.example.com"), hy2_named("候选2", "c2.example.com")],
            ..Default::default()
        });
        let ctx2 = sb_chain_ctx(&st2, "server:1");
        let gctx2 = GenCtx { rulesets: &[], chain: Some(&ctx2), process_rules: &[] };
        let v = generate_singbox_ctx(&a2, &Setting::default(), &Ports::default(), dir, &Rules::default(), &[], &gctx2).unwrap();
        let obs = v["outbounds"].as_array().unwrap();
        assert_eq!(obs[0]["detour"], "chain1");
        assert_eq!(obs[1]["type"], "urltest");
        assert_eq!(obs[1]["tag"], "chain1");
        assert_eq!(obs[1]["outbounds"][0], "chain1p1");
        assert_eq!(obs[2]["tag"], "chain1p1");
    }

    #[test]
    fn ruleset_entries_source_and_binary() {
        use crate::ruleset::{ResolvedRuleset, RulesetFile};
        let sets = vec![
            ResolvedRuleset { name: "textset".into(), tag: "user-textset".into(), file: Some(RulesetFile { path: "/data/rulesets/textset.json".into(), binary: false }), entries: Some(vec![]), matcher: None, entries_error: String::new(), unsupported: 0, xray_dropped: 0, warning: String::new() },
            // 部分展开的 .srs 集：sing-box 原生引用不受影响（binary 引用整集，含正则条目）
            ResolvedRuleset { name: "srsset".into(), tag: "user-srsset".into(), file: Some(RulesetFile { path: "/data/rulesets/srsset.srs".into(), binary: true }), entries: Some(vec![]), matcher: None, entries_error: String::new(), unsupported: 25, xray_dropped: 0, warning: crate::ruleset::partial_expand_warning(25) },
            ResolvedRuleset::missing("gone"),
        ];
        let setting = Setting { pac_mode: "rules".into(), ..Default::default() };
        let rules = crate::rules::parse_rules("ruleset:textset -> direct\nruleset:srsset -> proxy\nruleset:gone -> direct\ndefault -> proxy\n").unwrap();
        let gctx = GenCtx { rulesets: &sets, chain: None, process_rules: &[] };
        let dir = std::path::Path::new("/nonexistent-rules");
        let v = generate_singbox_ctx(&hy2_named("主", "a.example.com"), &setting, &Ports::default(), dir, &rules, &[], &gctx).unwrap();
        let entries = v["route"]["rule_set"].as_array().unwrap();
        let by_tag = |t: &str| entries.iter().find(|e| e["tag"] == t);
        assert_eq!(by_tag("user-textset").unwrap()["format"], "source");
        assert_eq!(by_tag("user-srsset").unwrap()["format"], "binary");
        assert!(by_tag("user-gone").is_none(), "未下载规则集不引用");
        let rules_json = v["route"]["rules"].as_array().unwrap();
        assert!(rules_json.iter().any(|r| r["rule_set"] == "user-textset"));
        assert!(rules_json.iter().any(|r| r["rule_set"] == "user-srsset"));
        assert!(!rules_json.iter().any(|r| r["rule_set"] == "user-gone"));
    }

    #[test]
    fn tun_process_rules_order() {
        // 顺序：核心进程防回环 → 用户进程规则 → 域名规则（进程优先于域名）
        let setting = Setting { pac_mode: "rules".into(), ..Default::default() };
        let rules = crate::rules::parse_rules("suffix:example.com -> proxy\nprocess:WeChat -> direct\ndefault -> proxy\n").unwrap();
        let dir = std::path::Path::new("/nonexistent-rules");
        // 链式 TUN
        let v = generate_singbox_tun_chain_ctx(&setting, 19490, &[], &[], &[], dir, &rules, &[], &GenCtx::default());
        let rs = v["route"]["rules"].as_array().unwrap();
        let idx_core = rs.iter().position(|r| r["process_name"].as_array().map(|a| a.iter().any(|x| x == "xray")).unwrap_or(false)).unwrap();
        let idx_user = rs.iter().position(|r| r["process_name"].as_array().map(|a| a.iter().any(|x| x == "WeChat")).unwrap_or(false)).unwrap();
        let idx_suffix = rs.iter().position(|r| r.get("domain_suffix").is_some()).unwrap();
        assert!(idx_core < idx_user && idx_user < idx_suffix, "core={idx_core} user={idx_user} suffix={idx_suffix}");
        // 变体展开：WeChat 与 WeChat.exe 都在
        let names: Vec<&str> = rs[idx_user]["process_name"].as_array().unwrap().iter().filter_map(|x| x.as_str()).collect();
        assert!(names.contains(&"WeChat") && names.contains(&"WeChat.exe"), "{names:?}");
        assert_eq!(rs[idx_user]["outbound"], "direct");
        // 进程识别显式开启（进程规则与连接页进程列靠它）
        assert_eq!(v["route"]["find_process"], true);
        // 原生 TUN 同序
        let base = generate_singbox(&hy2_named("主", "a.example.com"), &setting, &Ports::default(), dir, &rules, &[]).unwrap();
        let v = add_tun_inbound_ctx(base, &setting, dir, &rules, &GenCtx::default());
        let rs = v["route"]["rules"].as_array().unwrap();
        let idx_core = rs.iter().position(|r| r["process_name"].as_array().map(|a| a.iter().any(|x| x == "xray")).unwrap_or(false)).unwrap();
        let idx_user = rs.iter().position(|r| r["process_name"].as_array().map(|a| a.iter().any(|x| x == "WeChat")).unwrap_or(false)).unwrap();
        let idx_suffix = rs.iter().position(|r| r.get("domain_suffix").is_some()).unwrap();
        assert!(idx_core < idx_user && idx_user < idx_suffix, "native core={idx_core} user={idx_user} suffix={idx_suffix}");
        assert_eq!(v["route"]["find_process"], true);
    }
}
