//! HapFQ 自研分流规则语言（行式语法）。
//!
//! 语法：每行一条 `<kind>:<value> -> <outbound>`，首条命中生效。
//! ```text
//! # 国内直连
//! suffix:cn -> direct
//! geoip:cn -> direct
//! ip:192.168.0.0/16 -> direct
//! geosite:gfw -> proxy
//! keyword:ads -> block
//! domain:example.com -> proxy
//! port:53 -> direct
//! outbound office = socks(address: 192.168.1.10, port: 1080)
//! suffix:corp.example -> office
//! default -> proxy
//! ```
//! kind：domain（精确域名）/ suffix（域名后缀）/ keyword（域名关键词）/
//! ip（IP 或 CIDR）/ geosite / geoip / port（端口或端口段 8000-9000）。
//! outbound：proxy / direct / block / 自定义 outbound 名（由 `outbound` 声明行定义）。
//! `#` 开头为注释行，空行忽略；语法错误报行号。

use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleKind {
    Domain,
    Suffix,
    Keyword,
    Ip,
    GeoSite,
    GeoIp,
    Port,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    pub kind: RuleKind,
    pub value: String,
    pub outbound: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Rules {
    pub rules: Vec<Rule>,
    pub default_outbound: String,
}

impl Default for Rules {
    fn default() -> Self {
        Rules { rules: Vec::new(), default_outbound: "proxy".into() }
    }
}

/// 自定义出口声明：`outbound <name> = socks(address: ..., port: ..., user: ..., pass: ...)`
#[derive(Debug, Clone, PartialEq)]
pub struct ExtOutbound {
    pub name: String,
    pub protocol: String, // socks | http
    pub address: String,
    pub port: u16,
    pub user: String,
    pub pass: String,
}

/// 默认规则文本：广告拦截、国内直连、其余代理。
pub const DEFAULT_RULES: &str = "geosite:category-ads-all -> block\ngeosite:cn -> direct\ngeoip:private -> direct\ngeoip:cn -> direct\ndefault -> proxy\n";

/// pac_mode 是否为「自定义规则」模式（"rules"）。
pub fn pac_is_custom(pac_mode: &str) -> bool {
    pac_mode == "rules"
}

/// 该模式的生成规则是否以 rules_text 为准（自定义 + GFWList 下载清单）。
/// GFWList 更新把下载的域名清单写进 rules_text，生成器必须用它而不是
/// 按 preset_rules("gfwlist") 重新生成预设文本，否则下载清单不进配置。
pub fn pac_uses_rules_text(pac_mode: &str) -> bool {
    matches!(pac_mode, "rules" | "gfwlist")
}

/// 按分流模式生成预设规则文本。未知模式返回 None，调用方回退 whitelist。
/// 预设只是可编辑的规则文本：用户改动后由上层把 pac_mode 切到自定义（rules）。
pub fn preset_rules(mode: &str) -> Option<String> {
    let (name, body) = match mode {
        "whitelist" => ("大陆白名单", DEFAULT_RULES),
        "blacklist" => (
            "黑名单",
            "geosite:category-ads-all -> block\ngeoip:private -> direct\ngeosite:geolocation-!cn -> proxy\ndefault -> direct\n",
        ),
        "gfwlist" => (
            "GFWList",
            "geosite:category-ads-all -> block\ngeoip:private -> direct\ngeosite:gfw -> proxy\ndefault -> direct\n",
        ),
        "global" => (
            "全局代理",
            "geosite:category-ads-all -> block\ngeoip:private -> direct\ndefault -> proxy\n",
        ),
        _ => return None,
    };
    Some(format!("# 预设：{name}（可直接编辑，编辑后模式变自定义）\n{body}"))
}

fn check_outbound(s: &str) -> Result<String, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("出口为空".into());
    }
    if s.chars().any(|c| c.is_whitespace()) {
        return Err(format!("出口名含空白: {s}"));
    }
    Ok(s.to_string())
}

fn check_value(kind: RuleKind, value: &str) -> Result<String, String> {
    let v = value.trim();
    if v.is_empty() {
        return Err("规则值为空".into());
    }
    match kind {
        RuleKind::Domain | RuleKind::Suffix | RuleKind::Keyword => {
            if v.chars().any(|c| c.is_whitespace()) {
                return Err(format!("域名类规则值含空白: {v}"));
            }
            // suffix 允许写 ".cn"，归一化去掉前导点
            Ok(v.strip_prefix('.').unwrap_or(v).to_string())
        }
        RuleKind::Ip => {
            if let Some((addr, prefix)) = v.split_once('/') {
                let ip: std::net::IpAddr = addr.parse().map_err(|_| format!("IP 非法: {v}"))?;
                let p: u8 = prefix.parse().map_err(|_| format!("CIDR 前缀非法: {v}"))?;
                let max = if ip.is_ipv4() { 32 } else { 128 };
                if p > max {
                    return Err(format!("CIDR 前缀超出范围: {v}"));
                }
            } else {
                v.parse::<std::net::IpAddr>().map_err(|_| format!("IP 非法: {v}"))?;
            }
            Ok(v.to_string())
        }
        RuleKind::GeoSite | RuleKind::GeoIp => {
            if !v.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '!')) {
                return Err(format!("规则集名非法: {v}"));
            }
            Ok(v.to_string())
        }
        RuleKind::Port => {
            let parse_port = |s: &str| -> Result<u16, String> {
                let p: u16 = s.trim().parse().map_err(|_| format!("端口非法: {v}"))?;
                if p == 0 {
                    return Err(format!("端口非法: {v}"));
                }
                Ok(p)
            };
            if let Some((a, b)) = v.split_once('-') {
                let (a, b) = (parse_port(a)?, parse_port(b)?);
                if a > b {
                    return Err(format!("端口段起止颠倒: {v}"));
                }
                Ok(format!("{a}-{b}"))
            } else {
                Ok(parse_port(v)?.to_string())
            }
        }
    }
}

fn parse_kind(s: &str) -> Result<RuleKind, String> {
    match s.trim() {
        "domain" => Ok(RuleKind::Domain),
        "suffix" => Ok(RuleKind::Suffix),
        "keyword" => Ok(RuleKind::Keyword),
        "ip" => Ok(RuleKind::Ip),
        "geosite" => Ok(RuleKind::GeoSite),
        "geoip" => Ok(RuleKind::GeoIp),
        "port" => Ok(RuleKind::Port),
        other => Err(format!("未知规则类型 {other}（支持: domain, suffix, keyword, ip, geosite, geoip, port）")),
    }
}

fn split_args(s: &str) -> Vec<String> {
    // 按逗号切，但引号内的逗号不切；去掉外层引号与空白
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_q: Option<char> = None;
    for c in s.chars() {
        match in_q {
            Some(q) if c == q => in_q = None,
            Some(_) => cur.push(c),
            None if c == '"' || c == '\'' => in_q = Some(c),
            None if c == ',' => {
                out.push(cur.trim().to_string());
                cur.clear();
            }
            None => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out.into_iter().filter(|x| !x.is_empty()).collect()
}

fn parse_ext_outbound_decl(rest: &str) -> Result<ExtOutbound, String> {
    // office = socks(address: 192.168.1.10, port: 1080, user: u, pass: p)
    let (name, body) = rest.split_once('=').ok_or_else(|| format!("outbound 声明缺少 '=': {rest}"))?;
    let name = check_outbound(name)?;
    let body = body.trim();
    let open = body.find('(').ok_or_else(|| format!("outbound 声明缺少括号: {body}"))?;
    if !body.ends_with(')') {
        return Err(format!("outbound 声明缺少右括号: {body}"));
    }
    let proto = body[..open].trim().to_string();
    if proto != "socks" && proto != "http" {
        return Err(format!("outbound 仅支持 socks/http，得到 {proto}"));
    }
    let inner = &body[open + 1..body.len() - 1];
    let mut o = ExtOutbound { name, protocol: proto, address: String::new(), port: 0, user: String::new(), pass: String::new() };
    for kv in split_args(inner) {
        let (k, v) = kv.split_once(':').ok_or_else(|| format!("outbound 参数缺少 ':': {kv}"))?;
        let v = v.trim().trim_matches(|c| c == '"' || c == '\'').to_string();
        match k.trim() {
            "address" => o.address = v,
            "port" => o.port = v.parse().map_err(|_| format!("outbound 端口非法: {v}"))?,
            "user" => o.user = v,
            "pass" => o.pass = v,
            other => return Err(format!("outbound 未知参数 {other}")),
        }
    }
    if o.address.is_empty() || o.port == 0 {
        return Err(format!("outbound {} 缺少 address/port", o.name));
    }
    Ok(o)
}

pub fn parse_rules(text: &str) -> Result<Rules, String> {
    let mut out = Rules::default();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let ln = i + 1;
        let err = |e: String| format!("第 {ln} 行: {e}");
        if let Some(rest) = line.strip_prefix("outbound ") {
            // 声明行在 parse_rules 里只做语法校验，提取走 parse_ext_outbounds
            parse_ext_outbound_decl(rest).map_err(err)?;
            continue;
        }
        let (lhs, rhs) = line.split_once("->").ok_or_else(|| err(format!("规则缺少 '->': {line}")))?;
        let outbound = check_outbound(rhs).map_err(err)?;
        let lhs = lhs.trim();
        if lhs == "default" {
            out.default_outbound = outbound;
            continue;
        }
        let (kind_s, value_s) = lhs.split_once(':').ok_or_else(|| err(format!("规则缺少类型前缀 '<kind>:': {line}")))?;
        let kind = parse_kind(kind_s).map_err(err)?;
        let value = check_value(kind, value_s).map_err(err)?;
        out.rules.push(Rule { kind, value, outbound });
    }
    Ok(out)
}

/// 从规则文本提取全部 `outbound <name> = ...` 声明。
pub fn parse_ext_outbounds(text: &str) -> Result<Vec<ExtOutbound>, String> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("outbound ") {
            out.push(parse_ext_outbound_decl(rest).map_err(|e| format!("第 {} 行: {e}", i + 1))?);
        }
    }
    Ok(out)
}

/// 把规则翻译成 Xray field rules（一条新规则对应一条 Xray 规则，顺序即优先级）。
/// default 非 proxy 时补一条全匹配兜底（Xray 无 default 概念）；
/// default 为 proxy 时不补（Xray 未命中走第一个 outbound，即 proxy）。
pub fn rules_to_xray_rules(rules: &Rules) -> Vec<Value> {
    let mut out: Vec<Value> = rules
        .rules
        .iter()
        .map(|r| {
            let mut v = json!({"type": "field", "outboundTag": r.outbound});
            match r.kind {
                RuleKind::Domain => v["domain"] = json!([format!("full:{}", r.value)]),
                RuleKind::Suffix => v["domain"] = json!([format!("domain:{}", r.value)]),
                RuleKind::Keyword => v["domain"] = json!([r.value.clone()]),
                // Xray 官方 geosite.dat 没有 GFW 类别（2026-12-15 真核心实测：写 geosite:gfw
                // 核心直接拒启动）。gfw 在 Xray 侧映射到 geolocation-!cn——语义更宽
                // （所有非 CN 域名，而非仅被墙域名），但保证能启动；sing-box 侧用真实的
                // geosite-gfw.srs 规则集，语义精确。若日后随包换 Loyalsoldier 版 geosite.dat，
                // 可去掉这层映射。
                RuleKind::GeoSite => {
                    let name = if r.value == "gfw" { "geolocation-!cn" } else { &r.value };
                    v["domain"] = json!([format!("geosite:{name}")]);
                }
                RuleKind::Ip => v["ip"] = json!([r.value.clone()]),
                RuleKind::GeoIp => v["ip"] = json!([format!("geoip:{}", r.value)]),
                RuleKind::Port => v["port"] = json!(r.value.clone()),
            }
            v
        })
        .collect();
    if rules.default_outbound != "proxy" {
        out.push(json!({"type": "field", "outboundTag": rules.default_outbound, "network": "tcp,udp"}));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preset_rules_modes_parse() {
        for mode in ["whitelist", "blacklist", "gfwlist", "global"] {
            let text = preset_rules(mode).unwrap();
            parse_rules(&text).unwrap();
        }
        assert!(preset_rules("blacklist").unwrap().contains("geolocation-!cn"));
        assert!(preset_rules("rules").is_none());
        assert!(preset_rules("bogus").is_none());
    }

    #[test]
    fn parse_all_kinds_and_default() {
        let text = "# 注释\nsuffix:cn -> direct\ngeoip:cn -> direct\nip:192.168.0.0/16 -> direct\ngeosite:gfw -> proxy\nkeyword:ads -> block\ndomain:example.com -> office\nport:8000-9000 -> proxy\ndefault -> direct\n";
        let r = parse_rules(text).unwrap();
        assert_eq!(r.rules.len(), 7);
        assert_eq!(r.default_outbound, "direct");
        assert_eq!(r.rules[0].kind, RuleKind::Suffix);
        assert_eq!(r.rules[2].value, "192.168.0.0/16");
        assert_eq!(r.rules[5].outbound, "office");
        assert_eq!(r.rules[6].kind, RuleKind::Port);
    }

    #[test]
    fn parse_default_is_proxy_when_absent() {
        let r = parse_rules("suffix:cn -> direct\n").unwrap();
        assert_eq!(r.default_outbound, "proxy");
    }

    #[test]
    fn parse_ipv6_value_keeps_colons() {
        let r = parse_rules("ip:2001:db8::/32 -> direct\n").unwrap();
        assert_eq!(r.rules[0].value, "2001:db8::/32");
    }

    #[test]
    fn parse_errors_report_line() {
        let e = parse_rules("suffix:cn -> direct\nfoo:bar -> proxy\n").unwrap_err();
        assert!(e.contains("第 2 行"), "{e}");
        let e = parse_rules("port:99999 -> proxy\n").unwrap_err();
        assert!(e.contains("第 1 行"), "{e}");
        let e = parse_rules("suffix:cn direct\n").unwrap_err();
        assert!(e.contains("第 1 行"), "{e}");
        let e = parse_rules("ip:999.1.1.1 -> direct\n").unwrap_err();
        assert!(e.contains("第 1 行"), "{e}");
    }

    #[test]
    fn ext_outbound_decl_parsed_and_validated() {
        let text = "outbound office = socks(address: 192.168.1.10, port: 1080, user: u1, pass: p1)\nsuffix:corp.example -> office\n";
        let obs = parse_ext_outbounds(text).unwrap();
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].name, "office");
        assert_eq!(obs[0].port, 1080);
        assert_eq!(obs[0].user, "u1");
        // parse_rules 对声明行做校验
        assert!(parse_rules(text).is_ok());
        assert!(parse_rules("outbound bad = socks(address: 1.2.3.4)\n").is_err());
    }

    #[test]
    fn preset_rules_all_modes_parse() {
        let cases = [
            ("whitelist", "大陆白名单", "proxy", "geosite:cn -> direct"),
            ("blacklist", "黑名单", "direct", "geosite:geolocation-!cn -> proxy"),
            ("gfwlist", "GFWList", "direct", "geosite:gfw -> proxy"),
            ("global", "全局代理", "proxy", "geoip:private -> direct"),
        ];
        for (mode, name, default, key_line) in cases {
            let text = preset_rules(mode).unwrap();
            assert!(text.starts_with(&format!("# 预设：{name}（可直接编辑，编辑后模式变自定义）\n")), "{text}");
            assert!(text.contains(key_line), "{mode}: {text}");
            assert!(text.contains("geosite:category-ads-all -> block"), "{mode}: {text}");
            let parsed = parse_rules(&text).unwrap();
            assert_eq!(parsed.default_outbound, default, "{mode}");
        }
        // whitelist 预设正文就是 DEFAULT_RULES（首行注释之外不增删规则）
        let whitelist = preset_rules("whitelist").unwrap();
        assert!(whitelist.ends_with(DEFAULT_RULES));
        assert!(preset_rules("rules").is_none());
        assert!(preset_rules("unknown").is_none());
    }

    #[test]
    fn xray_translation_shape() {
        let r = parse_rules("domain:a.b.com -> direct\nsuffix:cn -> direct\nkeyword:ads -> block\ngeosite:gfw -> proxy\ngeoip:cn -> direct\nip:10.0.0.0/8 -> direct\nport:53 -> direct\ndefault -> direct\n").unwrap();
        let x = rules_to_xray_rules(&r);
        assert_eq!(x[0]["domain"][0], "full:a.b.com");
        assert_eq!(x[1]["domain"][0], "domain:cn");
        assert_eq!(x[2]["domain"][0], "ads");
        // geosite:gfw 在 Xray 侧映射 geolocation-!cn（官方 geosite.dat 无 GFW 类别，写 gfw 核心拒启动）
        assert_eq!(x[3]["domain"][0], "geosite:geolocation-!cn");
        assert_eq!(x[4]["ip"][0], "geoip:cn");
        assert_eq!(x[5]["ip"][0], "10.0.0.0/8");
        assert_eq!(x[6]["port"], "53");
        // default 非 proxy 补兜底
        assert_eq!(x[7]["outboundTag"], "direct");
        assert_eq!(x[7]["network"], "tcp,udp");
    }


}
