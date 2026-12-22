//! 规则集订阅（2.5.0）：远程规则集的模型、文本解析、sing-box source 格式
//! 互转、连接求值匹配器与 Xray 展开。
//!
//! 两种载荷：sing-box `.srs` 二进制（下载后经 sing-box `rule-set decompile`
//! 反编译为 source JSON 再解析条目，供 Xray 展开与求值）与文本清单
//! （域名/IPCIDR 行式，兼容 Clash 的 `DOMAIN,x` / `IP-CIDR,x` 写法与
//! `domain:` / `ipcidr:` 前缀写法，解析容错并报有效/无效行数）。
//! 文本集在 sing-box 侧以本地 source 格式 JSON 引用（由条目生成），
//! `.srs` 集以 binary 格式引用原文件。

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;

/// Xray 展开条目上限：超过只展开前 LIMIT 条并警告明说跳过条数，
/// 永不因规则集阻断核心启动（2.6.0 修复：旧版超限/不可展开直接报错停启，
/// 用户切系统代理模式后全机无代理）。Xray routing 对单条 field 规则的
/// 数组长度无硬限，但整份配置过大会拖慢核心启动与匹配；50000 条足够
/// 覆盖常见域名/IP 清单。
pub const XRAY_EXPAND_LIMIT: usize = 50_000;
/// Xray 展开分片大小：每条 field 规则最多放这么多条目。
const XRAY_CHUNK: usize = 2_000;

/// 规则集订阅条目（持久化在 State.rulesets）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct RulesetSub {
    pub name: String,
    pub url: String,
    /// 自动更新间隔小时：0 = 仅手动；6 / 12 / 24 / 72
    #[serde(default)]
    pub interval_hours: u32,
    /// 已下载载荷格式："" 未下载成功过 / "srs" / "text"
    #[serde(default)]
    pub format: String,
    /// 上次成功更新时间（unix 秒，0 = 从未）
    #[serde(default)]
    pub updated_at: u64,
    /// 条目数（文本集为解析条目数；.srs 反编译成功时同理，失败为 0）
    #[serde(default)]
    pub entry_count: usize,
    /// 最近一次更新错误（成功后清空）
    #[serde(default)]
    pub last_error: String,
    /// 上次成功载荷的 SHA-256（hex）：内容没变时不重载核心
    #[serde(default)]
    pub content_hash: String,
}

/// 规则集名合法性：1-32 位字母/数字/连字符/下划线。
/// 名称同时用作 sing-box tag 后缀与本地文件名，必须保证两处都安全。
pub fn valid_ruleset_name(name: &str) -> Result<(), String> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > 32 {
        return Err("规则集名不能为空且不超过 32 字".into());
    }
    if !n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err("规则集名只能含字母、数字、连字符与下划线".into());
    }
    Ok(())
}

/// sing-box rule_set tag（与随附 geosite-cn 等内置 tag 不撞名）。
pub fn ruleset_tag(name: &str) -> String {
    format!("user-{name}")
}

/// .srs 魔数校验（与 singbox_gen::srs_file_valid 同口径的字节版）：
/// 头三字节 "SRS" 且总长 > 100，残缺文件不当有效规则集。
/// .srs 魔数校验：SRS 头 + 最小长度。真正有效性由守护反编译验证
/// （小规则集的 .srs 可以只有几十字节，不能用大文件阈值误杀）。
pub fn srs_bytes_valid(bytes: &[u8]) -> bool {
    bytes.len() >= 16 && &bytes[..3] == b"SRS"
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RsKind {
    Domain,
    Suffix,
    Keyword,
    Ip,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RsEntry {
    pub kind: RsKind,
    pub value: String,
}

/// 文本规则集条目上限（3.0.5）：解析达上限即停，防异常大清单爆内存。
pub const MAX_TEXT_RULESET_ENTRIES: usize = 200_000;
/// 文本规则集截断时写入 entries_error / 更新提示的文案（3.0.5）。
pub const TEXT_RULESET_TRUNCATED_ERROR: &str = "条目超过 200000 上限，已截断";

/// 文本解析统计：有效行（产出条目）与无效行（非空非注释但解析失败）。
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ParseStats {
    pub valid_lines: usize,
    pub invalid_lines: usize,
    /// 条目达 MAX_TEXT_RULESET_ENTRIES 上限被截断（3.0.5）：后续行未再解析
    pub truncated: bool,
}

/// 截断时的 entries_error 文案（未截断返回空串）：守护构建 ResolvedRuleset
/// 与规则集更新提示共用，保证口径一致。
pub fn text_ruleset_entries_error(stats: &ParseStats) -> String {
    if stats.truncated {
        TEXT_RULESET_TRUNCATED_ERROR.to_string()
    } else {
        String::new()
    }
}

fn valid_domain_value(v: &str) -> Option<String> {
    let v = v.trim().trim_end_matches('.').to_ascii_lowercase();
    if v.is_empty() || v.len() > 253 {
        return None;
    }
    if v.starts_with('.') || v.starts_with('-') {
        return None;
    }
    if !v.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')) {
        return None;
    }
    // 每段非空（防 "a..b"）
    if v.split('.').any(|s| s.is_empty()) {
        return None;
    }
    Some(v)
}

fn parse_ip_value(v: &str) -> Option<String> {
    let v = v.trim();
    if let Some((addr, prefix)) = v.split_once('/') {
        let ip: IpAddr = addr.parse().ok()?;
        let p: u8 = prefix.parse().ok()?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        if p > max {
            return None;
        }
        Some(v.to_string())
    } else {
        v.parse::<IpAddr>().ok().map(|_| v.to_string())
    }
}

/// 解析一行文本清单。返回 None = 该行无效（调用方计入 invalid）。
fn parse_text_line(raw: &str) -> Option<RsEntry> {
    let mut line = raw.trim();
    // YAML 列表形态：剥 "- " 前缀与引号
    if let Some(rest) = line.strip_prefix("- ") {
        line = rest.trim();
    }
    let line = line.trim_matches(|c| c == '"' || c == '\'').trim();
    if line.is_empty() {
        return None;
    }
    // Clash 逗号形态：DOMAIN,x / DOMAIN-SUFFIX,x / DOMAIN-KEYWORD,x /
    // IP-CIDR,x / IP-CIDR6,x（值后可带 ,no-resolve 等选项，只取第一段）
    if let Some((key, rest)) = line.split_once(',') {
        let value = rest.split(',').next().unwrap_or("").trim();
        return match key.trim().to_ascii_uppercase().as_str() {
            "DOMAIN" => valid_domain_value(value).map(|v| RsEntry { kind: RsKind::Domain, value: v }),
            "DOMAIN-SUFFIX" => valid_domain_value(value.strip_prefix('.').unwrap_or(value)).map(|v| RsEntry { kind: RsKind::Suffix, value: v }),
            "DOMAIN-KEYWORD" => {
                let v = value.trim().to_ascii_lowercase();
                (!v.is_empty() && !v.chars().any(|c| c.is_whitespace())).then_some(RsEntry { kind: RsKind::Keyword, value: v })
            }
            "IP-CIDR" | "IP-CIDR6" => parse_ip_value(value).map(|v| RsEntry { kind: RsKind::Ip, value: v }),
            _ => None,
        };
    }
    // 前缀形态：domain: / suffix: / keyword: / ipcidr: / ip:（大小写不敏感）。
    // 注意 IPv6 裸地址含冒号：先试裸 IP/CIDR，成功即 IP 条目，避免误拆前缀。
    if let Some(v) = parse_ip_value(line) {
        return Some(RsEntry { kind: RsKind::Ip, value: v });
    }
    if let Some((key, value)) = line.split_once(':') {
        let value = value.trim();
        return match key.trim().to_ascii_lowercase().as_str() {
            "domain" => valid_domain_value(value).map(|v| RsEntry { kind: RsKind::Domain, value: v }),
            "suffix" => valid_domain_value(value.strip_prefix('.').unwrap_or(value)).map(|v| RsEntry { kind: RsKind::Suffix, value: v }),
            "keyword" => {
                let v = value.to_ascii_lowercase();
                (!v.is_empty() && !v.chars().any(|c| c.is_whitespace())).then_some(RsEntry { kind: RsKind::Keyword, value: v })
            }
            "ipcidr" | "ip" => parse_ip_value(value).map(|v| RsEntry { kind: RsKind::Ip, value: v }),
            _ => None,
        };
    }
    // 裸域名：*.example.com / .example.com / example.com 一律按后缀
    let v = line.strip_prefix("*.").or_else(|| line.strip_prefix('.')).unwrap_or(line);
    valid_domain_value(v).map(|v| RsEntry { kind: RsKind::Suffix, value: v })
}

/// 解析文本规则集：空行与 `#` / `;` / `//` 注释行跳过（不计无效），
/// 其余逐行解析，条目去重保序。条目达 MAX_TEXT_RULESET_ENTRIES 上限
/// 即停（stats.truncated=true，仍返回已解析部分）。返回 (条目, 统计)。
pub fn parse_text_ruleset(text: &str) -> (Vec<RsEntry>, ParseStats) {
    let mut seen: HashSet<(RsKind, String)> = HashSet::new();
    let mut entries: Vec<RsEntry> = Vec::new();
    let mut stats = ParseStats::default();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') || line.starts_with("//") {
            continue;
        }
        if entries.len() >= MAX_TEXT_RULESET_ENTRIES {
            stats.truncated = true;
            break;
        }
        match parse_text_line(line) {
            Some(e) => {
                stats.valid_lines += 1;
                if seen.insert((e.kind, e.value.clone())) {
                    entries.push(e);
                }
            }
            None => stats.invalid_lines += 1,
        }
    }
    (entries, stats)
}

/// 条目 → sing-box source 格式 JSON（文本集在 sing-box 侧的本地引用形态）。
pub fn build_source_json(entries: &[RsEntry]) -> Value {
    let mut domains: Vec<&str> = Vec::new();
    let mut suffixes: Vec<&str> = Vec::new();
    let mut keywords: Vec<&str> = Vec::new();
    let mut ips: Vec<&str> = Vec::new();
    for e in entries {
        match e.kind {
            RsKind::Domain => domains.push(&e.value),
            RsKind::Suffix => suffixes.push(&e.value),
            RsKind::Keyword => keywords.push(&e.value),
            RsKind::Ip => ips.push(&e.value),
        }
    }
    // 单个 rule 对象的数组过大时分片成多个 rule（sing-box 对 rule 间取 OR，语义不变）
    let mut rules: Vec<Value> = Vec::new();
    let mut push_chunks = |key: &str, vals: &[&str]| {
        for chunk in vals.chunks(5000) {
            let mut r = json!({});
            r[key] = json!(chunk);
            rules.push(r);
        }
    };
    push_chunks("domain", &domains);
    push_chunks("domain_suffix", &suffixes);
    push_chunks("domain_keyword", &keywords);
    push_chunks("ip_cidr", &ips);
    if rules.is_empty() {
        rules.push(json!({}));
    }
    json!({"version": 1, "rules": rules})
}

/// 解析 sing-box source JSON（.srs 反编译产物）为条目。
/// 返回 (条目, 不支持条目数)：domain_regex / port / process_name 等
/// 无法等价展开到 Xray 的字段计入不支持数——调用方经 classify_parsed_entries
/// 归类：有可展开条目时 Xray 部分展开（跳过不支持条目并明说警告，不阻断启动），
/// 无可展开条目时才报错（不静默丢弃）。
pub fn parse_source_json(v: &Value) -> (Vec<RsEntry>, usize) {
    fn collect(v: &Value, entries: &mut Vec<RsEntry>, seen: &mut HashSet<(RsKind, String)>, unsupported: &mut usize) {
        let Some(rules) = v.get("rules").and_then(|r| r.as_array()) else { return };
        for rule in rules {
            let Some(obj) = rule.as_object() else { continue };
            // 逻辑规则（type=logical）递归子规则；invert 语义无法等价展开，计不支持
            if obj.get("type").and_then(|t| t.as_str()) == Some("logical") {
                if obj.get("invert").and_then(|i| i.as_bool()) == Some(true) {
                    *unsupported += 1;
                    continue;
                }
                collect(rule, entries, seen, unsupported);
                continue;
            }
            let mut push = |kind: RsKind, raw: &Value, entries: &mut Vec<RsEntry>, unsupported: &mut usize| {
                let vals: Vec<&str> = match raw {
                    Value::String(s) => vec![s.as_str()],
                    Value::Array(a) => a.iter().filter_map(|x| x.as_str()).collect(),
                    _ => Vec::new(),
                };
                for s in vals {
                    let parsed = match kind {
                        RsKind::Ip => parse_ip_value(s).map(|v| RsEntry { kind, value: v }),
                        RsKind::Keyword => {
                            let v = s.trim().to_ascii_lowercase();
                            (!v.is_empty()).then_some(RsEntry { kind, value: v })
                        }
                        _ => valid_domain_value(s).map(|v| RsEntry { kind, value: v }),
                    };
                    match parsed {
                        Some(e) => {
                            if seen.insert((e.kind, e.value.clone())) {
                                entries.push(e);
                            }
                        }
                        None => *unsupported += 1,
                    }
                }
            };
            for (key, val) in obj {
                match key.as_str() {
                    "domain" => push(RsKind::Domain, val, entries, unsupported),
                    "domain_suffix" => push(RsKind::Suffix, val, entries, unsupported),
                    "domain_keyword" => push(RsKind::Keyword, val, entries, unsupported),
                    "ip_cidr" => push(RsKind::Ip, val, entries, unsupported),
                    // 其余匹配字段（domain_regex/port/process_name/ip_is_private 等）
                    // 无法等价展开：计数明说，不静默丢弃
                    "domain_regex" | "port" | "port_range" | "process_name" | "process_path" | "ip_is_private" | "source_ip_cidr" | "source_port" | "source_port_range" | "network" | "protocol" | "inbound" | "auth_user" | "clash_mode" | "query_type" | "package_name" | "user" | "user_id" | "wifi_ssid" | "wifi_bssid" => {
                        *unsupported += match val {
                            Value::Array(a) => a.len().max(1),
                            _ => 1,
                        };
                    }
                    _ => {}
                }
            }
        }
    }
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    let mut unsupported = 0usize;
    collect(v, &mut entries, &mut seen, &mut unsupported);
    (entries, unsupported)
}

/// CIDR → 闭区间 [lo, hi]（v4 映射到 u128 低 32 位，与 v6 分开存）。
fn cidr_range(v: &str) -> Option<(bool, u128, u128)> {
    let (addr, prefix) = match v.split_once('/') {
        Some((a, p)) => (a.parse::<IpAddr>().ok()?, p.parse::<u32>().ok()?),
        None => (v.parse::<IpAddr>().ok()?, u32::MAX),
    };
    match addr {
        IpAddr::V4(a) => {
            let p = if prefix == u32::MAX { 32 } else { prefix };
            if p > 32 {
                return None;
            }
            let base = u32::from(a) as u128;
            let mask: u128 = if p == 0 { 0 } else { (u32::MAX as u128) << (32 - p) };
            let lo = base & mask;
            Some((true, lo, lo | (!mask & 0xffff_ffff)))
        }
        IpAddr::V6(a) => {
            let p = if prefix == u32::MAX { 128 } else { prefix };
            if p > 128 {
                return None;
            }
            let base = u128::from(a);
            let mask: u128 = if p == 0 { 0 } else { u128::MAX << (128 - p) };
            let lo = base & mask;
            Some((false, lo, lo | !mask))
        }
    }
}

fn merge_ranges(mut ranges: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    ranges.sort();
    let mut out: Vec<(u128, u128)> = Vec::new();
    for (lo, hi) in ranges {
        match out.last_mut() {
            Some(last) if lo <= last.1.saturating_add(1) => {
                if hi > last.1 {
                    last.1 = hi;
                }
            }
            _ => out.push((lo, hi)),
        }
    }
    out
}

fn in_ranges(ranges: &[(u128, u128)], x: u128) -> bool {
    let idx = ranges.partition_point(|(lo, _)| *lo <= x);
    idx > 0 && x <= ranges[idx - 1].1
}

/// 规则集匹配器（连接规则求值用）：域名精确/后缀用哈希集（后缀逐级回溯），
/// 关键词线性扫，IP 用合并区间二分。条目量大时构建一次复用。
#[derive(Debug, Clone, Default)]
pub struct RulesetMatcher {
    exact: HashSet<String>,
    suffix: HashSet<String>,
    keywords: Vec<String>,
    v4_ranges: Vec<(u128, u128)>,
    v6_ranges: Vec<(u128, u128)>,
}

impl RulesetMatcher {
    pub fn from_entries(entries: &[RsEntry]) -> Self {
        let mut m = RulesetMatcher::default();
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for e in entries {
            match e.kind {
                RsKind::Domain => {
                    m.exact.insert(e.value.clone());
                }
                RsKind::Suffix => {
                    m.suffix.insert(e.value.clone());
                }
                RsKind::Keyword => m.keywords.push(e.value.clone()),
                RsKind::Ip => {
                    if let Some((is_v4, lo, hi)) = cidr_range(&e.value) {
                        if is_v4 {
                            v4.push((lo, hi));
                        } else {
                            v6.push((lo, hi));
                        }
                    }
                }
            }
        }
        m.v4_ranges = merge_ranges(v4);
        m.v6_ranges = merge_ranges(v6);
        m
    }

    /// 域名是否命中（精确/后缀/关键词任一）。
    pub fn matches_domain(&self, domain: &str) -> bool {
        let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if self.exact.contains(&d) {
            return true;
        }
        // 后缀逐级回溯：a.b.c.com → a.b.c.com / b.c.com / c.com / com
        let mut rest = d.as_str();
        loop {
            if self.suffix.contains(rest) {
                return true;
            }
            match rest.split_once('.') {
                Some((_, tail)) => rest = tail,
                None => break,
            }
        }
        self.keywords.iter().any(|k| d.contains(k.as_str()))
    }

    /// IP 是否命中任一 IP 条目。
    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(a) => in_ranges(&self.v4_ranges, u32::from(a) as u128),
            IpAddr::V6(a) => in_ranges(&self.v6_ranges, u128::from(a)),
        }
    }

    /// 连接目标命中：域名命中域名条目或 IP 命中 IP 条目即命中
    /// （与 sing-box rule_set 的 OR 语义一致）。
    pub fn matches(&self, domain: Option<&str>, ip: Option<IpAddr>) -> bool {
        domain.map(|d| self.matches_domain(d)).unwrap_or(false) || ip.map(|i| self.matches_ip(i)).unwrap_or(false)
    }

    /// 是否含 IP 条目（求值时 sing-box 风味对域名目标给 Maybe 的依据）。
    pub fn has_ip_entries(&self) -> bool {
        !self.v4_ranges.is_empty() || !self.v6_ranges.is_empty()
    }
}

/// Xray 部分展开警告文案（单一口径：守护日志、规则集状态与页面共用）。
pub fn partial_expand_warning(unsupported: usize) -> String {
    format!("{unsupported} 条条目 Xray 无法展开已跳过（正则/端口/进程等，sing-box 家族完整生效）")
}

/// Xray 展开超上限警告文案：只展开前 LIMIT 条，跳过条数明说。
pub fn expand_limit_warning(dropped: usize) -> String {
    format!("共 {} 条，超过 Xray 展开上限 {XRAY_EXPAND_LIMIT} 条，仅展开前 {XRAY_EXPAND_LIMIT} 条、跳过 {dropped} 条（sing-box 家族完整生效）", XRAY_EXPAND_LIMIT + dropped)
}

/// Xray 实际展开的条目切片（生成器与求值匹配器共用，保证求值口径与展开一致）。
pub fn xray_expand_slice(entries: &[RsEntry]) -> &[RsEntry] {
    &entries[..entries.len().min(XRAY_EXPAND_LIMIT)]
}

/// Xray 展开时因超上限被跳过的条目数。
pub fn xray_expand_dropped(entries_len: usize) -> usize {
    entries_len.saturating_sub(XRAY_EXPAND_LIMIT)
}

/// 全部条目都不支持时的 Xray 引用错误文案（无条目可展开才报错）。
pub fn all_unsupported_error(unsupported: usize) -> String {
    format!("含 {unsupported} 条 Xray 无法展开的条目（正则/端口/进程等）且无可展开条目，Xray 模式下引用它的规则不生效；sing-box 家族可正常使用")
}

/// 把 parse_source_json 的结果归类为展开结论（纯函数，守护构建与单测共用）：
/// 返回 (entries, entries_error, warning)。
/// - 有可展开条目：entries=Some（unsupported>0 时 warning 明说跳过条数，部分展开照常生效）；
/// - 无可展开条目且 unsupported>0：entries=None + entries_error 明说（Xray 模式下引用它的规则被跳过并警告，永不阻断启动）；
/// - 两者皆空（空集）：entries=Some(空)，与旧语义一致（展开为零条规则）。
pub fn classify_parsed_entries(entries: Vec<RsEntry>, unsupported: usize) -> (Option<Vec<RsEntry>>, String, String) {
    if entries.is_empty() && unsupported > 0 {
        (None, all_unsupported_error(unsupported), String::new())
    } else if unsupported > 0 {
        (Some(entries), String::new(), partial_expand_warning(unsupported))
    } else {
        (Some(entries), String::new(), String::new())
    }
}

/// 已解析的规则集（生成器与求值共用输入）：由守护按 State + 本地文件构建。
#[derive(Debug, Clone)]
pub struct ResolvedRuleset {
    pub name: String,
    /// sing-box rule_set tag（user-<name>）
    pub tag: String,
    /// 本地文件（.srs 或 source JSON）；None = 尚无可用文件（未下载成功）
    pub file: Option<RulesetFile>,
    /// 解析条目；None = 无条目可展开（.srs 反编译失败、文件损坏或全部条目不支持）。
    /// Xray 引用 entries=None 的规则集时跳过该规则并警告（永不阻断启动）。
    /// 含少量不支持条目但有可展开条目时 entries=Some(部分条目)，Xray 部分展开照常生成。
    pub entries: Option<Vec<RsEntry>>,
    /// 求值匹配器（entries 存在时按 Xray 展开切片构建；None 时求值给 Maybe）
    pub matcher: Option<RulesetMatcher>,
    /// 条目不可用的原因（entries=None 且文件存在时给人话说明）
    pub entries_error: String,
    /// Xray 无法展开的条目数（正则/端口/进程等）：>0 且 entries 存在即部分展开。
    /// sing-box 风味求值未命中时给 Maybe（原生全集的被跳过条目可能命中）；
    /// Xray 风味未命中是确定未命中（展开口径本就不含这些条目）。
    pub unsupported: usize,
    /// Xray 展开超上限被跳过的条目数：>0 时 sing-box 风味求值未命中给 Maybe。
    pub xray_dropped: usize,
    /// 部分展开警告（unsupported>0 且 entries 存在时非空）：守护日志与规则集状态共用。
    pub warning: String,
}

#[derive(Debug, Clone)]
pub struct RulesetFile {
    pub path: PathBuf,
    /// true = binary(.srs)；false = source(JSON)
    pub binary: bool,
}

impl ResolvedRuleset {
    /// 尚无本地文件的占位（被引用但未下载成功：生成时跳过该规则并警告）。
    pub fn missing(name: &str) -> Self {
        ResolvedRuleset {
            name: name.to_string(),
            tag: ruleset_tag(name),
            file: None,
            entries: None,
            matcher: None,
            entries_error: "尚未下载成功".into(),
            unsupported: 0,
            xray_dropped: 0,
            warning: String::new(),
        }
    }

    /// 是否 Xray 部分展开（有可展开条目且跳过了不支持条目）。
    pub fn is_partial(&self) -> bool {
        self.unsupported > 0 && self.entries.is_some()
    }

    /// Xray 侧未完整生效的条目总数（不支持 + 超上限跳过）：
    /// sing-box 风味求值未命中时据此给 Maybe（原生全集可能命中）。
    pub fn xray_unexpanded(&self) -> usize {
        self.unsupported + self.xray_dropped
    }

    /// sing-box rule_set 条目（本地文件引用）；无文件返回 None。
    pub fn singbox_entry(&self) -> Option<Value> {
        self.file.as_ref().map(|f| {
            json!({
                "type": "local",
                "tag": self.tag,
                "format": if f.binary { "binary" } else { "source" },
                "path": f.path.to_string_lossy(),
            })
        })
    }
}

/// 把规则集条目展开为 Xray field 规则（保持在原规则位置，域名组在前 IP 组在后；
/// 同一出口下两组 OR 语义与 sing-box rule_set 一致）。
/// 条目超过上限只展开前 LIMIT 条（跳过条数由调用方经 xray_expand_dropped
/// 警告明说），永不因规则集阻断核心启动。
pub fn expand_to_xray(entries: &[RsEntry], outbound: &str) -> Vec<Value> {
    let mut domains: Vec<String> = Vec::new();
    let mut ips: Vec<String> = Vec::new();
    for e in xray_expand_slice(entries) {
        match e.kind {
            RsKind::Domain => domains.push(format!("full:{}", e.value)),
            RsKind::Suffix => domains.push(format!("domain:{}", e.value)),
            RsKind::Keyword => domains.push(e.value.clone()),
            RsKind::Ip => ips.push(e.value.clone()),
        }
    }
    let mut out: Vec<Value> = Vec::new();
    for chunk in domains.chunks(XRAY_CHUNK) {
        out.push(json!({"type": "field", "outboundTag": outbound, "domain": chunk}));
    }
    for chunk in ips.chunks(XRAY_CHUNK) {
        out.push(json!({"type": "field", "outboundTag": outbound, "ip": chunk}));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_ruleset_truncates_at_entry_limit() {
        // 超过上限：条目截断在 200000，truncated 置位且 entries_error 文案就绪
        let mut text = String::new();
        for i in 0..(MAX_TEXT_RULESET_ENTRIES + 5) {
            text.push_str(&format!("d{i}.example.com\n"));
        }
        let (entries, stats) = parse_text_ruleset(&text);
        assert_eq!(entries.len(), MAX_TEXT_RULESET_ENTRIES);
        assert!(stats.truncated);
        assert_eq!(stats.valid_lines, MAX_TEXT_RULESET_ENTRIES);
        assert_eq!(text_ruleset_entries_error(&stats), "条目超过 200000 上限，已截断");
        // 未超限：不截断、文案为空
        let (entries2, stats2) = parse_text_ruleset("a.example.com\nb.example.com\n");
        assert_eq!(entries2.len(), 2);
        assert!(!stats2.truncated);
        assert_eq!(text_ruleset_entries_error(&stats2), "");
        // 恰好等于上限且无后续行：不误报截断
        let mut exact = String::new();
        for i in 0..MAX_TEXT_RULESET_ENTRIES {
            exact.push_str(&format!("d{i}.example.com\n"));
        }
        let (entries3, stats3) = parse_text_ruleset(&exact);
        assert_eq!(entries3.len(), MAX_TEXT_RULESET_ENTRIES);
        assert!(!stats3.truncated);
    }

    #[test]
    fn name_validation() {
        assert!(valid_ruleset_name("cn-direct").is_ok());
        assert!(valid_ruleset_name("ads_2026").is_ok());
        assert!(valid_ruleset_name("").is_err());
        assert!(valid_ruleset_name("a b").is_err());
        assert!(valid_ruleset_name("中文").is_err());
        assert!(valid_ruleset_name(&"x".repeat(33)).is_err());
    }

    #[test]
    fn text_parse_all_forms() {
        let text = "\
# 注释行
; 分号注释
// 双斜杠注释

DOMAIN,exact.example.com
DOMAIN-SUFFIX,suffix.example.com,no-resolve
DOMAIN-KEYWORD,ads
IP-CIDR,10.0.0.0/8,no-resolve
IP-CIDR6,2001:db8::/32
domain:lower.example.com
suffix:.dot.example.com
keyword:track
ipcidr:192.168.0.0/16
ip:8.8.8.8
bare.example.com
*.star.example.com
1.2.3.0/24
2001:db8::1
- yaml.example.com
\"quoted.example.com\"
DOMAIN-SUFFIX,suffix.example.com
这不是域名!!
DOMAIN-SUFFIX,bad..domain
IP-CIDR,999.1.1.0/24
";
        let (entries, stats) = parse_text_ruleset(text);
        // 有效行 17（含 1 行重复），无效 3 行
        assert_eq!(stats.valid_lines, 17, "{stats:?}");
        assert_eq!(stats.invalid_lines, 3, "{stats:?}");
        // 去重后 16 条
        assert_eq!(entries.len(), 16, "{entries:?}");
        let has = |k: RsKind, v: &str| entries.iter().any(|e| e.kind == k && e.value == v);
        assert!(has(RsKind::Domain, "exact.example.com"));
        assert!(has(RsKind::Suffix, "suffix.example.com"));
        assert!(has(RsKind::Keyword, "ads"));
        assert!(has(RsKind::Ip, "10.0.0.0/8"));
        assert!(has(RsKind::Ip, "2001:db8::/32"));
        assert!(has(RsKind::Domain, "lower.example.com"));
        assert!(has(RsKind::Suffix, "dot.example.com"));
        assert!(has(RsKind::Keyword, "track"));
        assert!(has(RsKind::Ip, "192.168.0.0/16"));
        assert!(has(RsKind::Ip, "8.8.8.8"));
        assert!(has(RsKind::Suffix, "bare.example.com"));
        assert!(has(RsKind::Suffix, "star.example.com"));
        assert!(has(RsKind::Ip, "1.2.3.0/24"));
        assert!(has(RsKind::Ip, "2001:db8::1"));
        assert!(has(RsKind::Suffix, "yaml.example.com"));
        assert!(has(RsKind::Suffix, "quoted.example.com"));
    }

    #[test]
    fn source_json_roundtrip() {
        let entries = vec![
            RsEntry { kind: RsKind::Domain, value: "exact.example.com".into() },
            RsEntry { kind: RsKind::Suffix, value: "example.com".into() },
            RsEntry { kind: RsKind::Keyword, value: "ads".into() },
            RsEntry { kind: RsKind::Ip, value: "10.0.0.0/8".into() },
        ];
        let v = build_source_json(&entries);
        let (back, unsupported) = parse_source_json(&v);
        assert_eq!(unsupported, 0);
        assert_eq!(back.len(), 4);
        // sing-box decompile 的 string-or-array 形态
        let dec = json!({"version": 1, "rules": [{"domain": "a.example.com", "domain_suffix": ["b.example.com"], "ip_cidr": "10.0.0.0/8", "domain_regex": ["^x.*"]}]});
        let (back, unsupported) = parse_source_json(&dec);
        assert_eq!(back.len(), 3);
        assert_eq!(unsupported, 1, "domain_regex 计入不支持");
    }

    #[test]
    fn source_json_partial_unsupported_keeps_entries() {
        // geosite-cn.srs 形态：大量 domain_suffix + 25 条 domain_regex。
        // 部分展开语义：可展开条目保留、unsupported=25，不再整集拒启。
        let suffixes: Vec<String> = (0..50).map(|i| format!("site{i}.cn")).collect();
        let regexes: Vec<String> = (0..25).map(|i| format!("^.*\\.r{i}\\.example$")).collect();
        let v = json!({"version": 1, "rules": [
            {"domain_suffix": suffixes, "domain_regex": regexes},
            {"domain": ["exact.example.cn"], "domain_keyword": ["ads"], "ip_cidr": ["1.2.3.0/24"]}
        ]});
        let (entries, unsupported) = parse_source_json(&v);
        assert_eq!(unsupported, 25, "25 条 domain_regex 计入不支持");
        assert_eq!(entries.len(), 53, "可展开条目全部保留: {entries:?}");
        let (entries_opt, err, warning) = classify_parsed_entries(entries, unsupported);
        let kept = entries_opt.expect("有可展开条目时 entries 保留（部分展开）");
        assert_eq!(kept.len(), 53);
        assert!(err.is_empty(), "部分展开不报错: {err}");
        assert!(warning.contains("25 条条目 Xray 无法展开已跳过") && warning.contains("sing-box 家族完整生效"), "{warning}");
        // 全部条目不支持：entries=None 且明说无可展开条目
        let v2 = json!({"version": 1, "rules": [{"domain_regex": ["^a.*", "^b.*"], "port": [443]}]});
        let (entries2, unsupported2) = parse_source_json(&v2);
        assert!(entries2.is_empty());
        assert_eq!(unsupported2, 3);
        let (entries_opt2, err2, warning2) = classify_parsed_entries(entries2, unsupported2);
        assert!(entries_opt2.is_none(), "无可展开条目才置 None");
        assert!(err2.contains("无可展开条目"), "{err2}");
        assert!(warning2.is_empty());
        // 全部可展开：无警告
        let (entries_opt3, err3, warning3) = classify_parsed_entries(vec![RsEntry { kind: RsKind::Suffix, value: "cn".into() }], 0);
        assert!(entries_opt3.is_some() && err3.is_empty() && warning3.is_empty());
    }

    #[test]
    fn matcher_domain_and_ip() {
        let entries = vec![
            RsEntry { kind: RsKind::Domain, value: "exact.example.com".into() },
            RsEntry { kind: RsKind::Suffix, value: "example.com".into() },
            RsEntry { kind: RsKind::Suffix, value: "cn".into() },
            RsEntry { kind: RsKind::Keyword, value: "ads".into() },
            RsEntry { kind: RsKind::Ip, value: "10.0.0.0/8".into() },
            RsEntry { kind: RsKind::Ip, value: "2001:db8::/32".into() },
            RsEntry { kind: RsKind::Ip, value: "8.8.8.8".into() },
        ];
        let m = RulesetMatcher::from_entries(&entries);
        assert!(m.matches_domain("exact.example.com"));
        assert!(m.matches_domain("www.example.com"));
        assert!(m.matches_domain("example.com"));
        assert!(m.matches_domain("WWW.BAIDU.CN"));
        assert!(m.matches_domain("xadsx.com"));
        assert!(!m.matches_domain("example.org"));
        assert!(!m.matches_domain("notexample.com"));
        assert!(m.matches_ip("10.1.2.3".parse().unwrap()));
        assert!(m.matches_ip("8.8.8.8".parse().unwrap()));
        assert!(!m.matches_ip("8.8.8.9".parse().unwrap()));
        assert!(m.matches_ip("2001:db8::1".parse().unwrap()));
        assert!(!m.matches_ip("2001:db9::1".parse().unwrap()));
        assert!(m.matches(Some("www.example.com"), None));
        assert!(m.matches(None, Some("10.9.9.9".parse().unwrap())));
        assert!(!m.matches(Some("other.org"), Some("1.1.1.1".parse().unwrap())));
    }

    #[test]
    fn xray_expand_and_limit() {
        let entries = vec![
            RsEntry { kind: RsKind::Domain, value: "a.example.com".into() },
            RsEntry { kind: RsKind::Suffix, value: "example.com".into() },
            RsEntry { kind: RsKind::Keyword, value: "ads".into() },
            RsEntry { kind: RsKind::Ip, value: "10.0.0.0/8".into() },
        ];
        let rules = expand_to_xray(&entries, "direct");
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["domain"][0], "full:a.example.com");
        assert_eq!(rules[0]["domain"][1], "domain:example.com");
        assert_eq!(rules[0]["domain"][2], "ads");
        assert_eq!(rules[0]["outboundTag"], "direct");
        assert_eq!(rules[1]["ip"][0], "10.0.0.0/8");
        // 超限不报错：只展开前 LIMIT 条，跳过条数可算（永不阻断启动）
        let big: Vec<RsEntry> = (0..=XRAY_EXPAND_LIMIT).map(|i| RsEntry { kind: RsKind::Suffix, value: format!("d{i}.example.com") }).collect();
        let rules = expand_to_xray(&big, "proxy");
        let expanded: usize = rules.iter().map(|r| r["domain"].as_array().unwrap().len()).sum();
        assert_eq!(expanded, XRAY_EXPAND_LIMIT, "超限只展开前 LIMIT 条");
        assert_eq!(xray_expand_dropped(big.len()), 1);
        assert!(expand_limit_warning(xray_expand_dropped(big.len())).contains("跳过 1 条"));
        assert_eq!(xray_expand_slice(&big).len(), XRAY_EXPAND_LIMIT);
        // 分片：2001 条域名 → 2 条规则
        let mid: Vec<RsEntry> = (0..2001).map(|i| RsEntry { kind: RsKind::Suffix, value: format!("d{i}.example.com") }).collect();
        let rules = expand_to_xray(&mid, "proxy");
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["domain"].as_array().unwrap().len(), 2000);
        assert_eq!(rules[1]["domain"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn srs_magic_check() {
        let mut b = b"SRS\x01".to_vec();
        b.resize(200, 0);
        assert!(srs_bytes_valid(&b));
        assert!(!srs_bytes_valid(b"SRS\x01short"));
        assert!(!srs_bytes_valid(b"{\"version\":1}"));
    }
}
