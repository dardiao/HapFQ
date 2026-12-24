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
//! ip（IP 或 CIDR）/ geosite / geoip / port（端口或端口段 8000-9000）/
//! ruleset（远程规则集订阅，2.5.0）/ process（进程名，仅 TUN 模式生效，2.5.0）。
//! outbound：proxy / direct / block / 自定义 outbound 名（由 `outbound` 声明行定义）。
//! `#` 开头为注释行，空行忽略；语法错误报行号。

use crate::ruleset::{expand_to_xray, valid_ruleset_name, ResolvedRuleset};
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
    /// 远程规则集订阅：`ruleset:<名称> -> <outbound>`
    Ruleset,
    /// 进程分流：`process:<进程名> -> <outbound>`（仅 TUN 模式生效）
    Process,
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

/// 默认分流模式（新装初始模式，也是「重置默认」恢复的目标模式）。
pub const DEFAULT_PAC_MODE: &str = "whitelist";

/// 「重置默认」的目标预设：(规则文本, 模式名)。重置针对当前模式标签——
/// 四个预设模式恢复各自的出厂预设文本、模式不变；自定义（rules）无预设，
/// 回出厂初始（白名单预设 + 白名单模式）。未知模式同自定义回退。
/// 白名单预设正文即新装种子 DEFAULT_RULES（只多一行预设注释头），同源不漂移。
pub fn preset_for_mode(mode: &str) -> (String, &'static str) {
    match mode {
        "whitelist" => (preset_rules("whitelist").expect("白名单必有预设文本"), "whitelist"),
        "blacklist" => (preset_rules("blacklist").expect("黑名单必有预设文本"), "blacklist"),
        "gfwlist" => (preset_rules("gfwlist").expect("GFWList 必有预设文本"), "gfwlist"),
        "global" => (preset_rules("global").expect("全局必有预设文本"), "global"),
        _ => (preset_rules(DEFAULT_PAC_MODE).expect("默认模式必有预设文本"), DEFAULT_PAC_MODE),
    }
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
        RuleKind::Ruleset => {
            valid_ruleset_name(v).map_err(|e| format!("{e}（规则集须先在「规则集订阅」里添加）"))?;
            Ok(v.to_string())
        }
        RuleKind::Process => {
            // 进程名允许含空格（如 macOS 的 "Google Chrome"），原样保留大小写，
            // 生成时展开大小写/.exe 变体；路径分隔符不允许（只写进程名本身）
            if v.contains('/') || v.contains('\\') {
                return Err(format!("进程名不要带路径，只写进程名本身: {v}"));
            }
            Ok(v.to_string())
        }
    }
}

/// 进程名归一化（比较用）：取文件名部分、小写、去 .exe 后缀。
pub fn normalize_process_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name).trim();
    let lower = base.to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

/// 进程名生成变体（sing-box process_name 精确匹配）：原样、原样+.exe、
/// 小写、小写+.exe、去 .exe 形、去 .exe 形+.exe，去重保序。
/// 覆盖 macOS 原样大小写与 Windows 带 .exe 两种形态；进程选择器给出的
/// 精确名必然在变体中，手动输入靠变体兜住常见大小写差异。
pub fn process_name_variants(value: &str) -> Vec<String> {
    let v = value.trim();
    let lower = v.to_ascii_lowercase();
    let noexe = v.strip_suffix(".exe").or_else(|| v.strip_suffix(".EXE")).unwrap_or(v);
    let mut out: Vec<String> = Vec::new();
    for cand in [v.to_string(), format!("{v}.exe"), lower.clone(), format!("{lower}.exe"), noexe.to_string(), format!("{noexe}.exe")] {
        if !out.contains(&cand) {
            out.push(cand);
        }
    }
    out
}

/// 规则里引用的规则集名（去重保序）：删除拦截与更新重载判定共用。
pub fn referenced_rulesets(rules: &Rules) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for r in &rules.rules {
        if r.kind == RuleKind::Ruleset && !out.contains(&r.value) {
            out.push(r.value.clone());
        }
    }
    out
}

/// 规则里的进程规则（TUN 生成器单独提取并排在域名/IP 规则之前）。
pub fn process_rules(rules: &Rules) -> Vec<Rule> {
    rules.rules.iter().filter(|r| r.kind == RuleKind::Process).cloned().collect()
}

/// 独立存储的进程规则（3.0.32）：不再寄生于分流规则文本，所有分流模式
/// （白名单/黑名单/GFWList/全局/自定义）下 TUN 层统一注入，仅 TUN 生效。
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ProcessRule {
    pub name: String,
    pub outbound: String,
}

/// 校验独立进程规则表：进程名/出口合法、归一化后不重名、条数有上限。
/// ext_names 为已声明的自定义出口名（进程规则可指向它们）。
pub fn validate_process_rules(list: &[ProcessRule], ext_names: &[String]) -> Result<(), String> {
    if list.len() > 200 {
        return Err(format!("进程规则过多（{} 条，上限 200）", list.len()));
    }
    let mut seen: Vec<String> = Vec::new();
    for p in list {
        check_value(RuleKind::Process, &p.name)?;
        let out = check_outbound(&p.outbound)?;
        if !matches!(out.as_str(), "proxy" | "direct" | "block") && !ext_names.iter().any(|n| n == &out) {
            return Err(format!("进程规则 {} 的出口「{out}」不存在（应为 proxy/direct/block 或已声明的自定义出口）", p.name));
        }
        let key = normalize_process_name(&p.name);
        if seen.contains(&key) {
            return Err(format!("进程规则重名：{}", p.name));
        }
        seen.push(key);
    }
    Ok(())
}

/// 从规则文本抽取合法的 process: 行（迁移用）：返回（剥离后文本, 抽出的规则）。
/// 只抽能完整解析的行；注释行与畸形 process: 行原样保留（畸形行保存/启动时
/// 照常报错，不在迁移里静默吞）；其余行逐字保留。重复归一化名保留首条。
pub fn extract_process_rules(text: &str) -> (String, Vec<ProcessRule>) {
    let mut kept: Vec<&str> = Vec::new();
    let mut out: Vec<ProcessRule> = Vec::new();
    for line in text.split('\n') {
        let t = line.trim();
        let parsed = if t.starts_with("process:") {
            parse_rules(&format!("{t}\ndefault -> proxy\n")).ok().and_then(|r| {
                r.rules.into_iter().find(|x| x.kind == RuleKind::Process)
            })
        } else {
            None
        };
        match parsed {
            Some(r) => {
                let key = normalize_process_name(&r.value);
                if !out.iter().any(|p| normalize_process_name(&p.name) == key) {
                    out.push(ProcessRule { name: r.value, outbound: r.outbound });
                }
            }
            None => kept.push(line),
        }
    }
    (kept.join("\n"), out)
}

/// 文本中合法 process: 行的行号（1 起，put_rules 拒绝时定位用）。
pub fn process_rule_lines(text: &str) -> Vec<usize> {
    text.split('\n')
        .enumerate()
        .filter(|(_, line)| {
            let t = line.trim();
            t.starts_with("process:")
                && parse_rules(&format!("{t}\ndefault -> proxy\n"))
                    .map(|r| r.rules.iter().any(|x| x.kind == RuleKind::Process))
                    .unwrap_or(false)
        })
        .map(|(i, _)| i + 1)
        .collect()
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
        "ruleset" => Ok(RuleKind::Ruleset),
        "process" => Ok(RuleKind::Process),
        other => Err(format!("未知规则类型 {other}（支持: domain, suffix, keyword, ip, geosite, geoip, port, ruleset, process）")),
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
    parse_rules_all(text).map_err(|errs| errs.into_iter().next().unwrap_or_default())
}

/// 全量校验版 parse_rules（3.0.5）：逐行收集全部错误（文案同 parse_rules
/// 的「第 N 行: ...」），无错误返回 Ok；有错误返回全部错误列表，
/// 保存校验时可一次报全，不用改一条报一条。
pub fn parse_rules_all(text: &str) -> Result<Rules, Vec<String>> {
    let mut out = Rules::default();
    let mut errors: Vec<String> = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let ln = i + 1;
        let err = |e: String| format!("第 {ln} 行: {e}");
        if let Some(rest) = line.strip_prefix("outbound ") {
            // 声明行在 parse_rules 里只做语法校验，提取走 parse_ext_outbounds
            if let Err(e) = parse_ext_outbound_decl(rest) {
                errors.push(err(e));
            }
            continue;
        }
        let Some((lhs, rhs)) = line.split_once("->") else {
            errors.push(err(format!("规则缺少 '->': {line}")));
            continue;
        };
        let outbound = match check_outbound(rhs) {
            Ok(v) => v,
            Err(e) => {
                errors.push(err(e));
                continue;
            }
        };
        let lhs = lhs.trim();
        if lhs == "default" {
            out.default_outbound = outbound;
            continue;
        }
        let Some((kind_s, value_s)) = lhs.split_once(':') else {
            errors.push(err(format!("规则缺少类型前缀 '<kind>:': {line}")));
            continue;
        };
        let kind = match parse_kind(kind_s) {
            Ok(v) => v,
            Err(e) => {
                errors.push(err(e));
                continue;
            }
        };
        match check_value(kind, value_s) {
            Ok(value) => out.rules.push(Rule { kind, value, outbound }),
            Err(e) => errors.push(err(e)),
        }
    }
    if errors.is_empty() {
        Ok(out)
    } else {
        Err(errors)
    }
}

/// 规则中引用的全部 geosite 类别（3.0.5）：去重保序，供保存校验时
/// 逐类检查 sing-box 侧支持情况（见 singbox_gen::geosite_category_support）。
pub fn geosite_categories(rules: &Rules) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for r in &rules.rules {
        if r.kind == RuleKind::GeoSite && !out.contains(&r.value) {
            out.push(r.value.clone());
        }
    }
    out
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

/// 生成规则是否取 rules_text 解析结果：自定义与 GFWList（下载清单写在 rules_text 里）。
/// GFWList 模式下 rules_text 无任何规则条目时回退预设（旧状态未下载过清单时
/// rules_text 可能为空，生成空规则会让全部流量落到默认出口）。
/// 配置生成（xray_gen / singbox_gen）与连接规则求值共用此判定，保证同源。
pub fn rules_text_applies(pac_mode: &str, parsed: &Rules) -> bool {
    pac_uses_rules_text(pac_mode) && !(pac_mode == "gfwlist" && parsed.rules.is_empty())
}

/// 当前生效规则：rules_text 适用时取其解析结果，否则取 pac_mode 预设。
/// 配置生成与连接页规则求值都从这里取规则，避免两处判定漂移。
pub fn effective_rules_from(pac_mode: &str, parsed_text_rules: &Rules) -> Rules {
    if rules_text_applies(pac_mode, parsed_text_rules) {
        parsed_text_rules.clone()
    } else {
        let text = preset_rules(pac_mode).unwrap_or_else(|| preset_rules("whitelist").unwrap());
        parse_rules(&text).unwrap_or_default()
    }
}

/// effective_rules_from 的文本版：直接给 rules_text 原文。
pub fn effective_rules(pac_mode: &str, rules_text: &str) -> Rules {
    effective_rules_from(pac_mode, &parse_rules(rules_text).unwrap_or_default())
}

/// 出口显示名：proxy→代理、direct→直连、block→拦截，自定义出口原样。
pub fn outbound_display(outbound: &str) -> String {
    match outbound {
        "proxy" => "代理".into(),
        "direct" => "直连".into(),
        "block" => "拦截".into(),
        other => other.to_string(),
    }
}

/// 把核心给出的出口 tag 归一到规则出口名：proxy-N / balancer 的 proxy 归 proxy，
/// direct/block/自定义出口原样。
pub fn normalize_outbound(tag: &str) -> String {
    if tag == "proxy" || tag.starts_with("proxy-") {
        "proxy".into()
    } else {
        tag.to_string()
    }
}

/// 规则集可用性（sing-box 侧随附 .srs 是否就绪）：sing-box 生成器只引用
/// 可用的规则集，求值时按同一可用性过滤规则，保证显示与实际分流一致。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GeoAvailability {
    pub geosite_cn: bool,
    pub geosite_gfw: bool,
    pub geoip_cn: bool,
    /// geosite-category-ads-all 规则集是否就绪（3.0.5）
    pub geosite_ads: bool,
}

/// 求值目标核心风味：Xray（AsIs：域名目标不解析 IP 参与 ip 规则）与
/// sing-box（ip 规则会解析域名）。两风味对 geo 规则的可表达性也不同。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreFlavor {
    Xray,
    Singbox,
}

/// 连接目标（求值输入）：域名与 IP 至少其一（嗅探域名与原始 IP 可同时有）。
#[derive(Debug, Clone, Default)]
pub struct ConnTarget {
    pub domain: Option<String>,
    pub ip: Option<std::net::IpAddr>,
    pub port: Option<u16>,
    /// 发起进程名（TUN 模式 sing-box clash metadata.processPath 的文件名部分）；
    /// 非 TUN 连接无此信息，进程规则不参与求值。
    pub process: Option<String>,
}

/// 求值上下文：已解析规则集（ruleset 规则匹配用）与 TUN 是否活跃
/// （进程规则只在 TUN 模式参与分流，求值须与生成同源）。
#[derive(Debug, Clone, Copy, Default)]
pub struct RuleEvalCtx<'a> {
    pub rulesets: &'a [ResolvedRuleset],
    pub tun_active: bool,
}

impl<'a> RuleEvalCtx<'a> {
    pub fn ruleset(&self, name: &str) -> Option<&'a ResolvedRuleset> {
        self.rulesets.iter().find(|r| r.name == name)
    }
}

/// 规则求值结果：description 形如「域名后缀 google.com → 代理」；
/// inferred=true 表示靠「实际出口 + 首命中语义」推导（geo 成员关系本地
/// 无数据可验），false 表示精确命中或由排除法唯一确定。
#[derive(Debug, Clone, PartialEq)]
pub struct RuleHit {
    pub description: String,
    pub outbound: String,
    pub inferred: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Match3 {
    Yes,
    No,
    /// 本地无法判定（geo 成员关系无数据）：可能命中
    Maybe,
}

/// IP 是否落在 ip 规则值（单 IP 或 CIDR）内。
fn ip_in_rule_value(value: &str, ip: std::net::IpAddr) -> bool {
    let (addr, prefix) = match value.split_once('/') {
        Some((a, p)) => match (a.parse::<std::net::IpAddr>(), p.parse::<u32>()) {
            (Ok(a), Ok(p)) => (a, p),
            _ => return false,
        },
        None => match value.parse::<std::net::IpAddr>() {
            Ok(a) => return a == ip,
            Err(_) => return false,
        },
    };
    match (addr, ip) {
        (std::net::IpAddr::V4(a), std::net::IpAddr::V4(b)) => {
            if prefix > 32 {
                return false;
            }
            let mask: u32 = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (std::net::IpAddr::V6(a), std::net::IpAddr::V6(b)) => {
            if prefix > 128 {
                return false;
            }
            let mask: u128 = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

/// geoip:private 的本地判定（与 Xray/sing-box 的 private 集合近似：
/// 私网、环回、链路本地、组播、CGNAT、文档/保留段）。
fn ip_is_private_like(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_documentation()
                || v4.is_broadcast()
                || ip_in_rule_value("100.64.0.0/10", ip)
                || ip_in_rule_value("0.0.0.0/8", ip)
                || ip_in_rule_value("198.18.0.0/15", ip)
                || ip_in_rule_value("240.0.0.0/4", ip)
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || ip_in_rule_value("2001:db8::/32", ip)
        }
    }
}

/// 单条规则对目标的三值匹配。geo 成员关系（geosite/geoip:cn 等）本地无
/// 数据，给 Maybe 交由出口排除法收敛；geoip:private 可本地精确判定。
/// ruleset 规则有本地匹配器时精确判定，无匹配器（.srs 反编译失败）给 Maybe；
/// 部分展开的规则集匹配器命中给 Yes；未命中时 sing-box 风味给 Maybe
/// （原生全集被跳过的正则/端口/进程/超上限条目可能命中而匹配器看不见），
/// Xray 风味给确定未命中（匹配器与 Xray 展开同口径，均为可展开切片）。
fn match_rule(rule: &Rule, flavor: CoreFlavor, target: &ConnTarget, ctx: &RuleEvalCtx) -> Match3 {
    let domain = target.domain.as_deref().map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase());
    match rule.kind {
        RuleKind::Domain => match &domain {
            Some(d) if *d == rule.value.to_ascii_lowercase() => Match3::Yes,
            _ => Match3::No,
        },
        RuleKind::Suffix => match &domain {
            Some(d) => {
                let v = rule.value.to_ascii_lowercase();
                if *d == v || d.ends_with(&format!(".{v}")) {
                    Match3::Yes
                } else {
                    Match3::No
                }
            }
            None => Match3::No,
        },
        RuleKind::Keyword => match &domain {
            Some(d) if d.contains(&rule.value.to_ascii_lowercase()) => Match3::Yes,
            _ => Match3::No,
        },
        RuleKind::Ip => match target.ip {
            Some(ip) => {
                if ip_in_rule_value(&rule.value, ip) {
                    Match3::Yes
                } else {
                    Match3::No
                }
            }
            // Xray AsIs：域名目标不解析，ip 规则不命中；sing-box 会解析域名参与 ip 匹配
            None => {
                if flavor == CoreFlavor::Singbox && domain.is_some() {
                    Match3::Maybe
                } else {
                    Match3::No
                }
            }
        },
        RuleKind::GeoIp => {
            if rule.value == "private" {
                return match target.ip {
                    Some(ip) => {
                        if ip_is_private_like(ip) {
                            Match3::Yes
                        } else {
                            Match3::No
                        }
                    }
                    None => {
                        if flavor == CoreFlavor::Singbox && domain.is_some() {
                            Match3::Maybe
                        } else {
                            Match3::No
                        }
                    }
                };
            }
            match target.ip {
                Some(_) => Match3::Maybe,
                None => {
                    if flavor == CoreFlavor::Singbox && domain.is_some() {
                        Match3::Maybe
                    } else {
                        Match3::No
                    }
                }
            }
        }
        RuleKind::GeoSite => {
            if domain.is_some() {
                Match3::Maybe
            } else {
                Match3::No
            }
        }
        RuleKind::Port => match target.port {
            Some(p) => {
                let hit = match rule.value.split_once('-') {
                    Some((a, b)) => {
                        let (a, b) = (a.parse::<u16>().unwrap_or(0), b.parse::<u16>().unwrap_or(0));
                        p >= a && p <= b
                    }
                    None => rule.value.parse::<u16>().map(|v| v == p).unwrap_or(false),
                };
                if hit {
                    Match3::Yes
                } else {
                    Match3::No
                }
            }
            None => Match3::No,
        },
        RuleKind::Ruleset => match ctx.ruleset(&rule.value) {
            // 规则集无本地文件：生成时该规则被跳过，求值同样不命中
            Some(rs) if rs.file.is_none() => Match3::No,
            Some(rs) => match &rs.matcher {
                Some(m) => {
                    if m.matches(target.domain.as_deref(), target.ip) {
                        Match3::Yes
                    } else if flavor == CoreFlavor::Singbox && rs.xray_unexpanded() > 0 {
                        // sing-box 原生全集：Xray 被跳过的条目（正则/端口/进程/超上限）
                        // 可能命中而匹配器看不见，未命中只能给 Maybe（推断）。
                        // Xray 风味匹配器与展开同口径（可展开切片），未命中是确定未命中。
                        Match3::Maybe
                    } else if flavor == CoreFlavor::Singbox && target.domain.is_some() && target.ip.is_none() && m.has_ip_entries() {
                        // sing-box 会解析域名参与 ip_cidr 匹配：域名未命中域名条目时
                        // 仍可能命中 IP 条目，本地无解析结果给 Maybe
                        Match3::Maybe
                    } else {
                        Match3::No
                    }
                }
                // 文件在但条目不可解析（.srs 反编译失败）：成员关系本地不可验
                None => Match3::Maybe,
            },
            // ctx 里没有该规则集（调用方未提供）：不可验，给 Maybe
            None => Match3::Maybe,
        },
        RuleKind::Process => match &target.process {
            Some(p) => {
                if normalize_process_name(p) == normalize_process_name(&rule.value) {
                    Match3::Yes
                } else {
                    Match3::No
                }
            }
            None => Match3::No,
        },
    }
}

/// sing-box 风味下规则是否可表达（与 rules_to_singbox 的跳过逻辑一致）。
fn singbox_expressible(rule: &Rule, geo: &GeoAvailability, ctx: &RuleEvalCtx) -> bool {
    match rule.kind {
        RuleKind::GeoSite => match rule.value.as_str() {
            "cn" => geo.geosite_cn,
            "gfw" | "geolocation-!cn" => geo.geosite_gfw,
            "category-ads-all" => geo.geosite_ads,
            _ => false,
        },
        RuleKind::GeoIp => match rule.value.as_str() {
            "private" => true,
            "cn" => geo.geoip_cn,
            _ => false,
        },
        // 规则集无本地文件时生成跳过该规则；进程规则只在 TUN 活跃时进配置
        RuleKind::Ruleset => ctx.ruleset(&rule.value).map(|rs| rs.file.is_some()).unwrap_or(false),
        RuleKind::Process => ctx.tun_active,
        _ => true,
    }
}

/// 按风味收敛出实际参与分流的规则列表与默认出口（sing-box 含不可表达
/// 规则跳过与 blacklist/gfwlist 缺 geosite-gfw 时的降级，与生成器一致）。
/// 进程规则在 TUN 生成里排在域名/IP 规则之前（优先级更高），求值同序：
/// sing-box 风味 + TUN 活跃时把进程规则稳定前置。Xray 风味不含进程规则
/// （Xray 侧无进程匹配，进程分流只发生在 sing-box TUN 层）。
fn flavor_rules(rules: &Rules, flavor: CoreFlavor, geo: &GeoAvailability, pac_mode: &str, ctx: &RuleEvalCtx) -> (Vec<Rule>, String) {
    if flavor == CoreFlavor::Xray {
        let out: Vec<Rule> = rules
            .rules
            .iter()
            .filter(|r| r.kind != RuleKind::Process)
            // Xray 生成跳过无文件/无条目可展开的规则集规则，求值同口径剔除
            .filter(|r| r.kind != RuleKind::Ruleset || ctx.ruleset(&r.value).map(|rs| rs.file.is_some() && rs.entries.is_some()).unwrap_or(false))
            .cloned()
            .collect();
        return (out, rules.default_outbound.clone());
    }
    let mut out: Vec<Rule> = rules.rules.iter().filter(|r| singbox_expressible(r, geo, ctx)).cloned().collect();
    if ctx.tun_active {
        // 进程规则优先于域名/IP 规则（与 TUN 生成顺序一致，稳定排序保同类原序）
        out.sort_by_key(|r| if r.kind == RuleKind::Process { 0 } else { 1 });
    }
    let mut default_out = rules.default_outbound.clone();
    let has_gfw = rules.rules.iter().any(|r| r.kind == RuleKind::GeoSite && matches!(r.value.as_str(), "gfw" | "geolocation-!cn"));
    if matches!(pac_mode, "blacklist" | "gfwlist") && !geo.geosite_gfw && has_gfw {
        if geo.geosite_cn {
            out.push(Rule { kind: RuleKind::GeoSite, value: "cn".into(), outbound: "direct".into() });
        }
        if geo.geoip_cn {
            out.push(Rule { kind: RuleKind::GeoIp, value: "cn".into(), outbound: "direct".into() });
        }
        default_out = "proxy".into();
    }
    (out, default_out)
}

fn geo_display(value: &str) -> String {
    match value {
        "cn" => "CN".into(),
        "gfw" => "GFW".into(),
        "geolocation-!cn" => "非 CN（geolocation-!cn）".into(),
        "category-ads-all" => "广告（category-ads-all）".into(),
        "private" => "private".into(),
        other => other.to_string(),
    }
}

/// 规则的人话描述（不含出口）：如「域名后缀 google.com」「GeoIP CN」。
pub fn describe_rule(rule: &Rule, pac_mode: &str, flavor: CoreFlavor) -> String {
    match rule.kind {
        RuleKind::Domain => format!("域名 {}", rule.value),
        RuleKind::Suffix => {
            if pac_mode == "gfwlist" {
                format!("GFWList 域名后缀 {}", rule.value)
            } else {
                format!("域名后缀 {}", rule.value)
            }
        }
        RuleKind::Keyword => format!("域名关键词 {}", rule.value),
        RuleKind::Ip => format!("IP {}", rule.value),
        RuleKind::GeoSite => {
            if flavor == CoreFlavor::Xray && rule.value == "gfw" {
                // Xray 官方 geosite.dat 无 GFW 类别，生成器映射 geolocation-!cn（语义更宽）
                "GeoSite GFW（Xray 按 geolocation-!cn）".into()
            } else {
                format!("GeoSite {}", geo_display(&rule.value))
            }
        }
        RuleKind::GeoIp => format!("GeoIP {}", geo_display(&rule.value)),
        RuleKind::Port => format!("端口 {}", rule.value),
        RuleKind::Ruleset => format!("规则集 {}", rule.value),
        RuleKind::Process => format!("进程 {}", rule.value),
    }
}

fn hit_of(rule: &Rule, pac_mode: &str, flavor: CoreFlavor, inferred: bool) -> RuleHit {
    RuleHit {
        description: format!("{} → {}", describe_rule(rule, pac_mode, flavor), outbound_display(&rule.outbound)),
        outbound: rule.outbound.clone(),
        inferred,
    }
}

/// 连接规则求值：按首命中语义对目标求值，并用实际出口（核心已选定的
/// outbound，归一后）收敛 geo 类 Maybe 规则：
/// - 精确命中规则之前若有同出口 Maybe 规则，结果标 inferred；
/// - 精确命中与实际出口矛盾且无 Maybe 可解释时返回 None（显示 —，不误报）；
/// - 无精确命中时，同出口 Maybe 的第一条为推断命中；都没有且默认出口
///   与实际一致时归默认（其余 Maybe 出口不同 ⇒ 必然未命中，属精确）。
pub fn evaluate_conn_rule(
    rules: &Rules,
    flavor: CoreFlavor,
    geo: &GeoAvailability,
    pac_mode: &str,
    target: &ConnTarget,
    actual_outbound: Option<&str>,
) -> Option<RuleHit> {
    evaluate_conn_rule_ctx(rules, flavor, geo, pac_mode, target, actual_outbound, &RuleEvalCtx::default())
}

/// 带求值上下文版（规则集匹配器 + TUN 活跃标志）：守护的连接标注走这条，
/// 保证 ruleset/process 规则的显示与实际分流同源。
pub fn evaluate_conn_rule_ctx(
    rules: &Rules,
    flavor: CoreFlavor,
    geo: &GeoAvailability,
    pac_mode: &str,
    target: &ConnTarget,
    actual_outbound: Option<&str>,
    ctx: &RuleEvalCtx,
) -> Option<RuleHit> {
    if target.domain.is_none() && target.ip.is_none() && target.port.is_none() && target.process.is_none() {
        return None;
    }
    let (list, default_out) = flavor_rules(rules, flavor, geo, pac_mode, ctx);
    let matches: Vec<Match3> = list.iter().map(|r| match_rule(r, flavor, target, ctx)).collect();
    let default_hit = |inferred: bool| RuleHit {
        description: format!("默认 → {}", outbound_display(&default_out)),
        outbound: default_out.clone(),
        inferred,
    };
    // Maybe 候选排序：匹配依据在场的优先（域名目标先认域名类规则、
    // IP 目标先认 IP 类规则），同级按规则顺序。避免 sing-box 域名目标下
    // geoip:private 这类跨依据 Maybe 抢在 geosite:cn 前面误报。
    let basis_present = |r: &Rule| -> bool {
        match r.kind {
            RuleKind::Domain | RuleKind::Suffix | RuleKind::Keyword | RuleKind::GeoSite => target.domain.is_some(),
            RuleKind::Ip | RuleKind::GeoIp => target.ip.is_some(),
            RuleKind::Port => target.port.is_some(),
            RuleKind::Ruleset => target.domain.is_some() || target.ip.is_some(),
            RuleKind::Process => target.process.is_some(),
        }
    };
    let pick_maybe = |cands: &[usize]| -> Option<usize> {
        cands.iter().copied().min_by_key(|&i| (!basis_present(&list[i]), i))
    };
    let Some(actual) = actual_outbound.map(normalize_outbound) else {
        if let Some(i) = matches.iter().position(|m| *m == Match3::Yes) {
            return Some(hit_of(&list[i], pac_mode, flavor, false));
        }
        let maybes: Vec<usize> = matches.iter().enumerate().filter(|(_, m)| **m == Match3::Maybe).map(|(i, _)| i).collect();
        if let Some(i) = pick_maybe(&maybes) {
            return Some(hit_of(&list[i], pac_mode, flavor, true));
        }
        return Some(default_hit(false));
    };
    let first_yes = matches.iter().position(|m| *m == Match3::Yes);
    let upto = first_yes.unwrap_or(matches.len());
    let maybe_same: Vec<usize> = (0..upto).filter(|&i| matches[i] == Match3::Maybe && list[i].outbound == actual).collect();
    if let Some(iy) = first_yes {
        if list[iy].outbound == actual && maybe_same.is_empty() {
            return Some(hit_of(&list[iy], pac_mode, flavor, false));
        }
        if let Some(i) = pick_maybe(&maybe_same) {
            return Some(hit_of(&list[i], pac_mode, flavor, true));
        }
        return None;
    }
    if let Some(i) = pick_maybe(&maybe_same) {
        return Some(hit_of(&list[i], pac_mode, flavor, true));
    }
    if default_out == actual {
        return Some(default_hit(false));
    }
    None
}

// ---------------- 预编译求值（2.5.0 审计 M3） ----------------
//
// GFWList 模式下规则表有 4417 条后缀规则，连接页每 2 秒一轮求值：
// 旧路径每连接 clone 全表、每规则重算小写并 format! 分配，单轮约 310ms。
// PreparedEval 在每轮开始时把三张风味表（xray / sing-box TUN / sing-box
// 非 TUN）预编译一次：值小写化、IP 段与端口预解析、域名/后缀建哈希索引；
// 求值时目标只规范化一次，逐规则零分配。语义与 evaluate_conn_rule_ctx
// 逐条一致（等价性单测覆盖）。

enum IpRuleVal {
    Single(std::net::IpAddr),
    Net(std::net::IpAddr, u32),
    Invalid,
}

fn parse_ip_rule_val(value: &str) -> IpRuleVal {
    match value.split_once('/') {
        Some((a, p)) => match (a.parse::<std::net::IpAddr>(), p.parse::<u32>()) {
            (Ok(a), Ok(p)) => IpRuleVal::Net(a, p),
            _ => IpRuleVal::Invalid,
        },
        None => match value.parse::<std::net::IpAddr>() {
            Ok(a) => IpRuleVal::Single(a),
            Err(_) => IpRuleVal::Invalid,
        },
    }
}

fn ip_rule_val_matches(v: &IpRuleVal, ip: std::net::IpAddr) -> bool {
    match v {
        IpRuleVal::Single(a) => *a == ip,
        IpRuleVal::Invalid => false,
        IpRuleVal::Net(addr, prefix) => match (*addr, ip) {
            (std::net::IpAddr::V4(a), std::net::IpAddr::V4(b)) => {
                if *prefix > 32 {
                    return false;
                }
                let mask: u32 = if *prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
                (u32::from(a) & mask) == (u32::from(b) & mask)
            }
            (std::net::IpAddr::V6(a), std::net::IpAddr::V6(b)) => {
                if *prefix > 128 {
                    return false;
                }
                let mask: u128 = if *prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
                (u128::from(a) & mask) == (u128::from(b) & mask)
            }
            _ => false,
        },
    }
}

/// geoip:private 本地判定（预编译常量版，语义同 ip_is_private_like）。
fn ip_is_private_fast(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            if v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_multicast() || v4.is_unspecified() || v4.is_documentation() || v4.is_broadcast() {
                return true;
            }
            let x = u32::from(v4);
            // 100.64.0.0/10、0.0.0.0/8、198.18.0.0/15、240.0.0.0/4
            (x & 0xFFC0_0000) == 0x6440_0000 || (x & 0xFF00_0000) == 0 || (x & 0xFFFE_0000) == 0xC612_0000 || (x & 0xF000_0000) == 0xF000_0000
        }
        std::net::IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || v6.is_unique_local() || v6.is_unicast_link_local() {
                return true;
            }
            // 2001:db8::/32
            (u128::from(v6) >> 96) == 0x2001_0db8
        }
    }
}

struct PreparedRule {
    rule: Rule,
    value_lc: String,
    ip_val: IpRuleVal,
    port_lo: u16,
    port_hi: u16,
    port_valid: bool,
    proc_norm: String,
}

struct PreparedFlavor {
    rules: Vec<PreparedRule>,
    default_out: String,
    suffix_index: std::collections::HashMap<String, Vec<usize>>,
    domain_index: std::collections::HashMap<String, Vec<usize>>,
}

impl PreparedFlavor {
    fn build(list: Vec<Rule>, default_out: String) -> Self {
        let mut suffix_index: std::collections::HashMap<String, Vec<usize>> = std::collections::HashMap::new();
        let mut domain_index: std::collections::HashMap<String, Vec<usize>> = std::collections::HashMap::new();
        let mut rules = Vec::with_capacity(list.len());
        for (i, rule) in list.into_iter().enumerate() {
            let value_lc = rule.value.to_ascii_lowercase();
            match rule.kind {
                RuleKind::Suffix => suffix_index.entry(value_lc.clone()).or_default().push(i),
                RuleKind::Domain => domain_index.entry(value_lc.clone()).or_default().push(i),
                _ => {}
            }
            let (port_lo, port_hi, port_valid) = match rule.value.split_once('-') {
                Some((a, b)) => (a.parse::<u16>().unwrap_or(0), b.parse::<u16>().unwrap_or(0), true),
                None => match rule.value.parse::<u16>() {
                    Ok(v) => (v, v, true),
                    Err(_) => (0, 0, false),
                },
            };
            rules.push(PreparedRule {
                ip_val: parse_ip_rule_val(&rule.value),
                proc_norm: normalize_process_name(&rule.value),
                value_lc,
                port_lo,
                port_hi,
                port_valid,
                rule,
            });
        }
        Self { rules, default_out, suffix_index, domain_index }
    }
}

/// 一轮连接标注的预编译求值器（规则/geo/pac 模式变化时重建）。
pub struct PreparedEval {
    xray: PreparedFlavor,
    singbox_tun: PreparedFlavor,
    singbox: PreparedFlavor,
    pac_mode: String,
}

impl PreparedEval {
    pub fn new(rules: &Rules, geo: &GeoAvailability, pac_mode: &str, ctx: &RuleEvalCtx) -> Self {
        let (xray_list, xray_default) = flavor_rules(rules, CoreFlavor::Xray, geo, pac_mode, ctx);
        let ctx_tun = RuleEvalCtx { rulesets: ctx.rulesets, tun_active: true };
        let (tun_list, tun_default) = flavor_rules(rules, CoreFlavor::Singbox, geo, pac_mode, &ctx_tun);
        let ctx_notun = RuleEvalCtx { rulesets: ctx.rulesets, tun_active: false };
        let (sb_list, sb_default) = flavor_rules(rules, CoreFlavor::Singbox, geo, pac_mode, &ctx_notun);
        Self {
            xray: PreparedFlavor::build(xray_list, xray_default),
            singbox_tun: PreparedFlavor::build(tun_list, tun_default),
            singbox: PreparedFlavor::build(sb_list, sb_default),
            pac_mode: pac_mode.to_string(),
        }
    }

    /// 与 evaluate_conn_rule_ctx 语义一致的预编译求值。
    pub fn evaluate(&self, flavor: CoreFlavor, target: &ConnTarget, actual_outbound: Option<&str>, ctx: &RuleEvalCtx) -> Option<RuleHit> {
        if target.domain.is_none() && target.ip.is_none() && target.port.is_none() && target.process.is_none() {
            return None;
        }
        let table = match flavor {
            CoreFlavor::Xray => &self.xray,
            CoreFlavor::Singbox => {
                if ctx.tun_active {
                    &self.singbox_tun
                } else {
                    &self.singbox
                }
            }
        };
        let domain_lc: Option<String> = target.domain.as_deref().map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase());
        let proc_norm: Option<String> = target.process.as_deref().map(normalize_process_name);
        // 域名/后缀命中索引集：后缀规则 s 命中 d ⇔ s ∈ {d} ∪ 父后缀(d)
        let mut domain_hits: Vec<usize> = Vec::new();
        let mut suffix_hits: Vec<usize> = Vec::new();
        if let Some(d) = &domain_lc {
            if let Some(idxs) = table.domain_index.get(d.as_str()) {
                domain_hits.extend(idxs.iter().copied());
            }
            let mut rest = d.as_str();
            loop {
                if let Some(idxs) = table.suffix_index.get(rest) {
                    suffix_hits.extend(idxs.iter().copied());
                }
                match rest.find('.') {
                    Some(pos) => rest = &rest[pos + 1..],
                    None => break,
                }
            }
            domain_hits.sort_unstable();
            suffix_hits.sort_unstable();
        }
        let matches: Vec<Match3> = table
            .rules
            .iter()
            .enumerate()
            .map(|(i, pr)| match_prepared(pr, i, flavor, target, domain_lc.as_deref(), proc_norm.as_deref(), &domain_hits, &suffix_hits, ctx))
            .collect();
        converge(&table.rules, &table.default_out, &self.pac_mode, flavor, target, &matches, actual_outbound)
    }
}

#[allow(clippy::too_many_arguments)]
fn match_prepared(pr: &PreparedRule, idx: usize, flavor: CoreFlavor, target: &ConnTarget, domain_lc: Option<&str>, proc_norm: Option<&str>, domain_hits: &[usize], suffix_hits: &[usize], ctx: &RuleEvalCtx) -> Match3 {
    match pr.rule.kind {
        RuleKind::Domain => {
            if domain_hits.binary_search(&idx).is_ok() {
                Match3::Yes
            } else {
                Match3::No
            }
        }
        RuleKind::Suffix => {
            if suffix_hits.binary_search(&idx).is_ok() {
                Match3::Yes
            } else {
                Match3::No
            }
        }
        RuleKind::Keyword => match domain_lc {
            Some(d) if d.contains(pr.value_lc.as_str()) => Match3::Yes,
            _ => Match3::No,
        },
        RuleKind::Ip => match target.ip {
            Some(ip) => {
                if ip_rule_val_matches(&pr.ip_val, ip) {
                    Match3::Yes
                } else {
                    Match3::No
                }
            }
            None => {
                if flavor == CoreFlavor::Singbox && domain_lc.is_some() {
                    Match3::Maybe
                } else {
                    Match3::No
                }
            }
        },
        RuleKind::GeoIp => {
            if pr.rule.value == "private" {
                return match target.ip {
                    Some(ip) => {
                        if ip_is_private_fast(ip) {
                            Match3::Yes
                        } else {
                            Match3::No
                        }
                    }
                    None => {
                        if flavor == CoreFlavor::Singbox && domain_lc.is_some() {
                            Match3::Maybe
                        } else {
                            Match3::No
                        }
                    }
                };
            }
            match target.ip {
                Some(_) => Match3::Maybe,
                None => {
                    if flavor == CoreFlavor::Singbox && domain_lc.is_some() {
                        Match3::Maybe
                    } else {
                        Match3::No
                    }
                }
            }
        }
        RuleKind::GeoSite => {
            if domain_lc.is_some() {
                Match3::Maybe
            } else {
                Match3::No
            }
        }
        RuleKind::Port => match target.port {
            Some(p) => {
                if pr.port_valid && p >= pr.port_lo && p <= pr.port_hi {
                    Match3::Yes
                } else {
                    Match3::No
                }
            }
            None => Match3::No,
        },
        RuleKind::Ruleset => match ctx.ruleset(&pr.rule.value) {
            Some(rs) if rs.file.is_none() => Match3::No,
            Some(rs) => match &rs.matcher {
                Some(m) => {
                    if m.matches(target.domain.as_deref(), target.ip) {
                        Match3::Yes
                    } else if flavor == CoreFlavor::Singbox && rs.xray_unexpanded() > 0 {
                        // sing-box 原生全集被跳过条目可能命中，未命中给 Maybe（与 match_rule 同口径）
                        Match3::Maybe
                    } else if flavor == CoreFlavor::Singbox && target.domain.is_some() && target.ip.is_none() && m.has_ip_entries() {
                        Match3::Maybe
                    } else {
                        Match3::No
                    }
                }
                None => Match3::Maybe,
            },
            None => Match3::Maybe,
        },
        RuleKind::Process => match proc_norm {
            Some(p) => {
                if p == pr.proc_norm {
                    Match3::Yes
                } else {
                    Match3::No
                }
            }
            None => Match3::No,
        },
    }
}

/// 三值收敛（与 evaluate_conn_rule_ctx 后半段同构，抽共用保证等价）。
fn converge(list: &[PreparedRule], default_out: &str, pac_mode: &str, flavor: CoreFlavor, target: &ConnTarget, matches: &[Match3], actual_outbound: Option<&str>) -> Option<RuleHit> {
    let default_hit = |inferred: bool| RuleHit {
        description: format!("默认 → {}", outbound_display(default_out)),
        outbound: default_out.to_string(),
        inferred,
    };
    let basis_present = |r: &Rule| -> bool {
        match r.kind {
            RuleKind::Domain | RuleKind::Suffix | RuleKind::Keyword | RuleKind::GeoSite => target.domain.is_some(),
            RuleKind::Ip | RuleKind::GeoIp => target.ip.is_some(),
            RuleKind::Port => target.port.is_some(),
            RuleKind::Ruleset => target.domain.is_some() || target.ip.is_some(),
            RuleKind::Process => target.process.is_some(),
        }
    };
    let pick_maybe = |cands: &[usize]| -> Option<usize> { cands.iter().copied().min_by_key(|&i| (!basis_present(&list[i].rule), i)) };
    let Some(actual) = actual_outbound.map(normalize_outbound) else {
        if let Some(i) = matches.iter().position(|m| *m == Match3::Yes) {
            return Some(hit_of(&list[i].rule, pac_mode, flavor, false));
        }
        let maybes: Vec<usize> = matches.iter().enumerate().filter(|(_, m)| **m == Match3::Maybe).map(|(i, _)| i).collect();
        if let Some(i) = pick_maybe(&maybes) {
            return Some(hit_of(&list[i].rule, pac_mode, flavor, true));
        }
        return Some(default_hit(false));
    };
    let first_yes = matches.iter().position(|m| *m == Match3::Yes);
    let upto = first_yes.unwrap_or(matches.len());
    let maybe_same: Vec<usize> = (0..upto).filter(|&i| matches[i] == Match3::Maybe && list[i].rule.outbound == actual).collect();
    if let Some(iy) = first_yes {
        if list[iy].rule.outbound == actual && maybe_same.is_empty() {
            return Some(hit_of(&list[iy].rule, pac_mode, flavor, false));
        }
        if let Some(i) = pick_maybe(&maybe_same) {
            return Some(hit_of(&list[i].rule, pac_mode, flavor, true));
        }
        return None;
    }
    if let Some(i) = pick_maybe(&maybe_same) {
        return Some(hit_of(&list[i].rule, pac_mode, flavor, true));
    }
    if default_out == actual {
        return Some(default_hit(false));
    }
    None
}

/// 翻译 sing-box clash_api 连接的 rule 字段（实测 1.14.9 形态：
/// "final" / "inbound=socks => route(direct)" /
/// "inbound=rule-http domain_suffix=slow.test => route(direct)"）。
/// 返回 (描述, 出口)；出口为空串表示由调用方按 chains 出口补（final 情形）。
/// 解析不了返回 None，调用方回退本地求值。
pub fn translate_clash_rule(rule: &str, _payload: &str) -> Option<(String, String)> {
    let rule = rule.trim();
    if rule.is_empty() {
        return None;
    }
    if rule == "final" {
        return Some(("默认".into(), String::new()));
    }
    let (conds, action) = rule.split_once("=>")?;
    let action = action.trim();
    let outbound = if let Some(rest) = action.strip_prefix("route(").and_then(|s| s.strip_suffix(')')) {
        rest.trim().to_string()
    } else if action.starts_with("reject") {
        "block".into()
    } else if action.starts_with("hijack-dns") {
        return Some(("DNS 劫持（内部解析）".into(), String::new()));
    } else {
        return None;
    };
    let ob = outbound_display(&outbound);
    let mut inbound = String::new();
    let mut main: Option<String> = None;
    // 条件串形如 "inbound=[socks http] domain_suffix=x"：列表值带空格，
    // 按括号深度分词，值取列表第一项并标注项数
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    for ch in conds.chars() {
        match ch {
            '[' => {
                depth += 1;
                cur.push(ch);
            }
            ']' => {
                depth -= 1;
                cur.push(ch);
            }
            ' ' | '\t' if depth <= 0 => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    for kv in &tokens {
        let Some((k, v)) = kv.split_once('=') else { continue };
        let v = v.trim().trim_start_matches('[').trim_end_matches(']');
        let items: Vec<&str> = v.split(|c| c == ',' || c == ' ').filter(|s| !s.is_empty()).collect();
        let first = items.first().copied().unwrap_or(v);
        let more = if items.len() > 1 { format!(" 等 {} 项", items.len()) } else { String::new() };
        match k {
            "inbound" => inbound = first.to_string(),
            "domain" => main = Some(format!("域名 {first}{more}")),
            "domain_suffix" => main = Some(format!("域名后缀 {first}{more}")),
            "domain_keyword" => main = Some(format!("域名关键词 {first}{more}")),
            "ip_cidr" => main = Some(format!("IP {first}{more}")),
            "port" => main = Some(format!("端口 {first}{more}")),
            "port_range" => main = Some(format!("端口段 {first}{more}")),
            "rule_set" => {
                main = Some(match first {
                    "geosite-cn" => "GeoSite CN".into(),
                    "geosite-gfw" => "GeoSite GFW".into(),
                    "geoip-cn" => "GeoIP CN".into(),
                    // 用户规则集订阅的 tag 形如 user-<名称>
                    other => format!("规则集 {}", other.strip_prefix("user-").unwrap_or(other)),
                })
            }
            "ip_is_private" => main = Some("GeoIP private".into()),
            "process_name" => {
                // 核心进程是 TUN 防回环排除，用户进程规则显示为进程分流
                let core_proc = matches!(
                    first,
                    "xray" | "xray.exe" | "sing-box" | "sing-box.exe" | "hapfq-sing-box" | "hapfq-sing-box.exe" | "juicity-client" | "juicity-client.exe"
                );
                main = Some(if core_proc { format!("TUN 排除进程 {first}{more}") } else { format!("进程 {first}{more}") });
            }
            "protocol" if first == "dns" => main = Some("DNS 流量".into()),
            _ => {}
        }
    }
    let desc = match main {
        Some(m) => format!("{m} → {ob}"),
        None if !inbound.is_empty() => format!("全局口（{inbound}）→ {ob}"),
        None => return None,
    };
    Some((desc, outbound))
}

/// 把规则翻译成 Xray field rules（一条新规则对应一条 Xray 规则，顺序即优先级）。
/// default 非 proxy 时补一条全匹配兜底（Xray 无 default 概念）；
/// default 为 proxy 时不补（Xray 未命中走第一个 outbound，即 proxy）。
/// ruleset 规则展开为多条 field 规则（域名组 + IP 组，见 ruleset::expand_to_xray）：
/// 规则集无本地文件/无条目可展开（.srs 反编译失败/全部条目不支持）时跳过
/// 该规则；含不支持条目或超展开上限时部分展开。永不因规则集阻断核心
/// 启动（2.6.0 修复：旧版无条目可展开/超上限直接报错停启，用户切系统
/// 代理模式后全机无代理）——跳过与部分展开的原因由 xray_ruleset_warnings
/// 汇总给守护日志与页面警告，不静默丢规则。
/// process 规则不进 Xray 配置（进程分流只在 sing-box TUN 层生效）。
pub fn rules_to_xray_rules(rules: &Rules, rulesets: &[ResolvedRuleset]) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    for r in &rules.rules {
        match r.kind {
            RuleKind::Process => continue,
            RuleKind::Ruleset => {
                let Some(rs) = rulesets.iter().find(|x| x.name == r.value) else {
                    continue;
                };
                if rs.file.is_none() {
                    continue;
                }
                let Some(entries) = &rs.entries else {
                    continue;
                };
                out.extend(expand_to_xray(entries, &r.outbound));
            }
            _ => {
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
                    RuleKind::Ruleset | RuleKind::Process => unreachable!(),
                }
                out.push(v);
            }
        }
    }
    if rules.default_outbound != "proxy" {
        out.push(json!({"type": "field", "outboundTag": rules.default_outbound, "network": "tcp,udp"}));
    }
    out
}

/// Xray 模式下被引用规则集的未完整生效警告汇总（守护日志、核心状态区
/// 与规则集行共用同一口径）：条目不可用（规则被跳过）、部分展开
/// （不支持条目跳过）、超上限跳过。无本地文件/不存在的规则集不在此列
/// （守护启动日志另行明说）。按规则引用顺序、规则集名去重。
pub fn xray_ruleset_warnings(rules: &Rules, rulesets: &[ResolvedRuleset]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    for r in &rules.rules {
        if r.kind != RuleKind::Ruleset || seen.contains(&r.value.as_str()) {
            continue;
        }
        seen.push(&r.value);
        let Some(rs) = rulesets.iter().find(|x| x.name == r.value) else {
            continue;
        };
        if rs.file.is_none() {
            continue;
        }
        match &rs.entries {
            None => out.push(format!("规则集 {} 条目不可用（{}），Xray 模式下引用它的规则不生效", r.value, rs.entries_error)),
            Some(_) => {
                if rs.unsupported > 0 {
                    out.push(format!("规则集 {}：{}", r.value, crate::ruleset::partial_expand_warning(rs.unsupported)));
                }
                if rs.xray_dropped > 0 {
                    out.push(format!("规则集 {}：{}", r.value, crate::ruleset::expand_limit_warning(rs.xray_dropped)));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 审计 M3 等价性：预编译求值与旧求值在同批目标上结果逐条一致
    /// （混合规则 + GFWList 规模后缀表 + ruleset/process + geo 降级组合）。
    #[test]
    fn prepared_eval_matches_legacy() {
        use crate::ruleset::{ResolvedRuleset, RulesetFile, RulesetMatcher};
        let rs = ResolvedRuleset {
            name: "ads".into(),
            tag: "user-ads".into(),
            file: Some(RulesetFile { path: "/tmp/ads.json".into(), binary: false }),
            entries: None,
            matcher: Some(RulesetMatcher::from_entries(&crate::ruleset::parse_text_ruleset("ads.example.com\n10.0.0.0/8\nkeyword:track\n").0)),
            entries_error: String::new(),
            // 部分展开形态：等价性须覆盖 miss+partial → Maybe 的两条求值路径
            unsupported: 3,
            xray_dropped: 0,
            warning: crate::ruleset::partial_expand_warning(3),
        };
        let rulesets = vec![rs];
        // 混合规则表
        let mixed = parse_rules(
            "process:curl.exe -> direct\nruleset:ads -> block\ndomain:exact.com -> proxy\nsuffix:google.com -> proxy\nkeyword:video -> proxy\nip:192.168.0.0/16 -> direct\nip:2001:db8::/32 -> direct\ngeoip:private -> direct\ngeosite:cn -> direct\ngeoip:cn -> direct\nport:8000-9000 -> proxy\nsuffix:cn -> direct\ndefault -> proxy\n",
        )
        .unwrap();
        // GFWList 规模：4417 条后缀 + cn 规则
        let mut big_text = String::new();
        for i in 0..4417 {
            big_text.push_str(&format!("suffix:site{i}.example.com -> proxy\n"));
        }
        big_text.push_str("geosite:cn -> direct\ngeoip:cn -> direct\ndefault -> direct\n");
        let big = parse_rules(&big_text).unwrap();
        let geos = [
            GeoAvailability { geosite_cn: true, geoip_cn: true, geosite_gfw: true, ..Default::default() },
            GeoAvailability { geosite_cn: true, geoip_cn: false, geosite_gfw: false, ..Default::default() },
            GeoAvailability::default(),
        ];
        let targets: Vec<ConnTarget> = vec![
            ConnTarget { domain: Some("www.google.com".into()), ..Default::default() },
            ConnTarget { domain: Some("GOOGLE.COM.".into()), ..Default::default() },
            ConnTarget { domain: Some("exact.com".into()), port: Some(8080), ..Default::default() },
            ConnTarget { domain: Some("sub.exact.com".into()), ..Default::default() },
            ConnTarget { domain: Some("www.video-cdn.net".into()), ..Default::default() },
            ConnTarget { domain: Some("ads.example.com".into()), ..Default::default() },
            ConnTarget { domain: Some("x.track.io".into()), process: Some("CURL".into()), ..Default::default() },
            ConnTarget { domain: Some("a.cn".into()), ..Default::default() },
            ConnTarget { domain: Some("site4416.example.com".into()), ..Default::default() },
            ConnTarget { domain: Some("deep.site0.example.com".into()), ..Default::default() },
            ConnTarget { domain: Some("nomatch.org".into()), ..Default::default() },
            ConnTarget { ip: Some("192.168.1.5".parse().unwrap()), port: Some(443), ..Default::default() },
            ConnTarget { ip: Some("10.2.3.4".parse().unwrap()), ..Default::default() },
            ConnTarget { ip: Some("8.8.8.8".parse().unwrap()), ..Default::default() },
            ConnTarget { ip: Some("2001:db8::1".parse().unwrap()), ..Default::default() },
            ConnTarget { ip: Some("100.64.1.1".parse().unwrap()), ..Default::default() },
            ConnTarget { domain: Some("sniffed.com".into()), ip: Some("1.2.3.4".parse().unwrap()), port: Some(53), ..Default::default() },
            ConnTarget { process: Some("wechat.exe".into()), domain: Some("qq.com".into()), ..Default::default() },
            ConnTarget::default(),
        ];
        let actuals: [Option<&str>; 4] = [None, Some("proxy"), Some("direct"), Some("block")];
        for rules in [&mixed, &big] {
            for geo in &geos {
                for pac in ["rules", "gfwlist", "blacklist"] {
                    for tun in [false, true] {
                        let ctx = RuleEvalCtx { rulesets: &rulesets, tun_active: tun };
                        let prep = PreparedEval::new(rules, geo, pac, &ctx);
                        for t in &targets {
                            for actual in &actuals {
                                for flavor in [CoreFlavor::Xray, CoreFlavor::Singbox] {
                                    let old = evaluate_conn_rule_ctx(rules, flavor, geo, pac, t, *actual, &ctx);
                                    let new = prep.evaluate(flavor, t, *actual, &ctx);
                                    assert_eq!(old, new, "等价性失败 flavor={flavor:?} pac={pac} tun={tun} target={t:?} actual={actual:?}");
                                }
                            }
                        }
                    }
                }
            }
        }
    }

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
    fn parse_rules_all_collects_every_error() {
        // 多行多错全报：每条错误带自己的行号，正确行不产生错误
        let text = "suffix:cn -> direct\nbogus:xx -> proxy\nip:999.1.1.1 -> direct\nmissing-arrow\nsuffix:example.com ->\ndefault -> proxy\n";
        let errs = parse_rules_all(text).unwrap_err();
        assert_eq!(errs.len(), 4, "{errs:?}");
        assert!(errs[0].contains("第 2 行"), "{errs:?}");
        assert!(errs[1].contains("第 3 行"), "{errs:?}");
        assert!(errs[2].contains("第 4 行"), "{errs:?}");
        assert!(errs[3].contains("第 5 行"), "{errs:?}");
        // parse_rules 仍只返回第一个错误（文案不变）
        let first = parse_rules(text).unwrap_err();
        assert_eq!(first, errs[0]);
        // 无错误时 Ok 且结果与 parse_rules 一致；outbound 声明错误也全量收集
        let ok_text = "geosite:cn -> direct\ndefault -> proxy\n";
        assert_eq!(parse_rules_all(ok_text).unwrap(), parse_rules(ok_text).unwrap());
        let errs2 = parse_rules_all("outbound bad = socks(address: 1.2.3.4)\noutbound bad2 = socks(address: 1.2.3.4)\n").unwrap_err();
        assert_eq!(errs2.len(), 2, "{errs2:?}");
    }

    #[test]
    fn geosite_categories_dedupes_preserving_order() {
        let r = parse_rules("geosite:category-ads-all -> block\ngeosite:cn -> direct\ngeoip:cn -> direct\ngeosite:gfw -> proxy\ngeosite:cn -> proxy\nsuffix:example.com -> proxy\ndefault -> proxy\n").unwrap();
        assert_eq!(geosite_categories(&r), vec!["category-ads-all", "cn", "gfw"]);
        let none = parse_rules("suffix:cn -> direct\ndefault -> proxy\n").unwrap();
        assert!(geosite_categories(&none).is_empty());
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
    fn preset_for_mode_covers_modes_and_custom_fallback() {
        // 四个预设模式：恢复各自出厂预设、模式不变，文本与 preset_rules 同源
        for mode in ["whitelist", "blacklist", "gfwlist", "global"] {
            let (text, m) = preset_for_mode(mode);
            assert_eq!(m, mode);
            assert_eq!(text, preset_rules(mode).unwrap());
            parse_rules(&text).unwrap();
        }
        // 自定义无预设：回出厂初始（白名单），未知模式同回退
        for mode in ["rules", "bogus", ""] {
            let (text, m) = preset_for_mode(mode);
            assert_eq!(m, DEFAULT_PAC_MODE);
            assert_eq!(m, "whitelist");
            assert_eq!(text, preset_rules("whitelist").unwrap());
        }
        // 白名单预设与新装种子同源：解析后的生效规则与 DEFAULT_RULES 完全一致
        let (text, _) = preset_for_mode("whitelist");
        assert!(text.ends_with(DEFAULT_RULES));
        assert_eq!(parse_rules(&text).unwrap(), parse_rules(DEFAULT_RULES).unwrap());
    }

    fn tgt(domain: Option<&str>, ip: Option<&str>, port: Option<u16>) -> ConnTarget {
        ConnTarget { domain: domain.map(|s| s.to_string()), ip: ip.map(|s| s.parse().unwrap()), port, process: None }
    }

    fn tgtp(domain: Option<&str>, process: &str) -> ConnTarget {
        ConnTarget { domain: domain.map(|s| s.to_string()), ip: None, port: Some(443), process: Some(process.to_string()) }
    }

    fn geo_all() -> GeoAvailability {
        GeoAvailability { geosite_cn: true, geosite_gfw: true, geoip_cn: true, geosite_ads: true }
    }

    #[test]
    fn eval_whitelist_presets() {
        let r = effective_rules("whitelist", "");
        // 国内域名直连：geosite:cn 是 Maybe，靠实际出口 direct 推断
        let h = evaluate_conn_rule(&r, CoreFlavor::Xray, &geo_all(), "whitelist", &tgt(Some("www.baidu.com"), None, Some(443)), Some("direct")).unwrap();
        assert_eq!(h.description, "GeoSite CN → 直连");
        assert!(h.inferred);
        // 国外域名代理：direct 类 Maybe 出口不符 ⇒ 必然未命中，落默认（精确）
        let h = evaluate_conn_rule(&r, CoreFlavor::Xray, &geo_all(), "whitelist", &tgt(Some("www.google.com"), None, Some(443)), Some("proxy-2")).unwrap();
        assert_eq!(h.description, "默认 → 代理");
        assert!(!h.inferred);
        // 私网 IP 精确命中 geoip:private（排在 geoip:cn 之前，精确）
        let h = evaluate_conn_rule(&r, CoreFlavor::Xray, &geo_all(), "whitelist", &tgt(None, Some("192.168.1.5"), Some(80)), Some("direct")).unwrap();
        assert_eq!(h.description, "GeoIP private → 直连");
        assert!(!h.inferred);
        // 公网 IP 直连：只能是 geoip:cn（推断）
        let h = evaluate_conn_rule(&r, CoreFlavor::Xray, &geo_all(), "whitelist", &tgt(None, Some("114.114.114.114"), Some(53)), Some("direct")).unwrap();
        assert_eq!(h.description, "GeoIP CN → 直连");
        assert!(h.inferred);
        // 广告域名被拦：geosite:category-ads-all 推断
        let h = evaluate_conn_rule(&r, CoreFlavor::Xray, &geo_all(), "whitelist", &tgt(Some("ads.example.com"), None, Some(443)), Some("block")).unwrap();
        assert_eq!(h.description, "GeoSite 广告（category-ads-all） → 拦截");
        assert!(h.inferred);
    }

    #[test]
    fn eval_blacklist_gfwlist_global() {
        let r = effective_rules("blacklist", "");
        let h = evaluate_conn_rule(&r, CoreFlavor::Xray, &geo_all(), "blacklist", &tgt(Some("www.google.com"), None, Some(443)), Some("proxy")).unwrap();
        assert_eq!(h.description, "GeoSite 非 CN（geolocation-!cn） → 代理");
        assert!(h.inferred);
        let h = evaluate_conn_rule(&r, CoreFlavor::Xray, &geo_all(), "blacklist", &tgt(Some("www.baidu.com"), None, Some(443)), Some("direct")).unwrap();
        assert_eq!(h.description, "默认 → 直连");
        assert!(!h.inferred);

        // GFWList 生成文本：suffix 精确命中
        let text = "geoip:private -> direct\ngeosite:category-ads-all -> block\nsuffix:google.com -> proxy\nsuffix:youtube.com -> proxy\ndefault -> direct\n";
        let r = effective_rules("gfwlist", text);
        let h = evaluate_conn_rule(&r, CoreFlavor::Xray, &geo_all(), "gfwlist", &tgt(Some("mail.google.com"), None, Some(443)), Some("proxy")).unwrap();
        assert_eq!(h.description, "GFWList 域名后缀 google.com → 代理");
        assert!(!h.inferred);
        let h = evaluate_conn_rule(&r, CoreFlavor::Xray, &geo_all(), "gfwlist", &tgt(Some("www.baidu.com"), None, Some(443)), Some("direct")).unwrap();
        assert_eq!(h.description, "默认 → 直连");

        let r = effective_rules("global", "");
        let h = evaluate_conn_rule(&r, CoreFlavor::Xray, &geo_all(), "global", &tgt(Some("www.baidu.com"), None, Some(443)), Some("proxy")).unwrap();
        assert_eq!(h.description, "默认 → 代理");
    }

    #[test]
    fn eval_custom_rules_exact_and_contradiction() {
        let text = "domain:example.com -> direct\nsuffix:corp.example -> office\nkeyword:ads -> block\nip:10.0.0.0/8 -> direct\nport:8000-9000 -> proxy\ndefault -> direct\n";
        let r = effective_rules("rules", text);
        let ev = |t: ConnTarget, o: Option<&str>| evaluate_conn_rule(&r, CoreFlavor::Xray, &geo_all(), "rules", &t, o);
        assert_eq!(ev(tgt(Some("example.com"), None, Some(443)), Some("direct")).unwrap().description, "域名 example.com → 直连");
        assert_eq!(ev(tgt(Some("a.corp.example"), None, Some(443)), Some("office")).unwrap().description, "域名后缀 corp.example → office");
        assert_eq!(ev(tgt(Some("xadsx.com"), None, Some(443)), Some("block")).unwrap().description, "域名关键词 ads → 拦截");
        assert_eq!(ev(tgt(None, Some("10.1.2.3"), Some(22)), Some("direct")).unwrap().description, "IP 10.0.0.0/8 → 直连");
        assert_eq!(ev(tgt(Some("other.com"), None, Some(8080)), Some("proxy")).unwrap().description, "端口 8000-9000 → 代理");
        // 精确命中与实际出口矛盾且无 Maybe 可解释 → None（不误报）
        assert!(ev(tgt(Some("example.com"), None, Some(443)), Some("proxy")).is_none());
        // 无实际出口时按首精确命中
        assert_eq!(ev(tgt(Some("example.com"), None, Some(443)), None).unwrap().outbound, "direct");
        // 目标信息不足 → None
        assert!(ev(tgt(None, None, None), Some("direct")).is_none());
    }

    #[test]
    fn eval_singbox_flavor_filter_and_degrade() {
        // sing-box 不可表达的 geosite 类别被跳过：category-ads-all 拦截规则不参与
        let r = effective_rules("whitelist", "");
        let h = evaluate_conn_rule(&r, CoreFlavor::Singbox, &geo_all(), "whitelist", &tgt(Some("ads.example.com"), None, Some(443)), Some("proxy")).unwrap();
        assert_eq!(h.description, "默认 → 代理", "sing-box 侧广告规则集未随附，应跳过后落默认");
        // 缺 geosite-gfw 时 blacklist 降级：国内直连 + 其余代理
        let no_gfw = GeoAvailability { geosite_cn: true, geosite_gfw: false, geoip_cn: true, geosite_ads: false };
        let r = effective_rules("blacklist", "");
        let h = evaluate_conn_rule(&r, CoreFlavor::Singbox, &no_gfw, "blacklist", &tgt(Some("www.google.com"), None, Some(443)), Some("proxy")).unwrap();
        assert_eq!(h.description, "默认 → 代理");
        let h = evaluate_conn_rule(&r, CoreFlavor::Singbox, &no_gfw, "blacklist", &tgt(Some("www.baidu.com"), None, Some(443)), Some("direct")).unwrap();
        assert_eq!(h.description, "GeoSite CN → 直连");
        // sing-box ip 规则对域名目标是 Maybe（会解析），Xray AsIs 是 No
        let text = "ip:1.2.3.0/24 -> direct\ndefault -> proxy\n";
        let r = effective_rules("rules", text);
        let h = evaluate_conn_rule(&r, CoreFlavor::Singbox, &geo_all(), "rules", &tgt(Some("a.example.com"), None, Some(443)), Some("direct")).unwrap();
        assert_eq!(h.description, "IP 1.2.3.0/24 → 直连");
        assert!(h.inferred);
        let h = evaluate_conn_rule(&r, CoreFlavor::Xray, &geo_all(), "rules", &tgt(Some("a.example.com"), None, Some(443)), Some("proxy")).unwrap();
        assert_eq!(h.description, "默认 → 代理");
    }

    #[test]
    fn clash_rule_translation() {
        // sing-box 1.14.9 clash_api 实测形态
        assert_eq!(translate_clash_rule("final", ""), Some(("默认".into(), String::new())));
        assert_eq!(
            translate_clash_rule("inbound=socks => route(direct)", ""),
            Some(("全局口（socks）→ 直连".into(), "direct".into()))
        );
        assert_eq!(
            translate_clash_rule("inbound=rule-http domain_suffix=slow.test => route(direct)", ""),
            Some(("域名后缀 slow.test → 直连".into(), "direct".into()))
        );
        assert_eq!(
            translate_clash_rule("inbound=tun-in rule_set=geosite-cn => route(direct)", ""),
            Some(("GeoSite CN → 直连".into(), "direct".into()))
        );
        assert_eq!(
            translate_clash_rule("inbound=tun-in ip_is_private=true => route(direct)", ""),
            Some(("GeoIP private → 直连".into(), "direct".into()))
        );
        assert_eq!(
            translate_clash_rule("inbound=rule-http domain_keyword=ads => reject", ""),
            Some(("域名关键词 ads → 拦截".into(), "block".into()))
        );
        // 入站列表形态（生产配置 socks/http 同规则时 sing-box 渲染为 [socks http]）
        assert_eq!(
            translate_clash_rule("inbound=[socks http] => route(proxy)", ""),
            Some(("全局口（socks）→ 代理".into(), "proxy".into()))
        );
        assert_eq!(
            translate_clash_rule("inbound=[rule-http] domain_suffix=[a.com b.com] => route(direct)", ""),
            Some(("域名后缀 a.com 等 2 项 → 直连".into(), "direct".into()))
        );
        assert!(translate_clash_rule("", "").is_none());
        assert!(translate_clash_rule("nonsense", "").is_none());
    }

    #[test]
    fn effective_rules_source_selection() {
        // rules 模式取 rules_text；预设模式取预设；gfwlist 空文本回退预设
        let r = effective_rules("rules", "suffix:cn -> direct\ndefault -> direct\n");
        assert_eq!(r.default_outbound, "direct");
        let r = effective_rules("whitelist", "suffix:cn -> direct\ndefault -> direct\n");
        assert_eq!(r.default_outbound, "proxy", "预设模式不取 rules_text");
        let r = effective_rules("gfwlist", "");
        assert!(r.rules.iter().any(|x| x.kind == RuleKind::GeoSite && x.value == "gfw"));
    }

    #[test]
    fn xray_translation_shape() {
        let r = parse_rules("domain:a.b.com -> direct\nsuffix:cn -> direct\nkeyword:ads -> block\ngeosite:gfw -> proxy\ngeoip:cn -> direct\nip:10.0.0.0/8 -> direct\nport:53 -> direct\ndefault -> direct\n").unwrap();
        let x = rules_to_xray_rules(&r, &[]);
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

    fn resolved_rs(name: &str, with_file: bool, with_entries: bool) -> ResolvedRuleset {
        use crate::ruleset::{RsEntry, RsKind, RulesetFile, RulesetMatcher};
        let entries = vec![
            RsEntry { kind: RsKind::Suffix, value: "example.com".into() },
            RsEntry { kind: RsKind::Ip, value: "10.0.0.0/8".into() },
        ];
        ResolvedRuleset {
            name: name.into(),
            tag: crate::ruleset::ruleset_tag(name),
            file: with_file.then(|| RulesetFile { path: format!("/tmp/{name}.srs").into(), binary: true }),
            entries: with_entries.then(|| entries.clone()),
            matcher: with_entries.then(|| RulesetMatcher::from_entries(&entries)),
            entries_error: if with_entries { String::new() } else { "反编译失败".into() },
            unsupported: 0,
            xray_dropped: 0,
            warning: String::new(),
        }
    }

    /// 部分展开形态：可展开条目保留 + unsupported=25（geosite-cn.srs 形态）。
    fn resolved_rs_partial(name: &str) -> ResolvedRuleset {
        let mut rs = resolved_rs(name, true, true);
        rs.unsupported = 25;
        rs.warning = crate::ruleset::partial_expand_warning(25);
        rs
    }

    #[test]
    fn parse_ruleset_and_process_kinds() {
        let r = parse_rules("ruleset:cn-direct -> direct\nprocess:WeChat -> direct\nprocess:Google Chrome -> proxy\nprocess:chrome.exe -> proxy\ndefault -> proxy\n").unwrap();
        assert_eq!(r.rules[0].kind, RuleKind::Ruleset);
        assert_eq!(r.rules[0].value, "cn-direct");
        assert_eq!(r.rules[1].kind, RuleKind::Process);
        assert_eq!(r.rules[2].value, "Google Chrome", "进程名允许空格");
        assert_eq!(referenced_rulesets(&r), vec!["cn-direct".to_string()]);
        assert_eq!(process_rules(&r).len(), 3);
        // 非法规则集名与带路径进程名报错带行号
        assert!(parse_rules("ruleset:bad name -> direct\n").is_err());
        assert!(parse_rules("process:/usr/bin/foo -> direct\n").is_err());
        assert!(parse_rules("ruleset: -> direct\n").is_err());
    }

    #[test]
    fn process_name_normalize_and_variants() {
        assert_eq!(normalize_process_name("WeChat"), "wechat");
        assert_eq!(normalize_process_name("WeChat.exe"), "wechat");
        assert_eq!(normalize_process_name("/Applications/WeChat.app/Contents/MacOS/WeChat"), "wechat");
        assert_eq!(normalize_process_name("C:\\Program Files\\Tencent\\WeChat.exe"), "wechat");
        let v = process_name_variants("WeChat");
        assert!(v.contains(&"WeChat".to_string()) && v.contains(&"WeChat.exe".to_string()));
        assert!(v.contains(&"wechat".to_string()) && v.contains(&"wechat.exe".to_string()));
        let v = process_name_variants("chrome.exe");
        assert!(v.contains(&"chrome".to_string()) && v.contains(&"chrome.exe".to_string()));
    }

    #[test]
    fn eval_ruleset_rule() {
        let text = "ruleset:myset -> direct\nsuffix:other.com -> proxy\ndefault -> proxy\n";
        let r = effective_rules("rules", text);
        let sets = vec![resolved_rs("myset", true, true)];
        let ctx = RuleEvalCtx { rulesets: &sets, tun_active: false };
        // 域名命中规则集后缀 → 精确命中
        let h = evaluate_conn_rule_ctx(&r, CoreFlavor::Xray, &geo_all(), "rules", &tgt(Some("www.example.com"), None, Some(443)), Some("direct"), &ctx).unwrap();
        assert_eq!(h.description, "规则集 myset → 直连");
        assert!(!h.inferred);
        // IP 命中规则集 IP 条目
        let h = evaluate_conn_rule_ctx(&r, CoreFlavor::Xray, &geo_all(), "rules", &tgt(None, Some("10.3.3.3"), Some(443)), Some("direct"), &ctx).unwrap();
        assert_eq!(h.description, "规则集 myset → 直连");
        // 未命中落后续规则
        let h = evaluate_conn_rule_ctx(&r, CoreFlavor::Xray, &geo_all(), "rules", &tgt(Some("www.other.com"), None, Some(443)), Some("proxy"), &ctx).unwrap();
        assert_eq!(h.description, "域名后缀 other.com → 代理");
        // 规则集未下载（无文件）：规则不参与，落默认
        let sets = vec![resolved_rs("myset", false, false)];
        let ctx = RuleEvalCtx { rulesets: &sets, tun_active: false };
        let h = evaluate_conn_rule_ctx(&r, CoreFlavor::Xray, &geo_all(), "rules", &tgt(Some("www.example.com"), None, Some(443)), Some("proxy"), &ctx).unwrap();
        assert_eq!(h.description, "默认 → 代理");
        // 文件在但无条目可展开：Xray 生成跳过该规则，求值同口径剔除
        // （落默认 proxy 与实际 direct 矛盾 → None）；sing-box 原生引用文件，
        // 无匹配器只能 Maybe 靠出口收敛（推断）
        let sets = vec![resolved_rs("myset", true, false)];
        let ctx = RuleEvalCtx { rulesets: &sets, tun_active: false };
        assert!(
            evaluate_conn_rule_ctx(&r, CoreFlavor::Xray, &geo_all(), "rules", &tgt(Some("www.example.com"), None, Some(443)), Some("direct"), &ctx).is_none(),
            "Xray 模式下无条目可展开的规则集规则不参与分流"
        );
        let h = evaluate_conn_rule_ctx(&r, CoreFlavor::Singbox, &geo_all(), "rules", &tgt(Some("www.example.com"), None, Some(443)), Some("direct"), &ctx).unwrap();
        assert_eq!(h.description, "规则集 myset → 直连");
        assert!(h.inferred);
        // 部分展开（unsupported=25）：matcher 命中 → 精确 Hit
        let sets = vec![resolved_rs_partial("myset")];
        let ctx = RuleEvalCtx { rulesets: &sets, tun_active: false };
        let h = evaluate_conn_rule_ctx(&r, CoreFlavor::Xray, &geo_all(), "rules", &tgt(Some("www.example.com"), None, Some(443)), Some("direct"), &ctx).unwrap();
        assert_eq!(h.description, "规则集 myset → 直连");
        assert!(!h.inferred, "部分展开下 matcher 命中仍是精确命中");
        // 部分展开未命中：Xray 匹配器与展开同口径（可展开切片），未命中是
        // 确定未命中（落默认 proxy，与实际 direct 矛盾 → None），不给推断
        assert!(
            evaluate_conn_rule_ctx(&r, CoreFlavor::Xray, &geo_all(), "rules", &tgt(Some("nomatch.org"), None, Some(443)), Some("direct"), &ctx).is_none(),
            "Xray 部分展开未命中是确定未命中，不得给推断"
        );
        let h = evaluate_conn_rule_ctx(&r, CoreFlavor::Xray, &geo_all(), "rules", &tgt(Some("nomatch.org"), None, Some(443)), Some("proxy"), &ctx).unwrap();
        assert_eq!(h.description, "默认 → 代理");
        assert!(!h.inferred);
        let sets_full = vec![resolved_rs("myset", true, true)];
        let ctx_full = RuleEvalCtx { rulesets: &sets_full, tun_active: false };
        assert!(
            evaluate_conn_rule_ctx(&r, CoreFlavor::Xray, &geo_all(), "rules", &tgt(Some("nomatch.org"), None, Some(443)), Some("direct"), &ctx_full).is_none(),
            "完整展开未命中是确定未命中，不得给推断"
        );
        // sing-box 风味同口径：miss+partial → Maybe（原生 .srs 的正则条目可能命中）
        let h = evaluate_conn_rule_ctx(&r, CoreFlavor::Singbox, &geo_all(), "rules", &tgt(Some("nomatch.org"), None, Some(443)), Some("direct"), &ctx).unwrap();
        assert_eq!(h.description, "规则集 myset → 直连");
        assert!(h.inferred);
    }

    #[test]
    fn eval_process_rule_priority_and_tun_gate() {
        // 进程规则写在域名规则之后，但 TUN 下优先级更高（生成顺序前置）
        let text = "suffix:example.com -> proxy\nprocess:WeChat -> direct\ndefault -> proxy\n";
        let r = effective_rules("rules", text);
        let ctx_tun = RuleEvalCtx { rulesets: &[], tun_active: true };
        let h = evaluate_conn_rule_ctx(&r, CoreFlavor::Singbox, &geo_all(), "rules", &tgtp(Some("www.example.com"), "WeChat"), Some("direct"), &ctx_tun).unwrap();
        assert_eq!(h.description, "进程 WeChat → 直连", "进程规则应优先于域名规则");
        assert!(!h.inferred);
        // 大小写与 .exe 归一：Windows 形态 WeChat.exe 同样命中
        let h = evaluate_conn_rule_ctx(&r, CoreFlavor::Singbox, &geo_all(), "rules", &tgtp(Some("www.example.com"), "wechat.exe"), Some("direct"), &ctx_tun).unwrap();
        assert_eq!(h.description, "进程 WeChat → 直连");
        // 非 TUN：进程规则不参与，域名规则命中
        let ctx_off = RuleEvalCtx { rulesets: &[], tun_active: false };
        let h = evaluate_conn_rule_ctx(&r, CoreFlavor::Singbox, &geo_all(), "rules", &tgtp(Some("www.example.com"), "WeChat"), Some("proxy"), &ctx_off).unwrap();
        assert_eq!(h.description, "域名后缀 example.com → 代理");
        // Xray 风味永远不含进程规则
        let h = evaluate_conn_rule_ctx(&r, CoreFlavor::Xray, &geo_all(), "rules", &tgtp(Some("www.example.com"), "WeChat"), Some("proxy"), &ctx_tun).unwrap();
        assert_eq!(h.description, "域名后缀 example.com → 代理");
        // 其他进程不命中进程规则
        let h = evaluate_conn_rule_ctx(&r, CoreFlavor::Singbox, &geo_all(), "rules", &tgtp(Some("www.example.com"), "curl"), Some("proxy"), &ctx_tun).unwrap();
        assert_eq!(h.description, "域名后缀 example.com → 代理");
    }

    #[test]
    fn xray_ruleset_expansion_and_errors() {
        let r = parse_rules("ruleset:myset -> direct\nprocess:WeChat -> direct\nsuffix:cn -> direct\ndefault -> proxy\n").unwrap();
        let sets = vec![resolved_rs("myset", true, true)];
        let x = rules_to_xray_rules(&r, &sets);
        // 展开：域名组 + IP 组，process 跳过，suffix 保持位置
        assert_eq!(x.len(), 3, "{x:?}");
        assert_eq!(x[0]["domain"][0], "domain:example.com");
        assert_eq!(x[1]["ip"][0], "10.0.0.0/8");
        assert_eq!(x[2]["domain"][0], "domain:cn");
        assert!(xray_ruleset_warnings(&r, &sets).is_empty(), "完整展开无警告");
        // 无文件：跳过不报错，警告汇总不含它（守护启动日志另行明说）
        let sets = vec![resolved_rs("myset", false, false)];
        let x = rules_to_xray_rules(&r, &sets);
        assert_eq!(x.len(), 1);
        assert!(xray_ruleset_warnings(&r, &sets).is_empty());
        // 文件在但条目不可展开（反编译失败）：跳过该规则不阻断启动，警告明说原因
        let sets = vec![resolved_rs("myset", true, false)];
        let x = rules_to_xray_rules(&r, &sets);
        assert_eq!(x.len(), 1, "条目不可用时只剩 suffix 规则，生成不报错");
        let w = xray_ruleset_warnings(&r, &sets);
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("myset") && w[0].contains("反编译失败") && w[0].contains("不生效"), "{w:?}");
        // 部分展开（unsupported=25，有可展开条目）：生成成功，展开域名在内，不阻断启动
        let sets = vec![resolved_rs_partial("myset")];
        let x = rules_to_xray_rules(&r, &sets);
        assert_eq!(x.len(), 3, "{x:?}");
        assert_eq!(x[0]["domain"][0], "domain:example.com");
        assert_eq!(x[1]["ip"][0], "10.0.0.0/8");
        assert!(sets[0].is_partial() && sets[0].warning.contains("25 条条目 Xray 无法展开已跳过"));
        let w = xray_ruleset_warnings(&r, &sets);
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("25 条条目 Xray 无法展开已跳过"), "{w:?}");
        // 全部条目不支持（无可展开条目）：跳过规则不阻断启动，警告明说
        let mut all_bad = resolved_rs("myset", true, false);
        all_bad.unsupported = 25;
        all_bad.entries_error = crate::ruleset::all_unsupported_error(25);
        let x = rules_to_xray_rules(&r, std::slice::from_ref(&all_bad));
        assert_eq!(x.len(), 1, "全部不支持时跳过规则，生成不报错");
        let w = xray_ruleset_warnings(&r, &[all_bad]);
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("myset") && w[0].contains("无可展开条目"), "{w:?}");
        // 超上限：展开前 LIMIT 条不报错，警告明说跳过条数
        let mut big = resolved_rs("myset", true, true);
        big.xray_dropped = 7;
        let w = xray_ruleset_warnings(&r, &[big]);
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("跳过 7 条"), "{w:?}");
    }

    #[test]
    fn extract_process_rules_migration() {
        // 合法行抽出、其余逐字保留、注释与畸形行保留、重复归一化名保首条
        let text = "# 注释 process:Fake -> direct\nprocess:cloudflared.exe -> direct\nsuffix:example.com -> proxy\nprocess:Cloudflared -> block\nprocess: -> direct\ndefault -> proxy\n";
        let (kept, list) = extract_process_rules(text);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "cloudflared.exe");
        assert_eq!(list[0].outbound, "direct");
        assert!(kept.contains("# 注释 process:Fake -> direct"));
        assert!(kept.contains("suffix:example.com -> proxy"));
        assert!(kept.contains("process: -> direct"), "畸形行保留待报错: {kept}");
        assert!(!kept.contains("cloudflared.exe -> direct"));
        assert_eq!(process_rule_lines(text), vec![2, 4]);
    }

    #[test]
    fn validate_process_rules_checks() {
        let ok = vec![ProcessRule { name: "WeChat".into(), outbound: "direct".into() }];
        assert!(validate_process_rules(&ok, &[]).is_ok());
        let dup = vec![
            ProcessRule { name: "WeChat".into(), outbound: "direct".into() },
            ProcessRule { name: "wechat.exe".into(), outbound: "proxy".into() },
        ];
        assert!(validate_process_rules(&dup, &[]).is_err(), "归一化重名须拒");
        let bad_out = vec![ProcessRule { name: "WeChat".into(), outbound: "nope".into() }];
        assert!(validate_process_rules(&bad_out, &[]).is_err());
        assert!(validate_process_rules(&bad_out, &["nope".to_string()]).is_ok(), "已声明 ext 出口可指向");
    }
}
