//! 连接查看与流量统计的纯逻辑：计数器增量、sing-box 连接累计、
//! Xray access log 解析、clash /connections 映射、按时间聚合。
//!
//! 采样与落库在守护进程（main.rs + state.rs 的 traffic_samples 表），
//! 这里只放可单测的计算：核心计数器归零、连接关闭后字节不丢、
//! 聚合桶边界（本地午夜）等易错点都在这里钉死。

use serde_json::Value;
use std::collections::HashMap;

/// 单个计数器的增量：无基线（None）不计（不知道基线前的量，宁可少计不可多计）；
/// 计数回退视为核心重启归零，按新计数全额计（计数器只增不减，回退只可能是新进程）。
pub fn counter_delta(prev: Option<u64>, cur: u64) -> u64 {
    match prev {
        None => 0,
        Some(p) if cur >= p => cur - p,
        Some(_) => cur,
    }
}

/// 按节点维护上次计数，逐轮算增量。键 = 节点标识（identity_key 或 direct/block）。
#[derive(Default)]
pub struct NodeCounters {
    prev: HashMap<String, (u64, u64)>,
}

impl NodeCounters {
    /// 核心（重）启动时调用：已知节点基线置 0，首轮采样把启动后的流量全额计入；
    /// 未知节点（运行中途新出现的出站）首轮只记基线不计增量。
    pub fn reset_with_zero(&mut self, keys: &[String]) {
        self.prev.clear();
        for k in keys {
            self.prev.insert(k.clone(), (0, 0));
        }
    }

    /// 输入本轮各节点累计计数 (键, 显示名, 上行累计, 下行累计)，
    /// 输出增量非零的行 (键, 显示名, 上行增量, 下行增量)。
    /// 本轮没出现的节点保留旧基线（出站暂时消失再回来不重复计数）。
    pub fn apply(&mut self, cur: &[(String, String, u64, u64)]) -> Vec<(String, String, u64, u64)> {
        let mut out = Vec::new();
        for (key, name, up, down) in cur {
            let (pu, pd) = match self.prev.get(key) {
                Some(&(pu, pd)) => (Some(pu), Some(pd)),
                None => (None, None),
            };
            let du = counter_delta(pu, *up);
            let dd = counter_delta(pd, *down);
            self.prev.insert(key.clone(), (*up, *down));
            if du > 0 || dd > 0 {
                out.push((key.clone(), name.clone(), du, dd));
            }
        }
        out
    }
}

/// sing-box clash /connections 只给当前连接的字节，连接关闭后就消失。
/// ConnTracker 把消失连接的最后字节转入已关闭累计，使按节点累计单调不减，
/// 再交给 NodeCounters 算增量。
#[derive(Default)]
pub struct ConnTracker {
    /// 连接 id -> (节点键, 显示名, 上行, 下行)
    seen: HashMap<String, (String, String, u64, u64)>,
    /// 节点键 -> (显示名, 上行累计, 下行累计)（已关闭连接部分）
    closed: HashMap<String, (String, u64, u64)>,
}

impl ConnTracker {
    pub fn reset(&mut self) {
        self.seen.clear();
        self.closed.clear();
    }

    /// 输入本轮连接 (id, 节点键, 显示名, 上行, 下行)，输出各节点累计 (键, 名, 上, 下)。
    pub fn apply(&mut self, conns: &[(String, String, String, u64, u64)]) -> Vec<(String, String, u64, u64)> {
        let mut alive: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for (id, key, name, up, down) in conns {
            alive.insert(id.as_str());
            self.seen.insert(id.clone(), (key.clone(), name.clone(), *up, *down));
        }
        // 本轮消失的连接：最后字节并入已关闭累计
        let gone: Vec<String> = self.seen.keys().filter(|id| !alive.contains(id.as_str())).cloned().collect();
        for id in gone {
            if let Some((key, name, up, down)) = self.seen.remove(&id) {
                let e = self.closed.entry(key).or_insert((name, 0, 0));
                e.1 += up;
                e.2 += down;
            }
        }
        let mut totals: HashMap<String, (String, u64, u64)> = HashMap::new();
        for (key, (name, up, down)) in &self.closed {
            totals.insert(key.clone(), (name.clone(), *up, *down));
        }
        for (key, name, up, down) in self.seen.values() {
            let e = totals.entry(key.clone()).or_insert((name.clone(), 0, 0));
            e.1 += up;
            e.2 += down;
        }
        let mut out: Vec<(String, String, u64, u64)> = totals.into_iter().map(|(k, (n, u, d))| (k, n, u, d)).collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

/// clash /connections 的一条连接（守护进程再按 chains 尾巴映射到节点名）
#[derive(Clone, Debug, PartialEq)]
pub struct ClashConn {
    pub id: String,
    pub source: String,
    pub target: String,
    /// metadata.host：嗅探到的域名（可能为空串）。实测 sing-box 1.14 clash
    /// 在 sniff 后 host=域名、destinationIP=真实 IP，两者独立存在，
    /// 匹配 TUN 字节时两个形态都要留作键（只留一个会在域名/IP 形态不一致时零匹配）。
    pub host: String,
    /// metadata.destinationIP：目标 IP 字面量（可能为空串）
    pub dest_ip: String,
    /// metadata.destinationPort
    pub dest_port: Option<u16>,
    /// metadata.network：tcp | udp
    pub network: String,
    /// metadata.type：入站形态，如 "socks/socks"、"http/rule-http"、"tun/tun-in"
    pub inbound_type: String,
    /// metadata.process / processPath 的进程名（TUN 下有值，其余为空）
    pub process: String,
    /// clash rule 字段（sing-box 1.14 实测形态："final" /
    /// "inbound=rule-http domain_suffix=x => route(direct)"），可能为空
    pub rule: String,
    /// clash rulePayload 字段（sing-box 实测恒为空，保留透传）
    pub rule_payload: String,
    /// 出站链，尾巴是实际出口 tag（如 proxy-2 / direct）
    pub chains: Vec<String>,
    pub up: u64,
    pub down: u64,
    /// clash 给的 RFC3339 开始时间（原样透传给页面格式化）
    pub start: String,
}

/// 解析 clash /connections 响应体。字段缺失的连接跳过，不整表失败。
pub fn parse_clash_connection_list(v: &Value) -> Vec<ClashConn> {
    let mut out = Vec::new();
    let Some(conns) = v.get("connections").and_then(|c| c.as_array()) else { return out };
    for c in conns {
        let id = c.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
        if id.is_empty() {
            continue;
        }
        let md = c.get("metadata");
        let get = |k: &str| md.and_then(|m| m.get(k)).and_then(|x| x.as_str()).unwrap_or("");
        let source_ip = get("sourceIP");
        let source_port = get("sourcePort");
        let source = if source_port.is_empty() { source_ip.to_string() } else { format!("{source_ip}:{source_port}") };
        // host 是嗅探到的域名，可能为空串；空时用 destinationIP
        let host = get("host");
        let dest = if host.is_empty() { get("destinationIP") } else { host };
        let dest_port = get("destinationPort");
        let target = if dest_port.is_empty() { dest.to_string() } else { format!("{dest}:{dest_port}") };
        let chains: Vec<String> = c
            .get("chains")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default();
        // processPath 可能是全路径，取文件名作进程名（TUN 排除进程规则按名匹配）
        let process = {
            let p = get("process");
            if !p.is_empty() {
                p.to_string()
            } else {
                let pp = get("processPath");
                pp.rsplit(['/', '\\']).next().unwrap_or("").to_string()
            }
        };
        out.push(ClashConn {
            id,
            source,
            target,
            host: host.to_string(),
            dest_ip: get("destinationIP").to_string(),
            dest_port: dest_port.parse().ok(),
            network: get("network").to_string(),
            inbound_type: get("type").to_string(),
            process,
            rule: c.get("rule").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            rule_payload: c.get("rulePayload").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            chains,
            up: c.get("upload").and_then(|x| x.as_u64()).unwrap_or(0),
            down: c.get("download").and_then(|x| x.as_u64()).unwrap_or(0),
            start: c.get("start").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        });
    }
    out
}

/// Xray access log 的一条连接事件
#[derive(Clone, Debug, PartialEq)]
pub struct AccessEntry {
    /// 日志里的时间串（"2026/12/17 07:10:01.123456" 原样）
    pub time: String,
    pub source: String,
    /// tcp | udp
    pub network: String,
    pub target: String,
    pub inbound: String,
    pub outbound: String,
    /// accepted | rejected
    pub status: String,
}

/// 解析一行 Xray access log。真实格式（Xray 26.x）：
/// `2026/12/17 07:10:01.123456 from 127.0.0.1:52341 accepted tcp:example.com:443 [socks -> proxy]`
/// 内部连接可能没有 from 段。解析不了返回 None（core.log 里混着普通日志行）。
pub fn parse_xray_access_line(line: &str) -> Option<AccessEntry> {
    let line = line.trim();
    // 时间：前 19 字符形如 YYYY/MM/DD HH:MM:SS
    if line.len() < 20 || line.as_bytes().get(4) != Some(&b'/') || line.as_bytes().get(7) != Some(&b'/') {
        return None;
    }
    let time = line.get(..19)?.to_string();
    let rest = line.get(19..)?.trim_start();
    // 可选的小数秒（.123456）
    let rest = if rest.starts_with('.') {
        rest.trim_start_matches(|c: char| c == '.' || c.is_ascii_digit()).trim_start()
    } else {
        rest
    };
    let (source, rest) = if let Some(r) = rest.strip_prefix("from ") {
        let (src, r) = r.split_once(' ')?;
        (src.to_string(), r)
    } else {
        (String::new(), rest)
    };
    let (status, rest) = if let Some(r) = rest.strip_prefix("accepted ") {
        ("accepted", r)
    } else if let Some(r) = rest.strip_prefix("rejected ") {
        ("rejected", r)
    } else {
        return None;
    };
    // tcp:host:port 或 udp:host:port，后跟 " [inbound -> outbound]"；
    // http 入站的普通 HTTP 请求记绝对 URI（http://host:port/path）、CONNECT 请求
    // 记 authority 形式（//host:port），都归一成 tcp:host:port，
    // 否则这类连接在连接页整行缺失（系统代理模式下 HTTPS 连接全丢）
    let (target_part, route_part) = rest.split_once(" [")?;
    let (network, target) = if let Some(u) = target_part.strip_prefix("http://").or_else(|| target_part.strip_prefix("https://")) {
        let default_port = if target_part.starts_with("https://") { 443 } else { 80 };
        let hostport = u.split('/').next().unwrap_or("");
        let (host, port) = split_host_port(hostport);
        if host.is_empty() {
            return None;
        }
        ("tcp", format!("{}:{}", host, port.unwrap_or(default_port)))
    } else if let Some(authority) = target_part.strip_prefix("//") {
        // CONNECT authority 形式 //host:port（IPv6 为 //[..]:port，split_host_port 已处理）
        let hostport = authority.split('/').next().unwrap_or("");
        let (host, port) = split_host_port(hostport);
        if host.is_empty() {
            return None;
        }
        ("tcp", format!("{}:{}", host, port.unwrap_or(443)))
    } else {
        let (network, target) = target_part.split_once(':')?;
        if network != "tcp" && network != "udp" {
            return None;
        }
        (network, target.to_string())
    };
    let route = route_part.strip_suffix(']')?;
    let (inbound, outbound) = route.split_once(" -> ")?;
    Some(AccessEntry {
        time,
        source,
        network: network.to_string(),
        target,
        inbound: inbound.trim().to_string(),
        outbound: outbound.trim().to_string(),
        status: status.to_string(),
    })
}

/// 从 core.log 尾部文本提取最近 max 条连接事件（最新在前）。
pub fn parse_xray_access_tail(text: &str, max: usize) -> Vec<AccessEntry> {
    let mut out: Vec<AccessEntry> = text.lines().filter_map(parse_xray_access_line).collect();
    out.reverse();
    out.truncate(max);
    out
}

/// 民用历日期 -> 自 epoch 起的天数（Howard Hinnant days-from-civil，纯整数无时区概念）
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// 把年月日时分秒拼成「naive epoch 秒」（把墙钟当 UTC 算，只用于同源时间做差）
pub fn civil_naive_epoch(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64) -> i64 {
    days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s
}

/// 解析 Xray access log 时间串 "2026/12/17 07:10:01" -> naive epoch 秒。
/// Xray 用本机本地时间写日志、串里不带时区，所以只能得到 naive 值：
/// 与日志文件 mtime 的真 epoch 对照即可还原真 epoch（见 access_age_secs）。
pub fn parse_xray_time_naive_epoch(time: &str) -> Option<i64> {
    let (date, clock) = time.split_once(' ')?;
    let mut dit = date.split('/');
    let y: i64 = dit.next()?.parse().ok()?;
    let mo: i64 = dit.next()?.parse().ok()?;
    let d: i64 = dit.next()?.parse().ok()?;
    let mut cit = clock.split(':');
    let h: i64 = cit.next()?.parse().ok()?;
    let mi: i64 = cit.next()?.parse().ok()?;
    let s: i64 = cit.next()?.parse().ok()?;
    Some(civil_naive_epoch(y, mo, d, h, mi, s))
}

/// 解析 RFC3339 时间（如 sing-box clash 的 start "2026-12-17T07:10:01.123+08:00"）-> 真 epoch 秒
pub fn parse_rfc3339_epoch(s: &str) -> Option<i64> {
    let (date, rest) = s.split_once('T')?;
    let mut dit = date.split('-');
    let y: i64 = dit.next()?.parse().ok()?;
    let mo: i64 = dit.next()?.parse().ok()?;
    let d: i64 = dit.next()?.parse().ok()?;
    // 时区后缀：Z 或 ±HH:MM；无后缀按 UTC 处理
    let (clock, offset_secs) = if let Some(c) = rest.strip_suffix('Z') {
        (c, 0i64)
    } else if let Some(idx) = rest.rfind(['+', '-']) {
        if idx == 0 {
            return None;
        }
        let (c, off) = rest.split_at(idx);
        let sign = if off.starts_with('-') { -1 } else { 1 };
        let mut oit = off[1..].split(':');
        let oh: i64 = oit.next()?.parse().ok()?;
        let om: i64 = oit.next().and_then(|v| v.parse().ok()).unwrap_or(0);
        (c, sign * (oh * 3600 + om * 60))
    } else {
        (rest, 0i64)
    };
    let clock = clock.split('.').next()?;
    let mut cit = clock.split(':');
    let h: i64 = cit.next()?.parse().ok()?;
    let mi: i64 = cit.next()?.parse().ok()?;
    let sec: i64 = cit.next()?.parse().ok()?;
    Some(civil_naive_epoch(y, mo, d, h, mi, sec) - offset_secs)
}

/// Xray 连接事件的已持续秒数：entry 与日志尾最后一条事件同为 naive 本地时间，
/// 差值与时区无关；再加上日志文件 mtime 到现在的真时间差，即得年龄（误差在秒级）。
pub fn access_age_secs(entry_naive: i64, last_naive: i64, mtime_epoch: i64, now_epoch: i64) -> u64 {
    let age = (last_naive - entry_naive) + (now_epoch - mtime_epoch);
    age.max(0) as u64
}

/// 持续时长显示：<60s -> "12s"；<1h -> "3m05s"；>=1h -> "1h02m"（页面 JS 同规则）
pub fn format_duration_secs(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else {
        format!("{}h{:02}m", secs / 3600, (secs % 3600) / 60)
    }
}

/// 目标 host 是否是 IP 字面量（IPv4/IPv6，含方括号形）
pub fn is_ip_host(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h.parse::<std::net::IpAddr>().is_ok()
}

/// 从 "host:port"（IPv6 为 "[..]:port"）拆出 (host, port)
pub fn split_host_port(target: &str) -> (String, Option<u16>) {
    if let Some(rest) = target.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail.strip_prefix(':').and_then(|p| p.parse().ok());
            return (host.to_string(), port);
        }
    }
    match target.rsplit_once(':') {
        Some((host, p)) => (host.to_string(), p.parse().ok()),
        None => (target.to_string(), None),
    }
}

/// core.log 里一条 [Info] 隧道日志的嗅探目标（access 行目标为 IP 时的域名来源）
#[derive(Clone, Debug, PartialEq)]
pub struct InfoTunnel {
    pub naive_epoch: i64,
    pub network: String,
    pub domain: String,
    pub port: u16,
}

/// 解析一行 Xray [Info] 日志：
/// `2026/12/17 17:59:09.113361 [Info] [677704055] proxy/vmess/outbound: tunneling request to tcp:www.google.com:443 via host:443`
pub fn parse_xray_info_tunnel_line(line: &str) -> Option<InfoTunnel> {
    let line = line.trim();
    if line.len() < 20 || line.as_bytes().get(4) != Some(&b'/') {
        return None;
    }
    let naive_epoch = parse_xray_time_naive_epoch(line.get(..19)?)?;
    let idx = line.find("tunneling request to ")?;
    let rest = &line[idx + "tunneling request to ".len()..];
    let dest = rest.split_whitespace().next()?;
    let (network, target) = dest.split_once(':')?;
    if network != "tcp" && network != "udp" {
        return None;
    }
    let (host, port) = split_host_port(target);
    if host.is_empty() || is_ip_host(&host) {
        return None;
    }
    Some(InfoTunnel {
        naive_epoch,
        network: network.to_string(),
        domain: host,
        port: port?,
    })
}

/// 为一条 access 事件找嗅探域名：同网络、同目标端口、时间差 ≤2 秒，
/// 且候选域名唯一才采用（同秒多连接同端口时宁可保留 IP，不张冠李戴）。
pub fn sniffed_domain_for(entry: &AccessEntry, infos: &[InfoTunnel]) -> Option<String> {
    let entry_naive = parse_xray_time_naive_epoch(&entry.time)?;
    let (_, port) = split_host_port(&entry.target);
    let port = port?;
    let mut found: Option<&str> = None;
    for i in infos {
        if i.network == entry.network && i.port == port && (i.naive_epoch - entry_naive).abs() <= 2 {
            match found {
                None => found = Some(&i.domain),
                Some(d) if d != i.domain => return None,
                _ => {}
            }
        }
    }
    found.map(|d| d.to_string())
}

/// TUN 层一条连接的字节（sing-box clash /connections 解析后的精简形）。
/// hosts 双形态：嗅探域名（metadata.host）与目标 IP（destinationIP）都留作键——
/// Xray access 目标可能是域名也可能是 IP（取决于哪一侧先嗅探覆盖），
/// 只留一种形态会在形态不一致时整表零匹配（2.3.6 真机实证）。
#[derive(Clone, Debug, PartialEq)]
pub struct TunConnBytes {
    pub id: String,
    pub hosts: Vec<String>,
    pub port: Option<u16>,
    pub start_ts: Option<i64>,
    pub up: u64,
    pub down: u64,
    /// TUN 层识别的进程名（clash metadata.process/processPath，连接页进程列与
    /// Xray 链式模式进程规则求值用；非 TUN 连接为空）
    pub process: String,
}

/// TUN 字节匹配结果：字节 + TUN 层进程名（进程名供连接页显示与进程规则求值）
#[derive(Clone, Debug, PartialEq)]
pub struct TunConnMatch {
    pub up: u64,
    pub down: u64,
    pub process: String,
}

impl TunConnBytes {
    pub fn from_clash(c: &ClashConn) -> TunConnBytes {
        let mut hosts = Vec::new();
        for h in [&c.host, &c.dest_ip] {
            if !h.is_empty() && !hosts.contains(h) {
                hosts.push(h.clone());
            }
        }
        TunConnBytes {
            id: c.id.clone(),
            hosts,
            port: c.dest_port,
            start_ts: parse_rfc3339_epoch(&c.start),
            up: c.up,
            down: c.down,
            process: c.process.clone(),
        }
    }
}

/// 一条 Xray access 事件的匹配键：hosts 含嗅探域名与 IP 两种形态（任一命中即可）
#[derive(Clone, Debug, PartialEq)]
pub struct AccessConnRef {
    pub hosts: Vec<String>,
    pub port: Option<u16>,
    pub start_ts: Option<i64>,
}

/// host 归一：去方括号/尾点/小写；IP 字面量按 IpAddr 规范形输出
/// （IPv6 压缩/展开形态、IPv4-mapped IPv6 与纯 IPv4 统一），避免同 IP 不同写法对不上。
fn norm_host(h: &str) -> String {
    let t = h.trim().trim_start_matches('[').trim_end_matches(']').trim_end_matches('.');
    if let Ok(ip) = t.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => v4.to_string(),
                None => v6.to_string(),
            },
            v4 => v4.to_string(),
        };
    }
    t.to_lowercase()
}

/// TUN 字节匹配统计（页面 note 与日志的原因分类用）
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct TunMatchStats {
    /// 成功配对的 access 条数
    pub matched: usize,
    /// 参与匹配的 TUN 连接条数（活连接+缓存）
    pub clash_total: usize,
    /// 键（host 交集+端口）完全对不上的 access 条数
    pub key_miss: usize,
}

/// 把 TUN 层逐连接字节匹配到 Xray access 事件。
/// 主键 = 端口相容（任一未知放行）且 host 双形态有交集；时间只作同键多条时的
/// tiebreak（取开始时间差最小者，时间未知给大罚分但仍可配）——不再用硬时间窗否决：
/// access 事件多为已关闭连接、TUN 侧靠缓存保留最终字节，两边开始时间本应接近，
/// 硬窗只会把时间基准的小误差放大成整表零匹配。
/// access 按开始升序处理，每条 TUN 连接至多配一条 access（不串字节）。
/// 返回与 access 等长的 Vec（None=未匹配，字节未知不编造）与匹配统计。
pub fn match_tun_bytes(access: &[AccessConnRef], tun: &[TunConnBytes]) -> (Vec<Option<TunConnMatch>>, TunMatchStats) {
    let mut out: Vec<Option<TunConnMatch>> = vec![None; access.len()];
    let mut used = vec![false; tun.len()];
    let tun_hosts: Vec<Vec<String>> = tun
        .iter()
        .map(|t| t.hosts.iter().map(|h| norm_host(h)).filter(|h| !h.is_empty()).collect())
        .collect();
    let mut order: Vec<usize> = (0..access.len()).collect();
    order.sort_by_key(|&i| access[i].start_ts.unwrap_or(i64::MAX));
    let mut stats = TunMatchStats { matched: 0, clash_total: tun.len(), key_miss: 0 };
    for ai in order {
        let a = &access[ai];
        let a_hosts: Vec<String> = a.hosts.iter().map(|h| norm_host(h)).filter(|h| !h.is_empty()).collect();
        if a_hosts.is_empty() {
            stats.key_miss += 1;
            continue;
        }
        let mut best: Option<(i64, usize)> = None;
        let mut any_key = false;
        for (ti, t) in tun.iter().enumerate() {
            if let (Some(ap), Some(tp)) = (a.port, t.port) {
                if ap != tp {
                    continue;
                }
            }
            if !tun_hosts[ti].iter().any(|h| a_hosts.contains(h)) {
                continue;
            }
            any_key = true;
            if used[ti] {
                continue;
            }
            let dt = match (a.start_ts, t.start_ts) {
                (Some(x), Some(y)) => (x - y).abs(),
                _ => i64::MAX / 2,
            };
            if best.map(|(bd, _)| dt < bd).unwrap_or(true) {
                best = Some((dt, ti));
            }
        }
        if !any_key {
            stats.key_miss += 1;
        }
        if let Some((_, ti)) = best {
            used[ti] = true;
            out[ai] = Some(TunConnMatch { up: tun[ti].up, down: tun[ti].down, process: tun[ti].process.clone() });
            stats.matched += 1;
        }
    }
    (out, stats)
}

/// TUN 层连接字节缓存：clash /connections 只给活连接，连接一关字节就消失，
/// 而 Xray access 列表是最近事件（含已关闭）。缓存按 clash id 保留每条连接的
/// 最后字节与开始时间（默认 10 分钟），已关闭连接也能配上最终字节。
/// 有界：过期清理 + 条数上限（超限删最久未见）；核心停止时由守护 clear。
pub struct TunBytesCache {
    map: HashMap<String, (TunConnBytes, i64)>,
    retain_secs: i64,
    cap: usize,
}

impl Default for TunBytesCache {
    fn default() -> Self {
        TunBytesCache::new(600, 2000)
    }
}

impl TunBytesCache {
    pub fn new(retain_secs: i64, cap: usize) -> TunBytesCache {
        TunBytesCache { map: HashMap::new(), retain_secs, cap }
    }

    pub fn clear(&mut self) {
        self.map.clear();
    }

    /// 并入一轮 clash 快照：同 id 刷新字节与 last_seen（字节取较大值防回退），
    /// 随后清过期、压条数。
    pub fn update(&mut self, conns: &[ClashConn], now: i64) {
        for c in conns {
            let mut t = TunConnBytes::from_clash(c);
            if let Some((old, _)) = self.map.get(&c.id) {
                t.up = t.up.max(old.up);
                t.down = t.down.max(old.down);
                if t.start_ts.is_none() {
                    t.start_ts = old.start_ts;
                }
                if t.process.is_empty() {
                    t.process = old.process.clone();
                }
            }
            self.map.insert(c.id.clone(), (t, now));
        }
        self.map.retain(|_, (_, seen)| now - *seen <= self.retain_secs);
        if self.map.len() > self.cap {
            let mut by_seen: Vec<(i64, String)> = self.map.iter().map(|(k, (_, s))| (*s, k.clone())).collect();
            by_seen.sort();
            let excess = self.map.len() - self.cap;
            for (_, k) in by_seen.into_iter().take(excess) {
                self.map.remove(&k);
            }
        }
    }

    /// 当前可参与匹配的全部连接（活连接+保留期内的已关闭连接），顺带清过期。
    pub fn snapshot(&mut self, now: i64) -> Vec<TunConnBytes> {
        self.map.retain(|_, (_, seen)| now - *seen <= self.retain_secs);
        self.map.values().map(|(t, _)| t.clone()).collect()
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

/// 一条流量采样行（落库 traffic_samples 的一行）
#[derive(Clone, Debug, PartialEq)]
pub struct TrafficSample {
    pub ts: i64,
    pub node: String,
    pub name: String,
    pub up: u64,
    pub down: u64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum HistoryRange {
    Today,
    Days7,
    Days30,
}

impl HistoryRange {
    pub fn parse(s: &str) -> HistoryRange {
        match s {
            "7d" => HistoryRange::Days7,
            "30d" => HistoryRange::Days30,
            _ => HistoryRange::Today,
        }
    }
    pub fn days(self) -> i64 {
        match self {
            HistoryRange::Today => 1,
            HistoryRange::Days7 => 7,
            HistoryRange::Days30 => 30,
        }
    }
}

/// 本地日界：把 epoch 平移 utc_offset 后按天对齐，再平移回来。
fn local_day_start(ts: i64, utc_offset_secs: i64) -> i64 {
    let shifted = ts + utc_offset_secs;
    shifted - shifted.rem_euclid(86400) - utc_offset_secs
}

/// 范围起始 epoch（本地日界对齐）：today=今天 0 点，7d=6 天前 0 点，30d=29 天前 0 点。
pub fn range_start(range: HistoryRange, now: i64, utc_offset_secs: i64) -> i64 {
    local_day_start(now, utc_offset_secs) - (range.days() - 1) * 86400
}

pub struct Aggregated {
    pub total_up: u64,
    pub total_down: u64,
    /// (节点键, 显示名, 上, 下)，按上下行总和降序
    pub by_node: Vec<(String, String, u64, u64)>,
    /// (桶起始 epoch, 上, 下)：today 按小时 24 桶，7d/30d 按天
    pub series: Vec<(i64, u64, u64)>,
}

/// 聚合采样：范围外与未来时间的采样忽略；无采样的桶补 0（趋势线连续）。
pub fn aggregate(samples: &[TrafficSample], range: HistoryRange, now: i64, utc_offset_secs: i64) -> Aggregated {
    let start = range_start(range, now, utc_offset_secs);
    let bucket_secs: i64 = if range == HistoryRange::Today { 3600 } else { 86400 };
    let n_buckets = if range == HistoryRange::Today { 24 } else { range.days() as usize };
    let mut series: Vec<(i64, u64, u64)> = (0..n_buckets).map(|i| (start + i as i64 * bucket_secs, 0, 0)).collect();
    let mut by_node_map: HashMap<String, (String, u64, u64)> = HashMap::new();
    let (mut total_up, mut total_down) = (0u64, 0u64);
    for s in samples {
        if s.ts < start || s.ts > now {
            continue;
        }
        let idx = ((s.ts - start) / bucket_secs) as usize;
        if idx >= n_buckets {
            continue;
        }
        series[idx].1 += s.up;
        series[idx].2 += s.down;
        total_up += s.up;
        total_down += s.down;
        let e = by_node_map.entry(s.node.clone()).or_insert((s.name.clone(), 0, 0));
        e.0 = s.name.clone();
        e.1 += s.up;
        e.2 += s.down;
    }
    let mut by_node: Vec<(String, String, u64, u64)> = by_node_map.into_iter().map(|(k, (n, u, d))| (k, n, u, d)).collect();
    by_node.sort_by(|a, b| (b.2 + b.3).cmp(&(a.2 + a.3)).then_with(|| a.1.cmp(&b.1)));
    Aggregated { total_up, total_down, by_node, series }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tunb(id: &str, hosts: &[&str], port: u16, start: i64, up: u64, down: u64) -> TunConnBytes {
        TunConnBytes {
            id: id.into(),
            hosts: hosts.iter().map(|h| h.to_string()).collect(),
            port: Some(port),
            start_ts: Some(start),
            up,
            down,
            process: String::new(),
        }
    }

    fn mbytes(m: &Option<TunConnMatch>) -> Option<(u64, u64)> {
        m.as_ref().map(|x| (x.up, x.down))
    }

    #[test]
    fn match_tun_bytes_pairs_in_time_order() {
        // 同目标两条：按开始时间顺序配对，不串字节
        let access = vec![
            AccessConnRef { hosts: vec!["example.com".into()], port: Some(443), start_ts: Some(1000) },
            AccessConnRef { hosts: vec!["example.com".into()], port: Some(443), start_ts: Some(1010) },
        ];
        let tun = vec![tunb("t2", &["example.com"], 443, 1011, 20, 200), tunb("t1", &["example.com"], 443, 1001, 10, 100)];
        let (m, stats) = match_tun_bytes(&access, &tun);
        assert_eq!(mbytes(&m[0]), Some((10, 100)));
        assert_eq!(mbytes(&m[1]), Some((20, 200)));
        assert_eq!(stats.matched, 2);
        assert_eq!(stats.key_miss, 0);
    }

    #[test]
    fn match_tun_bytes_dual_hosts_and_no_hard_window() {
        // 域名 vs IP 靠双形态交集命中；时间差大不再否决（只作 tiebreak）；
        // 端口不同不配且计 key_miss
        let access = vec![
            AccessConnRef { hosts: vec!["www.google.com".into(), "142.250.1.1".into()], port: Some(443), start_ts: Some(1000) },
            AccessConnRef { hosts: vec!["a.com".into()], port: Some(443), start_ts: Some(1000) },
            AccessConnRef { hosts: vec!["b.com".into()], port: Some(80), start_ts: Some(1000) },
            AccessConnRef { hosts: vec!["c.com".into()], port: Some(443), start_ts: Some(1000) },
        ];
        let tun = vec![
            tunb("t1", &["142.250.1.1"], 443, 1005, 1, 2),
            tunb("t2", &["a.com"], 443, 2000, 3, 4),
            tunb("t3", &["b.com"], 443, 1000, 5, 6),
        ];
        let (m, stats) = match_tun_bytes(&access, &tun);
        assert_eq!(mbytes(&m[0]), Some((1, 2)));
        assert_eq!(mbytes(&m[1]), Some((3, 4))); // 差 1000 秒仍配（缓存场景），不再硬窗否决
        assert_eq!(m[2], None); // 端口 80 vs 443
        assert_eq!(m[3], None); // 无此目标
        assert_eq!(stats.matched, 2);
        assert_eq!(stats.clash_total, 3);
        assert_eq!(stats.key_miss, 2);
    }

    #[test]
    fn match_tun_bytes_real_clash_shapes() {
        // 真实形态夹具（本地 sing-box 1.14 实测 /connections 结构）：
        // host=嗅探域名、destinationIP=真实 IP、start 为 UTC Z 或 +08:00、IPv6 目标、UDP DNS
        let v = json!({
            "connections": [
                {"id": "c1", "upload": 700, "download": 1878, "start": "2026-12-17T16:29:14.513642507Z",
                 "chains": ["socks-out"],
                 "metadata": {"network": "tcp", "type": "tun/tun-in", "sourceIP": "172.19.0.1", "sourcePort": "43274",
                              "destinationIP": "140.82.114.6", "destinationPort": "443", "host": "api.github.com", "processPath": "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking"}},
                {"id": "c2", "upload": 60, "download": 120, "start": "2026-12-18T00:29:15+08:00",
                 "chains": ["socks-out"],
                 "metadata": {"network": "udp", "type": "tun/tun-in", "sourceIP": "172.19.0.1", "sourcePort": "53000",
                              "destinationIP": "8.8.8.8", "destinationPort": "53", "host": ""}},
                {"id": "c3", "upload": 10, "download": 20, "start": "2026-12-18T00:29:16+08:00",
                 "chains": ["direct"],
                 "metadata": {"network": "tcp", "type": "tun/tun-in", "sourceIP": "172.19.0.1", "sourcePort": "53001",
                              "destinationIP": "2001:4860:4829:400::", "destinationPort": "443", "host": ""}}
            ]
        });
        let conns = parse_clash_connection_list(&v);
        assert_eq!(conns.len(), 3);
        assert_eq!(conns[0].host, "api.github.com");
        assert_eq!(conns[0].dest_ip, "140.82.114.6");
        assert_eq!(conns[0].dest_port, Some(443));
        // Z 与 +08:00 同一时刻解析一致
        assert_eq!(parse_rfc3339_epoch(&conns[0].start), parse_rfc3339_epoch("2026-12-18T00:29:14+08:00"));
        let tun: Vec<TunConnBytes> = conns.iter().map(TunConnBytes::from_clash).collect();
        assert_eq!(tun[0].hosts, vec!["api.github.com".to_string(), "140.82.114.6".to_string()]);
        let t0 = tun[0].start_ts.unwrap();
        let access = vec![
            // Xray 侧目标已是域名（嗅探覆盖）：靠 clash host 命中
            AccessConnRef { hosts: vec!["api.github.com".into()], port: Some(443), start_ts: Some(t0 + 1) },
            // Xray 侧目标是 IP、嗅探域名歧义被放弃：靠 destinationIP 命中
            AccessConnRef { hosts: vec!["140.82.114.6".into()], port: Some(443), start_ts: Some(t0 + 2) },
            // UDP DNS：IP 命中
            AccessConnRef { hosts: vec!["8.8.8.8".into()], port: Some(53), start_ts: Some(t0 + 1) },
            // IPv6：access 侧带方括号的展开形，归一后命中
            AccessConnRef { hosts: vec!["2001:4860:4829:0400:0000:0000:0000:0000".into()], port: Some(443), start_ts: Some(t0 + 2) },
        ];
        let (m, stats) = match_tun_bytes(&access, &tun);
        assert_eq!(mbytes(&m[0]), Some((700, 1878)));
        // TUN 层进程名随匹配带出（processPath 取文件名）：连接页进程列与进程规则求值靠它
        assert_eq!(m[0].as_ref().unwrap().process, "com.apple.WebKit.Networking");
        assert_eq!(m[1], None); // c1 已被 access[0] 占用，不串字节
        assert_eq!(mbytes(&m[2]), Some((60, 120)));
        assert_eq!(mbytes(&m[3]), Some((10, 20)));
        assert_eq!(stats.matched, 3);
    }

    #[test]
    fn tun_bytes_cache_closed_conn_and_bounds() {
        let mk = |id: &str, up: u64, down: u64| ClashConn {
            id: id.into(),
            source: String::new(),
            target: "api.github.com:443".into(),
            host: "api.github.com".into(),
            dest_ip: "140.82.114.6".into(),
            dest_port: Some(443),
            network: "tcp".into(),
            inbound_type: "tun/tun-in".into(),
            process: String::new(),
            rule: String::new(),
            rule_payload: String::new(),
            chains: vec![],
            up,
            down,
            start: "2026-12-18T00:29:14+08:00".into(),
        };
        let mut cache = TunBytesCache::new(600, 3);
        cache.update(&[mk("c1", 100, 200), mk("c2", 1, 2)], 1000);
        // c1 关闭（下一轮快照里消失）、c2 字节继续涨：c1 最终字节保留
        cache.update(&[mk("c2", 5, 9)], 1010);
        let snap = cache.snapshot(1010);
        assert_eq!(snap.len(), 2);
        let access = vec![AccessConnRef { hosts: vec!["api.github.com".into()], port: Some(443), start_ts: Some(1797524954) }];
        let (m, _) = match_tun_bytes(&access, &snap);
        assert!(m[0].is_some()); // 已关闭连接靠缓存命中
        // 过期清理：600 秒后全清
        assert!(cache.snapshot(1010 + 601).is_empty());
        // 条数上限：cap=3，塞 5 条只留最近 3 条
        let mut cache = TunBytesCache::new(600, 3);
        for i in 0..5 {
            cache.update(&[mk(&format!("x{i}"), i, i)], 2000 + i as i64);
        }
        assert_eq!(cache.len(), 3);
        // clear 后为空（核心停止语义）
        cache.clear();
        assert!(cache.is_empty());
    }

    #[test]
    fn counter_delta_reset_and_baseline() {
        assert_eq!(counter_delta(None, 100), 0);
        assert_eq!(counter_delta(Some(100), 250), 150);
        assert_eq!(counter_delta(Some(100), 100), 0);
        // 核心重启计数归零：按新计数全额计，不出负数
        assert_eq!(counter_delta(Some(1000), 30), 30);
    }

    #[test]
    fn node_counters_apply() {
        let mut nc = NodeCounters::default();
        nc.reset_with_zero(&["a".into()]);
        // a 基线 0 全额计；b 无基线只记账不计
        let out = nc.apply(&[("a".into(), "A".into(), 100, 200), ("b".into(), "B".into(), 50, 60)]);
        assert_eq!(out, vec![("a".to_string(), "A".to_string(), 100, 200)]);
        // 第二轮：a 增量，b 开始计增量
        let out = nc.apply(&[("a".into(), "A".into(), 150, 260), ("b".into(), "B".into(), 70, 60)]);
        assert_eq!(out, vec![("a".to_string(), "A".to_string(), 50, 60), ("b".to_string(), "B".to_string(), 20, 0)]);
        // a 计数归零（核心重启）：按新计数计
        let out = nc.apply(&[("a".into(), "A".into(), 10, 5)]);
        assert_eq!(out, vec![("a".to_string(), "A".to_string(), 10, 5)]);
        // 无变化不产行
        let out = nc.apply(&[("a".into(), "A".into(), 10, 5)]);
        assert!(out.is_empty());
    }

    #[test]
    fn conn_tracker_closed_connections_keep_bytes() {
        let mut ct = ConnTracker::default();
        let out = ct.apply(&[
            ("c1".into(), "n1".into(), "节点1".into(), 100, 200),
            ("c2".into(), "n1".into(), "节点1".into(), 10, 20),
        ]);
        assert_eq!(out, vec![("n1".to_string(), "节点1".to_string(), 110, 220)]);
        // c1 关闭、c2 继续涨：累计不回退
        let out = ct.apply(&[("c2".into(), "n1".into(), "节点1".into(), 30, 50)]);
        assert_eq!(out, vec![("n1".to_string(), "节点1".to_string(), 130, 250)]);
        // 全部关闭：累计保留
        let out = ct.apply(&[]);
        assert_eq!(out, vec![("n1".to_string(), "节点1".to_string(), 130, 250)]);
        ct.reset();
        assert!(ct.apply(&[]).is_empty());
    }

    #[test]
    fn clash_connection_list_mapping() {
        let v = json!({
            "downloadTotal": 5000, "uploadTotal": 1000,
            "connections": [
                {"id": "a1", "upload": 10, "download": 20, "start": "2026-12-17T07:00:00+08:00",
                 "chains": ["proxy", "proxy-2"], "rule": "inbound=rule-http domain_suffix=example.com => route(proxy)", "rulePayload": "",
                 "metadata": {"network": "tcp", "type": "http/rule-http", "sourceIP": "127.0.0.1", "sourcePort": "52341", "host": "example.com", "destinationIP": "93.184.216.34", "destinationPort": "443", "processPath": "/Applications/Safari.app/Contents/MacOS/Safari"}},
                {"id": "a2", "upload": 1, "download": 2, "start": "",
                 "chains": ["direct"],
                 "metadata": {"sourceIP": "192.168.1.9", "sourcePort": "1000", "host": "", "destinationIP": "1.2.3.4", "destinationPort": "53"}},
                {"upload": 9, "download": 9, "metadata": {}}
            ]
        });
        let list = parse_clash_connection_list(&v);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].source, "127.0.0.1:52341");
        assert_eq!(list[0].target, "example.com:443");
        assert_eq!(list[0].chains.last().map(|s| s.as_str()), Some("proxy-2"));
        // rule / 入站类型 / 进程名（processPath 取文件名）
        assert_eq!(list[0].rule, "inbound=rule-http domain_suffix=example.com => route(proxy)");
        assert_eq!(list[0].inbound_type, "http/rule-http");
        assert_eq!(list[0].network, "tcp");
        assert_eq!(list[0].process, "Safari");
        assert_eq!(list[1].rule, "");
        // host 为空用 destinationIP
        assert_eq!(list[1].target, "1.2.3.4:53");
        assert!(parse_clash_connection_list(&json!({})).is_empty());
    }

    #[test]
    fn xray_access_parse() {
        let e = parse_xray_access_line("2026/12/17 07:10:01.123456 from 127.0.0.1:52341 accepted tcp:example.com:443 [socks -> proxy]").unwrap();
        assert_eq!(e.time, "2026/12/17 07:10:01");
        assert_eq!(e.source, "127.0.0.1:52341");
        assert_eq!(e.network, "tcp");
        assert_eq!(e.target, "example.com:443");
        assert_eq!(e.inbound, "socks");
        assert_eq!(e.outbound, "proxy");
        assert_eq!(e.status, "accepted");
        // http 入站普通 HTTP 请求的绝对 URI 形态（实测 Xray access 日志）
        let e = parse_xray_access_line("2026/12/18 00:59:03.243462 from 127.0.0.1:44232 accepted http://ads.example.com:18080/ [rule-http -> block]").unwrap();
        assert_eq!(e.network, "tcp");
        assert_eq!(e.target, "ads.example.com:18080");
        assert_eq!(e.inbound, "rule-http");
        assert_eq!(e.outbound, "block");
        let e = parse_xray_access_line("2026/12/18 00:59:03 accepted http://example.com/path?q=1 [rule-http -> direct]").unwrap();
        assert_eq!(e.target, "example.com:80");
        // http 入站 CONNECT 请求的 authority 形态（实测 Xray access 日志）：//host:port
        let e = parse_xray_access_line("2026/12/19 12:03:13.332564 from 127.0.0.1:53468 accepted //www.baidu.com:443 [rule-http -> direct]").unwrap();
        assert_eq!(e.network, "tcp");
        assert_eq!(e.target, "www.baidu.com:443");
        assert_eq!(e.inbound, "rule-http");
        assert_eq!(e.outbound, "direct");
        let e = parse_xray_access_line("2026/12/19 12:03:14.1 from 127.0.0.1:53470 accepted //www.google.com:443 [rule-http -> proxy-1]").unwrap();
        assert_eq!(e.target, "www.google.com:443");
        assert_eq!(e.outbound, "proxy-1");
        // CONNECT IPv6 authority 形式 //[..]:port
        let e = parse_xray_access_line("2026/12/19 12:03:15 from 127.0.0.1:53471 accepted //[2409:8c20::1]:443 [http-in -> direct]").unwrap();
        assert_eq!(e.network, "tcp");
        assert_eq!(e.target, "2409:8c20::1:443");
        assert_eq!(e.inbound, "http-in");
        // 无 from 段、无小数秒
        let e = parse_xray_access_line("2026/12/17 07:10:02 accepted udp:8.8.8.8:53 [tun-in -> direct]").unwrap();
        assert_eq!(e.source, "");
        assert_eq!(e.network, "udp");
        assert_eq!(e.outbound, "direct");
        // rejected
        let e = parse_xray_access_line("2026/12/17 07:10:03.1 from 10.0.0.2:9 rejected tcp:ads.example:80 [rule-http -> block]").unwrap();
        assert_eq!(e.status, "rejected");
        // 普通日志行与垃圾行不误报
        assert!(parse_xray_access_line("2026/12/17 07:10:04.123456 [Info] transport/internet: listening").is_none());
        assert!(parse_xray_access_line("garbage").is_none());
        assert!(parse_xray_access_line("").is_none());
    }

    #[test]
    fn conn_time_and_duration() {
        // naive epoch：2026-12-17 07:10:01 当 UTC 算 = 1797491401
        assert_eq!(parse_xray_time_naive_epoch("2026/12/17 07:10:01"), Some(1797491401));
        assert!(parse_xray_time_naive_epoch("garbage").is_none());
        // RFC3339 带 +08:00：同一墙钟真 epoch 小 8 小时
        assert_eq!(parse_rfc3339_epoch("2026-12-17T07:10:01.123+08:00"), Some(1797491401 - 8 * 3600));
        assert_eq!(parse_rfc3339_epoch("2026-12-17T07:10:01Z"), Some(1797491401));
        assert_eq!(parse_rfc3339_epoch("2026-12-17T07:10:01-05:00"), Some(1797491401 + 5 * 3600));
        assert!(parse_rfc3339_epoch("").is_none());
        // 年龄：事件比尾条早 90 秒，mtime 距今 5 秒 -> 95 秒；未来事件钳 0
        assert_eq!(access_age_secs(1000, 1090, 5000, 5005), 95);
        assert_eq!(access_age_secs(2000, 1090, 5000, 5005), 0);
        // 时长格式与页面 JS 同规则
        assert_eq!(format_duration_secs(0), "0s");
        assert_eq!(format_duration_secs(12), "12s");
        assert_eq!(format_duration_secs(185), "3m05s");
        assert_eq!(format_duration_secs(3599), "59m59s");
        assert_eq!(format_duration_secs(3720), "1h02m");
        assert_eq!(format_duration_secs(90061), "25h01m");
    }

    #[test]
    fn sniffed_domain_matching() {
        assert!(is_ip_host("17.248.216.67"));
        assert!(is_ip_host("[2403:300::1]"));
        assert!(!is_ip_host("www.google.com"));
        assert_eq!(split_host_port("www.google.com:443"), ("www.google.com".into(), Some(443)));
        assert_eq!(split_host_port("[2403:300::1]:443"), ("2403:300::1".into(), Some(443)));
        let info = parse_xray_info_tunnel_line(
            "2026/12/17 17:59:09.113361 [Info] [677704055] proxy/vmess/outbound: tunneling request to tcp:www.google.com:443 via sapvpn.example:443",
        )
        .unwrap();
        assert_eq!(info.domain, "www.google.com");
        assert_eq!(info.port, 443);
        assert_eq!(info.network, "tcp");
        // 目标本身是 IP 的 info 行不算嗅探域名；普通行不误报
        assert!(parse_xray_info_tunnel_line("2026/12/17 17:59:09 [Info] proxy: tunneling request to tcp:8.8.8.8:53 via x:53").is_none());
        assert!(parse_xray_info_tunnel_line("2026/12/17 17:59:09 [Info] transport: listening").is_none());
        let entry = parse_xray_access_line("2026/12/17 17:59:10 from 127.0.0.1:58794 accepted tcp:17.248.216.67:443 [socks -> proxy]").unwrap();
        assert_eq!(sniffed_domain_for(&entry, std::slice::from_ref(&info)).as_deref(), Some("www.google.com"));
        // 同窗出现第二个不同域名 -> 歧义，放弃
        let info2 = InfoTunnel { domain: "other.example".into(), ..info.clone() };
        assert!(sniffed_domain_for(&entry, &[info.clone(), info2]).is_none());
        // 时间差超 2 秒 / 端口不同 -> 不匹配
        let late = InfoTunnel { naive_epoch: info.naive_epoch + 10, ..info.clone() };
        assert!(sniffed_domain_for(&entry, &[late]).is_none());
        let other_port = InfoTunnel { port: 8443, ..info };
        assert!(sniffed_domain_for(&entry, &[other_port]).is_none());
    }

    #[test]
    fn xray_access_tail_newest_first_capped() {
        let text = "2026/12/17 07:10:01 from 1.1.1.1:1 accepted tcp:a.com:443 [socks -> proxy]\nnoise line\n2026/12/17 07:10:02 from 1.1.1.1:2 accepted tcp:b.com:443 [socks -> proxy-1]\n2026/12/17 07:10:03 from 1.1.1.1:3 accepted tcp:c.com:443 [socks -> direct]\n";
        let out = parse_xray_access_tail(text, 2);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].target, "c.com:443");
        assert_eq!(out[1].target, "b.com:443");
    }

    fn sample(ts: i64, node: &str, up: u64, down: u64) -> TrafficSample {
        TrafficSample { ts, node: node.into(), name: node.into(), up, down }
    }

    #[test]
    fn aggregate_today_buckets_local_midnight() {
        // UTC+8：本地 2026-12-17 00:30 = epoch 1797438600（UTC 12-16 16:30）
        let offset = 8 * 3600;
        let now = 1797438600 + 3600; // 本地 01:30
        let start = range_start(HistoryRange::Today, now, offset);
        assert_eq!(start, 1797436800); // 本地 00:00
        let samples = vec![
            sample(start - 60, "n1", 999, 999),      // 昨天，不计
            sample(start + 60, "n1", 10, 20),        // 0 点桶
            sample(start + 3600 + 5, "n1", 1, 2),    // 1 点桶
            sample(start + 3600 + 6, "n2", 3, 4),
            sample(now + 60, "n1", 777, 777),        // 未来，不计
        ];
        let agg = aggregate(&samples, HistoryRange::Today, now, offset);
        assert_eq!(agg.series.len(), 24);
        assert_eq!(agg.series[0], (start, 10, 20));
        assert_eq!(agg.series[1], (start + 3600, 4, 6));
        assert_eq!(agg.series[2].1, 0);
        assert_eq!(agg.total_up, 14);
        assert_eq!(agg.total_down, 26);
        assert_eq!(agg.by_node[0].0, "n1");
        assert_eq!(agg.by_node[0].2, 11);
    }

    #[test]
    fn aggregate_7d_daily_buckets() {
        let offset = 8 * 3600;
        let now = 1797438600 + 3600;
        let start = range_start(HistoryRange::Days7, now, offset);
        assert_eq!(start, 1797436800 - 6 * 86400);
        let samples = vec![sample(start + 100, "n1", 5, 5), sample(start + 6 * 86400 + 100, "n1", 7, 7)];
        let agg = aggregate(&samples, HistoryRange::Days7, now, offset);
        assert_eq!(agg.series.len(), 7);
        assert_eq!(agg.series[0].1, 5);
        assert_eq!(agg.series[6].1, 7);
        assert_eq!(agg.total_up, 12);
    }
}
