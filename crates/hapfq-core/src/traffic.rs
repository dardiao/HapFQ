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
        out.push(ClashConn {
            id,
            source,
            target,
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
    // tcp:host:port 或 udp:host:port，后跟 " [inbound -> outbound]"
    let (target_part, route_part) = rest.split_once(" [")?;
    let (network, target) = target_part.split_once(':')?;
    if network != "tcp" && network != "udp" {
        return None;
    }
    let route = route_part.strip_suffix(']')?;
    let (inbound, outbound) = route.split_once(" -> ")?;
    Some(AccessEntry {
        time,
        source,
        network: network.to_string(),
        target: target.to_string(),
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
    fn days(self) -> i64 {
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
                 "chains": ["proxy", "proxy-2"],
                 "metadata": {"sourceIP": "127.0.0.1", "sourcePort": "52341", "host": "example.com", "destinationIP": "93.184.216.34", "destinationPort": "443"}},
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
