//! HapFQ daemon：axum HTTP 服务 + 核心进程管理。
//! 响应信封：成功 {ok:true, data}，失败 {ok:false, error}。
//! 覆盖主链路：账户/登录、导入、状态、连接、双核心启停
//! （Xray + sing-box 按协议自动选，sing-box 缺失时自动下载）、TCPing/真测速、
//! 设置/端口、分流规则、分组（outbounds）、订阅自动更新、macOS 系统代理、TUN、日志。

use axum::{
    extract::{ConnectInfo, Query, Request, State as AxState},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use rand::RngCore;
use hapfq_core::{
    core_mgr::{observatory_pick, parse_observatory_log, CoreManager},
    netroute::{apply_github_mirror, curl_proxy_args, is_mirrorable_github_url, mirror_candidates_multi, normalize_github_mirrors, parse_github_mirrors, rank_download_routes, route_display_label, RouteKind, RouteProbe, ROUTE_DIRECT_ID, ROUTE_PROXY_ID},
    node::{Node, Protocol},
    rules::{pac_is_custom, parse_ext_outbounds, parse_rules, preset_for_mode, preset_rules},
    selfupdate::{asset_url_allowed, parse_release_assets, sanitize_asset_name, select_asset, update_transition, validate_installer_path, verify_asset, ReleaseAsset, UpdateEvent, UpdatePhase},
    setting::{Ports, Setting},
    singbox_gen::CLASH_API_PORT,
    state::{data_dir, load_state, save_state, Account, OutboundGroup, State, Subscription},
    subscription::{dedupe_nodes, filter_nodes, parse_subscription_report},
    xray_gen::stats_api_port,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::sync::Mutex;

mod helper;
mod tray_client;
/// 3.0.0-alpha webview 窗口（托盘进程内嵌）：仅 macOS/Windows 编译，
/// Linux 不拉 wry（webkit2gtk），托盘子命令在 Linux 本就空实现
#[cfg(any(target_os = "macos", target_os = "windows"))]
mod app_window;
/// macOS 27 菜单图片正道修复实验（swizzle setImage:）：仅 macOS
#[cfg(target_os = "macos")]
mod menu_imgvis;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const UI: &str = include_str!("ui.html");
/// 网页图标（2.6.6）：从 assets/logo.webp 同一源图生成，圆角外全透明；
/// 走静态路由而非 data-URI 内嵌（Safari 不认 data-URI favicon 会回退域名首字符）。
const FAVICON_ICO: &[u8] = include_bytes!("../../../assets/hapfq.ico");
const FAVICON_PNG: &[u8] = include_bytes!("../../../assets/favicon.png");
const APPLE_TOUCH_ICON_PNG: &[u8] = include_bytes!("../../../assets/apple-touch-icon.png");
const APP_REPO: &str = "dardiao/HapFQ";
const APP_RELEASE_URL: &str = "https://github.com/dardiao/HapFQ/releases/latest";

/// 解析守护监听地址：返回 (地址, 是否由 HAPFQ_ADDR 决定, HAPFQ_ADDR 不合法时的错误说明)。
/// HAPFQ_ADDR 必须能解析为 SocketAddr 且端口非 0；不合法时回退
/// 127.0.0.1:{ui_port}（存档页面口，默认 1949）
/// 并带回错误说明（调用方记守护日志），绝不 panic、绝不按坏地址硬绑。
fn resolve_bind_addr(env_addr: Option<&str>, allow_lan_ui: bool, ui_port: u16) -> (String, bool, Option<String>) {
    match env_addr.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        Some(a) => match a.parse::<SocketAddr>() {
            Ok(sa) if sa.port() != 0 => (a.to_string(), true, None),
            Ok(_) => (format!("127.0.0.1:{ui_port}"), false, Some(format!("HAPFQ_ADDR={a} 端口为 0"))),
            Err(e) => (format!("127.0.0.1:{ui_port}"), false, Some(format!("HAPFQ_ADDR={a} 不是合法的 IP:端口（{e}）"))),
        },
        None if allow_lan_ui => (format!("0.0.0.0:{ui_port}"), false, None),
        None => (format!("127.0.0.1:{ui_port}"), false, None),
    }
}

/// 监听地址是否为局域网可见（非回环）：解析失败按局域网处理（保守提示重启）。
fn bind_is_lan(addr: &str) -> bool {
    match addr.parse::<SocketAddr>() {
        Ok(sa) => !sa.ip().is_loopback(),
        Err(_) => true,
    }
}

/// 首次注册只允许本机来源：局域网开关打开时也一样，防别人抢注第一个账号。
fn registration_allowed(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.to_ipv4_mapped().map(|v4| v4.is_loopback()).unwrap_or(false),
    }
}

/// 定时真测速是否到期：间隔 0=关；从未测过（last=0）视为到期（开启后先测一轮）。
fn speedtest_due(interval_hours: i64, last_finished: i64, now: i64) -> bool {
    interval_hours > 0 && (last_finished <= 0 || now - last_finished >= interval_hours * 3600)
}

/// 本体版本检查是否到期：成功后 24 小时一次；失败后 1 小时才可重试（短退避，
/// 不因一次网络故障把下一次检查推迟整整一天）；从未成功视为到期；
/// 时间戳在未来（系统时钟回拨）一律视为到期，避免检查被永久冻结。
fn update_check_due(last_success: i64, last_attempt: i64, now: i64, success_interval_secs: i64) -> bool {
    let success_due = last_success <= 0 || last_success > now || now - last_success >= success_interval_secs;
    let attempt_ok = last_attempt <= 0 || last_attempt > now || now - last_attempt >= 3600;
    success_due && attempt_ok
}

/// 解析语义化版本：容忍 v 前缀与构建元数据（+...）；预发布后缀按点拆分。
fn parse_semver(s: &str) -> Option<(u64, u64, u64, Vec<String>)> {
    let s = s.trim().trim_start_matches('v').trim_start_matches('V');
    let s = s.split('+').next()?;
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, p.split('.').map(|x| x.to_string()).collect::<Vec<_>>()),
        None => (s, Vec::new()),
    };
    let mut it = core.split('.');
    let major: u64 = it.next()?.parse().ok()?;
    let minor: u64 = it.next().unwrap_or("0").parse().ok()?;
    let patch: u64 = it.next().unwrap_or("0").parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    Some((major, minor, patch, pre))
}

/// latest 是否比 current 新（语义化比较：正式版 > 同号预发布；预发布逐段比，数字段按数值）。
fn version_newer(latest: &str, current: &str) -> bool {
    let (Some(l), Some(c)) = (parse_semver(latest), parse_semver(current)) else { return false };
    if (l.0, l.1, l.2) != (c.0, c.1, c.2) {
        return (l.0, l.1, l.2) > (c.0, c.1, c.2);
    }
    match (l.3.is_empty(), c.3.is_empty()) {
        (true, false) => true,
        (false, true) => false,
        (true, true) => false,
        (false, false) => {
            for i in 0..l.3.len().max(c.3.len()) {
                let (a, b) = (l.3.get(i), c.3.get(i));
                match (a, b) {
                    (None, Some(_)) => return false,
                    (Some(_), None) => return true,
                    (Some(a), Some(b)) => {
                        let ord = match (a.parse::<u64>(), b.parse::<u64>()) {
                            (Ok(x), Ok(y)) => x.cmp(&y),
                            (Ok(_), Err(_)) => std::cmp::Ordering::Less,
                            (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
                            (Err(_), Err(_)) => a.cmp(b),
                        };
                        if ord != std::cmp::Ordering::Equal {
                            return ord == std::cmp::Ordering::Greater;
                        }
                    }
                    (None, None) => break,
                }
            }
            false
        }
    }
}

/// ASCII 大小写不敏感查找：按字节扫描、只折叠 ASCII 大小写。
/// 不用 to_lowercase() 再找下标——İ 等字符小写后字节数变化会让下标错位，
/// 切片轻则抹错位置、重则 panic。needle 须为 ASCII；命中的下标必在字符边界上
/// （UTF-8 多字节序列里不含 ASCII 字节）。
fn find_ascii_ci(hay: &str, needle: &str, from: usize) -> Option<usize> {
    let h = hay.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() || from > h.len() {
        return None;
    }
    let mut i = from;
    while i + n.len() <= h.len() {
        if h[i..i + n.len()].iter().zip(n.iter()).all(|(a, b)| a.eq_ignore_ascii_case(b)) {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn contains_ascii_ci(hay: &str, needle: &str) -> bool {
    find_ascii_ci(hay, needle, 0).is_some()
}

/// 诊断报告脱敏：抹掉订阅 URL、节点链接、UUID、密码/token 类键值与 Authorization 头。
/// 只做文本级替换，宁可多抹不可漏：报告要能放心贴给别人看。
#[cfg(test)]
fn redact_sensitive(text: &str) -> String {
    redact_sensitive_with(text, &[])
}

/// 带已知订阅地址的脱敏：先把 state 里已知的订阅 address 整串精确抹除
/// （路径型 token 如 https://host/TOKEN/sub 只有整串匹配才抹得掉），再走通用规则。
fn redact_sensitive_with(text: &str, known_addresses: &[String]) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        out.push_str(&redact_line_with(line, known_addresses));
        out.push('\n');
    }
    out
}

fn redact_line_with(line: &str, known_addresses: &[String]) -> String {
    let mut s = line.to_string();
    // 已知订阅地址整串精确抹除（长地址先抹，避免短地址先命中截断长地址）
    let mut addrs: Vec<&String> = known_addresses.iter().filter(|a| a.len() >= 8).collect();
    addrs.sort_by_key(|a| std::cmp::Reverse(a.len()));
    for a in addrs {
        if s.contains(a.as_str()) {
            s = s.replace(a.as_str(), "[订阅地址已隐藏]");
        }
    }
    // 节点分享链接整段抹掉（scheme://...，scheme 匹配大小写不敏感）
    for scheme in ["vmess://", "vless://", "trojan://", "ss://", "ssr://", "hysteria2://", "hy2://", "tuic://", "anytls://", "juicity://", "wg://", "socks://", "socks5://"] {
        let mut from = 0;
        while let Some(pos) = find_ascii_ci(&s, scheme, from) {
            let end = s[pos..].find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == '<' || c == '>').map(|e| pos + e).unwrap_or(s.len());
            s.replace_range(pos..end, "[节点链接已隐藏]");
            from = pos + "[节点链接已隐藏]".len();
        }
    }
    // http/https 链接的 userinfo 段（user:pass@host）：只抹 userinfo，保留主机与路径结构
    s = redact_http_userinfo(&s);
    // URL 查询串里的 token/key 等参数（订阅链接常见形态）
    s = redact_url_params(&s);
    // UUID 形态
    s = redact_uuids(&s);
    // 键值形态：password/token/secret/private_key 等（JSON 与 key=value 两种；长键先抹）
    for key in ["authorization", "private_key", "pre_shared_key", "privatekey", "publickey", "credential", "password", "shortid", "passwd", "secret", "cookie", "token", "uuid", "hash", "salt", "pbk", "psk", "sid", "pass", "pwd"] {
        s = redact_key_value(&s, key);
    }
    s
}

/// http/https 链接 userinfo 脱敏：https://user:pass@host/path -> https://***@host/path
fn redact_http_userinfo(s: &str) -> String {
    let mut out = s.to_string();
    for scheme in ["https://", "http://"] {
        let mut from = 0;
        while let Some(pos) = find_ascii_ci(&out, scheme, from) {
            let auth_start = pos + scheme.len();
            let auth_end = out[auth_start..]
                .find(|c: char| c == '/' || c == '?' || c == '#' || c.is_whitespace() || c == '"' || c == '\'')
                .map(|e| auth_start + e)
                .unwrap_or(out.len());
            if let Some(at) = out[auth_start..auth_end].rfind('@') {
                if at > 0 {
                    out.replace_range(auth_start..auth_start + at, "***");
                    from = auth_start + 3 + 1;
                    continue;
                }
            }
            from = auth_end.max(pos + scheme.len());
        }
    }
    out
}

fn redact_url_params(s: &str) -> String {
    let mut out = s.to_string();
    for key in ["token=", "password=", "passwd=", "secret=", "signature=", "session=", "auth=", "uuid=", "sign=", "code=", "pass=", "pwd=", "key=", "id="] {
        let mut start = 0;
        while let Some(pos0) = find_ascii_ci(&out, key, start) {
            // 参数键须处在 ?/&/; 之后（或串首），避免误伤普通文本里的 id= 等字样
            let prev_ok = pos0 == 0 || matches!(out.as_bytes()[pos0 - 1], b'?' | b'&' | b';');
            if !prev_ok {
                start = pos0 + key.len();
                continue;
            }
            let pos = pos0 + key.len();
            let end = out[pos..].find(|c: char| c == '&' || c.is_whitespace() || c == '"' || c == '\'' || c == '<' || c == '>').map(|e| pos + e).unwrap_or(out.len());
            if end > pos {
                out.replace_range(pos..end, "***");
            }
            start = pos + 3;
        }
    }
    out
}

fn redact_uuids(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let is_hex = |b: u8| b.is_ascii_hexdigit();
    while i < bytes.len() {
        if i + 36 <= bytes.len() {
            let w = &bytes[i..i + 36];
            let uuid_shape = [8usize, 13, 18, 23].iter().all(|&p| w[p] == b'-')
                && w.iter().enumerate().all(|(j, &b)| [8usize, 13, 18, 23].contains(&j) || is_hex(b));
            if uuid_shape {
                out.push_str("[UUID已隐藏]");
                i += 36;
                continue;
            }
        }
        let ch_len = s[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        out.push_str(&s[i..i + ch_len]);
        i += ch_len;
    }
    out
}

fn redact_key_value(s: &str, key: &str) -> String {
    let mut out = s.to_string();
    let mut start = 0;
    while let Some(kpos) = find_ascii_ci(&out, key, start) {
        // 前边界：键前不能是字母数字/_/-（防 compass 里的 pass、shortid 里的 sid 误命中）
        if kpos > 0 {
            let prev = out[..kpos].chars().last().unwrap_or(' ');
            if prev.is_ascii_alphanumeric() || prev == '_' || prev == '-' {
                start = kpos + key.len();
                continue;
            }
        }
        let after = kpos + key.len();
        // 键后允许后缀字符（secretKey、private_key 形态）：吞掉 [A-Za-z0-9_-]* 再要求分隔符
        let mut suf_end = after;
        while suf_end < out.len() {
            let c = out.as_bytes()[suf_end];
            if c.is_ascii_alphanumeric() || c == b'_' || c == b'-' {
                suf_end += 1;
            } else {
                break;
            }
        }
        // 后缀后跳过引号/空格须紧跟 : 或 =，避免误伤含键名的普通词
        let rest = &out[suf_end..];
        let trimmed = rest.trim_start_matches(['"', '\'', ' ', '\t']);
        if !(trimmed.starts_with(':') || trimmed.starts_with('=')) {
            start = after;
            continue;
        }
        let sep_at = out.len() - trimmed.len();
        let val_trim = out[sep_at + 1..].trim_start_matches([' ', '\t']);
        let vpos = out.len() - val_trim.len();
        // Authorization 的值含空格（Bearer <token>）：整段抹到行尾
        if key == "authorization" {
            if out.len() > vpos {
                out.replace_range(vpos.., "***");
            }
            start = vpos + 3;
            continue;
        }
        // 引号包裹的值抹到配对引号（空格/逗号不截断，带空格的密码也抹干净）
        if let Some(q) = out[vpos..].chars().next().filter(|c| *c == '"' || *c == '\'') {
            let inner_start = vpos + q.len_utf8();
            match out[inner_start..].find(q) {
                Some(rel) => {
                    let end = inner_start + rel;
                    if end > inner_start {
                        out.replace_range(inner_start..end, "***");
                    }
                }
                None => out.replace_range(inner_start.., "***"),
            }
            start = inner_start + 3;
            continue;
        }
        let end = out[vpos..]
            .find(|c: char| c == '"' || c == '\'' || c == ',' || c == '}' || c == ']' || c == ';' || c.is_whitespace())
            .map(|e| vpos + e)
            .unwrap_or(out.len());
        if end > vpos {
            out.replace_range(vpos..end, "***");
        }
        start = vpos + 3;
    }
    out
}

/// 私网/回环/链路本地 IPv4 判定（诊断脱敏用）
fn is_private_ipv4(o: [u8; 4]) -> bool {
    o[0] == 10 || o[0] == 127 || o[0] == 0 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168) || (o[0] == 169 && o[1] == 254) || (o[0] == 100 && (64..=127).contains(&o[1]))
}

/// 订阅 URL 的主机是否指向私网/本机（SSRF 面提示用，不拦截：自建订阅在局域网是合法场景）。
/// 覆盖 localhost/*.local、私网/回环/链路本地/CGNAT IPv4、回环/链路本地/ULA IPv6。
fn subscription_host_is_private(url: &str) -> bool {
    let after_scheme = url.split("://").nth(1).unwrap_or(url);
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    if host == "localhost" || host.ends_with(".localhost") || host.ends_with(".local") {
        return true;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => is_private_ipv4(v4.octets()),
        Ok(std::net::IpAddr::V6(v6)) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || v6.to_ipv4_mapped().is_some_and(|v4| is_private_ipv4(v4.octets()))
        }
        Err(_) => false,
    }
}

/// 掩码文本中的 IPv4（只换 IP 本体，端口保留）：private_only=true 只掩私网，false 全掩
fn mask_ipv4s(s: &str, private_only: bool) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        let boundary = i == 0 || !(b[i - 1].is_ascii_digit() || b[i - 1] == b'.');
        if boundary && b[i].is_ascii_digit() {
            // 尝试解析 a.b.c.d
            let mut parts: Vec<(usize, usize)> = Vec::new(); // (start,end) 每段
            let mut j = i;
            let mut ok = true;
            for seg in 0..4 {
                let st = j;
                let mut val: u32 = 0;
                let mut ndig = 0;
                while j < b.len() && b[j].is_ascii_digit() && ndig < 3 {
                    val = val * 10 + (b[j] - b'0') as u32;
                    j += 1;
                    ndig += 1;
                }
                if ndig == 0 || val > 255 || (j < b.len() && b[j].is_ascii_digit()) {
                    ok = false;
                    break;
                }
                parts.push((st, j));
                if seg < 3 {
                    if j < b.len() && b[j] == b'.' {
                        j += 1;
                    } else {
                        ok = false;
                        break;
                    }
                }
            }
            if ok && parts.len() == 4 {
                // 尾部紧跟 .数字 说明是更长串（如版本号），不当 IP
                let tail_bad = j + 1 < b.len() && b[j] == b'.' && b[j + 1].is_ascii_digit();
                if !tail_bad {
                    let oct: [u8; 4] = [0, 1, 2, 3].map(|k| s[parts[k].0..parts[k].1].parse().unwrap_or(0));
                    if !private_only || is_private_ipv4(oct) {
                        out.push_str("[IP已隐藏]");
                        i = j;
                        continue;
                    }
                }
            }
        }
        let ch_len = s[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        out.push_str(&s[i..i + ch_len]);
        i += ch_len;
    }
    out
}

/// 掩码文本中的 IPv6（方括号或裸写，含 :: 压缩；端口保留在括号外）：
/// 判定为连续 hex 段与冒号组成的 token 且含至少两个冒号、能被 std 解析
fn mask_ipv6s(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let boundary = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b':' || b[i - 1] == b'.' || b[i - 1] == b'[');
        if boundary && (c.is_ascii_hexdigit() || c == b':') {
            let mut j = i;
            while j < b.len() && (b[j].is_ascii_hexdigit() || b[j] == b':' || b[j] == b'.') {
                j += 1;
            }
            let tok = &s[i..j];
            let trimmed = tok.trim_end_matches(':');
            if trimmed.matches(':').count() >= 2 && trimmed.parse::<std::net::Ipv6Addr>().is_ok() {
                out.push_str("[IP已隐藏]");
                i += trimmed.len();
                continue;
            }
        }
        let ch_len = s[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        out.push_str(&s[i..i + ch_len]);
        i += ch_len;
    }
    out
}

/// 掩码 marker 之后的主机名（保留 :端口 与后续标签）：tcp:example.com:443 -> tcp:[域名已隐藏]:443
fn mask_host_after(s: &str, marker: &str) -> String {
    let mut out = s.to_string();
    let mut from = 0;
    while let Some(pos) = find_ascii_ci(&out, marker, from) {
        let hstart = pos + marker.len();
        if hstart >= out.len() {
            break;
        }
        // IPv6 字面量 [::1]:443：整段掩码
        let hend = if out[hstart..].starts_with('[') {
            out[hstart..].find(']').map(|e| hstart + e + 1).unwrap_or(out.len())
        } else {
            out[hstart..]
                .find(|c: char| c == ':' || c.is_whitespace() || c == ']' || c == '"' || c == '\'')
                .map(|e| hstart + e)
                .unwrap_or(out.len())
        };
        if hend > hstart {
            out.replace_range(hstart..hend, "[域名已隐藏]");
            from = hstart + "[域名已隐藏]".len();
        } else {
            from = hstart;
        }
    }
    out
}

/// 核心日志行脱敏：通用脱敏之上，accepted/inbound/connection to 行再掩目标域名与来源 IP
/// （保留出站标签与端口，日志仍可用于排障）；其余行只掩私网 IPv4。
#[cfg(test)]
fn redact_core_line(line: &str) -> String {
    redact_core_line_with(line, &[])
}

fn redact_core_line_with(line: &str, known_addresses: &[String]) -> String {
    let mut s = redact_line_with(line, known_addresses);
    // 含连接目标的行一律敏感：accepted/inbound/connection to 之外，
    // 嗅探隧道行（tunneling request to tcp:域名）与拨号行（dial tcp 域名）同样含访问/节点域名
    let sensitive = contains_ascii_ci(&s, "accepted")
        || contains_ascii_ci(&s, "inbound")
        || contains_ascii_ci(&s, "connection to")
        || contains_ascii_ci(&s, "tcp:")
        || contains_ascii_ci(&s, "udp:")
        || contains_ascii_ci(&s, "dial ")
        || contains_ascii_ci(&s, "tunneling");
    if sensitive {
        s = mask_host_after(&s, "tcp:");
        s = mask_host_after(&s, "udp:");
        s = mask_host_after(&s, "connection to ");
        s = mask_host_after(&s, "dial tcp ");
        s = mask_host_after(&s, "dial udp ");
        s = mask_ipv4s(&s, false);
        s = mask_ipv6s(&s);
    } else {
        s = mask_ipv4s(&s, true);
        s = mask_ipv6s(&s);
    }
    s
}

/// Juicity 链式客户端进程（juicity 节点经本地 SOCKS 链式接入，见 hapfq_core::juicity）
struct JuicityProc {
    child: tokio::process::Child,
    port: u16,
    name: String,
    /// 日志管道搬运任务（juicity 日志同样 2MB 轮转，不再直写文件无上限）
    log_tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl JuicityProc {
    fn running(&mut self) -> bool {
        match self.child.try_wait() {
            Ok(Some(_)) => false,
            Ok(None) => true,
            Err(_) => false,
        }
    }
}

struct App {
    state: Mutex<State>,
    core: Mutex<Option<CoreManager>>,
    /// Juicity 链式客户端（随核心生命周期启停，看门狗盯存活）
    juicity: Mutex<Vec<JuicityProc>>,
    /// 跨家族链式 provider 核心（2.5.0，随核心生命周期启停，看门狗盯存活）：
    /// (实体键, 子进程)
    chain_providers: Mutex<Vec<(String, tokio::process::Child)>>,
    /// 已解析规则集缓存：(缓存键, 解析结果)。键由各规则集 name:hash:format
    /// 拼成，任一规则集更新后键变化自动重建（连接标注 2 秒轮询不反复解析大文件）
    rulesets_cache: Mutex<(String, std::sync::Arc<Vec<hapfq_core::ruleset::ResolvedRuleset>>)>,
    logs: Mutex<VecDeque<String>>,
    /// TUN 原生模式（sing-box 家族节点）：核心由特权 helper 以 root 运行，不在 core 里
    tun_native: Mutex<bool>,
    /// TUN 辅助服务安装进度（页面提示实时显示，空串=未在安装）
    install_step: Mutex<String>,
    /// start_core 进行中深度（巡检在此期间跳过，避免误杀启动中的 TUN/核心）
    starting: Mutex<u32>,
    /// 守护重启恢复进行中阶段文案与起始时刻（None=未在恢复；状态接口 exposing
    /// 给页面显示「恢复中」，恢复窗口内用户点停核心走保留偏好路径，防误触
    /// 清掉 TUN 偏好；起始时刻供显示兜底上限判定，阶段更新不重置）
    restoring: Mutex<Option<(String, std::time::Instant)>>,
    /// 恢复代际（3.0.5 M8）：用户停核心/新一轮恢复 bump，旧恢复任务在
    /// 每个 await 后复核代际，代际变了即让位，不再把核心拉回来
    restore_gen: std::sync::atomic::AtomicU64,
    /// 恢复整轮串行锁（3.0.5 M8）：守护重启恢复与在线更新失败恢复
    /// 不许并发跑两轮（双轮会重复起核/重复关系统代理）
    restore_op_lock: Mutex<()>,
    /// helper TUN 运行观测缓存（最近一次成功观测值与时刻）：托盘状态接口
    /// 3 秒超时观测不到时用它兜底落定，防 helper 偶发慢响应让托盘 TUN
    /// 状态抖动；观测到 helper 无响应（调用失败）时清空，不拿旧值冒充
    tun_helper_cache: Mutex<Option<(bool, i64)>>,
    /// 托盘快照系统代理 OS 实读缓存（时刻, on, mode, from_os）：托盘 2 秒一轮
    /// 轮询，OS 实读要起 networksetup/reg 子进程，5 秒内复用缓存防进程风暴
    tray_sysproxy_cache: Mutex<Option<(i64, bool, String, bool)>>,
    /// 核心启停串行锁：start/stop 全程互斥，防并发启停竞态（回滚递归走 locked 变体）
    core_op_lock: Mutex<()>,
    /// 系统代理操作串行锁：apply/turn_off/看门狗重试互斥，防双标签页并发把
    /// OS 设置写成交错混合态、或核心停后迟到写回指向死端口
    sysproxy_op_lock: Mutex<()>,
    /// 托盘模式切换串行锁（2.6.5）：TUN↔系统代理一键切换全程互斥，
    /// 防两次切换交错把模式写成中间态；busy 标记进托盘快照防连点
    mode_op_lock: Mutex<()>,
    mode_switch_busy: std::sync::atomic::AtomicBool,
    /// 显示应用窗口待办（3.0.0-alpha）：桌面入口/托盘菜单置位，
    /// GET /api/tray/status 取走清零，托盘轮询拿到即显示 webview 窗口
    show_window_pending: std::sync::atomic::AtomicBool,
    /// 最近一次 show_window 请求时刻（epoch 毫秒）：桌面入口凭它
    /// 区分本次确认与上一次打开的残留确认
    window_req_at: std::sync::atomic::AtomicU64,
    /// 托盘最近一次窗口确认时刻与结果（窗口已显示/创建失败回退浏览器）
    window_ack_at: std::sync::atomic::AtomicU64,
    window_ack_shown: std::sync::atomic::AtomicBool,
    /// 应用窗口当前是否可见（3.0.0-rc.1）：托盘显隐变化时经
    /// /api/tray/window-visibility 上报并落盘 window-visible.json；
    /// 写恢复意图时快照进意图，接管后据此恢复显示窗口
    window_visible: std::sync::atomic::AtomicBool,
    /// 应用窗口回退状态（3.0.3 严格互斥）：窗口创建失败已回退
    /// 浏览器时为 true，期间浏览器页面放行（不锁死）；窗口成功
    /// 显示后清除。托盘经 window-ack / window-visibility 上报驱动。
    window_fallback: std::sync::atomic::AtomicBool,
    /// 接管恢复窗口待办（3.0.0-rc.1）：更新/重启接管或托盘崩溃
    /// 重拉后置位，GET /api/tray/status 取走（无 12 秒时效——托盘
    /// 启动时机不定）；窗口确认失败/退出托盘时清除，防重复弹窗
    restore_window_pending: std::sync::atomic::AtomicBool,
    /// 恢复待办投递时刻与重投次数（3.0.5 UI#5）：托盘取走待办后
    /// 10 秒内没 ack、窗口也没可见，最多重投 2 次，防待办被取走
    /// 后托盘恰好崩溃/重拉导致窗口永远不回来
    restore_sent_at_ms: std::sync::atomic::AtomicU64,
    restore_redeliveries: std::sync::atomic::AtomicU32,
    /// TUN sing-box 副本落后缓存（3.0.5）：(观测时刻 epoch, 是否落后)，
    /// 60 秒内复用，免 get_tun 每轮 spawn 两个 sing-box version
    tun_singbox_cache: Mutex<Option<(i64, bool)>>,
    /// 隐藏应用窗口待办（3.0.0-rc.4）：打开方式切到浏览器/桌面
    /// 入口浏览器路径置位，GET /api/tray/status 取走，托盘隐藏
    /// 窗口（落盘几何+上报显隐）；浏览器模式下窗口不得与浏览器
    /// 页面双开。置位时同步清恢复待办并把显隐证据写为不可见，
    /// 更新接管不得在浏览器模式把窗口复活
    hide_window_pending: std::sync::atomic::AtomicBool,
    /// 开浏览器页面待办（3.0.0-rc.4）：设置里从应用窗口切到
    /// 浏览器模式保存时置位，托盘隐藏窗口并开浏览器标签，让
    /// 用户落到浏览器页面；GET /api/tray/status 取走
    open_browser_pending: std::sync::atomic::AtomicBool,
    /// 优雅停机进行中：看门狗见此退出，防停机窗口内复活核心/TUN 留孤儿
    shutting_down: std::sync::atomic::AtomicBool,
    /// 核心更新（下载+替换）进行中：看门狗核心不在册恢复见此让路，防下载窗口抢跑起核
    core_update_busy: std::sync::atomic::AtomicBool,
    /// 订阅更新进行中集合（按地址）：手动/定时并发更新同一订阅只跑一轮
    sub_inflight: Mutex<std::collections::HashSet<String>>,
    /// TUN 辅助服务安装进行中：连点/双标签页并发安装只跑一轮（安装会弹密码框、写系统目录）
    tun_install_busy: std::sync::atomic::AtomicBool,
    /// TUN 自动恢复重试状态：瞬时失败不清除偏好，看门狗退避重试（不放弃）；
    /// attempts=已失败次数，last_error=最近一次失败原因（状态接口与状态栏展示用）
    tun_retry: Mutex<TunRetryState>,
    /// 系统代理待恢复模式：恢复时核心启动失败会回滚并清 State.sys_proxy_on，
    /// 这里保留模式证据供看门狗下轮整轮恢复；恢复成功、TUN 接管或用户手动改系统代理时清除
    sysproxy_restore_mode: Mutex<Option<String>>,
    /// 核心事件页面通知（seq 单调递增）：核心启动失败回滚系统代理、恢复后
    /// 按偏好恢复系统代理等守护侧动作经 /api/state 下发，页面按 seq 只 toast 一次
    core_notice: Mutex<CoreNotice>,
    /// 核心运行意图：核心成功启动后为 true、停核心后为 false。核心异常退出时
    /// 看门狗凭它自动重启（纯核心模式无 TUN/系统代理偏好可凭）；手动停核心清掉，
    /// 不会擅自复活。崩溃熔断计数与本次启动时刻同放 CoreCrashState。
    core_crash: Mutex<CoreCrashState>,
    /// 流量统计（本次运行累计 + 历史总量，见 traffic_loop）
    traffic: Mutex<TrafficState>,
    /// 流量历史采样（30 秒一轮按节点增量落库，见 sample_traffic_history）
    hist: Mutex<HistState>,
    /// 网关模式运行时状态（偏好在 State.gateway_enabled，激活以 helper 读回为准）
    gateway: Mutex<GatewayRuntimeState>,
    /// 连接页速率差分基线（clash 总量上次值）
    conn_prev: Mutex<Option<(u64, u64, std::time::Instant)>>,
    /// TUN 层逐连接字节缓存（clash 只给活连接，缓存保留已关闭连接最终字节 10 分钟）
    tun_bytes_cache: Mutex<hapfq_core::traffic::TunBytesCache>,
    /// TUN 字节零匹配日志节流（上次打日志的 epoch，5 分钟至多一行）
    tun_match_log_at: Mutex<i64>,
    /// 守护实际监听地址（启动时定死；改 allowLanUi 后与设置不一致即提示重启）
    bind_addr: String,
    /// 真测速进度（手动与定时自动共用，页面轮询显示）
    speedtest: Mutex<SpeedtestStatus>,
    /// 解锁检测互斥：同时只跑一轮（临时核心与请求并发受控）
    unlock_busy: std::sync::atomic::AtomicBool,
    /// HapFQ 本体版本检查状态（后台 24h 查一次 + 手动触发）
    update_check: Mutex<UpdateCheckState>,
    /// 本体在线更新状态（下载/校验/安装）与取消标记
    selfupdate: Mutex<SelfUpdateState>,
    /// Geo 数据更新进度（5 文件并行下载，页面轮询显示每文件状态）
    geo_update: Mutex<GeoUpdateStatus>,
    /// 桌面紧急恢复入口自检状态（守护自检自愈，状态接口暴露给设置页）
    rescue_entry: Mutex<RescueEntryState>,
    /// 多镜像测速缓存：镜像列表（归一串）+ 测速时刻 + 每镜像结果；
    /// 10 分钟内复用，镜像列表变更即失效（key 对不上）
    route_probe: Mutex<RouteProbeCache>,
    selfupdate_cancel: Arc<std::sync::atomic::AtomicBool>,
    /// 本次守护进程的启动标识（每次启动都变）：页面探活等它变化才算重启成功，
    /// 避免旧守护还没退出时探活误报「已重启」
    boot_id: String,
    /// 监听地址是否由 HAPFQ_ADDR 环境变量决定（决定时改设置不生效）
    env_override: bool,
    /// sing-box 自动下载串行锁：并发 ensure 只下载一次
    singbox_lock: Mutex<()>,
    /// 登录失败限速：来源 IP -> (连续失败次数, 锁定到期 unix 秒)
    login_attempts: Mutex<LoginAttempts>,
    /// 托盘 token 的 SHA-256（hex）：明文只落在数据目录 tray-token 文件（600），
    /// 守护内存只存哈希；托盘进程读文件带 X-HapFQ-Tray-Token 头调用 /api/tray/*
    tray_token_hash: Mutex<String>,
    /// 托盘子进程（守护按设置开关看护：开则拉起并退避重拉，关/停机则终止）
    tray_child: Mutex<Option<tokio::process::Child>>,
    // 系统代理开关状态记在 State.sys_proxy_on/sys_proxy_mode（持久化，停核时据此自动关闭）
}

impl SpeedtestStatus {
    /// 启动时从 auto-speedtest.json 恢复最近一轮结果（重启后页面仍可见上一轮时间/结果）
    fn from_meta() -> Self {
        let meta = read_meta("auto-speedtest.json");
        let total = meta.get("total").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        Self {
            running: false,
            done: total,
            total,
            started_at: 0,
            finished_at: meta.get("finishedAt").and_then(|v| v.as_i64()).unwrap_or(0),
            source: meta.get("source").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            last_error: meta.get("lastError").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        }
    }
}

#[derive(Clone, Default)]
struct SpeedtestStatus {
    running: bool,
    done: usize,
    total: usize,
    started_at: i64,
    finished_at: i64,
    /// manual | auto
    source: String,
    last_error: String,
}

#[derive(Clone, Default)]
struct UpdateCheckState {
    latest: Option<String>,
    /// 最近一次成功检查时间（= last_success_at，字段名保留兼容页面 checkedAt）
    checked_at: i64,
    checking: bool,
    last_error: String,
    /// 最近一次尝试时间（成功或失败都记；失败退避按它算）
    last_attempt_at: i64,
    /// 最近一次成功时间（24h 到期按它算）
    last_success_at: i64,
    /// 本平台对应的 Release 安装资产（在线更新下载用；查不到或平台无资产时 None）
    asset: Option<ReleaseAsset>,
}

/// 本体在线更新运行时状态（下载/校验/安装编排；阶段推进走 selfupdate 状态机）
#[derive(Clone)]
struct SelfUpdateState {
    phase: UpdatePhase,
    target_version: String,
    downloaded_bytes: u64,
    total_bytes: u64,
    error: String,
    /// 已下载校验通过的安装包文件名（数据目录 updates/ 下）
    installer_name: String,
    /// 本次下载实际命中的来源（镜像名或「官方」），进度展示用
    download_via: String,
    started_at: i64,
    /// 期望 SHA-256（GitHub digest，空=无 digest 只验大小；3.0.5 M2：
    /// 停核安装前凭它复算，Ready 恢复凭它验大小，防下载后文件被换）
    expected_sha256: String,
    /// 期望大小（0=未知）
    expected_size: u64,
    /// 本次安装触发的 nonce（3.0.5 H2）：状态文件/结果文件凭它对账，
    /// 旧残留状态不冒充本次。仅内存，不落盘
    install_nonce: u64,
}

impl Default for SelfUpdateState {
    fn default() -> Self {
        Self { phase: UpdatePhase::Idle, target_version: String::new(), downloaded_bytes: 0, total_bytes: 0, error: String::new(), installer_name: String::new(), download_via: String::new(), started_at: 0, expected_sha256: String::new(), expected_size: 0, install_nonce: 0 }
    }
}

/// current 是否已达到 target（相等或更新；任一解析失败按未达到处理，不误清状态）
fn version_at_least(current: &str, target: &str) -> bool {
    parse_semver(current).is_some() && parse_semver(target).is_some() && !version_newer(target, current)
}

/// 更新状态自愈：当前版本已 ≥ 目标版本时，残留的 failed/ready/downloading 等状态
/// 不再有意义（本地装包升版后旧失败还挂在页面上就是这个坑）。
/// 相等 → Done（确实更新到了该版）；当前更高 → Idle 并清目标/错误。返回是否改动。
fn heal_selfupdate(s: &mut SelfUpdateState) -> bool {
    if s.target_version.is_empty() || matches!(s.phase, UpdatePhase::Idle | UpdatePhase::Done | UpdatePhase::Installing) {
        return false;
    }
    if !version_at_least(VERSION, &s.target_version) {
        return false;
    }
    if s.target_version == VERSION {
        s.phase = UpdatePhase::Done;
        s.error = String::new();
        // 已安装的安装包不再常驻 updates/：转 Done 时删掉（下次下载本就会清，这里提前释放）
        if !s.installer_name.is_empty() {
            let _ = std::fs::remove_file(data_dir().join("updates").join(&s.installer_name));
        }
    } else {
        s.phase = UpdatePhase::Idle;
        s.target_version = String::new();
        s.error = String::new();
        s.downloaded_bytes = 0;
        s.total_bytes = 0;
    }
    s.persist();
    true
}

impl SelfUpdateState {
    /// 启动时从 self-update.json 恢复：下载/校验中途守护重启视为中断（删临时文件）；
    /// 待安装且安装包还在则恢复 Ready；安装中途重启时若版本已是目标版记 Done，否则 Failed。
    fn from_meta() -> Self {
        let meta = read_meta("self-update.json");
        let phase = UpdatePhase::parse(meta.get("phase").and_then(|v| v.as_str()).unwrap_or("idle"));
        let target = meta.get("targetVersion").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let name = sanitize_asset_name(meta.get("installerName").and_then(|v| v.as_str()).unwrap_or("")).unwrap_or_default();
        let mut s = Self {
            target_version: target.clone(),
            installer_name: name.clone(),
            expected_sha256: meta.get("expectedSha256").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            expected_size: meta.get("expectedSize").and_then(|v| v.as_u64()).unwrap_or(0),
            ..Self::default()
        };
        match phase {
            UpdatePhase::Downloading | UpdatePhase::Verifying => {
                s.phase = UpdatePhase::Failed;
                s.error = "守护重启，下载已中断，请重新下载".into();
                if !name.is_empty() {
                    let _ = std::fs::remove_file(updates_dir().join(format!("{name}.part")));
                }
            }
            UpdatePhase::Ready => {
                // 3.0.5 M2：Ready 恢复须验大小——文件被截断/替换后大小对不上
                // 不再冒充就绪（哈希在停核安装前复算）
                let expected_size = meta.get("expectedSize").and_then(|v| v.as_u64()).unwrap_or(0);
                let actual_size = if name.is_empty() { 0 } else { file_size(&updates_dir().join(&name)) };
                if !name.is_empty() && actual_size > 0 && (expected_size == 0 || actual_size == expected_size) {
                    s.phase = UpdatePhase::Ready;
                    s.total_bytes = actual_size;
                    s.downloaded_bytes = s.total_bytes;
                } else if !name.is_empty() && actual_size > 0 {
                    s.phase = UpdatePhase::Failed;
                    s.error = format!("已下载的安装包大小异常（期望 {expected_size} B，实际 {actual_size} B），请重新下载");
                } else {
                    s.phase = UpdatePhase::Failed;
                    s.error = "已下载的安装包不存在，请重新下载".into();
                }
            }
            UpdatePhase::Installing => {
                if !target.is_empty() && target == VERSION {
                    s.phase = UpdatePhase::Done;
                } else {
                    s.phase = UpdatePhase::Failed;
                    s.error = "上次安装未完成（守护在安装中途重启且版本未变更），可重新下载安装或手动打开安装包".into();
                }
            }
            UpdatePhase::Failed => {
                s.phase = UpdatePhase::Failed;
                s.error = meta.get("error").and_then(|v| v.as_str()).unwrap_or("").to_string();
            }
            _ => {}
        }
        // 本地装包升版后旧目标已达成：残留 failed/ready 自愈清掉，不挂旧失败
        heal_selfupdate(&mut s);
        s
    }

    fn persist(&self) {
        write_meta("self-update.json", &json!({
            "phase": self.phase.as_str(), "targetVersion": self.target_version,
            "installerName": self.installer_name, "error": self.error, "at": now_secs(),
            "expectedSha256": self.expected_sha256, "expectedSize": self.expected_size
        }));
    }
}

/// 在线更新下载目录：数据目录 updates/（安装包路径校验也认这个布局）
fn updates_dir() -> PathBuf {
    data_dir().join("updates")
}

// ---------- 流量统计 ----------

#[derive(Clone, Copy, PartialEq, Debug)]
enum TrafficSource {
    /// Xray StatsService（statsquery）；TUN 链式也走这里（流量经 Xray socks 入站）
    Xray,
    /// sing-box clash_api /connections（非 TUN 与 TUN 原生模式）
    Singbox,
}

struct TrafficState {
    source: Option<TrafficSource>,
    xray_path: Option<PathBuf>,
    api_port: u16,
    /// 本次运行累计（增量累加：核心重启计数器归零时按新计数续加，不丢不重）
    session_up: u64,
    session_down: u64,
    prev_up: Option<u64>,
    prev_down: Option<u64>,
    prev_at: Option<std::time::Instant>,
    up_rate: u64,
    down_rate: u64,
    /// 历史总量（不含本次 session；停核时并入并落盘 traffic.json）
    total_up: u64,
    total_down: u64,
    samples_since_save: u32,
}

impl TrafficState {
    fn load() -> Self {
        let (mut total_up, mut total_down) = (0u64, 0u64);
        if let Ok(text) = std::fs::read_to_string(data_dir().join("traffic.json")) {
            if let Ok(v) = serde_json::from_str::<Value>(&text) {
                total_up = v["totalUp"].as_u64().unwrap_or(0);
                total_down = v["totalDown"].as_u64().unwrap_or(0);
            }
        }
        Self {
            source: None,
            xray_path: None,
            api_port: 20173,
            session_up: 0,
            session_down: 0,
            prev_up: None,
            prev_down: None,
            prev_at: None,
            up_rate: 0,
            down_rate: 0,
            total_up,
            total_down,
            samples_since_save: 0,
        }
    }

    fn persist(&self) {
        let v = json!({"totalUp": self.total_up + self.session_up, "totalDown": self.total_down + self.session_down});
        let tmp = data_dir().join("traffic.json.tmp-hapfq");
        if std::fs::write(&tmp, v.to_string()).is_ok() {
            let _ = std::fs::rename(&tmp, data_dir().join("traffic.json"));
        }
    }

    /// 停核/换核：本次量并入历史总量并落盘，清空 session
    fn merge_and_clear(&mut self) {
        self.total_up += self.session_up;
        self.total_down += self.session_down;
        self.session_up = 0;
        self.session_down = 0;
        self.prev_up = None;
        self.prev_down = None;
        self.prev_at = None;
        self.up_rate = 0;
        self.down_rate = 0;
        self.source = None;
        self.persist();
    }

    fn apply_sample(&mut self, up: u64, down: u64) {
        let now = std::time::Instant::now();
        if let (Some(pu), Some(pd), Some(pat)) = (self.prev_up, self.prev_down, self.prev_at) {
            // 计数器回退只可能是伪采样（statsquery 偶发全零）：核心真重启时
            // traffic_set_source 已把基线重置为 0。忽略回退采样，避免增量重复累加。
            if up < pu || down < pd {
                return;
            }
            let dt = now.duration_since(pat).as_secs_f64();
            let du = up - pu;
            let dd = down - pd;
            self.session_up += du;
            self.session_down += dd;
            if dt > 0.0 {
                self.up_rate = (du as f64 / dt) as u64;
                self.down_rate = (dd as f64 / dt) as u64;
            }
        }
        self.prev_up = Some(up);
        self.prev_down = Some(down);
        self.prev_at = Some(now);
        self.samples_since_save += 1;
        if self.samples_since_save >= 10 {
            self.samples_since_save = 0;
            self.persist();
        }
    }
}

/// 解析 `xray api statsquery` 输出：优先三入站（socks/http/rule-http）流量求和，
/// 无入站条目时退回 proxy/proxy-* 出站求和。解析不到返回 None（记 0 不报错）。
fn parse_xray_stats(text: &str) -> Option<(u64, u64)> {
    let v: Value = serde_json::from_str(text).ok()?;
    let stats = v["stat"].as_array()?;
    let val = |s: &Value| -> u64 {
        s["value"].as_u64().or_else(|| s["value"].as_str().and_then(|x| x.parse().ok())).unwrap_or(0)
    };
    let (mut in_up, mut in_down, mut has_in) = (0u64, 0u64, false);
    let (mut out_up, mut out_down) = (0u64, 0u64);
    for s in stats {
        let name = s["name"].as_str().unwrap_or("");
        let parts: Vec<&str> = name.split(">>>").collect();
        if parts.len() != 4 || parts[2] != "traffic" {
            continue;
        }
        let (kind, tag, dir) = (parts[0], parts[1], parts[3]);
        match (kind, dir) {
            ("inbound", "uplink") if ["socks", "http", "rule-http"].contains(&tag) => {
                in_up += val(s);
                has_in = true;
            }
            ("inbound", "downlink") if ["socks", "http", "rule-http"].contains(&tag) => {
                in_down += val(s);
                has_in = true;
            }
            ("outbound", "uplink") if tag == "proxy" || tag.starts_with("proxy-") => out_up += val(s),
            ("outbound", "downlink") if tag == "proxy" || tag.starts_with("proxy-") => out_down += val(s),
            _ => {}
        }
    }
    if has_in {
        Some((in_up, in_down))
    } else if out_up > 0 || out_down > 0 {
        Some((out_up, out_down))
    } else {
        None
    }
}

/// 解析 sing-box clash_api /connections：uploadTotal=上行累计，downloadTotal=下行累计
fn parse_clash_connections(v: &Value) -> Option<(u64, u64)> {
    let up = v["uploadTotal"].as_u64()?;
    let down = v["downloadTotal"].as_u64()?;
    Some((up, down))
}

/// 解析 statsquery 的全部出站计数（按 tag 汇总 uplink/downlink），供按节点流量历史归因
fn parse_xray_outbound_stats(text: &str) -> Vec<(String, u64, u64)> {
    let Ok(v) = serde_json::from_str::<Value>(text) else { return Vec::new() };
    let Some(stats) = v["stat"].as_array() else { return Vec::new() };
    let val = |s: &Value| -> u64 {
        s["value"].as_u64().or_else(|| s["value"].as_str().and_then(|x| x.parse().ok())).unwrap_or(0)
    };
    let mut map: std::collections::BTreeMap<String, (u64, u64)> = std::collections::BTreeMap::new();
    for s in stats {
        let name = s["name"].as_str().unwrap_or("");
        let parts: Vec<&str> = name.split(">>>").collect();
        if parts.len() != 4 || parts[0] != "outbound" || parts[2] != "traffic" {
            continue;
        }
        let e = map.entry(parts[1].to_string()).or_insert((0, 0));
        match parts[3] {
            "uplink" => e.0 += val(s),
            "downlink" => e.1 += val(s),
            _ => {}
        }
    }
    map.into_iter().map(|(t, (u, d))| (t, u, d)).collect()
}

/// 流量历史采样状态：出站 tag -> 节点映射 + 增量计算器（30 秒一轮落库）
#[derive(Default)]
struct HistState {
    /// (出站 tag, 节点键, 显示名)
    tags: Vec<(String, String, String)>,
    counters: hapfq_core::traffic::NodeCounters,
    conn_tracker: hapfq_core::traffic::ConnTracker,
    last_at: Option<std::time::Instant>,
}

impl HistState {
    fn node_of(&self, tag: &str) -> (String, String) {
        if let Some((_, k, n)) = self.tags.iter().find(|(t, _, _)| t == tag) {
            return (k.clone(), n.clone());
        }
        match tag {
            "direct" => ("direct".into(), "直连".into()),
            "block" => ("block".into(), "拦截".into()),
            other => (other.to_string(), other.to_string()),
        }
    }

    fn due(&self) -> bool {
        self.last_at.map(|t| t.elapsed() >= Duration::from_secs(30)).unwrap_or(true)
    }

    /// 一轮历史采样：输入各节点累计计数，算增量并落库
    fn record(&mut self, cur: Vec<(String, String, u64, u64)>) {
        self.last_at = Some(std::time::Instant::now());
        let deltas = self.counters.apply(&cur);
        if deltas.is_empty() {
            return;
        }
        let ts = now_secs();
        let rows: Vec<hapfq_core::traffic::TrafficSample> = deltas
            .into_iter()
            .map(|(node, name, up, down)| hapfq_core::traffic::TrafficSample { ts, node, name, up, down })
            .collect();
        if let Err(e) = hapfq_core::state::traffic_insert_samples(&rows) {
            eprintln!("hapfq: traffic sample insert failed: {e}");
        }
    }
}

/// 出站 tag -> 节点映射：自动组 proxy-N 对候选（用链式转换前的真实节点归因，
/// juicity 节点的流量记在 juicity 节点名下）；单节点 proxy 对当前节点
fn build_node_tags(candidates: &[(String, Node)], auto: bool) -> Vec<(String, String, String)> {
    let mut tags: Vec<(String, String, String)> = Vec::new();
    if auto {
        for (i, (_, n)) in candidates.iter().enumerate() {
            tags.push((format!("proxy-{}", i + 1), n.identity_key(), n.name.clone()));
        }
    } else if let Some((_, n)) = candidates.first() {
        tags.push(("proxy".into(), n.identity_key(), n.name.clone()));
    }
    tags.push(("direct".into(), "direct".into(), "直连".into()));
    tags.push(("block".into(), "block".into(), "拦截".into()));
    tags
}

/// 拉 sing-box clash /connections 全量响应（流量总量与连接查看共用一次请求）
async fn fetch_clash_connections() -> Option<Value> {
    let url = format!("http://127.0.0.1:{CLASH_API_PORT}/connections");
    let client = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(2)).build().ok()?;
    client.get(&url).send().await.ok()?.json::<Value>().await.ok()
}

async fn sample_traffic(app: &Shared) {
    sample_traffic_inner(app, false).await;
}

/// force_hist=true 时不等 30 秒间隔立即记一轮历史（停核前冲刷最后一截增量）
async fn sample_traffic_inner(app: &Shared, force_hist: bool) {
    let (source, xray_path, api_port) = {
        let t = app.traffic.lock().await;
        (t.source, t.xray_path.clone(), t.api_port)
    };
    let Some(source) = source else { return };
    let hist_due = force_hist || app.hist.lock().await.due();
    match source {
        TrafficSource::Xray => {
            let Some(xray) = xray_path else { return };
            let server = format!("127.0.0.1:{api_port}");
            let mut cmd = tokio::process::Command::new(&xray);
            cmd.kill_on_drop(true).args(["api", "statsquery", &format!("--server={server}"), "-pattern", ""]);
            hapfq_core::no_window_tokio(&mut cmd);
            let fut = cmd.output();
            let text = match tokio::time::timeout(Duration::from_secs(2), fut).await {
                Ok(Ok(out)) if out.status.success() => String::from_utf8_lossy(&out.stdout).into_owned(),
                _ => return,
            };
            if let Some((up, down)) = parse_xray_stats(&text) {
                app.traffic.lock().await.apply_sample(up, down);
            }
            if hist_due {
                let mut hist = app.hist.lock().await;
                let cur: Vec<(String, String, u64, u64)> = parse_xray_outbound_stats(&text)
                    .into_iter()
                    .map(|(tag, u, d)| {
                        let (k, n) = hist.node_of(&tag);
                        (k, n, u, d)
                    })
                    .collect();
                hist.record(cur);
            }
            // TUN 链式时持续喂 TUN 字节缓存（3 秒一轮）：clash 只给活连接，
            // 不持续采样的话短连接关闭后字节就丢、连接页整表横线（2.3.6 真机实证）。
            // Xray 模式下 clash_api 有响应即 TUN sing-box 在跑（本地连接拒绝即刻返回，不拖慢循环）。
            if let Some(v) = fetch_clash_connections().await {
                let conns = hapfq_core::traffic::parse_clash_connection_list(&v);
                app.tun_bytes_cache.lock().await.update(&conns, now_secs());
            }
        }
        TrafficSource::Singbox => {
            let Some(v) = fetch_clash_connections().await else { return };
            if let Some((up, down)) = parse_clash_connections(&v) {
                app.traffic.lock().await.apply_sample(up, down);
            }
            if hist_due {
                let mut hist = app.hist.lock().await;
                let conns: Vec<(String, String, String, u64, u64)> = hapfq_core::traffic::parse_clash_connection_list(&v)
                    .into_iter()
                    .map(|c| {
                        let tag = c.chains.last().cloned().unwrap_or_default();
                        let (k, n) = hist.node_of(&tag);
                        (c.id, k, n, c.up, c.down)
                    })
                    .collect();
                let cumulative = hist.conn_tracker.apply(&conns);
                hist.record(cumulative);
            }
        }
    }
}

async fn traffic_loop(app: Shared) {
    loop {
        tokio::time::sleep(Duration::from_secs(3)).await;
        sample_traffic(&app).await;
    }
}

/// 核心启动成功后登记采集源（换核前先并入旧 session）
async fn traffic_set_source(app: &Shared, source: TrafficSource, xray_path: Option<PathBuf>, api_port: u16, tags: Vec<(String, String, String)>) {
    let mut t = app.traffic.lock().await;
    t.merge_and_clear();
    t.source = Some(source);
    t.xray_path = xray_path;
    t.api_port = api_port;
    // 核心计数器从 0 起：基线置 0，首次采样把启动后头几秒的流量也算进 session
    t.prev_up = Some(0);
    t.prev_down = Some(0);
    t.prev_at = Some(std::time::Instant::now());
    drop(t);
    // 历史采样同步重置：新核心计数器从 0 起，已知节点基线置 0
    let mut hist = app.hist.lock().await;
    hist.tags = tags;
    let keys: Vec<String> = hist.tags.iter().map(|(_, k, _)| k.clone()).collect();
    hist.counters.reset_with_zero(&keys);
    hist.conn_tracker.reset();
    hist.last_at = None;
    drop(hist);
    // 换核/重启核心：旧 TUN 连接字节缓存作废，避免旧连接字节串到新会话
    app.tun_bytes_cache.lock().await.clear();
}

async fn get_traffic(AxState(app): AxState<Shared>) -> Response {
    let t = app.traffic.lock().await;
    ok(json!({
        "running": t.source.is_some(),
        "up": t.session_up,
        "down": t.session_down,
        "upRate": t.up_rate,
        "downRate": t.down_rate,
        "totalUp": t.total_up + t.session_up,
        "totalDown": t.total_down + t.session_down,
    }))
}

/// GET /api/connections：当前连接列表。
/// sing-box 模式经 clash_api /connections（逐连接字节与开始时间齐全，速率由总量差分算）；
/// Xray 模式解析 core.log 的 access 行（最近连接事件，无逐连接字节，up/down 为 null，
/// 以 startTs/durationSecs 给持续时长，目标为 IP 时尽量用 [Info] 隧道日志的嗅探域名显示）。
/// 两模式连接均按开始时间倒序；旧字段（up/down/start）保留，新增字段向后兼容。
/// 连接规则求值上下文：生效规则（与配置生成同源）+ 规则集可用性 +
/// 节点服务器地址（防回环直连判定）+ TUN 排除进程名单。
struct RuleEvalCtx {
    node_servers: Vec<String>,
    tun_exclude_processes: Vec<String>,
    /// 已解析规则集（ruleset: 规则精确求值用）
    rulesets: std::sync::Arc<Vec<hapfq_core::ruleset::ResolvedRuleset>>,
    /// 节点身份 → 链路文案（连接页链路标记；无前置不入表）
    node_chains: std::collections::HashMap<String, String>,
    /// 当前连接实体（自动组）的链路文案（候选自身无前置时用）
    connected_chain: String,
    /// 预编译求值器（审计 M3）：每轮构建一次，逐连接零分配求值
    prepared: hapfq_core::rules::PreparedEval,
    /// 单轮求值结果缓存：同目标同出口的重复连接直接命中
    eval_cache: std::sync::Mutex<std::collections::HashMap<(bool, bool, Option<String>, Option<std::net::IpAddr>, Option<u16>, Option<String>, String), Option<hapfq_core::rules::RuleHit>>>,
}

impl RuleEvalCtx {
    /// 带单轮缓存的规则求值（键含全部影响结果的输入：风味/TUN/目标/实际出口）。
    fn evaluate(&self, flavor: hapfq_core::rules::CoreFlavor, target: &hapfq_core::rules::ConnTarget, actual: &str, tun_active: bool) -> Option<hapfq_core::rules::RuleHit> {
        let key = (
            flavor == hapfq_core::rules::CoreFlavor::Singbox,
            tun_active,
            target.domain.clone(),
            target.ip,
            target.port,
            target.process.clone(),
            actual.to_string(),
        );
        if let Ok(cache) = self.eval_cache.lock() {
            if let Some(hit) = cache.get(&key) {
                return hit.clone();
            }
        }
        let core_ctx = hapfq_core::rules::RuleEvalCtx { rulesets: &self.rulesets, tun_active };
        let hit = self.prepared.evaluate(flavor, target, Some(actual), &core_ctx);
        if let Ok(mut cache) = self.eval_cache.lock() {
            if cache.len() < 4096 {
                cache.insert(key, hit.clone());
            }
        }
        hit
    }
}

/// 自定义出口声明合并（3.0.32）：当前规则文本声明优先，再并入自定义存档里
/// 不重名的声明——进程规则指向 ext 出口时，预设模式下声明不随文本覆盖丢失。
fn ext_outbounds_merged(rules_text: &str, custom_text: &str) -> Result<Vec<hapfq_core::rules::ExtOutbound>, String> {
    let mut out = parse_ext_outbounds(rules_text)?;
    for e in parse_ext_outbounds(custom_text).unwrap_or_default() {
        if !out.iter().any(|x| x.name == e.name) {
            out.push(e);
        }
    }
    Ok(out)
}

async fn build_rule_eval_ctx(app: &Shared) -> RuleEvalCtx {
    let resolved_rs = resolved_rulesets(app).await;
    let st = app.state.lock().await;
    let mut rules = hapfq_core::rules::effective_rules(&st.setting.pac_mode, &st.rules_text);
    // 独立进程规则注入求值（3.0.32）：与 TUN 生成同源，连接页规则列不误报
    if let Some(prs) = &st.process_rules {
        rules.rules.extend(prs.iter().map(|p| hapfq_core::rules::Rule { kind: hapfq_core::rules::RuleKind::Process, value: p.name.clone(), outbound: p.outbound.clone() }));
    }
    let mut node_servers: Vec<String> = Vec::new();
    match st.connected.as_deref() {
        Some(loc) if loc.starts_with("auto:") => {
            for (_, n) in st.auto_candidates(loc) {
                node_servers.push(n.address.to_ascii_lowercase());
            }
        }
        _ => {
            if let Some(n) = st.connected_node() {
                node_servers.push(n.address.to_ascii_lowercase());
            }
        }
    }
    // 链式：全部跳的服务器都是防回环直连目标；链路文案供连接页标记
    let mut node_chains: std::collections::HashMap<String, String> = Default::default();
    for n in st.servers.iter().chain(st.subscriptions.iter().flat_map(|s| s.servers.iter())) {
        if !n.dialer.is_empty() {
            let text = hapfq_core::chain::chain_display_from_state(&st, &format!("node:{}", n.identity_key()));
            if !text.is_empty() {
                node_chains.insert(n.identity_key(), text);
            }
        }
    }
    let mut connected_chain = String::new();
    if let Some(loc) = st.connected.as_deref() {
        if let Ok(g) = hapfq_core::chain::build_chain_graph(&st, loc) {
            for n in g.all_nodes() {
                let a = n.address.to_ascii_lowercase();
                if !node_servers.contains(&a) {
                    node_servers.push(a);
                }
            }
            if g.has_chain() {
                let main_key = g.main_key.clone();
                connected_chain = g.chain_display(&main_key);
            }
        }
    }
    let mut tun_exclude_processes: Vec<String> = ["xray", "xray.exe", "sing-box", "sing-box.exe", "hapfq-sing-box", "hapfq-sing-box.exe", "juicity-client", "juicity-client.exe"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    for p in st.setting.tun_exclude_processes.split(',') {
        let p = p.trim().to_ascii_lowercase();
        if !p.is_empty() && !tun_exclude_processes.contains(&p) {
            tun_exclude_processes.push(p);
        }
    }
    let geo = hapfq_core::singbox_gen::geo_availability(&data_dir().join("rules"));
    let pac_mode = st.setting.pac_mode.clone();
    let prepared = {
        let core_ctx = hapfq_core::rules::RuleEvalCtx { rulesets: &resolved_rs, tun_active: false };
        hapfq_core::rules::PreparedEval::new(&rules, &geo, &pac_mode, &core_ctx)
    };
    RuleEvalCtx {
        node_servers,
        tun_exclude_processes,
        rulesets: resolved_rs,
        node_chains,
        connected_chain,
        prepared,
        eval_cache: std::sync::Mutex::new(std::collections::HashMap::new()),
    }
}

/// 连接的链路标记文案：出口节点自身有前置用其链路；自动组候选用组链路；
/// 直连/拦截为空。
fn conn_chain_text(ctx: &RuleEvalCtx, exit_identity: &str) -> String {
    if exit_identity.is_empty() || exit_identity == "direct" || exit_identity == "block" {
        return String::new();
    }
    if let Some(t) = ctx.node_chains.get(exit_identity) {
        return t.clone();
    }
    ctx.connected_chain.clone()
}

/// 目标是否为节点服务器自身（防回环直连规则）：域名或 IP 与节点地址相等。
fn target_is_node_server(ctx: &RuleEvalCtx, domain: Option<&str>, ip: Option<std::net::IpAddr>) -> bool {
    if let Some(d) = domain {
        if ctx.node_servers.iter().any(|s| s == &d.trim().trim_end_matches('.').to_ascii_lowercase()) {
            return true;
        }
    }
    if let Some(ip) = ip {
        let ip_s = ip.to_string();
        if ctx.node_servers.iter().any(|s| s == &ip_s) {
            return true;
        }
    }
    false
}

/// 求值结果转 (描述, 来源)：exact 精确 / inferred 推断 / 空表示求不出（显示 —）。
fn hit_pair(hit: Option<hapfq_core::rules::RuleHit>) -> (String, String) {
    match hit {
        Some(h) => (h.description, if h.inferred { "inferred".into() } else { "exact".into() }),
        None => ("—".into(), String::new()),
    }
}

/// sing-box 模式连接的规则标注：优先 clash rule 字段（与实际出口一致才用），
/// 否则本地求值（入站形态决定全局口/TUN 前置规则/规则求值）。
fn annotate_singbox_conn(ctx: &RuleEvalCtx, c: &hapfq_core::traffic::ClashConn, actual_outbound: &str) -> (String, String) {
    let actual = hapfq_core::rules::normalize_outbound(actual_outbound);
    if let Some((desc, ob)) = hapfq_core::rules::translate_clash_rule(&c.rule, &c.rule_payload) {
        if ob.is_empty() {
            // final / hijack-dns：出口以 chains 为准
            let desc = if desc == "默认" { format!("默认 → {}", hapfq_core::rules::outbound_display(&actual)) } else { desc };
            return (desc, "clash".into());
        }
        if hapfq_core::rules::normalize_outbound(&ob) == actual {
            return (desc, "clash".into());
        }
        // clash rule 与实际出口矛盾（不该发生）：落本地求值，不拿矛盾结果误导
    }
    let inbound = c.inbound_type.rsplit('/').next().unwrap_or("").to_string();
    let domain = if !c.host.is_empty() && !hapfq_core::traffic::is_ip_host(&c.host) { Some(c.host.clone()) } else { None };
    let ip = c.dest_ip.parse::<std::net::IpAddr>().ok().or_else(|| c.host.parse::<std::net::IpAddr>().ok());
    if inbound == "socks" || inbound == "http" {
        return ("全局口 → 代理".into(), "exact".into());
    }
    if inbound == "tun-in" {
        if !c.process.is_empty() && ctx.tun_exclude_processes.iter().any(|p| p == &c.process.to_ascii_lowercase()) {
            return (format!("TUN 排除进程 {} → 直连", c.process), "exact".into());
        }
        if target_is_node_server(ctx, domain.as_deref(), ip) {
            return ("节点服务器直连（防回环）".into(), "exact".into());
        }
    }
    let target = hapfq_core::rules::ConnTarget {
        domain,
        ip,
        port: c.dest_port,
        process: if c.process.is_empty() { None } else { Some(c.process.clone()) },
    };
    // 进程规则只在 TUN 层参与求值（与生成顺序一致：进程优先于域名/IP）
    hit_pair(ctx.evaluate(hapfq_core::rules::CoreFlavor::Singbox, &target, &actual, inbound == "tun-in"))
}

/// Xray 模式连接的规则标注：入站决定路径（全局口直达 proxy / 规则口求值 /
/// DNS 内部）；节点服务器防回环规则排在最前；TUN 链式时全局口连接实际由
/// TUN 层 sing-box 分流，按 sing-box 风味求值。
fn annotate_xray_conn(ctx: &RuleEvalCtx, inbound: &str, domain: Option<&str>, ip: Option<std::net::IpAddr>, port: Option<u16>, outbound_tag: &str, tun_chain: bool, process: Option<&str>) -> (String, String) {
    if inbound == "hapfq-dns" {
        return ("DNS 内部查询（内部解析）".into(), "exact".into());
    }
    if target_is_node_server(ctx, domain, ip) {
        return ("节点服务器直连（防回环）".into(), "exact".into());
    }
    let actual = hapfq_core::rules::normalize_outbound(outbound_tag);
    if inbound == "socks" || inbound == "http" {
        if tun_chain {
            // TUN 链式：TUN 层进程名随字节匹配带出（process），进程规则参与
            // 求值——命中进程规则时规则列显示「进程 X → 出口」而非推断。
            // TUN 排除进程（核心防回环 + 设置页排除名单）在最前，与生成顺序一致。
            if let Some(p) = process {
                if ctx.tun_exclude_processes.iter().any(|x| x == &p.to_ascii_lowercase()) {
                    return (format!("TUN 排除进程 {p} → 直连"), "exact".into());
                }
            }
            let target = hapfq_core::rules::ConnTarget {
                domain: domain.map(|s| s.to_string()),
                ip,
                port,
                process: process.map(|s| s.to_string()),
            };
            return hit_pair(ctx.evaluate(hapfq_core::rules::CoreFlavor::Singbox, &target, &actual, true));
        }
        return ("全局口 → 代理".into(), "exact".into());
    }
    let target = hapfq_core::rules::ConnTarget { domain: domain.map(|s| s.to_string()), ip, port, process: None };
    hit_pair(ctx.evaluate(hapfq_core::rules::CoreFlavor::Xray, &target, &actual, false))
}

async fn get_connections(AxState(app): AxState<Shared>) -> Response {
    let source = app.traffic.lock().await.source;
    let rule_ctx = build_rule_eval_ctx(&app).await;
    match source {
        Some(TrafficSource::Singbox) => {
            let Some(v) = fetch_clash_connections().await else {
                return ok(json!({"mode": "singbox", "connections": [], "total": 0, "upRate": 0, "downRate": 0,
                    "note": "sing-box clash 接口暂无响应（核心可能正在启动）"}));
            };
            let (tot_up, tot_down) = parse_clash_connections(&v).unwrap_or((0, 0));
            let (up_rate, down_rate) = {
                let mut prev = app.conn_prev.lock().await;
                let now = std::time::Instant::now();
                let rates = match *prev {
                    Some((pu, pd, pat)) => {
                        let dt = now.duration_since(pat).as_secs_f64();
                        if dt > 0.0 && tot_up >= pu && tot_down >= pd {
                            (((tot_up - pu) as f64 / dt) as u64, ((tot_down - pd) as f64 / dt) as u64)
                        } else {
                            (0, 0)
                        }
                    }
                    None => (0, 0),
                };
                *prev = Some((tot_up, tot_down, now));
                rates
            };
            let hist = app.hist.lock().await;
            let now = now_secs();
            let clash_conns = hapfq_core::traffic::parse_clash_connection_list(&v);
            // 进程识别可观测：有 TUN 连接但全无进程名 = 核心进程识别未工作
            let tun_proc_missing = clash_conns.iter().any(|c| c.inbound_type.ends_with("tun-in"))
                && clash_conns.iter().all(|c| c.process.is_empty());
            let mut conns: Vec<Value> = clash_conns
                .into_iter()
                .map(|c| {
                    let tag = c.chains.last().cloned().unwrap_or_default();
                    let (exit_key, node_name) = hist.node_of(&tag);
                    let start_ts = hapfq_core::traffic::parse_rfc3339_epoch(&c.start);
                    let duration = start_ts.map(|t| (now - t).max(0) as u64);
                    let (rule, rule_source) = annotate_singbox_conn(&rule_ctx, &c, &tag);
                    let chain = conn_chain_text(&rule_ctx, &exit_key);
                    json!({
                        "id": c.id, "source": c.source, "target": c.target,
                        "process": c.process,
                        "node": node_name, "outbound": tag, "chain": chain,
                        "rule": rule, "ruleSource": rule_source,
                        "up": c.up, "down": c.down, "start": c.start, "status": "accepted",
                        "startTs": start_ts, "durationSecs": duration,
                    })
                })
                .collect();
            // 按开始时间倒序（与 Xray 模式一致）；无开始时间的按字节量兜底排序
            conns.sort_by(|a, b| {
                let ta = a["startTs"].as_i64().unwrap_or(0);
                let tb = b["startTs"].as_i64().unwrap_or(0);
                tb.cmp(&ta).then_with(|| {
                    let sa = a["up"].as_u64().unwrap_or(0) + a["down"].as_u64().unwrap_or(0);
                    let sb = b["up"].as_u64().unwrap_or(0) + b["down"].as_u64().unwrap_or(0);
                    sb.cmp(&sa)
                })
            });
            let total = conns.len();
            conns.truncate(500);
            // 进程识别可观测：TUN 连接全无进程名时明说（进程规则此时无法命中，
            // 不是规则写错）——避免用户对着不生效的进程规则反复改名猜测
            let note = if tun_proc_missing {
                "TUN 运行中但核心未识别到任何连接的进程名：进程规则无法命中（进程列为 —），不是进程名写错，请截图此页反馈".to_string()
            } else {
                String::new()
            };
            ok(json!({"mode": "singbox", "connections": conns, "total": total, "upRate": up_rate, "downRate": down_rate, "tunBytesAvailable": true, "matchedCount": total, "clashCount": total, "note": note}))
        }
        Some(TrafficSource::Xray) => {
            // 过滤 api 入站的噪音行：守护每 3 秒 statsquery 一次，access 日志里全是 api->api，
            // 不滤掉的话真实连接事件会被淹没（尾部 200 条全是统计查询）
            let tail = read_core_log_tail();
            let all_entries = hapfq_core::traffic::parse_xray_access_tail(&tail, 2000);
            // 时长还原：access 时间是本地墙钟（naive），与尾条事件做差消时区，
            // 再加 core.log mtime 到现在的真时间差（access_age_secs）
            let last_naive = all_entries
                .iter()
                .filter_map(|e| hapfq_core::traffic::parse_xray_time_naive_epoch(&e.time))
                .max()
                .unwrap_or(0);
            let mtime_epoch = std::fs::metadata(data_dir().join("core.log"))
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let now = now_secs();
            // 嗅探域名来源：同尾部 [Info] 隧道日志（目标为 IP 时按同网络/端口/±2 秒唯一匹配）
            let infos: Vec<_> = tail.lines().filter_map(hapfq_core::traffic::parse_xray_info_tunnel_line).collect();
            let entries: Vec<_> = all_entries.into_iter().filter(|e| e.inbound != "api").take(200).collect();
            // TUN 链式时 TUN 层 sing-box 的 clash_api 有逐连接真字节：拉活连接并入缓存，
            // 再用缓存快照（活连接+10 分钟内已关闭连接的最终字节）与 access 事件匹配合并。
            // Xray 模式下 clash_api 有响应即 TUN sing-box 在跑；helper status 只作 note 区分。
            let tun_running = helper_call(helper::status).await.flatten().unwrap_or(false);
            let clash_live = fetch_clash_connections().await;
            let tun_bytes_available = clash_live.is_some();
            let tun_conns: Vec<hapfq_core::traffic::TunConnBytes> = {
                let mut cache = app.tun_bytes_cache.lock().await;
                if let Some(v) = &clash_live {
                    let conns = hapfq_core::traffic::parse_clash_connection_list(v);
                    cache.update(&conns, now);
                }
                cache.snapshot(now)
            };
            let hist = app.hist.lock().await;
            // 先算每条的匹配键与展示字段，再统一匹配 TUN 字节（匹配需全表视角按时间配对）
            struct Row {
                id: String,
                source: String,
                target: String,
                domain: Option<String>,
                target_ip: Option<String>,
                node: String,
                outbound: String,
                start: String,
                status: String,
                start_ts: i64,
                duration: u64,
                key: hapfq_core::traffic::AccessConnRef,
                // 规则求值输入：入站、目标 IP（host 为 IP 时）、端口
                inbound: String,
                host_ip: Option<std::net::IpAddr>,
                port: Option<u16>,
            }
            let rows: Vec<Row> = entries
                .into_iter()
                .map(|e| {
                    let (_, node_name) = hist.node_of(&e.outbound);
                    let entry_naive = hapfq_core::traffic::parse_xray_time_naive_epoch(&e.time).unwrap_or(last_naive);
                    let duration = hapfq_core::traffic::access_age_secs(entry_naive, last_naive, mtime_epoch, now);
                    let start_ts = now - duration as i64;
                    // 目标显示：access 目标已是域名直接用；是 IP 时找嗅探域名，命中则域名优先、IP 留作 targetIp
                    let (host, port) = hapfq_core::traffic::split_host_port(&e.target);
                    let domain = if hapfq_core::traffic::is_ip_host(&host) {
                        hapfq_core::traffic::sniffed_domain_for(&e, &infos)
                    } else {
                        Some(host.clone())
                    };
                    let (target, target_ip) = match (&domain, port) {
                        (Some(d), Some(p)) if hapfq_core::traffic::is_ip_host(&host) => {
                            (format!("{}:{}:{}", e.network, d, p), Some(e.target.clone()))
                        }
                        _ => (format!("{}:{}", e.network, e.target), None),
                    };
                    // 匹配键 hosts 双形态：嗅探域名 + 原始 host（IP 或域名），任一命中即可
                    let mut hosts = vec![host.clone()];
                    if let Some(d) = &domain {
                        if !hosts.contains(d) {
                            hosts.push(d.clone());
                        }
                    }
                    let host_ip = host.parse::<std::net::IpAddr>().ok();
                    Row {
                        id: format!("{}-{}-{}", e.time, e.source, e.target),
                        source: e.source,
                        target,
                        domain,
                        target_ip,
                        node: node_name,
                        outbound: e.outbound,
                        start: e.time,
                        status: e.status,
                        start_ts,
                        duration,
                        key: hapfq_core::traffic::AccessConnRef { hosts, port, start_ts: Some(start_ts) },
                        inbound: e.inbound,
                        host_ip,
                        port,
                    }
                })
                .collect();
            let keys: Vec<_> = rows.iter().map(|r| r.key.clone()).collect();
            let (matched, match_stats) = hapfq_core::traffic::match_tun_bytes(&keys, &tun_conns);
            let mut conns: Vec<Value> = rows
                .into_iter()
                .zip(matched)
                .map(|(r, m)| {
                    let (up, down, src, process) = match &m {
                        Some(t) => (json!(t.up), json!(t.down), "tun", t.process.clone()),
                        None => (Value::Null, Value::Null, "", String::new()),
                    };
                    let process_opt = if process.is_empty() { None } else { Some(process.as_str()) };
                    let (rule, rule_source) = annotate_xray_conn(&rule_ctx, &r.inbound, r.domain.as_deref(), r.host_ip, r.port, &r.outbound, tun_bytes_available, process_opt);
                    let (exit_key, _) = hist.node_of(&r.outbound);
                    let chain = conn_chain_text(&rule_ctx, &exit_key);
                    json!({
                        "id": r.id,
                        "source": r.source, "target": r.target, "domain": r.domain, "targetIp": r.target_ip,
                        "process": process,
                        "node": r.node, "outbound": r.outbound, "chain": chain,
                        "rule": rule, "ruleSource": rule_source,
                        "up": up, "down": down, "bytesSource": src, "start": r.start, "status": r.status,
                        "startTs": r.start_ts, "durationSecs": r.duration,
                    })
                })
                .collect();
            // TUN 层直连/拦截/自定义出口的连接不进 Xray（在 TUN 层就分流走了），
            // Xray access 里没有对应行——不补的话进程规则→直连的连接在连接页
            // 凭空消失，验收时无从确认。从 TUN clash 活连接补这些行（进程名、
            // 字节、规则标注与 sing-box 模式同口径）；走 proxy 的 TUN 连接已由
            // 上面的 access 行代表，不重复补。
            let mut tun_direct_rows = 0usize;
            if let Some(v) = &clash_live {
                for c in hapfq_core::traffic::parse_clash_connection_list(v) {
                    let tag = c.chains.last().cloned().unwrap_or_default();
                    if tag.is_empty() || tag == "proxy" || tag == "dns-out" {
                        continue;
                    }
                    if !c.inbound_type.ends_with("tun-in") {
                        continue;
                    }
                    let (_, node_name) = hist.node_of(&tag);
                    let (rule, rule_source) = annotate_singbox_conn(&rule_ctx, &c, &tag);
                    let start_ts = hapfq_core::traffic::parse_rfc3339_epoch(&c.start);
                    let duration = start_ts.map(|t| (now - t).max(0) as u64);
                    let target = if c.network.is_empty() { c.target.clone() } else { format!("{}:{}", c.network, c.target) };
                    conns.push(json!({
                        "id": format!("tun-{}", c.id),
                        "source": c.source, "target": target,
                        "domain": if c.host.is_empty() { Value::Null } else { json!(c.host) },
                        "process": c.process,
                        "node": node_name, "outbound": tag, "chain": "",
                        "rule": rule, "ruleSource": rule_source,
                        "up": c.up, "down": c.down, "bytesSource": "tun", "start": c.start, "status": "accepted",
                        "startTs": start_ts, "durationSecs": duration,
                    }));
                    tun_direct_rows += 1;
                }
                // 合并后按开始时间倒序（access 行与 TUN 直连行同表）
                conns.sort_by(|a, b| b["startTs"].as_i64().unwrap_or(0).cmp(&a["startTs"].as_i64().unwrap_or(0)));
            }
            let matched_total = match_stats.matched + tun_direct_rows;
            let (up_rate, down_rate) = {
                let t = app.traffic.lock().await;
                (t.up_rate, t.down_rate)
            };
            let total = conns.len();
            // 零匹配可观测：note 带匹配数；日志 5 分钟至多一行原因分类，不刷屏
            if tun_bytes_available && match_stats.matched == 0 && total > 0 {
                let mut last = app.tun_match_log_at.lock().await;
                if now - *last >= 300 {
                    *last = now;
                    drop(last);
                    log(&app, format!(
                        "TUN 字节匹配为零：access {} 条、TUN 连接 {} 条、键不匹配 {} 条（clash 有响应，连接多为已关闭或键形态不一致）",
                        total, match_stats.clash_total, match_stats.key_miss
                    )).await;
                }
            }
            let mut note = if tun_bytes_available && matched_total > 0 {
                format!("TUN 模式：逐连接字节来自 TUN 层统计，已匹配 {}/{} 条，未匹配到的连接显示 —", matched_total, total)
            } else if tun_bytes_available {
                format!("TUN 模式：TUN 层字节暂未匹配到连接（TUN 连接 {} 条，键不匹配 {} 条；已关闭连接字节保留 10 分钟）", match_stats.clash_total, match_stats.key_miss)
            } else if tun_running {
                "TUN 运行中但 TUN 层连接数据暂不可用（核心可能正在启动），先显示连接事件与时长".to_string()
            } else {
                "Xray 模式显示最近的连接事件与持续时长（access 日志）；开启 TUN 后可显示逐连接字节".to_string()
            };
            // 进程识别可观测：TUN 层有连接但全无进程名时明说（进程规则无法命中，
            // 不是进程名写错）——与 sing-box 模式同口径
            if tun_bytes_available && !tun_conns.is_empty() && tun_conns.iter().all(|t| t.process.is_empty()) {
                note.push_str("；TUN 层未识别到任何连接的进程名，进程规则无法命中（进程列为 —），请截图此页反馈");
            }
            ok(json!({"mode": "xray", "connections": conns, "total": total, "upRate": up_rate, "downRate": down_rate,
                "tunBytesAvailable": tun_bytes_available, "matchedCount": matched_total,
                "clashCount": match_stats.clash_total, "note": note}))
        }
        None => ok(json!({"mode": "none", "connections": [], "total": 0, "upRate": 0, "downRate": 0, "note": "核心未运行"})),
    }
}

#[derive(Deserialize)]
struct HistoryQuery {
    #[serde(default)]
    range: String,
    /// 浏览器时区偏移（分钟，UTC+8 传 480）：日界与小时桶按本地时间切
    #[serde(default, rename = "utcOffsetMin")]
    utc_offset_min: i64,
}

/// GET /api/traffic/history?range=today|7d|30d&utcOffsetMin=480：流量历史聚合
async fn get_traffic_history(AxState(_app): AxState<Shared>, Query(q): Query<HistoryQuery>) -> Response {
    let range = hapfq_core::traffic::HistoryRange::parse(&q.range);
    let offset = q.utc_offset_min.clamp(-720, 840) * 60;
    let now = now_secs();
    let agg = hapfq_core::state::traffic_aggregate(range, now, offset);
    ok(json!({
        "range": q.range,
        "totalUp": agg.total_up,
        "totalDown": agg.total_down,
        "byNode": agg.by_node.iter().map(|(k, n, u, d)| json!({"node": k, "name": n, "up": u, "down": d})).collect::<Vec<_>>(),
        "series": agg.series.iter().map(|(t, u, d)| json!({"t": t, "up": u, "down": d})).collect::<Vec<_>>(),
    }))
}

// ---------- 配置备份 / 恢复 ----------

/// 备份格式 v1：不含账号、密码哈希与 token（恢复时保留本机账号与登录态）
fn build_backup(st: &State) -> Value {
    json!({
        "version": 1,
        "exportedAt": now_secs(),
        "nodes": st.servers,
        "subscriptions": st.subscriptions,
        "rulesText": st.rules_text,
        "customRulesText": st.custom_rules_text,
        // 3.0.32：独立进程规则随备份走
        "processRules": st.process_rules.clone().unwrap_or_default(),
        "setting": st.setting,
        "ports": st.ports,
        "outbounds": st.outbounds,
        "connected": st.connected,
        "manualGroupName": st.manual_group_name,
        "manualGroups": st.manual_groups,
        // 2.5.0：规则集订阅（只带订阅定义，规则集文件不进备份，恢复后重新下载）
        // 与自动组前置（节点前置随 Node.dialer 一并序列化）
        "rulesets": st.rulesets.iter().map(|r| json!({"name": r.name, "url": r.url, "intervalHours": r.interval_hours})).collect::<Vec<_>>(),
        "autoDialers": st.auto_dialers,
    })
}

struct BackupData {
    nodes: Vec<Node>,
    subscriptions: Vec<Subscription>,
    rules_text: String,
    custom_rules_text: String,
    process_rules: Vec<hapfq_core::rules::ProcessRule>,
    setting: Setting,
    ports: Ports,
    outbounds: Vec<OutboundGroup>,
    connected: Option<String>,
    manual_group_name: String,
    manual_groups: Vec<String>,
    rulesets: Vec<hapfq_core::ruleset::RulesetSub>,
    auto_dialers: std::collections::HashMap<String, String>,
}

/// 校验备份 JSON（纯函数）：任一字段坏掉整体拒绝，不落盘
fn validate_backup(v: &Value) -> Result<BackupData, String> {
    if v["version"].as_i64() != Some(1) {
        return Err("备份版本不支持（需要 version=1）".into());
    }
    let nodes: Vec<Node> = serde_json::from_value(v["nodes"].clone()).map_err(|e| format!("nodes 格式错误: {e}"))?;
    let subscriptions: Vec<Subscription> =
        serde_json::from_value(v["subscriptions"].clone()).map_err(|e| format!("subscriptions 格式错误: {e}"))?;
    let mut rules_text = v["rulesText"].as_str().ok_or("rulesText 缺失或不是字符串")?.to_string();
    parse_rules(&rules_text).map_err(|e| format!("rulesText 规则校验失败: {e}"))?;
    let mut custom_rules_text = v["customRulesText"].as_str().unwrap_or("").to_string();
    if !custom_rules_text.trim().is_empty() {
        parse_rules(&custom_rules_text).map_err(|e| format!("customRulesText 规则校验失败: {e}"))?;
    }
    let setting: Setting = serde_json::from_value(v["setting"].clone()).map_err(|e| format!("setting 格式错误: {e}"))?;
    setting.dns_hosts_entries().map_err(|e| format!("备份里的 DNS hosts 不合法: {e}"))?;
    setting.validate_auto_speedtest_interval().map_err(|e| format!("备份里的定时测速间隔不合法: {e}"))?;
    setting.validate_enums().map_err(|e| format!("备份里的设置不合法: {e}"))?;
    setting.validate_net_settings().map_err(|e| format!("备份里的下载加速/应用内代理设置不合法: {e}"))?;
    if nodes.len() > 2000 || subscriptions.len() > 100 {
        return Err("备份里的节点/订阅数量超出上限".into());
    }
    for n in &nodes {
        if n.port == 0 || n.address.trim().is_empty() || n.name.chars().count() > 256 {
            return Err("备份里有字段不合法的节点（端口/地址/名称）".into());
        }
    }
    for sub in &subscriptions {
        if sub.servers.len() > 5000 {
            return Err("备份里有订阅节点数超出上限".into());
        }
        for n in &sub.servers {
            if n.port == 0 || n.address.trim().is_empty() || n.name.chars().count() > 256 {
                return Err("备份里有字段不合法的订阅节点（端口/地址/名称）".into());
            }
        }
    }
    let ports: Ports = serde_json::from_value(v["ports"].clone()).map_err(|e| format!("ports 格式错误: {e}"))?;
    ports.validate().map_err(|e| format!("备份里的端口不合法: {e}"))?;
    let outbounds: Vec<OutboundGroup> =
        serde_json::from_value(v["outbounds"].clone()).map_err(|e| format!("outbounds 格式错误: {e}"))?;
    for g in &outbounds {
        validate_outbound(g).map_err(|e| format!("备份里的出站组不合法: {e}"))?;
    }
    let connected = v["connected"].as_str().map(|s| s.to_string());
    let manual_group_name = v["manualGroupName"].as_str().unwrap_or("手动节点").to_string();
    let manual_groups: Vec<String> = serde_json::from_value(v["manualGroups"].clone()).unwrap_or_default();
    // 2.5.0 字段：旧备份没有则为空。规则集逐项校验；规则文本引用的规则集
    // 必须在备份内（恢复后引用不能悬空）；前置引用只验形态，目标存在性在
    // 启动建图时报（备份自洽时恒存在）
    let mut rulesets: Vec<hapfq_core::ruleset::RulesetSub> = Vec::new();
    if let Some(arr) = v["rulesets"].as_array() {
        if arr.len() > 100 {
            return Err("备份里的规则集数量超出上限".into());
        }
        for item in arr {
            let name = item["name"].as_str().unwrap_or("").to_string();
            let url = item["url"].as_str().unwrap_or("").trim().to_string();
            let interval_hours = item["intervalHours"].as_u64().unwrap_or(0) as u32;
            if hapfq_core::ruleset::valid_ruleset_name(&name).is_err() {
                return Err(format!("备份里有名称不合法的规则集：{name}"));
            }
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                return Err(format!("备份里规则集 {name} 的地址不是 http(s) 链接"));
            }
            if ![0u32, 6, 12, 24, 72].contains(&interval_hours) {
                return Err(format!("备份里规则集 {name} 的更新间隔不合法"));
            }
            if rulesets.iter().any(|r: &hapfq_core::ruleset::RulesetSub| r.name == name) {
                return Err(format!("备份里规则集 {name} 重复"));
            }
            rulesets.push(hapfq_core::ruleset::RulesetSub { name, url, interval_hours, last_error: "备份恢复后尚未下载".into(), ..Default::default() });
        }
    }
    let known: Vec<&str> = rulesets.iter().map(|r| r.name.as_str()).collect();
    for text in [&rules_text, &custom_rules_text] {
        if let Ok(parsed) = parse_rules(text) {
            for name in hapfq_core::rules::referenced_rulesets(&parsed) {
                if !known.contains(&name.as_str()) {
                    return Err(format!("备份的规则引用了备份中不存在的规则集「{name}」"));
                }
            }
        }
    }
    let dialer_form_ok = |d: &str| d.is_empty() || hapfq_core::chain::parse_dialer_ref(d).is_some();
    for n in nodes.iter().chain(subscriptions.iter().flat_map(|s| s.servers.iter())) {
        if !dialer_form_ok(&n.dialer) {
            return Err(format!("备份里节点「{}」的前置引用形态不合法", n.name));
        }
    }
    let mut auto_dialers: std::collections::HashMap<String, String> = Default::default();
    if let Some(obj) = v["autoDialers"].as_object() {
        for (k, val) in obj {
            let Some(d) = val.as_str() else {
                return Err("备份里的自动组前置形态不合法".into());
            };
            if !k.starts_with("auto:") || !dialer_form_ok(d) || d.is_empty() {
                return Err("备份里的自动组前置形态不合法".into());
            }
            auto_dialers.insert(hapfq_core::chain::normalize_auto_locator(k), d.to_string());
        }
    }
    // 3.0.32：独立进程规则。有字段则校验；老备份无字段则从两份文本抽取
    // 迁移（与存档迁移同口径），文本剥离后落盘不再双数据源。
    let ext_names: Vec<String> = ext_outbounds_merged(&rules_text, &custom_rules_text).unwrap_or_default().iter().map(|e| e.name.clone()).collect();
    let process_rules: Vec<hapfq_core::rules::ProcessRule> = if v.get("processRules").is_some() {
        let list: Vec<hapfq_core::rules::ProcessRule> =
            serde_json::from_value(v["processRules"].clone()).map_err(|e| format!("processRules 格式错误: {e}"))?;
        hapfq_core::rules::validate_process_rules(&list, &ext_names).map_err(|e| format!("备份里的进程规则不合法: {e}"))?;
        rules_text = hapfq_core::rules::extract_process_rules(&rules_text).0;
        custom_rules_text = hapfq_core::rules::extract_process_rules(&custom_rules_text).0;
        list
    } else {
        let (t1, mut list) = hapfq_core::rules::extract_process_rules(&rules_text);
        let (t2, extra) = hapfq_core::rules::extract_process_rules(&custom_rules_text);
        for p in extra {
            let key = hapfq_core::rules::normalize_process_name(&p.name);
            if !list.iter().any(|x| hapfq_core::rules::normalize_process_name(&x.name) == key) {
                list.push(p);
            }
        }
        rules_text = t1;
        custom_rules_text = t2;
        list
    };
    Ok(BackupData { nodes, subscriptions, rules_text, custom_rules_text, process_rules, setting, ports, outbounds, connected, manual_group_name, manual_groups, rulesets, auto_dialers })
}

/// 应用备份（纯函数）：替换配置字段，保留账号/token/系统代理与 TUN 偏好；返回 (节点数, 订阅数)。
/// 本机专属字段不随备份走：core_path（本机核心路径，备份机的路径在本机多半不存在）、
/// allow_lan_ui（是否把管理页面开到局域网是本机安全决策，备份不能悄悄打开）。
fn apply_backup(st: &mut State, b: BackupData) -> (usize, usize) {
    let counts = (b.nodes.len(), b.subscriptions.len());
    let local_core_path = st.setting.core_path.clone();
    let local_allow_lan_ui = st.setting.allow_lan_ui;
    // 3.0.5 M5：页面口是本机监听口，备份恢复保留本机值——恢复
    // 他机备份不得把页面口改到别处让当前页面失联（其余端口随备份走）
    let local_ui_port = st.ports.ui_port;
    st.servers = b.nodes;
    st.subscriptions = b.subscriptions;
    st.rules_text = b.rules_text;
    st.custom_rules_text = b.custom_rules_text;
    st.process_rules = Some(b.process_rules);
    st.setting = b.setting;
    st.setting.core_path = local_core_path;
    st.setting.allow_lan_ui = local_allow_lan_ui;
    st.ports = b.ports;
    st.ports.ui_port = local_ui_port;
    st.outbounds = b.outbounds;
    st.manual_group_name = b.manual_group_name;
    st.manual_groups = b.manual_groups;
    // 2.5.0：规则集订阅定义随备份走（文件不在备份内，恢复后为未下载状态，
    // 自动更新间隔>0 的会在一分钟内被自动更新循环拉取）；自动组前置过滤
    // 指向不存在订阅的键
    st.rulesets = b.rulesets;
    st.auto_dialers = b
        .auto_dialers
        .into_iter()
        .filter(|(k, _)| {
            if let Some(rest) = k.strip_prefix("auto:sub:") {
                rest.parse::<usize>().map(|m| m >= 1 && m <= st.subscriptions.len()).unwrap_or(false)
            } else {
                true
            }
        })
        .collect();
    // locator 随节点列表变化：旧延迟表作废；连接选择能解析才保留
    st.latencies.clear();
    st.http_latencies.clear();
    st.connected = b.connected.filter(|loc| st.resolve(loc).is_ok() || loc.starts_with("auto:"));
    counts
}

/// unix 秒 -> YYYYMMDD（UTC，备份文件名用）
fn yyyymmdd(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86400);
    // civil-from-days（Howard Hinnant 算法）
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}{m:02}{d:02}")
}

/// GET /api/backup：直接返回备份 JSON 文件体（带 Content-Disposition），UI 用 fetch 带 token 下载
async fn get_backup(AxState(app): AxState<Shared>) -> Response {
    log(&app, "已导出配置备份".into()).await;
    let backup = build_backup(&*app.state.lock().await);
    let filename = format!("hapfq-backup-{}.json", yyyymmdd(now_secs()));
    (
        [
            (header::CONTENT_TYPE, "application/json".to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{filename}\"")),
        ],
        serde_json::to_string_pretty(&backup).unwrap(),
    )
        .into_response()
}

/// GET /api/rescue/entry：下载桌面紧急恢复入口文件（macOS）。守护自愈补写失败时用户可
/// 下载后自己存到桌面（用户介导的保存不受 TCC 限制）。鉴权与其它 /api 一致（auth_mw）。
async fn get_rescue_entry(AxState(_app): AxState<Shared>) -> Response {
    if !rescue_entry_supported() {
        return fail("当前平台不需要下载恢复入口文件（Windows 用安装器创建的桌面快捷方式）");
    }
    (
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            // filename* 带 UTF-8 中文名（紧急恢复 = %E7%B4%A7%E6%80%A5%E6%81%A2%E5%A4%8D），filename 为 ASCII 兜底
            (header::CONTENT_DISPOSITION, "attachment; filename=\"HapFQ-rescue.command\"; filename*=UTF-8''HapFQ%E7%B4%A7%E6%80%A5%E6%81%A2%E5%A4%8D.command".to_string()),
        ],
        RESCUE_ENTRY_CONTENT,
    )
        .into_response()
}

async fn post_backup_restore(AxState(app): AxState<Shared>, Json(v): Json<Value>) -> Response {
    let data = match validate_backup(&v) {
        Ok(d) => d,
        Err(e) => return fail(e),
    };
    let (nodes, subscriptions) = {
        let mut st = app.state.lock().await;
        let counts = apply_backup(&mut st, data);
        let _ = save_state(&st);
        counts
    };
    log(&app, format!("配置已从备份恢复：{nodes} 个手动节点、{subscriptions} 个订阅")).await;
    let restart_warn = restart_if_running(&app).await.err().map(|e| format!("配置已恢复，但核心重启失败（运行中核心仍是旧配置）：{e}"));
    // 备份可能改了端口：系统代理仍指向旧端口会黑洞，按新端口重写（与改端口同逻辑）
    {
        let (on, mode, ports) = {
            let st = app.state.lock().await;
            (st.sys_proxy_on, st.sys_proxy_mode.clone(), st.ports.clone())
        };
        if on && core_running(&app).await {
            let _sp = app.sysproxy_op_lock.lock().await;
            match set_system_proxy(true, if mode == "rule" { "rule" } else { "global" }, &ports).await {
                Ok(()) => log(&app, "备份恢复：系统代理已按恢复后的端口重写".into()).await,
                Err(e) => log(&app, format!("备份恢复：系统代理按新端口重写失败: {e}（请手动开关一次系统代理）")).await,
            }
        }
    }
    let mut v = json!({"nodes": nodes, "subscriptions": subscriptions});
    if let Some(w) = restart_warn {
        if let Some(o) = v.as_object_mut() { o.insert("warning".into(), json!(w)); }
    }
    ok(v)
}

async fn set_install_step(app: &Shared, step: impl Into<String>) {
    *app.install_step.lock().await = step.into();
}

fn now_secs() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

type Shared = Arc<App>;

fn ok(data: Value) -> Response {
    Json(json!({"ok": true, "data": data})).into_response()
}
fn fail(msg: impl Into<String>) -> Response {
    (StatusCode::OK, Json(json!({"ok": false, "error": msg.into()}))).into_response()
}

/// 守护日志落盘上限：~/.hapfq/daemon.log 超过 2MB 轮转到 daemon.log.1（只留两份）。
/// 页面日志是内存环、守护重启即丢，更新后 TUN 恢复失败的证据全在环里会跟着丢——
/// 落盘后重启/更新都还在，诊断报告也读它。/tmp/hapfq-daemon.log（launchd 标准输出）保持现状。
const DAEMON_LOG_MAX_BYTES: u64 = 2 * 1024 * 1024;

fn daemon_log_path() -> PathBuf {
    data_dir().join("daemon.log")
}

/// 日志轮转（纯文件操作，可测）：当前文件超过上限时改名 .1（覆盖旧 .1），返回是否轮转了。
fn rotate_daemon_log(path: &std::path::Path, max_bytes: u64) -> bool {
    let over = std::fs::metadata(path).map(|m| m.len() > max_bytes).unwrap_or(false);
    if !over {
        return false;
    }
    let bak = path.with_extension("log.1");
    let _ = std::fs::remove_file(&bak);
    std::fs::rename(path, &bak).is_ok()
}

fn append_daemon_log(line: &str) {
    // 串行化轮转+追加：并发两任务同时轮转会删掉对方刚轮转出的整段日志
    static LOG_LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    let _guard = LOG_LOCK.get_or_init(|| std::sync::Mutex::new(())).lock().unwrap_or_else(|e| e.into_inner());
    let path = daemon_log_path();
    // 数据目录可能尚不存在（首装/首启时状态还没落盘）：先建目录，
    // 否则 OpenOptions create 只建文件不建目录，早期日志与 panic 落盘会静默丢
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    rotate_daemon_log(&path, DAEMON_LOG_MAX_BYTES);
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        use std::io::Write;
        let _ = writeln!(f, "{line}");
    }
}

/// panic 落盘行（纯函数，可测）：载荷 + 位置 + backtrace 摘要（截前 24 行、总长封顶）。
/// 守护 panic 的 stderr 只进 launchd 的 /tmp/hapfq-daemon.log，重启即失——
/// 落一份到 ~/.hapfq/daemon.log，崩溃证据与业务日志同处、重启不丢。
fn panic_log_line(payload: &str, location: Option<&str>, backtrace: &str) -> String {
    let bt: String = backtrace.lines().take(24).collect::<Vec<_>>().join(" | ");
    let bt: String = if bt.chars().count() > 3000 { format!("{}…", bt.chars().take(3000).collect::<String>()) } else { bt };
    match location {
        Some(loc) => format!("PANIC: {payload}（{loc}）backtrace: {bt}"),
        None => format!("PANIC: {payload} backtrace: {bt}"),
    }
}

/// 装 panic hook：先把 panic 写进 daemon.log 再走默认 hook（stderr 照常输出）。
/// hook 内只做容错的文件追加，绝不二次 panic。
fn install_panic_hook() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let payload: String = if let Some(s) = info.payload().downcast_ref::<&str>() {
            s.to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "（无载荷）".to_string()
        };
        let location = info.location().map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()));
        let backtrace = std::backtrace::Backtrace::force_capture().to_string();
        append_daemon_log(&format!("[{}] {}", chrono_like(), panic_log_line(&payload, location.as_deref(), &backtrace)));
        prev(info);
    }));
}

/// 日志里只记订阅地址的 host（3.0.32）：路径型 token 的订阅链接
/// 通用脱敏抹不掉，完整 URL 绝不进日志。
fn url_host_only(url: &str) -> String {
    let rest = url.split("://").nth(1).unwrap_or(url);
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or(host);
    if host.is_empty() { "(unknown host)".into() } else { host.to_string() }
}

async fn log(app: &Shared, line: String) {
    // 日志落盘前统一脱敏：订阅链接（含 token）与节点链接不以明文进 daemon.log。
    // try_lock 取订阅地址表：调用方可能正持 state 锁，拿不到就只走通用脱敏，绝不死锁
    let known: Vec<String> = match app.state.try_lock() {
        Ok(st) => st.subscriptions.iter().map(|s| s.address.clone()).collect(),
        Err(_) => Vec::new(),
    };
    let line = redact_line_with(&line, &known);
    // 单行截断 2KB：日志环只有条数上限，病理长行会让 500 行环膨胀到数十 MB
    let line: String = if line.chars().count() > 2048 { format!("{}…", line.chars().take(2048).collect::<String>()) } else { line };
    let entry = format!("[{}] {}", chrono_like(), line);
    {
        let mut logs = app.logs.lock().await;
        logs.push_back(entry.clone());
        while logs.len() > 500 {
            logs.pop_front();
        }
    }
    append_daemon_log(&entry);
}
fn chrono_like() -> String {
    // 不引 chrono：用 unix 秒即可，日志只做人读
    let s = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    s.to_string()
}

fn sha256_hex(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    format!("{:x}", h.finalize())
}

/// 旧版密码哈希（加盐 SHA-256）：仅用于旧账号的登录校验与升级
fn legacy_hash_password(salt: &str, password: &str) -> String {
    let mut h = Sha256::new();
    h.update(salt.as_bytes());
    h.update(password.as_bytes());
    hex::encode(h.finalize())
}

/// Argon2id 哈希（PHC 字符串，盐 16 字节随机）
fn argon2_hash(password: &str) -> String {
    use argon2::password_hash::{PasswordHasher, SaltString};
    let mut salt_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes).expect("salt encode");
    argon2::Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .expect("argon2 hash")
        .to_string()
}

/// 校验密码：返回 (是否通过, 是否需要升级哈希)。旧 SHA-256 账号通过后需升级为 Argon2id
fn verify_password(acc: &Account, password: &str) -> (bool, bool) {
    use argon2::password_hash::{PasswordHash, PasswordVerifier};
    if acc.hash_phc.starts_with("$argon2") {
        let ok = PasswordHash::new(&acc.hash_phc)
            .map(|h| argon2::Argon2::default().verify_password(password.as_bytes(), &h).is_ok())
            .unwrap_or(false);
        return (ok, false);
    }
    if !acc.hash_hex.is_empty() && ct_eq_bytes(acc.hash_hex.as_bytes(), legacy_hash_password(&acc.salt, password).as_bytes()) {
        return (true, true);
    }
    (false, false)
}
fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

/// token 淘汰（真 LRU）：按签发顺序删最旧，绝不淘汰刚签发的 keep_key。
/// order 与 map 同步维护：先清 order 里已不在 map 的残留，再从旧到新淘汰。
fn evict_old_tokens(map: &mut HashMap<String, String>, order: &mut Vec<String>, keep_key: &str, cap: usize) {
    order.retain(|k| map.contains_key(k));
    while map.len() > cap {
        let Some(pos) = order.iter().position(|k| k != keep_key) else { break };
        let k = order.remove(pos);
        map.remove(&k);
    }
    // 旧状态无 order 记录时 map 可能仍超限：任意淘汰兜底（仍跳过新 token）
    while map.len() > cap {
        let Some(k) = map.keys().find(|k| k.as_str() != keep_key).cloned() else { break };
        map.remove(&k);
    }
}

/// 注销全部会话：清空所有 token（含当前），所有设备需重新登录。
/// 用于怀疑 token 泄露或换设备时一键作废。
async fn post_logout_all(AxState(app): AxState<Shared>) -> Response {
    if app.selfupdate.lock().await.phase == UpdatePhase::Installing {
        return fail("在线更新安装中，请等新守护起来后再注销全部会话");
    }
    let n = {
        let mut st = app.state.lock().await;
        let n = st.token_hashes.len();
        st.token_hashes.clear();
        st.token_order.clear();
        st.session_meta.clear();
        if let Err(e) = save_state(&st) {
            return fail(format!("注销全部会话失败: {e}"));
        }
        n
    };
    log(&app, format!("已注销全部会话（作废 {n} 个登录 token）")).await;
    ok(json!({"revoked": n}))
}

/// 从请求头取当前会话的 token 哈希（会话 ID）；无 Bearer 返回空串
fn bearer_hash(headers: &axum::http::HeaderMap) -> String {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if token.is_empty() { String::new() } else { sha256_hex(token) }
}

/// 会话列表（2.6.4）：当前账号全部登录会话，当前会话置顶；
/// 只回显 token 哈希作会话 ID，不回显 token 原文
async fn get_sessions(AxState(app): AxState<Shared>, headers: axum::http::HeaderMap) -> Response {
    let current = bearer_hash(&headers);
    let st = app.state.lock().await;
    let Some(username) = st.token_hashes.get(&current).cloned() else {
        return (StatusCode::UNAUTHORIZED, Json(json!({"ok": false, "error": "unauthorized"}))).into_response();
    };
    let list = hapfq_core::session::list_sessions(&st.token_hashes, &st.session_meta, &username, &current);
    let sessions: Vec<Value> = list
        .iter()
        .map(|s| json!({
            "id": s.id, "os": s.os, "device": s.device, "browser": s.browser, "surface": s.surface,
            "ip": s.ip, "createdAt": s.created_at, "lastSeen": s.last_seen, "current": s.current
        }))
        .collect();
    ok(json!({"sessions": sessions}))
}

#[derive(Deserialize)]
struct RevokeSession {
    id: String,
}

/// 注销单个会话（2.6.4）：只能注销自己账号的会话；
/// 注销当前会话等同退出登录（前端据 wasCurrent 回登录页）
async fn post_revoke_session(AxState(app): AxState<Shared>, headers: axum::http::HeaderMap, Json(r): Json<RevokeSession>) -> Response {
    if app.selfupdate.lock().await.phase == UpdatePhase::Installing {
        return fail("在线更新安装中，请等新守护起来后再注销会话");
    }
    let current = bearer_hash(&headers);
    let mut st = app.state.lock().await;
    let Some(username) = st.token_hashes.get(&current).cloned() else {
        return (StatusCode::UNAUTHORIZED, Json(json!({"ok": false, "error": "unauthorized"}))).into_response();
    };
    // 落盘失败回滚点（3.0.5 M16）：注销只改了内存、盘上还在时
    // 守护重启会让已注销会话复活——失败须把会话放回去
    let saved_entry = (
        st.token_hashes.get(&r.id).cloned(),
        st.token_order.iter().position(|k| k == &r.id),
        st.session_meta.get(&r.id).cloned(),
    );
    let revoked = {
        let State { token_hashes, token_order, session_meta, .. } = &mut *st;
        hapfq_core::session::revoke_session(token_hashes, token_order, session_meta, &r.id, &username)
    };
    if !revoked {
        return fail("会话不存在或不属于当前账号");
    }
    if let Err(e) = save_state(&st) {
        if let (Some(u), pos, meta) = saved_entry {
            st.token_hashes.insert(r.id.clone(), u);
            match pos {
                Some(p) if p <= st.token_order.len() => st.token_order.insert(p, r.id.clone()),
                _ => st.token_order.push(r.id.clone()),
            }
            if let Some(m) = meta {
                st.session_meta.insert(r.id.clone(), m);
            }
        }
        return fail(format!("注销会话失败: {e}"));
    }
    let was_current = r.id == current;
    log(&app, format!("已注销一个登录会话{}", if was_current { "（当前会话）" } else { "" })).await;
    ok(json!({"revoked": true, "wasCurrent": was_current}))
}

/// 登录失败记录：(连续失败数, 锁定截止秒, 最近失败秒)
type LoginAttempts = HashMap<IpAddr, (u32, i64, i64)>;

/// 登录锁定剩余秒数（未锁定返回 None）
fn login_locked_remaining(map: &LoginAttempts, ip: IpAddr, now: i64) -> Option<i64> {
    map.get(&ip).and_then(|(_, until, _)| if *until > now { Some(*until - now) } else { None })
}

/// 剪枝登录失败表：锁定已过期且最近 1 小时无失败的条目删除（长跑防无界增长）；
/// 仍超上限时按最近失败时间从旧到新淘汰（锁定中的不淘汰）。
fn prune_login_attempts(map: &mut LoginAttempts, now: i64) {
    map.retain(|_, (_, until, last)| *until > now || now - *last <= 3600);
    while map.len() > 1024 {
        let Some(oldest) = map.iter().filter(|(_, (_, until, _))| *until <= now).min_by_key(|(_, (_, _, last))| *last).map(|(ip, _)| *ip) else { break };
        map.remove(&oldest);
    }
}

/// 记录一次登录失败：连续 5 次锁定 60 秒；返回锁定剩余秒数（本次触发或已在锁定中）
fn register_login_failure(map: &mut LoginAttempts, ip: IpAddr, now: i64) -> Option<i64> {
    if map.len() > 256 {
        prune_login_attempts(map, now);
    }
    let e = map.entry(ip).or_insert((0, 0, now));
    if e.1 > now {
        return Some(e.1 - now);
    }
    e.0 += 1;
    e.2 = now;
    if e.0 >= 5 {
        // 退避递增：锁定次数越多锁越久（60→300→900 秒），计数不清零以便累计
        let lock_secs = if e.0 >= 15 { 900 } else if e.0 >= 10 { 300 } else { 60 };
        e.1 = now + lock_secs;
        Some(lock_secs)
    } else {
        None
    }
}

/// 同源校验：请求带 Origin 时其 authority 必须与 Host 一致（防跨站表单打登录/注册接口）；
/// 无 Origin（非浏览器客户端）放行。Origin 为 "null" 等异常值一律不通过。
fn origin_host_ok(headers: &axum::http::HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let auth = origin.split("://").nth(1).unwrap_or(origin);
    let auth = auth.split('/').next().unwrap_or("");
    !auth.is_empty() && auth.eq_ignore_ascii_case(host.trim())
}

/// Host 白名单（防 DNS rebinding）：Host 头的主机部分只认回环名与实际绑定地址主机；
/// 恶意域名 rebinding 到 127.0.0.1 时 Host 是攻击者域名，在此拒绝（Origin 校验挡不住它）。
/// 无 Host 头（HTTP/1.0 客户端）放行——rebinding 攻击必须带浏览器生成的 Host。
fn host_allowed(headers: &axum::http::HeaderMap, bind_addr: &str) -> bool {
    let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let h = host.trim();
    let hostname = if let Some(rest) = h.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        h.rsplit_once(':').map(|(n, _)| n).unwrap_or(h)
    };
    let bind_host = bind_addr.rsplit_once(':').map(|(n, _)| n.trim_matches(['[', ']'])).unwrap_or("");
    // 绑定 0.0.0.0/::（局域网模式）时放行 IP 字面量 Host（手机/电脑用局域网 IP 访问）；
    // rebinding 的 Host 是攻击者域名而非 IP 字面量，仍被挡
    let wildcard_bind = bind_host == "0.0.0.0" || bind_host == "::";
    hostname.eq_ignore_ascii_case("localhost")
        || hostname == "127.0.0.1"
        || hostname == "::1"
        || (wildcard_bind && hostname.parse::<std::net::IpAddr>().is_ok())
        || (!bind_host.is_empty() && hostname.eq_ignore_ascii_case(bind_host))
}

/// 免登录路径：页面本体、版本/账户/登录接口与网页图标（2.6.6，登录页也要有图标）。
/// 互斥提示页白名单（3.0.3，3.0.4 双向）：互斥提示页（两个
/// 方向）仅放行自身流程所需的最小接口——版本/账号状态（只读）、
/// 登录/首次注册（鉴权本身）、切换打开方式（仍需登录 token，
/// 见 post_page_mode_browser / post_page_mode_window）、图标。
/// 其余 /api/* 一律拒绝，不留后门。
fn page_notice_whitelisted(path: &str) -> bool {
    matches!(
        path,
        "/api/version"
            | "/api/account"
            | "/api/login"
            | "/api/page-mode/browser"
            | "/api/page-mode/window"
            | "/favicon.ico"
            | "/favicon.png"
            | "/apple-touch-icon.png"
            | "/apple-touch-icon-precomposed.png"
    )
}

/// 互斥提示页（3.0.3，3.0.4 修死路）：独立简单页面，不加载主
/// UI、不下发业务数据。切换到浏览器模式走正常登录流程（已有
/// token 直接切，无 token 先登录/首次注册拿 token 再切），不
/// 绕过鉴权。死路修复：存量 token 若已被注销/淘汰，切换接口
/// 回 401——此时清掉本地 token 并恢复登录表单（含首次注册
/// 路径），用户重新登录后再切，不再卡在只有切换按钮的页面。
const NOTICE_HTML: &str = r#"<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>HapFQ</title><link rel="icon" href="/favicon.ico"><style>body{font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;background:#0b1220;color:#e8eef7;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}.card{background:#131e33;border:1px solid #263650;border-radius:14px;padding:28px;max-width:360px;width:90%}h1{font-size:18px;margin:0 0 10px}p{color:#9db2cc;font-size:14px;line-height:1.6}input{width:100%;box-sizing:border-box;margin:6px 0;padding:10px;border-radius:8px;border:1px solid #2c425f;background:#0d1626;color:#e8eef7}button{width:100%;padding:11px;border:0;border-radius:8px;background:#2f7bff;color:#fff;font-size:15px;cursor:pointer;margin-top:10px}.err{color:#ff8f8f;font-size:13px;min-height:18px}</style></head><body><div class="card"><h1>当前为应用窗口模式</h1><p>请在 HapFQ 应用窗口中操作（托盘菜单「打开 HapFQ 页面」）。如需改用浏览器页面，先登录后切换：</p><div id="form"></div><div class="err" id="msg2"></div></div><script>
const $=id=>document.getElementById(id);
async function switchMode(token){const b2=$('btn2');if(b2)b2.disabled=true;try{const r=await fetch('/api/page-mode/browser',{method:'POST',headers:{'Authorization':'Bearer '+token}});const j=await r.json().catch(()=>({}));if(r.ok&&j.ok){location.reload();return;}if(r.status===401){localStorage.removeItem('hapfq_token');showLoginForm('登录已失效，请重新登录后切换');return;}$('msg2').textContent=j.error||'切换失败，请重试';}catch(e){$('msg2').textContent='网络错误，请重试';}if(b2)b2.disabled=false;}
setInterval(async()=>{try{const r=await fetch('/api/version');const j=await r.json();if(j.data&&(j.data.windowFallback||j.data.pageOpenMode==='browser'))location.reload();}catch(e){}},2000);
function showLoginForm(msg){$('form').innerHTML='<input id="u" placeholder="用户名" autocomplete="username"><input id="p" type="password" placeholder="密码" autocomplete="current-password"><div class="err" id="msg"></div><button id="btn">登录并切换到浏览器模式</button>';$('msg2').textContent='';if(msg)$('msg').textContent=msg;
fetch('/api/account').then(r=>r.json()).then(j=>{if(j.data&&!j.data.hasAccounts)$('btn').textContent='注册并切换到浏览器模式';}).catch(()=>{});
$('btn').onclick=async()=>{const u=$('u').value.trim(),p=$('p').value;$('msg').textContent='';
try{let r=await fetch('/api/account');let j=await r.json();
if(j.data&&!j.data.hasAccounts){r=await fetch('/api/account',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:u,password:p})});j=await r.json();if(!j.ok)throw new Error(j.error||'注册失败');}
r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:u,password:p})});j=await r.json();if(!j.ok||!j.data||!j.data.token)throw new Error(j.error||'登录失败');
localStorage.setItem('hapfq_token',j.data.token);await switchMode(j.data.token);}catch(e){$('msg').textContent=e.message;}};}
function boot(){const t=localStorage.getItem('hapfq_token');if(t){$('form').innerHTML='<button id="btn2">切换到浏览器模式</button>';$('btn2').onclick=()=>switchMode(t);return;}showLoginForm('');}
boot();
</script></body></html>"#;

/// 反向互斥提示页（3.0.4）：浏览器模式下残留应用窗口（带应用
/// 标记）打开页面时只给此页，文案「当前为浏览器模式」；切换
/// 回应用窗口模式同样走正常登录鉴权（含 401 清 token 恢复
/// 登录表单），切后托盘显示窗口。浏览器来源不受影响，用户
/// 永远能从浏览器进设置切换，不锁死。
const BROWSER_NOTICE_HTML: &str = r#"<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>HapFQ</title><link rel="icon" href="/favicon.ico"><style>body{font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;background:#0b1220;color:#e8eef7;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}.card{background:#131e33;border:1px solid #263650;border-radius:14px;padding:28px;max-width:360px;width:90%}h1{font-size:18px;margin:0 0 10px}p{color:#9db2cc;font-size:14px;line-height:1.6}input{width:100%;box-sizing:border-box;margin:6px 0;padding:10px;border-radius:8px;border:1px solid #2c425f;background:#0d1626;color:#e8eef7}button{width:100%;padding:11px;border:0;border-radius:8px;background:#2f7bff;color:#fff;font-size:15px;cursor:pointer;margin-top:10px}.err{color:#ff8f8f;font-size:13px;min-height:18px}</style></head><body><div class="card"><h1>当前为浏览器模式</h1><p>请在浏览器中操作 HapFQ（托盘菜单「打开 HapFQ 页面」会打开浏览器页面）。如需改回应用窗口，先登录后切换：</p><div id="form"></div><div class="err" id="msg2"></div></div><script>
const $=id=>document.getElementById(id);
async function switchMode(token){const b2=$('btn2');if(b2)b2.disabled=true;try{const r=await fetch('/api/page-mode/window',{method:'POST',headers:{'Authorization':'Bearer '+token}});const j=await r.json().catch(()=>({}));if(r.ok&&j.ok){location.reload();return;}if(r.status===401){localStorage.removeItem('hapfq_token');showLoginForm('登录已失效，请重新登录后切换');return;}$('msg2').textContent=j.error||'切换失败，请重试';}catch(e){$('msg2').textContent='网络错误，请重试';}if(b2)b2.disabled=false;}
setInterval(async()=>{try{const r=await fetch('/api/version');const j=await r.json();if(j.data&&j.data.pageOpenMode==='window')location.reload();}catch(e){}},2000);
function showLoginForm(msg){$('form').innerHTML='<input id="u" placeholder="用户名" autocomplete="username"><input id="p" type="password" placeholder="密码" autocomplete="current-password"><div class="err" id="msg"></div><button id="btn">登录并切换到应用窗口模式</button>';$('msg2').textContent='';if(msg)$('msg').textContent=msg;
fetch('/api/account').then(r=>r.json()).then(j=>{if(j.data&&!j.data.hasAccounts)$('btn').textContent='注册并切换到应用窗口模式';}).catch(()=>{});
$('btn').onclick=async()=>{const u=$('u').value.trim(),p=$('p').value;$('msg').textContent='';
try{let r=await fetch('/api/account');let j=await r.json();
if(j.data&&!j.data.hasAccounts){r=await fetch('/api/account',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:u,password:p})});j=await r.json();if(!j.ok)throw new Error(j.error||'注册失败');}
r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:u,password:p})});j=await r.json();if(!j.ok||!j.data||!j.data.token)throw new Error(j.error||'登录失败');
localStorage.setItem('hapfq_token',j.data.token);await switchMode(j.data.token);}catch(e){$('msg').textContent=e.message;}};}
function boot(){const t=localStorage.getItem('hapfq_token');if(t){$('form').innerHTML='<button id="btn2">切换到应用窗口模式</button>';$('btn2').onclick=()=>switchMode(t);return;}showLoginForm('');}
boot();
</script></body></html>"#;

/// 切到浏览器模式（3.0.3 互斥提示页专用）：需登录 token（auth_mw
/// 正常鉴权）；切后应用窗口收起（与设置页切浏览器同口径）。
async fn post_page_mode_browser(AxState(app): AxState<Shared>) -> Response {
    if let Some(r) = installing_gate(&app).await {
        return r;
    }
    {
        let mut st = app.state.lock().await;
        let old = st.setting.page_open_mode.clone();
        st.setting.page_open_mode = "browser".into();
        if let Err(e) = save_state(&st) {
            st.setting.page_open_mode = old;
            return fail(format!("切换打开方式失败：{e}"));
        }
    }
    pend_window_hide(&app, false);
    log(&app, "打开方式已切到浏览器（互斥提示页切换）：应用窗口将隐藏".into()).await;
    ok(json!({}))
}

/// 切回应用窗口模式（3.0.4 反向互斥提示页专用）：需登录 token
/// （auth_mw 正常鉴权）；切后托盘显示窗口（与设置页切回窗口
/// 同口径：顺带打开托盘开关、置 show 待办、清隐藏类待办）。
async fn post_page_mode_window(AxState(app): AxState<Shared>) -> Response {
    if let Some(r) = installing_gate(&app).await {
        return r;
    }
    {
        let mut st = app.state.lock().await;
        let (old_mode, old_tray) = (st.setting.page_open_mode.clone(), st.setting.tray_enabled);
        st.setting.page_open_mode = "window".into();
        st.setting.tray_enabled = true;
        if let Err(e) = save_state(&st) {
            st.setting.page_open_mode = old_mode;
            st.setting.tray_enabled = old_tray;
            return fail(format!("切换打开方式失败：{e}"));
        }
    }
    app.hide_window_pending.store(false, std::sync::atomic::Ordering::SeqCst);
    app.open_browser_pending.store(false, std::sync::atomic::Ordering::SeqCst);
    app.window_req_at.store(now_ms(), std::sync::atomic::Ordering::SeqCst);
    app.show_window_pending.store(true, std::sync::atomic::Ordering::SeqCst);
    log(&app, "打开方式已切回应用窗口（反向互斥提示页切换）：应用窗口将显示".into()).await;
    ok(json!({}))
}

fn is_public_path(path: &str) -> bool {
    matches!(
        path,
        "/" | "/api/version"
            | "/api/account"
            | "/api/login"
            | "/favicon.ico"
            | "/favicon.png"
            | "/apple-touch-icon.png"
            | "/apple-touch-icon-precomposed.png"
    )
}

async fn auth_mw(AxState(app): AxState<Shared>, req: Request, next: Next) -> Response {
    if !host_allowed(req.headers(), &app.bind_addr) {
        return (StatusCode::FORBIDDEN, Json(json!({"ok": false, "error": "请求 Host 不在允许范围内，已拒绝"}))).into_response();
    }
    let path = req.uri().path().to_string();
    // 托盘专用接口（2.6.0）：回环 + tray-token 双门，网页登录 token 不通用；
    // 带 Origin 头的跨站请求一律拒绝（判定逻辑见 hapfq_core::tray::tray_auth_allowed）
    if path.starts_with("/api/tray/") {
        let is_loopback = req.extensions().get::<ConnectInfo<std::net::SocketAddr>>().map(|c| c.0.ip().is_loopback()).unwrap_or(false);
        let has_origin = req.headers().contains_key(header::ORIGIN);
        let presented = req.headers().get("x-hapfq-tray-token").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        let stored_hash = app.tray_token_hash.lock().await.clone();
        let presented_hash = if presented.is_empty() { String::new() } else { sha256_hex(&presented) };
        if hapfq_core::tray::tray_auth_allowed(is_loopback, has_origin, &presented_hash, &stored_hash) {
            return next.run(req).await;
        }
        if !is_loopback || has_origin {
            return (StatusCode::FORBIDDEN, Json(json!({"ok": false, "error": "托盘接口仅接受本机请求"}))).into_response();
        }
        return (StatusCode::UNAUTHORIZED, Json(json!({"ok": false, "error": "托盘 token 无效"}))).into_response();
    }
    // 严格互斥（3.0.3）：应用窗口模式下无应用标记的来源（浏览器）
    // 只给提示页、API 拒绝（白名单见 page_notice_whitelisted）；
    // 回退状态（窗口创建失败已回退浏览器）期间放行，不锁死。
    let has_marker = hapfq_core::tray::has_app_marker(
        req.headers().get(header::USER_AGENT).and_then(|v| v.to_str().ok()),
        req.headers().get("x-hapfq-surface").and_then(|v| v.to_str().ok()),
    );
    let access = {
        let st = app.state.lock().await;
        hapfq_core::tray::page_access(&st.setting.page_open_mode, has_marker, app.window_fallback.load(std::sync::atomic::Ordering::SeqCst))
    };
    if access == hapfq_core::tray::PageAccess::Notice && !page_notice_whitelisted(&path) {
        if path == "/" {
            return ([(header::CACHE_CONTROL, "no-store")], Html(NOTICE_HTML)).into_response();
        }
        return (StatusCode::FORBIDDEN, Json(json!({"ok": false, "error": "当前为应用窗口模式，请在应用窗口操作", "code": "app-window-mode"}))).into_response();
    }
    // 对称互斥（3.0.4）：浏览器模式下带应用标记的来源（残留
    // 应用窗口）只给反向提示页、API 拒绝（白名单同上）；真
    // 浏览器来源无标记不受影响，用户永远能从浏览器切回。
    if access == hapfq_core::tray::PageAccess::BrowserNotice && !page_notice_whitelisted(&path) {
        if path == "/" {
            return ([(header::CACHE_CONTROL, "no-store")], Html(BROWSER_NOTICE_HTML)).into_response();
        }
        return (StatusCode::FORBIDDEN, Json(json!({"ok": false, "error": "当前为浏览器模式，请在浏览器操作", "code": "browser-mode"}))).into_response();
    }
    let public = is_public_path(&path);
    if public {
        return next.run(req).await;
    }
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("")
        .to_string();
    let token_hash = sha256_hex(&token);
    let mut auth_error = "unauthorized";
    let authed = if token.is_empty() {
        false
    } else {
        // 会话活跃节流更新（2.6.4）：5 分钟内只落盘一次，避免每请求写库
        let mut st = app.state.lock().await;
        match st.token_hashes.get(&token_hash).cloned() {
            Some(username) => {
                // 3.0.5 M16：登录过期（绝对有效期 token_ttl_days + 7 天
                // 闲置）——过期即注销该会话并明说，不再永久有效。
                // 无 meta 的旧 token 跳过过期判定，touch 会补建 meta。
                let expired = st.session_meta.get(&token_hash)
                    .map(|m| hapfq_core::session::session_expired(m, now_secs(), st.setting.token_ttl_days))
                    .unwrap_or(false);
                if expired {
                    st.token_hashes.remove(&token_hash);
                    st.token_order.retain(|k| k != &token_hash);
                    st.session_meta.remove(&token_hash);
                    if let Err(e) = save_state(&st) {
                        // 落盘失败不阻断注销（内存已移除；重启后该会话
                        // 会再次被判过期注销），但留痕
                        append_daemon_log(&format!("[{}] 过期会话注销落盘失败: {e}", chrono_like()));
                    }
                    auth_error = "登录已过期，请重新登录";
                    false
                } else {
                    let ip = req.extensions().get::<ConnectInfo<std::net::SocketAddr>>().map(|c| c.0.ip().to_string()).unwrap_or_default();
                    let ua = req.headers().get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                    let surface = hapfq_core::session::session_surface(Some(&ua), req.headers().get("x-hapfq-surface").and_then(|v| v.to_str().ok()));
                    if hapfq_core::session::touch_session(&mut st.session_meta, &token_hash, &username, &ip, &ua, surface, now_secs(), 300) {
                        let _ = save_state(&st);
                    }
                    true
                }
            }
            None => false,
        }
    };
    if authed {
        next.run(req).await
    } else {
        (StatusCode::UNAUTHORIZED, Json(json!({"ok": false, "error": auth_error}))).into_response()
    }
}

// ---------- 账户 ----------
#[derive(Deserialize)]
struct Cred {
    username: String,
    password: String,
}

async fn get_account(AxState(app): AxState<Shared>) -> Response {
    let st = app.state.lock().await;
    ok(json!({"hasAccounts": st.account.is_some()}))
}

async fn post_account(AxState(app): AxState<Shared>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: axum::http::HeaderMap, Json(c): Json<Cred>) -> Response {
    if !origin_host_ok(&headers) {
        return (StatusCode::FORBIDDEN, Json(json!({"ok": false, "error": "请求来源与页面不一致，已拒绝"}))).into_response();
    }
    // 首次注册只许本机：局域网开关打开时也一样，防别人抢注第一个账号
    if !registration_allowed(peer.ip()) {
        return (StatusCode::FORBIDDEN, Json(json!({"ok": false, "error": "首次注册只能在本机页面完成（局域网来源已拒绝）"}))).into_response();
    }
    // 3.0.5 M16：注册校验——用户名非空≤64 字无控制字符，密码至少 8 位
    let username = c.username.trim();
    if username.is_empty() || username.chars().count() > 64 || username.chars().any(|ch| ch.is_control()) {
        return fail("用户名不能为空、最多 64 字且不能含控制字符");
    }
    if c.password.chars().count() < 8 {
        return fail("密码至少需要 8 个字符");
    }
    if app.state.lock().await.account.is_some() {
        return fail("已有账号，请直接登录");
    }
    // 哈希在锁外算（3.0.32）：不占 state 锁；计算失败明确报错，
    // 绝不落盘空哈希账号把用户永久锁在外面
    let pw = c.password.clone();
    let hash_phc = match tokio::task::spawn_blocking(move || argon2_hash(&pw)).await {
        Ok(h) if !h.is_empty() => h,
        _ => return fail("密码哈希计算失败，请重试"),
    };
    let mut st = app.state.lock().await;
    if st.account.is_some() {
        return fail("已有账号，请直接登录");
    }
    st.account = Some(Account {
        username: username.to_string(),
        salt: String::new(),
        hash_hex: String::new(),
        hash_phc,
    });
    if let Err(e) = save_state(&st) {
        // 落盘失败回滚内存账号，不留「内存有账号、盘上没有」的半状态
        st.account = None;
        return fail(e.to_string());
    }
    drop(st);
    log(&app, "已创建账号（首次注册）".into()).await;
    ok(json!({}))
}

async fn post_login(AxState(app): AxState<Shared>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: axum::http::HeaderMap, Json(c): Json<Cred>) -> Response {
    if !origin_host_ok(&headers) {
        return (StatusCode::FORBIDDEN, Json(json!({"ok": false, "error": "请求来源与页面不一致，已拒绝"}))).into_response();
    }
    let ip = peer.ip();
    let now = now_secs();
    // 3.0.5 M16：失败计数锁跨校验全程持有——并发猜测不能在计数
    // 落账前并行试完一批密码；Argon2 校验走 spawn_blocking，
    // 不占 async 线程（校验数十毫秒级）。
    let mut attempts = app.login_attempts.lock().await;
    if let Some(remain) = login_locked_remaining(&attempts, ip, now) {
        return (StatusCode::TOO_MANY_REQUESTS, Json(json!({"ok": false, "error": format!("登录失败次数过多，已锁定，请 {remain} 秒后再试")}))).into_response();
    }
    // 先克隆账号出 state 锁再做 Argon2 校验，不占 state 锁阻塞全站请求
    let acc = app.state.lock().await.account.clone();
    let Some(acc) = acc else {
        register_login_failure(&mut attempts, ip, now);
        return (StatusCode::UNAUTHORIZED, Json(json!({"ok": false, "error": "还没有账号，请先注册"}))).into_response();
    };
    let pw = c.password.clone();
    let acc2 = acc.clone();
    let (pw_ok, needs_upgrade) = tokio::task::spawn_blocking(move || verify_password(&acc2, &pw)).await.unwrap_or((false, false));
    if acc.username != c.username || !pw_ok {
        log(&app, format!("登录失败（来源 {ip}）")).await;
        return match register_login_failure(&mut attempts, ip, now) {
            Some(remain) => {
                log(&app, format!("登录失败次数过多，来源 {ip} 已锁定 {remain} 秒")).await;
                (StatusCode::TOO_MANY_REQUESTS, Json(json!({"ok": false, "error": format!("登录失败次数过多，已锁定，请 {remain} 秒后再试")}))).into_response()
            }
            None => fail("用户名或密码不正确"),
        };
    }
    attempts.remove(&ip);
    drop(attempts);
    let mut st = app.state.lock().await;
    // 旧 SHA-256 账号：登录成功后透明升级为 Argon2id 并清空旧哈希
    if needs_upgrade {
        if let Some(a) = st.account.as_mut() {
            a.hash_phc = argon2_hash(&c.password);
            a.salt.clear();
            a.hash_hex.clear();
        }
        log(&app, "账号密码哈希已从 SHA-256 升级为 Argon2id".into()).await;
    }
    let token = random_hex(32);
    let new_hash = sha256_hex(&token);
    st.token_hashes.insert(new_hash.clone(), c.username.clone());
    st.token_order.retain(|k| k != &new_hash);
    st.token_order.push(new_hash.clone());
    // 会话元数据（2.6.4）：记录 UA/IP/登录时间，供会话管理列表；
    // 来源面（3.0.4）：应用窗口标记命中记 window，会话列表显示「应用窗口」
    let ua = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("");
    let surface = hapfq_core::session::session_surface(Some(ua), headers.get("x-hapfq-surface").and_then(|v| v.to_str().ok()));
    hapfq_core::session::record_login(&mut st.session_meta, &new_hash, &c.username, &ip.to_string(), ua, surface, now);
    log(&app, format!("登录成功（来源 {ip}）")).await;
    // 只保留 20 个 token：真 LRU——先按最近活跃（last_seen）重排，
    // 淘汰最久未用的（活跃中的旧设备不被新登录挤掉；3.0.5 M16）
    {
        let State { token_hashes, token_order, session_meta, .. } = &mut *st;
        token_order.sort_by_key(|k| session_meta.get(k).map(|m| m.last_seen).unwrap_or(0));
        evict_old_tokens(token_hashes, token_order, &new_hash, 20);
        hapfq_core::session::prune_session_meta(session_meta, token_hashes);
    }
    if let Err(e) = save_state(&st) {
        return fail(format!("登录状态保存失败（重启后需重新登录）: {e}"));
    }
    ok(json!({"token": token}))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangePasswordBody {
    old_password: String,
    new_password: String,
}

/// 修改密码（3.0.5 M16）：验旧密码后换 Argon2id 哈希并注销
/// 全部会话（所有设备重新登录）；落盘失败回滚内存状态。
async fn post_change_password(AxState(app): AxState<Shared>, headers: axum::http::HeaderMap, Json(b): Json<ChangePasswordBody>) -> Response {
    if !origin_host_ok(&headers) {
        return (StatusCode::FORBIDDEN, Json(json!({"ok": false, "error": "请求来源与页面不一致，已拒绝"}))).into_response();
    }
    if b.new_password.chars().count() < 8 {
        return fail("新密码至少需要 8 个字符");
    }
    if b.new_password == b.old_password {
        return fail("新密码不能与旧密码相同");
    }
    let current = bearer_hash(&headers);
    let acc = {
        let st = app.state.lock().await;
        if !st.token_hashes.contains_key(&current) {
            return (StatusCode::UNAUTHORIZED, Json(json!({"ok": false, "error": "unauthorized"}))).into_response();
        }
        st.account.clone()
    };
    let Some(acc) = acc else {
        return fail("还没有账号");
    };
    let old_pw = b.old_password.clone();
    let acc2 = acc.clone();
    let (pw_ok, _) = tokio::task::spawn_blocking(move || verify_password(&acc2, &old_pw)).await.unwrap_or((false, false));
    if !pw_ok {
        return fail("旧密码不正确");
    }
    let new_pw = b.new_password.clone();
    let hash_phc = tokio::task::spawn_blocking(move || argon2_hash(&new_pw)).await.unwrap_or_default();
    let mut st = app.state.lock().await;
    // 快照回滚点：落盘失败恢复旧哈希与全部会话
    let saved_account = st.account.clone();
    let saved_hashes = st.token_hashes.clone();
    let saved_order = st.token_order.clone();
    let saved_meta = st.session_meta.clone();
    if let Some(a) = st.account.as_mut() {
        a.hash_phc = hash_phc;
        a.salt.clear();
        a.hash_hex.clear();
    }
    st.token_hashes.clear();
    st.token_order.clear();
    st.session_meta.clear();
    if let Err(e) = save_state(&st) {
        st.account = saved_account;
        st.token_hashes = saved_hashes;
        st.token_order = saved_order;
        st.session_meta = saved_meta;
        return fail(format!("修改密码保存失败: {e}"));
    }
    drop(st);
    log(&app, "密码已修改，全部登录会话已注销（所有设备需重新登录）".into()).await;
    ok(json!({"revokedAll": true}))
}

async fn get_version(AxState(app): AxState<Shared>) -> Response {
    let (allow_lan_ui, stored_ui_port, page_open_mode) = {
        let st = app.state.lock().await;
        (st.setting.allow_lan_ui, st.ports.ui_port, st.setting.page_open_mode.clone())
    };
    let running = core_running(&app).await;
    let env_override = app.env_override;
    let lan_ui = bind_is_lan(&app.bind_addr);
    let bind_port = app.bind_addr.parse::<SocketAddr>().map(|a| a.port()).unwrap_or(0);
    let upd = app.update_check.lock().await.clone();
    let update_available = upd.latest.as_deref().map(|l| version_newer(l, VERSION)).unwrap_or(false);
    let su = app.selfupdate.lock().await.clone();
    ok(json!({
        "version": VERSION,
        "running": running,
        "bindAddr": app.bind_addr, "allowLanUi": allow_lan_ui,
        "bootId": app.boot_id, "envOverride": env_override,
        // 3.0.5 M5：restartNeeded 覆盖页面口维度（存储口≠监听口也需重启迁移）
        "restartNeeded": !env_override && (allow_lan_ui != lan_ui || stored_ui_port != bind_port),
        // 3.0.5 M22：提示页轮询凭这两项自愈（回退/模式变化即刷新）
        "windowFallback": app.window_fallback.load(std::sync::atomic::Ordering::SeqCst),
        "pageOpenMode": hapfq_core::tray::normalized_page_open_mode(&page_open_mode),
        "latestVersion": upd.latest, "updateAvailable": update_available,
        "localAhead": upd.latest.as_deref().map(|l| version_newer(VERSION, l)).unwrap_or(false),
        "updateReady": su.phase == UpdatePhase::Ready, "updateReadyVersion": su.target_version,
        "releaseUrl": APP_RELEASE_URL
    }))
}

// ---------- 状态 / 导入 / 连接 ----------
/// 读 core.log 尾部（最后 128KB）：observatory 每 10s 一轮探测，尾部足够覆盖最新一轮。
/// core.log 在每次核心启动时截断、运行期 8MB 轮转到 core.log.1；当前份不足
/// 128KB（刚轮转）时拼上 .1 的尾巴，解析不丢轮转边界前后的行。
fn read_core_log_tail() -> String {
    let path = data_dir().join("core.log");
    let cur = hapfq_core::core_mgr::read_tail_text(&path, 128 * 1024);
    if cur.len() >= 128 * 1024 {
        return cur;
    }
    let prev = hapfq_core::core_mgr::read_tail_text(&data_dir().join("core.log.1"), 128 * 1024);
    if prev.is_empty() {
        cur
    } else {
        format!("{prev}{cur}")
    }
}


/// 状态响应组装：自动组 + 核心运行中 + Xray 家族时，解析 observatory 日志
/// 给 connectedServer[0] 加 autoCurrent（当前出口）；无 alive 时 autoCurrent=null
/// 并带 autoAlive/autoProbed（区分「探测中」与「候选全不可用」）。
/// sing-box 家族不解析（urltest 无等价日志行），UI 只显示候选数，保持现状。
fn state_value(st: &State, running: bool) -> Value {
    let mut v = st.touch(running);
    if !running {
        return v;
    }
    let Some(loc) = st.connected.as_deref().filter(|l| l.starts_with("auto:")) else { return v };
    let cands = st.auto_candidates(loc);
    if cands.is_empty() || cands[0].1.uses_singbox() {
        return v;
    }
    let map = parse_observatory_log(&read_core_log_tail());
    // 只认本组候选序号范围内的探测结果
    let in_range: std::collections::BTreeMap<usize, _> = map.into_iter().filter(|(i, _)| *i >= 1 && *i <= cands.len()).collect();
    let alive = in_range.values().filter(|s| s.alive).count();
    let probed = in_range.len();
    let Some(cs) = v.get_mut("connectedServer").and_then(|c| c.get_mut(0)).and_then(|c| c.as_object_mut()) else { return v };
    match observatory_pick(&in_range) {
        Some(idx) => {
            let (locator, node) = &cands[idx - 1];
            cs.insert(
                "autoCurrent".into(),
                json!({"name": node.name, "locator": locator, "delayMs": in_range[&idx].delay_ms, "alive": alive, "candidates": cands.len()}),
            );
        }
        None => {
            cs.insert("autoCurrent".into(), Value::Null);
            cs.insert("autoAlive".into(), json!(alive));
            cs.insert("autoProbed".into(), json!(probed));
        }
    }
    v
}

/// 当前连接主实体是否为 Xray 家族（规则集警告口径：Xray 部分展开才报，
/// sing-box 家族原生引用全集不报）。未选节点时不报（核心无从启动）；
/// 建图失败时按 Xray 口径报（警告文案本身明说 sing-box 家族完整生效，不误导）。
fn current_main_family_is_xray(st: &State) -> bool {
    let locator = st.connected.clone().unwrap_or_default();
    if locator.is_empty() {
        return false;
    }
    match hapfq_core::chain::build_chain_graph(st, &locator) {
        Ok(g) => hapfq_core::chain::main_family(&g) == hapfq_core::chain::Family::Xray,
        Err(_) => true,
    }
}

/// 完整状态 JSON（与 GET /api/state 同形）：订阅更新等变更接口回同形
/// 响应，页面 applyState 不缺 rescueEntry/coreNotice 等附加字段。
async fn state_json(app: &Shared) -> Value {
    let running = core_running(app).await;
    let mut v = {
        let st = app.state.lock().await;
        state_value(&st, running)
    };
    // 桌面紧急恢复入口自检自愈（设置页按状态显示，缺失时指向 /Applications 保底入口）
    let re = rescue_entry_status(app).await;
    // 守护重启恢复进度：页面核心开关据此显示「恢复中」并置灰，防恢复窗口误触
    // （显示兜底上限内才算恢复中，防恢复任务挂起时页面无限期置灰）
    let restore_stage_text = restoring_display(app).await;
    // 规则集部分展开状态：unsupported/warning/entriesError 从已解析规则集注入，
    // 页面规则集行据此显示「Xray 部分展开，跳过 N 条…」警告（与守护日志同口径）
    {
        let resolved = resolved_rulesets(app).await;
        if let Some(arr) = v.get_mut("rulesets").and_then(|r| r.as_array_mut()) {
            for item in arr.iter_mut() {
                let name = item.get("name").and_then(|n| n.as_str()).unwrap_or("").to_string();
                if let Some(rs) = resolved.iter().find(|r| r.name == name) {
                    if let Some(o) = item.as_object_mut() {
                        o.insert("unsupported".into(), json!(rs.unsupported));
                        o.insert("xrayDropped".into(), json!(rs.xray_dropped));
                        o.insert("warning".into(), json!(rs.warning));
                        o.insert("entriesError".into(), json!(rs.entries_error));
                    }
                }
            }
        }
    }
    // 规则集未完整生效警告（核心状态区）：当前出口为 Xray 家族时按引用
    // 规则汇总（部分展开/条目不可用/超上限）；sing-box 家族原生全集生效不报
    // 注意：resolved_rulesets 内部会再锁 state，绝不能持锁跨 await 调它（自死锁）
    let ruleset_warnings: Vec<String> = {
        let eff = {
            let st = app.state.lock().await;
            if current_main_family_is_xray(&st) {
                Some(hapfq_core::rules::effective_rules(&st.setting.pac_mode, &st.rules_text))
            } else {
                None
            }
        };
        match eff {
            Some(eff) => {
                let resolved = resolved_rulesets(app).await;
                hapfq_core::rules::xray_ruleset_warnings(&eff, &resolved)
            }
            None => Vec::new(),
        }
    };
    if let Some(obj) = v.as_object_mut() {
        obj.insert("rescueEntry".into(), re);
        obj.insert("restoring".into(), json!(restore_stage_text.is_some()));
        obj.insert("restoreStage".into(), json!(restore_stage_text.unwrap_or_default()));
        obj.insert("rulesetWarnings".into(), json!(ruleset_warnings));
        // Geo 规则文件可用性（3.0.5 M18）：页面据此提示缺失类别
        {
            let geo = hapfq_core::singbox_gen::geo_availability(&data_dir().join("rules"));
            obj.insert("geoAvailability".into(), json!({
                "geositeCn": geo.geosite_cn, "geoipCn": geo.geoip_cn,
                "geositeGfw": geo.geosite_gfw, "geositeAds": geo.geosite_ads,
            }));
        }
        // 托盘开关状态：页面顶栏据此显示「托盘已关闭」恢复入口，
        // 防退出托盘后用户以为托盘坏了（2026-12-20 真机）
        obj.insert("trayEnabled".into(), json!(app.state.lock().await.setting.tray_enabled));
        // 核心事件通知（启动失败回滚系统代理/恢复后按偏好恢复）：页面按 seq toast 一次
        {
            let n = app.core_notice.lock().await;
            obj.insert("coreNotice".into(), json!({"seq": n.seq, "text": n.text, "kind": n.kind}));
        }
        // 提示与实际恢复模式一致：TUN 偏好开（恢复的是 TUN）或抑制态（rescue 后）
        // 不报「系统代理将恢复」，即使运行时留有旧证据
        let sys_pending = app.sysproxy_restore_mode.lock().await.is_some();
        let tun_pref_now = app.state.lock().await.tun_enabled;
        obj.insert("sysproxyPendingRestore".into(), json!(sysproxy_pending_display(sys_pending, tun_pref_now, auto_restore_suppressed())));
        // 状态落盘失败标记（磁盘满/DB 损坏时 save_state 写标记文件）：页面据此告警，
        // 不再出现「保存成功但重启回退」的静默分叉
        let save_err = std::fs::read_to_string(data_dir().join("save-error.txt")).unwrap_or_default();
        obj.insert("saveError".into(), json!(save_err.trim()));
    }
    v
}

async fn get_state(AxState(app): AxState<Shared>) -> Response {
    ok(state_json(&app).await)
}

#[derive(Deserialize)]
struct ImportBody {
    url: String,
    #[serde(default)]
    kind: String,
}

/// 判定单行 http(s) 输入是订阅地址还是 http 代理节点链接。
/// 机场订阅形如 https://host/api/v1/client/subscribe?token=…（有路径或查询串、无 userinfo）；
/// http 代理链接形如 http://user:pass@host:8080#名字（有 userinfo，或裸 host:port）。
/// 旧判定「能解析出节点就当节点链接」会把订阅地址本身误导入成一个 http 节点，已废弃。
fn is_subscription_url(text: &str) -> bool {
    if text.lines().count() != 1 {
        return false;
    }
    let Ok(u) = url::Url::parse(text) else { return false };
    if !matches!(u.scheme(), "http" | "https") {
        return false;
    }
    if !u.username().is_empty() || u.password().is_some() {
        return false; // 带凭据的是代理链接
    }
    let path = u.path();
    (path != "/" && !path.is_empty()) || u.query().is_some()
}

fn import_response(st: &State, imported: usize, skipped: &[String], kind: &str, cleaned: usize) -> Response {
    import_response_counts(st, imported, skipped, kind, cleaned, 0, 0)
}

fn import_response_counts(st: &State, imported: usize, skipped: &[String], kind: &str, cleaned: usize, deduped: usize, filtered: usize) -> Response {
    import_response_warn(st, imported, skipped, kind, cleaned, deduped, filtered, "")
}

// 导入响应组装：计数字段与 state 响应一一对应，参数即响应字段本身
#[allow(clippy::too_many_arguments)]
fn import_response_warn(st: &State, imported: usize, skipped: &[String], kind: &str, cleaned: usize, deduped: usize, filtered: usize, warning: &str) -> Response {
    let mut v = state_value(st, false);
    if let Some(obj) = v.as_object_mut() {
        obj.insert("imported".into(), json!(imported));
        obj.insert("skipped".into(), json!(skipped.iter().take(10).collect::<Vec<_>>()));
        obj.insert("skippedCount".into(), json!(hapfq_core::subscription::skipped_total(skipped)));
        obj.insert("importKind".into(), json!(kind));
        obj.insert("cleaned".into(), json!(cleaned));
        obj.insert("deduped".into(), json!(deduped));
        obj.insert("filtered".into(), json!(filtered));
        if !warning.is_empty() {
            obj.insert("warning".into(), json!(warning));
        }
    }
    ok(v)
}

/// 订阅节点入库前处理：先去重、再按订阅过滤关键词过滤。
/// 过滤后为 0 而解析结果非空时报错（调用方保留旧列表，避免误操作清仓）。
/// 返回 (入库节点, 去重去掉数, 过滤去掉数)。
fn prepare_subscription_nodes(nodes: Vec<Node>, include: &str, exclude: &str) -> Result<(Vec<Node>, usize, usize), String> {
    if nodes.len() > 5000 {
        return Err(format!("订阅节点数 {} 超出上限（5000），已拒绝导入", nodes.len()));
    }
    let parsed = nodes.len();
    let (nodes, deduped) = dedupe_nodes(nodes);
    let (nodes, filtered) = filter_nodes(nodes, include, exclude);
    if nodes.is_empty() && parsed > 0 {
        return Err(format!(
            "过滤后节点数为 0（解析 {parsed} 个、去重去掉 {deduped} 个、过滤去掉 {filtered} 个），已保留旧节点列表，请检查过滤关键词"
        ));
    }
    Ok((nodes, deduped, filtered))
}

async fn post_import(AxState(app): AxState<Shared>, Json(b): Json<ImportBody>) -> Response {
    do_import(&app, &b.url, &b.kind).await
}

/// 导入主逻辑：文本导入与二维码导入共用。kind="" 自动识别订阅/节点。
async fn do_import(app: &Shared, raw_text: &str, kind: &str) -> Response {
    let text = raw_text.trim().to_string();
    if text.is_empty() {
        return fail("订阅链接为空");
    }
    let as_subscription = kind == "subscription" || (kind.is_empty() && is_subscription_url(&text));
    if as_subscription {
        // 抓取在锁外做：fetch_subscription_routed 内部要读 setting/ports，持锁抓取会死锁，
        // 且网络等待期间不该挡住其他请求
        match fetch_subscription_routed(app, &text).await {
            Ok((body, headers)) => {
                let (nodes, skipped) = parse_subscription_report(&body, &text);
                if nodes.is_empty() {
                    return fail(format!("订阅里没有可解析的节点（跳过 {} 条：{}）", skipped.len(), skipped.first().cloned().unwrap_or_default()));
                }
                let mut st = app.state.lock().await;
                // 已有订阅按其过滤设置处理；新订阅无过滤（去重照常）
                let (inc, exc) = st
                    .subscriptions
                    .iter()
                    .find(|s| s.address == text)
                    .map(|s| (s.filter_include.clone(), s.filter_exclude.clone()))
                    .unwrap_or_default();
                let (nodes, deduped, filtered) = match prepare_subscription_nodes(nodes, &inc, &exc) {
                    Ok(v) => v,
                    Err(e) => return fail(e),
                };
                let n = nodes.len();
                if let Some(existing) = st.subscriptions.iter_mut().find(|s| s.address == text) {
                    existing.servers = nodes;
                    existing.status = "updated".into();
                    existing.updated_at = now_secs();
                    apply_sub_headers(existing, &headers);
                } else {
                    let mut sub = Subscription { address: text.clone(), remarks: String::new(), servers: nodes, status: "updated".into(), auto_select: false, updated_at: now_secs(), ..Default::default() };
                    apply_sub_headers(&mut sub, &headers);
                    st.subscriptions.push(sub);
                }
                let cleaned = st.clean_bogus_subscription_nodes();
                let _ = save_state(&st);
                log(app, format!("import subscription ({}): {n} nodes, {} skipped, {deduped} deduped, {filtered} filtered, {cleaned} bogus cleaned", url_host_only(&text), skipped.len())).await;
                let warning = if subscription_host_is_private(&text) { "订阅地址指向私网/本机，已按你的导入抓取；若非自建订阅请核对链接来源" } else { "" };
                return import_response_warn(&st, n, &skipped, "subscription", cleaned, deduped, filtered, warning);
            }
            Err(e) => return fail(format!("抓取订阅失败：{e}")),
        }
    }
    let mut st = app.state.lock().await;
    // 节点链接（可多行 / base64 / Clash YAML / sing-box JSON 都走订阅解析器，单条失败跳过并报告）
    let (nodes, skipped) = parse_subscription_report(&text, "");
    if nodes.is_empty() {
        return fail(format!("没有可解析的节点链接（vmess/vless/trojan/ss/socks/http/hysteria2/tuic/anytls/juicity；跳过 {} 条：{}）", skipped.len(), skipped.first().cloned().unwrap_or_default()));
    }
    // 3.0.5：手动导入去重（与既有手动节点同身份跳过）+ 总量封顶，
    // 防重复粘贴把节点列表撑爆
    const MAX_MANUAL_SERVERS: usize = 2000;
    let existing: std::collections::HashSet<String> = st.servers.iter().map(|n| n.identity_key()).collect();
    let mut added = 0usize;
    let mut deduped = 0usize;
    for node in nodes {
        if existing.contains(&node.identity_key()) {
            deduped += 1;
            continue;
        }
        if st.servers.len() >= MAX_MANUAL_SERVERS {
            return fail(format!("手动节点已达上限 {MAX_MANUAL_SERVERS} 个，未继续导入（已导入 {added} 个，去重跳过 {deduped} 个）"));
        }
        st.servers.push(node);
        added += 1;
    }
    if let Err(e) = save_state(&st) {
        return fail(format!("导入保存失败：{e}"));
    }
    log(app, format!("import {added} server(s), {} skipped, {deduped} deduped", skipped.len())).await;
    import_response(&st, added, &skipped, "server", 0)
}

/// 节点定位只认 locator 字符串：server:N | sub:M:N | sub:M（整条订阅）| auto:...
#[derive(Deserialize)]
struct LocatorBody {
    #[serde(default)]
    locator: String,
}

/// 连接节点/自动组（网页与托盘共用）：语义与原 post_connect 完全一致。
async fn connect_locator(app: &Shared, loc: &str) -> Result<(), String> {
    if app.selfupdate.lock().await.phase == UpdatePhase::Installing {
        return Err("在线更新安装中，请等新守护起来后再操作".into());
    }
    let loc = loc.to_string();
    let mut st = app.state.lock().await;
    if loc.starts_with("auto:") {
        if st.auto_label(&loc).is_none() {
            return Err(format!("自动组不存在 {loc}"));
        }
        if st.auto_candidates(&loc).is_empty() {
            return Err("自动组没有可用节点：先对该组做一次真测速".to_string());
        }
    } else if let Err(e) = st.resolve(&loc) {
        return Err(e.to_string());
    }
    st.connected = Some(loc.clone());
    let _ = save_state(&st);
    drop(st);
    log(app, format!("connected {loc}")).await;
    // 已在运行则以新节点重载
    if core_running(app).await {
        start_core(app).await?;
    }
    Ok(())
}

async fn post_connect(AxState(app): AxState<Shared>, Json(w): Json<LocatorBody>) -> Response {
    match connect_locator(&app, &w.locator).await {
        Ok(()) => get_state(AxState(app)).await,
        Err(e) => fail(e),
    }
}

async fn delete_connect(AxState(app): AxState<Shared>) -> Response {
    let mut st = app.state.lock().await;
    st.connected = None;
    let _ = save_state(&st);
    drop(st);
    stop_core(&app, true).await;
    get_state(AxState(app)).await
}

async fn delete_nodes(AxState(app): AxState<Shared>, Json(w): Json<LocatorBody>) -> Response {
    // 删除一个节点或订阅：locator = server:N | sub:M:N | sub:M（整条订阅）
    let loc = w.locator;
    let mut st = app.state.lock().await;
    // 删除会引起 locator 编号移位：先按身份快照延迟与引用，删后按身份重建，
    // 避免延迟/连接串到编号移位后的别的节点
    let lat_snap = st.latency_snapshot_by_identity();
    let loc_snap = st.locator_identity_snapshot();
    let sub_addrs: Vec<String> = st.subscriptions.iter().map(|s| s.address.clone()).collect();
    let parts: Vec<&str> = loc.split(':').collect();
    // 前置引用拦截（2.5.0）：被用作前置的节点/订阅自动组不能直接删除，
    // 指出引用方并要求先解除前置（避免链路静默断掉）
    {
        let mut deleted_identities: Vec<String> = Vec::new();
        let mut deleted_sub: Option<usize> = None;
        match parts.as_slice() {
            ["server", id] => {
                let i: usize = id.parse().unwrap_or(0);
                if let Some(n) = st.servers.get(i.wrapping_sub(1)) {
                    deleted_identities.push(n.identity_key());
                }
            }
            ["sub", sid] => {
                let i: usize = sid.parse().unwrap_or(0);
                if let Some(sub) = st.subscriptions.get(i.wrapping_sub(1)) {
                    deleted_sub = Some(i);
                    deleted_identities.extend(sub.servers.iter().map(|n| n.identity_key()));
                }
            }
            ["sub", sid, id] => {
                let (s, i): (usize, usize) = (sid.parse().unwrap_or(0), id.parse().unwrap_or(0));
                if let Some(n) = st.subscriptions.get(s.wrapping_sub(1)).and_then(|sub| sub.servers.get(i.wrapping_sub(1))) {
                    deleted_identities.push(n.identity_key());
                }
            }
            _ => {}
        }
        let deleted_set: std::collections::HashSet<&str> = deleted_identities.iter().map(|s| s.as_str()).collect();
        let mut referrers: Vec<String> = Vec::new();
        let mut target_desc = String::new();
        let node_name_of = |st: &State, identity: &str| -> String {
            st.servers
                .iter()
                .chain(st.subscriptions.iter().flat_map(|s| s.servers.iter()))
                .find(|n| n.identity_key() == identity)
                .map(|n| n.name.clone())
                .unwrap_or_default()
        };
        for n in st.servers.iter().chain(st.subscriptions.iter().flat_map(|s| s.servers.iter())) {
            if deleted_set.contains(n.identity_key().as_str()) {
                continue;
            }
            if let Some(target) = n.dialer.strip_prefix("node:") {
                if deleted_set.contains(target) {
                    referrers.push(format!("节点「{}」", n.name));
                    if target_desc.is_empty() {
                        target_desc = format!("节点「{}」", node_name_of(&st, target));
                    }
                }
            }
            if let Some(m) = deleted_sub {
                if n.dialer == format!("auto:sub:{m}") {
                    referrers.push(format!("节点「{}」", n.name));
                    if target_desc.is_empty() {
                        target_desc = format!("订阅 {m} 的自动组");
                    }
                }
            }
        }
        for (key, dialer) in &st.auto_dialers {
            if let Some(m) = deleted_sub {
                if key == &format!("auto:sub:{m}") {
                    continue; // 组随订阅一起删，自身前置不算引用方
                }
            }
            let label = hapfq_core::chain::entity_label(&st, key);
            if let Some(target) = dialer.strip_prefix("node:") {
                if deleted_set.contains(target) {
                    referrers.push(format!("自动组「{label}」"));
                    if target_desc.is_empty() {
                        target_desc = format!("节点「{}」", node_name_of(&st, target));
                    }
                }
            }
            if let Some(m) = deleted_sub {
                if dialer == &format!("auto:sub:{m}") {
                    referrers.push(format!("自动组「{label}」"));
                    if target_desc.is_empty() {
                        target_desc = format!("订阅 {m} 的自动组");
                    }
                }
            }
        }
        if !referrers.is_empty() {
            return fail(format!("{target_desc}正被用作前置节点（引用方：{}），请先在引用方解除前置再删除", referrers.join("、")));
        }
    }
    match parts.as_slice() {
        ["server", id] => {
            let i: usize = id.parse().unwrap_or(0);
            if i >= 1 && i <= st.servers.len() {
                st.servers.remove(i - 1);
            }
        }
        ["sub", sid] => {
            let i: usize = sid.parse().unwrap_or(0);
            if i >= 1 && i <= st.subscriptions.len() {
                st.subscriptions.remove(i - 1);
            }
        }
        ["sub", sid, id] => {
            let (s, i): (usize, usize) = (sid.parse().unwrap_or(0), id.parse().unwrap_or(0));
            if let Some(sub) = st.subscriptions.get_mut(s.wrapping_sub(1)) {
                if i >= 1 && i <= sub.servers.len() {
                    sub.servers.remove(i - 1);
                }
            }
        }
        _ => return fail(format!("节点标识无效：{loc}")),
    }
    st.remap_locators_by_identity(&loc_snap, &sub_addrs);
    st.apply_latency_snapshot(&lat_snap);
    let _ = save_state(&st);
    let v = state_value(&st, false);
    drop(st);
    log(&app, format!("已删除节点/订阅：{loc}")).await;
    ok(v)
}

/// 自动组当前出口的节点身份（清理保护与解锁结果归属共用）：
/// Xray 家族读 observatory 日志挑最快 alive；sing-box 家族从 clash 连接链
/// 尾巴的节点身份推（取字节最多者）；都拿不到时回退候选排名第一
/// （最可能的出口，宁可多保护也不误删正在用的出口）。
async fn auto_current_identity(app: &Shared, st: &State) -> Option<String> {
    let loc = st.connected.as_deref().filter(|l| l.starts_with("auto:"))?;
    let cands = st.auto_candidates(loc);
    if cands.is_empty() {
        return None;
    }
    if !cands[0].1.uses_singbox() {
        if let Some(id) = observatory_exit_identity(&cands) {
            return Some(id);
        }
        return Some(cands[0].1.identity_key());
    }
    // sing-box 家族：clash 连接链尾巴 tag 经 hist 映射回节点身份
    if let Some(v) = fetch_clash_connections().await {
        let hist = app.hist.lock().await;
        let mut best: Option<(u64, String)> = None;
        for c in hapfq_core::traffic::parse_clash_connection_list(&v) {
            let tag = c.chains.last().cloned().unwrap_or_default();
            let (key, _) = hist.node_of(&tag);
            if key == "direct" || key == "block" || key == tag {
                continue;
            }
            let bytes = c.up.saturating_add(c.down);
            if best.as_ref().map(|(b, _)| bytes > *b).unwrap_or(true) {
                best = Some((bytes, key));
            }
        }
        if let Some((_, key)) = best {
            return Some(key);
        }
    }
    Some(cands[0].1.identity_key())
}

/// 同步版自动组出口推断（Xray 家族 observatory 日志；sing-box 家族返回
/// None——其出口要走 clash 异步推断）。清理执行临界区内复核用（审计 M2）。
fn observatory_exit_identity(cands: &[(String, Node)]) -> Option<String> {
    if cands.is_empty() || cands[0].1.uses_singbox() {
        return None;
    }
    let map = parse_observatory_log(&read_core_log_tail());
    let in_range: std::collections::BTreeMap<usize, _> = map.into_iter().filter(|(i, _)| *i >= 1 && *i <= cands.len()).collect();
    observatory_pick(&in_range).map(|idx| cands[idx - 1].1.identity_key())
}

/// 清理保护集（纯函数，审计 M2）：当前连接节点身份 + 自动组出口身份
/// （异步推断与同步复核取并集）+ 被用作前置的节点身份。
/// 推断出口不在当前候选集内（映射陈旧）时额外保护候选排名第一，
/// 防候选被删空（审计 L4）。
fn cleanup_protected_set(st: &State, auto_exit_async: Option<&str>, auto_exit_sync: Option<&str>) -> std::collections::HashSet<String> {
    let mut set = std::collections::HashSet::new();
    if let Some(loc) = st.connected.as_deref() {
        if let Some(id) = st.identity_at(loc) {
            set.insert(id);
        }
        if loc.starts_with("auto:") {
            let cands = st.auto_candidates(loc);
            let mut any_exit_in_cands = false;
            for exit in [auto_exit_async, auto_exit_sync].into_iter().flatten() {
                set.insert(exit.to_string());
                if cands.iter().any(|(_, n)| n.identity_key() == exit) {
                    any_exit_in_cands = true;
                }
            }
            if !any_exit_in_cands {
                if let Some((_, first)) = cands.first() {
                    set.insert(first.identity_key());
                }
            }
        }
    }
    set.extend(hapfq_core::chain::dialer_front_identities(st));
    set
}

/// 清理保护集（异步版，dryRun 与执行前推断用）：自动组出口走
/// auto_current_identity（sing-box 家族需 clash 请求），再并同步复核。
async fn cleanup_protected_identities(app: &Shared, st: &State) -> std::collections::HashSet<String> {
    let auto_exit = auto_current_identity(app, st).await;
    let sync_exit = st.connected.as_deref().filter(|l| l.starts_with("auto:")).and_then(|loc| observatory_exit_identity(&st.auto_candidates(loc)));
    cleanup_protected_set(st, auto_exit.as_deref(), sync_exit.as_deref())
}

#[derive(Deserialize)]
struct CleanupTimeoutBody {
    #[serde(default, rename = "dryRun")]
    dry_run: bool,
}

/// 一键清理超时节点：dryRun 只报数（超时总数/受保护/待删），执行时删除并
/// 重映射引用；核心在跑且连接的是自动组、候选集受影响时重载核心配置。
async fn post_cleanup_timeout(AxState(app): AxState<Shared>, Json(b): Json<CleanupTimeoutBody>) -> Response {
    if b.dry_run {
        // 快照出锁再推断（3.0.32）：clash 请求 2 秒不堵 state
        let snapshot = app.state.lock().await.clone();
        let protected = cleanup_protected_identities(&app, &snapshot).await;
        let (total, prot, removable) = snapshot.timeout_cleanup_plan(&protected);
        return ok(json!({"timeoutTotal": total, "protectedCount": prot, "removable": removable.len()}));
    }
    // 执行：保护集在同一临界区内重新判定（审计 M2）——dryRun 报数与执行
    // 之间出口切换也不误删。自动组出口推断需 await，先锁外算好，进锁后
    // 复核 connected 未变并补同步推断；connected 在窗口内变了就重算一轮。
    // 返回的删除数与保护数均为执行时实算。
    let (removed, prot, auto_connected, running) = {
        let mut applied: Option<(usize, usize, bool)> = None;
        for _attempt in 0..3 {
            let (loc_snap, auto_exit) = {
                let snapshot = app.state.lock().await.clone();
                let loc = snapshot.connected.clone();
                (loc, auto_current_identity(&app, &snapshot).await)
            };
            let mut st = app.state.lock().await;
            if st.connected != loc_snap {
                continue;
            }
            let sync_exit = st.connected.as_deref().filter(|l| l.starts_with("auto:")).and_then(|loc| observatory_exit_identity(&st.auto_candidates(loc)));
            let protected = cleanup_protected_set(&st, auto_exit.as_deref(), sync_exit.as_deref());
            let auto_connected = st.connected.as_deref().map(|l| l.starts_with("auto:")).unwrap_or(false);
            let (removed, prot) = st.apply_timeout_cleanup(&protected);
            let _ = save_state(&st);
            applied = Some((removed, prot, auto_connected));
            break;
        }
        let (removed, prot, auto_connected) = applied.unwrap_or((0, 0, false));
        (removed, prot, auto_connected, core_running(&app).await)
    };
    log(&app, format!("清理超时节点：删除 {removed} 个，受保护保留 {prot} 个")).await;
    // 自动组候选集可能变了（超时节点可能在候选里）：核心在跑时重载配置
    let mut reload_note = "";
    if removed > 0 && auto_connected && running {
        match start_core(&app).await {
            Ok(()) => reload_note = "，自动组已重载",
            Err(e) => {
                log(&app, format!("清理超时节点后核心重载失败: {e}")).await;
                reload_note = "，但核心重载失败，请手动重启核心";
            }
        }
    }
    let v = {
        let st = app.state.lock().await;
        state_value(&st, running)
    };
    ok(json!({"removed": removed, "protectedCount": prot, "note": reload_note, "state": v}))
}

#[derive(Deserialize)]
struct UnlockBody {
    #[serde(default)]
    locator: String,
}

/// 流媒体解锁检测：locator 为空测当前出口（经运行中核心的 SOCKS 口），
/// 给 locator 测单个节点（临时核心 harness 拉起该节点出口）。结果按节点
/// 身份缓存到 State.unlock_results。单轮总超时 40s，四项并行单请求 8s。
async fn post_unlock_check(AxState(app): AxState<Shared>, Json(b): Json<UnlockBody>) -> Response {
    use std::sync::atomic::Ordering;
    if app.unlock_busy.swap(true, Ordering::SeqCst) {
        return fail("解锁检测正在进行中，请等本轮完成");
    }
    struct BusyGuard(Shared);
    impl Drop for BusyGuard {
        fn drop(&mut self) {
            self.0.unlock_busy.store(false, Ordering::SeqCst);
        }
    }
    let _guard = BusyGuard(app.clone());
    let result = tokio::time::timeout(Duration::from_secs(40), run_unlock_check(&app, b.locator.trim())).await;
    match result {
        Ok(Ok(v)) => ok(v),
        Ok(Err(e)) => fail(e),
        Err(_) => fail("解锁检测超时（40 秒），请稍后重试"),
    }
}

/// 链式临时核心装配（真测速/TCPing/解锁共用，2.5.0）：建图 → juicity
/// 预解析配对 → provider 端口 → 图内钉扎。Infra 表示缺核心（调用方按
/// 基础设施跳过，不写 timeout）；Other 为建图/装配错误（节点侧问题）。
enum TempChainErr {
    Infra(String),
    Other(String),
}

struct TempChainSetup {
    ctx: hapfq_core::chain::ChainContext,
    juicity_pairs: Vec<(Node, u16, String)>,
}

async fn build_temp_chain(app: &Shared, main_locator: &str, setting: &Setting) -> Result<TempChainSetup, TempChainErr> {
    let (mut graph, loc_by_identity) = {
        let st = app.state.lock().await;
        let g = hapfq_core::chain::build_chain_graph(&st, main_locator).map_err(TempChainErr::Other)?;
        (g, locator_by_identity(&st))
    };
    // 核心可用性预检：主家族 + provider 家族 + juicity
    let providers = hapfq_core::chain::plan_providers(&graph);
    let need_xray = hapfq_core::chain::main_family(&graph) == hapfq_core::chain::Family::Xray
        || providers.iter().any(|k| graph.entities.get(k).map(|e| e.family == hapfq_core::chain::Family::Xray).unwrap_or(false));
    let need_singbox = hapfq_core::chain::main_family(&graph) == hapfq_core::chain::Family::Singbox
        || providers.iter().any(|k| graph.entities.get(k).map(|e| e.family == hapfq_core::chain::Family::Singbox).unwrap_or(false));
    let need_juicity = graph.all_nodes().iter().any(|n| n.protocol == Protocol::Juicity);
    if need_xray && find_xray(setting).is_none() {
        return Err(TempChainErr::Infra("xray 核心未就绪".into()));
    }
    if need_singbox && ensure_singbox(app).await.is_err() {
        return Err(TempChainErr::Infra("sing-box 未就绪".into()));
    }
    if need_juicity && ensure_juicity(app).await.is_err() {
        return Err(TempChainErr::Infra("juicity-client 未就绪".into()));
    }
    let mut juicity_port_of: std::collections::HashMap<String, u16> = Default::default();
    let mut juicity_pairs: Vec<(Node, u16, String)> = Vec::new();
    for n in graph.all_nodes().into_iter().filter(|n| n.protocol == Protocol::Juicity) {
        let port = hapfq_core::speedtest::free_port().map_err(|e| TempChainErr::Other(e.to_string()))?;
        juicity_port_of.insert(n.identity_key(), port);
        let addr = resolve_server_addr(&n).await;
        juicity_pairs.push((n, port, addr));
    }
    graph.apply_juicity_transform(&juicity_port_of);
    let mut provider_ports: std::collections::HashMap<String, u16> = Default::default();
    for k in providers {
        provider_ports.insert(k, hapfq_core::speedtest::free_port().map_err(|e| TempChainErr::Other(e.to_string()))?);
    }
    for e in graph.entities.values_mut() {
        for n in e.nodes.iter_mut() {
            if n.protocol != Protocol::Juicity && !n.uses_singbox() {
                if let Some(loc) = loc_by_identity.get(&n.identity_key()) {
                    ensure_pin(app, loc, n).await;
                }
            }
        }
    }
    Ok(TempChainSetup { ctx: hapfq_core::chain::ChainContext { graph, provider_ports }, juicity_pairs })
}

/// 前置引用编码 → locator（TCPing 以前置实体为临时链主实体时用）。
fn dialer_ref_to_locator(st: &State, dialer_ref: &str) -> Option<String> {
    if let Some(id) = dialer_ref.strip_prefix("node:") {
        locator_by_identity(st).get(id).cloned()
    } else if dialer_ref.starts_with("auto:") {
        Some(hapfq_core::chain::normalize_auto_locator(dialer_ref))
    } else {
        None
    }
}

async fn run_unlock_check(app: &Shared, locator: &str) -> Result<Value, String> {
    if locator.is_empty() {
        // 当前出口：核心必须在跑，经 SOCKS 口检测
        if !core_running(app).await {
            return Err("核心未运行，无法检测当前出口；请先连接节点，或对单个节点点「解锁检测」".into());
        }
        let (socks_port, exit_identity, exit_name) = {
            // 快照出锁再推断自动组出口（3.0.32）
            let snapshot = app.state.lock().await.clone();
            let exit_identity = match snapshot.connected.as_deref() {
                Some(loc) if loc.starts_with("auto:") => auto_current_identity(app, &snapshot).await,
                Some(loc) => snapshot.identity_at(loc),
                None => None,
            };
            let exit_name = snapshot.connected_node().map(|n| n.name).unwrap_or_else(|| "当前出口".into());
            (snapshot.ports.socks5, exit_identity, exit_name)
        };
        let result = hapfq_core::unlock::check_unlock(Some(socks_port), Duration::from_secs(8), now_secs()).await?;
        if let Some(id) = &exit_identity {
            let mut st = app.state.lock().await;
            st.unlock_results.insert(id.clone(), result.clone());
            let _ = save_state(&st);
        }
        log(app, format!("解锁检测（当前出口 {exit_name}）：{}", result.summary())).await;
        let v = {
            let st = app.state.lock().await;
            state_value(&st, true)
        };
        return Ok(json!({"result": result.to_json(), "summary": result.summary(), "exitName": exit_name, "state": v}));
    }
    // 单个节点：临时核心 harness（与真测速同路：家族分发 + cert pin + juicity 预解析）
    let (mut node, setting) = {
        let st = app.state.lock().await;
        let node = st.resolve(locator).map_err(|e| e.to_string())?;
        (node, st.setting.clone())
    };
    let identity = node.identity_key();
    // 链式节点：临时链测整链出口（解锁结果代表经前置后的实际出口地区）
    if !node.dialer.is_empty() {
        let setup = build_temp_chain(app, locator, &setting).await.map_err(|e| match e {
            TempChainErr::Infra(m) | TempChainErr::Other(m) => format!("链式临时核心装配失败: {m}"),
        })?;
        let xray_p = find_xray(&setting);
        let singbox_p = match ensure_singbox(app).await { Ok(p) => Some(p), Err(e) => { log(app, format!("warning: sing-box 未就绪，链式临时核心可能拉不起：{e}")).await; None } };
        let juicity_p = match ensure_juicity(app).await { Ok(p) => Some(p), Err(e) => { log(app, format!("warning: juicity-client 未就绪，链式临时核心可能拉不起：{e}")).await; None } };
        let cores = hapfq_core::speedtest::ChainTempCores {
            xray: xray_p.as_deref(),
            singbox: singbox_p.as_deref(),
            juicity: juicity_p.as_deref(),
        };
        let temp = hapfq_core::speedtest::start_temp_socks_chain(&setup.ctx, &setting, &cores, &setup.juicity_pairs)
            .await
            .map_err(|e| format!("临时核心拉起失败（节点可能不可用）: {e}"))?;
        let port = temp.port;
        let result = hapfq_core::unlock::check_unlock(Some(port), Duration::from_secs(8), now_secs()).await;
        temp.stop().await;
        let result = result?;
        {
            let mut st = app.state.lock().await;
            st.unlock_results.insert(identity, result.clone());
            let _ = save_state(&st);
        }
        log(app, format!("解锁检测（{}，链式）：{}", node.name, result.summary())).await;
        let running = core_running(app).await;
        let v = {
            let st = app.state.lock().await;
            state_value(&st, running)
        };
        return Ok(json!({"result": result.to_json(), "summary": result.summary(), "exitName": node.name, "state": v}));
    }
    let temp = if node.protocol == Protocol::Juicity {
        let j = ensure_juicity(app).await.map_err(|e| format!("juicity-client 未就绪: {e}"))?;
        let x = find_xray(&setting).ok_or("xray 核心未就绪，无法检测该节点")?;
        let server_addr = resolve_server_addr(&node).await;
        hapfq_core::speedtest::start_temp_socks_juicity(&node, &j, &x, &server_addr).await
    } else if node.uses_singbox() {
        let p = ensure_singbox(app).await.map_err(|e| format!("sing-box 未就绪: {e}"))?;
        hapfq_core::speedtest::start_temp_socks_singbox(&node, &p, &setting).await
    } else {
        ensure_pin(app, locator, &mut node).await;
        let x = find_xray(&setting).ok_or("xray 核心未就绪，无法检测该节点")?;
        hapfq_core::speedtest::start_temp_socks_xray(&node, &x).await
    }
    .map_err(|e| format!("临时核心拉起失败（节点可能不可用）: {e}"))?;
    let port = temp.port;
    let result = hapfq_core::unlock::check_unlock(Some(port), Duration::from_secs(8), now_secs()).await;
    temp.stop().await;
    let result = result?;
    {
        let mut st = app.state.lock().await;
        // 节点在检测期间被删也不影响缓存（按身份存，删了只是多一条无主缓存）
        st.unlock_results.insert(identity, result.clone());
        let _ = save_state(&st);
    }
    log(app, format!("解锁检测（{}）：{}", node.name, result.summary())).await;
    let running = core_running(app).await;
    let v = {
        let st = app.state.lock().await;
        state_value(&st, running)
    };
    Ok(json!({"result": result.to_json(), "summary": result.summary(), "exitName": node.name, "state": v}))
}

#[derive(Deserialize)]
struct RenameBody {
    #[serde(default)]
    locator: String,
    #[serde(default, rename = "subscriptionId")]
    subscription_id: Option<usize>,
    #[serde(default)]
    name: String,
}

/// 改名：手动节点（server:N）改 Node.name；订阅（subscriptionId 或 locator sub:M）改 remarks。
/// 订阅节点（sub:M:N）不允许改名——下次订阅更新会被机场下发的名字覆盖，改了也白改。
fn rename_in_state(st: &mut State, locator: &str, subscription_id: Option<usize>, name: &str) -> Result<(), String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("名称不能为空".into());
    }
    let rename_sub = |st: &mut State, id: usize| -> Result<(), String> {
        let sub = st.subscriptions.get_mut(id.wrapping_sub(1)).filter(|_| id >= 1).ok_or_else(|| format!("subscription {id} not found"))?;
        sub.remarks = name.to_string();
        Ok(())
    };
    if let Some(id) = subscription_id {
        return rename_sub(st, id);
    }
    let parts: Vec<&str> = locator.split(':').collect();
    match parts.as_slice() {
        ["server", id] => {
            let i: usize = id.parse().map_err(|_| format!("节点标识无效：{locator}"))?;
            let node = st.servers.get_mut(i.wrapping_sub(1)).filter(|_| i >= 1).ok_or_else(|| format!("server {i} not found"))?;
            node.name = name.to_string();
            Ok(())
        }
        ["sub", sid] => {
            let i: usize = sid.parse().map_err(|_| format!("节点标识无效：{locator}"))?;
            rename_sub(st, i)
        }
        ["sub", _, _] => Err("订阅节点不能改名：下次更新订阅时会被机场下发的名字覆盖".into()),
        _ => Err(format!("节点标识无效：{locator}")),
    }
}

async fn put_rename(AxState(app): AxState<Shared>, Json(b): Json<RenameBody>) -> Response {
    let mut st = app.state.lock().await;
    if b.name.chars().count() > 64 {
        return fail("名称太长（最多 64 字）");
    }
    if let Err(e) = rename_in_state(&mut st, &b.locator, b.subscription_id, &b.name) {
        return fail(e);
    }
    let _ = save_state(&st);
    let renamed_name = b.name.clone();
    drop(st);
    log(&app, format!("已改名为「{renamed_name}」")).await;
    let st = app.state.lock().await;
    ok(state_value(&st, false))
}

#[derive(Deserialize)]
struct GroupBody {
    #[serde(default)]
    action: String,
    #[serde(default)]
    index: usize,
    #[serde(default)]
    name: String,
    #[serde(default)]
    locator: String,
    #[serde(default)]
    group: String,
}

/// 手动分组：create / rename / delete / move（state.group_op 校验与执行）
async fn post_groups(AxState(app): AxState<Shared>, Json(b): Json<GroupBody>) -> Response {
    let mut st = app.state.lock().await;
    if let Err(e) = st.group_op(&b.action, b.index, &b.name, &b.locator, &b.group) {
        return fail(e);
    }
    let _ = save_state(&st);
    ok(state_value(&st, false))
}

// ---------- 核心启停 ----------
fn find_in_path(name: &str) -> Option<PathBuf> {
    // 注意：不能用裸相对路径 exists() 判断——那查的是进程当前目录，
    // 会误报存在而 spawn 时按 PATH 找不到（实测踩过）
    // 打包安装时核心与 hapfq 二进制同目录（/usr/local/hapfq）：
    // 数据目录优先（用户自更新的核心赢），其次 exe 同目录，最后系统目录与 PATH
    let mut dirs = vec![data_dir()];
    if let Some(d) = exe_dir() {
        dirs.push(d);
    }
    dirs.push(PathBuf::from("/usr/local/bin"));
    dirs.push(PathBuf::from("/usr/bin"));
    if let Ok(path) = std::env::var("PATH") {
        dirs.extend(std::env::split_paths(&path));
    }
    for dir in &dirs {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

/// hapfq 二进制所在目录（打包安装的随附核心/规则集与二进制同目录）
fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf()))
}

/// 用户主目录
fn home_dir() -> String {
    std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).unwrap_or_default()
}

/// 桌面紧急恢复入口（macOS）：页面打不开时双击即恢复。在线更新经 root installer 写桌面会被
/// TCC 受保护文件夹拒绝（2026-12-17 四次在线更新实证 Operation not permitted），守护跑在
/// 用户会话、写自己桌面不受限，故由守护自检自愈：启动与每次状态轮询检查，缺失/过期/不可
/// 执行时原子补写；postinstall 另在 /Applications 写保底正本，设置页可下载入口文件手动
/// 放桌面（三重兜底）。Windows 桌面快捷方式由安装器管理，不在此列。
const RESCUE_ENTRY_NAME: &str = "HapFQ紧急恢复.command";
/// 恢复入口内容（与 postinstall write_rescue_entry 同文案，3.0.5）：
/// 二进制可执行则跑 rescue；否则逐服务关系统代理恢复直连并提示
/// 重装（程序文件损坏时页面与 rescue 都靠不住，先保直连）。
const RESCUE_ENTRY_CONTENT: &str = r#"#!/bin/zsh
if [ -x /usr/local/hapfq/hapfq ]; then
  /usr/local/hapfq/hapfq rescue
else
  echo "HapFQ 程序文件缺失或不可执行，正在关闭系统代理恢复直连…"
  networksetup -listallnetworkservices | tail -n +2 | while IFS= read -r svc; do
    case "$svc" in \**) svc=${svc#?} ;; esac
    [ -n "$svc" ] || continue
    networksetup -setwebproxystate "$svc" off
    networksetup -setsecurewebproxystate "$svc" off
    networksetup -setsocksfirewallproxystate "$svc" off
  done
  echo "系统代理已关闭。请重新安装 HapFQ 后再使用。"
fi
"#;

#[derive(Default)]
struct RescueEntryState {
    status: String,
    error: String,
    last_logged: String,
}

fn rescue_entry_supported() -> bool {
    cfg!(unix)
}

fn rescue_entry_desktop_path(home: &str) -> PathBuf {
    PathBuf::from(home).join("Desktop").join(RESCUE_ENTRY_NAME)
}

fn rescue_entry_fallback_path() -> Option<PathBuf> {
    if cfg!(target_os = "macos") {
        Some(PathBuf::from("/Applications").join(RESCUE_ENTRY_NAME))
    } else {
        None
    }
}

fn rescue_entry_content_ok(content: &str) -> bool {
    let norm = content.replace("\r\n", "\n");
    norm == RESCUE_ENTRY_CONTENT || norm.trim_end() == RESCUE_ENTRY_CONTENT.trim_end()
}

fn rescue_entry_classify(exists: bool, content_ok: bool, executable: bool) -> &'static str {
    if !exists {
        "missing"
    } else if !content_ok || !executable {
        "outdated"
    } else {
        "ok"
    }
}

fn rescue_entry_is_executable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).map(|m| m.permissions().mode() & 0o111 != 0).unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        true
    }
}

/// 原子写恢复入口：同目录临时文件写好、设 755 后 rename，避免半截文件被双击。
fn write_rescue_entry(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {e}"))?;
    }
    let tmp = path.with_extension("command.hapfq-tmp");
    std::fs::write(&tmp, RESCUE_ENTRY_CONTENT).map_err(|e| format!("写入失败: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).map_err(|e| format!("设置可执行权限失败: {e}"))?;
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("替换失败: {e}"))?;
    Ok(())
}

/// 检查桌面入口并在需要时自愈补写。返回 (status, error)：ok / healed / missing / outdated。
fn check_rescue_entry_at(desktop: &Path) -> (String, String) {
    let exists = desktop.is_file();
    let content_ok = exists && std::fs::read_to_string(desktop).map(|c| rescue_entry_content_ok(&c)).unwrap_or(false);
    let executable = exists && rescue_entry_is_executable(desktop);
    let status = rescue_entry_classify(exists, content_ok, executable);
    if status == "ok" {
        return ("ok".into(), String::new());
    }
    match write_rescue_entry(desktop) {
        Ok(()) => ("healed".into(), String::new()),
        Err(e) => (status.into(), e),
    }
}

/// 桌面恢复入口状态（状态接口 rescueEntry 字段）：每次调用都实查并自愈，状态变化时记日志。
async fn rescue_entry_status(app: &Shared) -> Value {
    if !rescue_entry_supported() {
        return json!({"status": "unsupported", "desktopPath": "", "fallbackPath": Value::Null, "fallbackExists": false, "error": ""});
    }
    let desktop = rescue_entry_desktop_path(&home_dir());
    let (status, error) = check_rescue_entry_at(&desktop);
    let transition = {
        let mut slot = app.rescue_entry.lock().await;
        slot.status = status.clone();
        slot.error = error.clone();
        if slot.last_logged != status {
            let prev = slot.last_logged.clone();
            slot.last_logged = status.clone();
            Some(prev)
        } else {
            None
        }
    };
    if let Some(prev) = transition {
        let msg = match status.as_str() {
            "healed" => format!("桌面紧急恢复入口已自动补回: {}", desktop.display()),
            "ok" if !prev.is_empty() => "桌面紧急恢复入口正常".to_string(),
            "missing" => format!("桌面紧急恢复入口缺失且补写失败（{error}），保底入口在 /Applications，或在设置页下载后放桌面"),
            "outdated" => format!("桌面紧急恢复入口内容过期且补写失败（{error}），保底入口在 /Applications，或在设置页下载后放桌面"),
            _ => String::new(),
        };
        if !msg.is_empty() {
            log(app, msg).await;
        }
    }
    let fallback = rescue_entry_fallback_path();
    let fallback_exists = fallback
        .as_ref()
        .map(|p| p.is_file() && std::fs::read_to_string(p).map(|c| rescue_entry_content_ok(&c)).unwrap_or(false))
        .unwrap_or(false);
    json!({
        "status": status,
        "desktopPath": desktop.to_string_lossy(),
        "fallbackPath": fallback.map(|p| p.to_string_lossy().to_string()),
        "fallbackExists": fallback_exists,
        "error": error,
    })
}

/// 核心二进制文件名（Windows 带 .exe）
fn core_bin_name(name: &str) -> String {
    if cfg!(target_os = "windows") {
        format!("{name}.exe")
    } else {
        name.to_string()
    }
}

/// curl 退出码翻译成人话（页面错误摘要用，路线名由调用方保留）
fn curl_exit_human(code: Option<i32>) -> &'static str {
    match code {
        Some(6) => "DNS 解析失败",
        Some(7) => "连接被拒（无法连接到服务器）",
        Some(18) => "传输中断（文件不完整）",
        Some(22) => "服务器返回 HTTP 错误",
        Some(23) => "写文件失败（磁盘空间或权限）",
        Some(28) => "超时",
        Some(33) => "服务器不支持断点续传",
        Some(35) => "SSL 连接失败",
        Some(47) => "重定向过多",
        Some(56) => "接收数据中断",
        Some(60) => "证书校验失败",
        Some(92) => "HTTP/2 连接异常",
        _ => "下载失败",
    }
}

/// Windows curl 附加参数：schannel 吊销检查在吊销服务器不可达时会误杀下载
/// （CRYPT_E_REVOCATION_OFFLINE），--ssl-revoke-best-effort 只在吊销检查本身
/// 失败时放行，证书校验照常。非 Windows 为空。
fn win_curl_extra() -> Vec<String> {
    if cfg!(target_os = "windows") {
        vec!["--ssl-revoke-best-effort".into()]
    } else {
        Vec::new()
    }
}

/// Xray 核心：setting.corePath → HAPFQ_CORE → 数据目录/PATH
fn find_xray(setting: &Setting) -> Option<PathBuf> {
    if !setting.core_path.is_empty() {
        let p = PathBuf::from(&setting.core_path);
        if p.exists() {
            return Some(p);
        }
    }
    if let Ok(p) = std::env::var("HAPFQ_CORE") {
        let p = PathBuf::from(p);
        if p.exists() {
            return Some(p);
        }
    }
    find_in_path(&core_bin_name("xray"))
}

/// sing-box 核心：数据目录/PATH 中的 sing-box（HAPFQ_CORE 指向 xray，不能混用）
fn find_singbox() -> Option<PathBuf> {
    find_in_path(&core_bin_name("sing-box"))
}

fn rules_dir() -> PathBuf {
    data_dir().join("rules")
}

// ---------- sing-box 自动下载（系统 curl+tar，不加新依赖）----------
/// sing-box 资产平台名（SagerNet/sing-box release 命名）
fn singbox_platform() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Some("darwin-arm64"),
        ("macos", "x86_64") => Some("darwin-amd64"),
        ("linux", "x86_64") => Some("linux-amd64"),
        ("linux", "aarch64") => Some("linux-arm64"),
        ("windows", "x86_64") => Some("windows-amd64"),
        _ => None,
    }
}

async fn run_tool(args: &[&str], timeout: Duration) -> Result<String, String> {
    run_tool_env(args, &[], timeout).await
}

/// run_tool 的带环境变量版（Geo 校验门要用 XRAY_LOCATION_ASSET 指向待验目录）。
/// 失败信息合并 stdout+stderr 尾巴：Xray -test 的失败原因打在 stdout，
/// 只看 stderr 会把真核心校验的报错吞掉。
async fn run_tool_env(args: &[&str], envs: &[(&str, &str)], timeout: Duration) -> Result<String, String> {
    let mut cmd = tokio::process::Command::new(args[0]);
    // 超时丢弃 future 时杀子进程：osascript 密码框迟到执行会把系统代理打开成黑洞
    cmd.kill_on_drop(true);
    cmd.args(&args[1..]);
    hapfq_core::no_window_tokio(&mut cmd);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = tokio::time::timeout(timeout, cmd.output())
        .await
        .map_err(|_| format!("{} 执行超时", args[0]))?
        .map_err(|e| format!("{} 执行失败: {e}", args[0]))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        // 错误只保留尾巴：curl 进度等长输出不该刷爆页面提示
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let err = match (stdout.trim(), stderr.trim()) {
            ("", e) => e.to_string(),
            (o, "") => o.to_string(),
            (o, e) => format!("{o}\n{e}"),
        };
        let tail: String = if err.chars().count() > 400 {
            let skip = err.chars().count() - 400;
            format!("…{}", err.chars().skip(skip).collect::<String>())
        } else {
            err
        };
        if args[0] == "curl" {
            Err(format!("{}（curl 退出码 {:?}）: {}", curl_exit_human(out.status.code()), out.status.code(), tail))
        } else {
            Err(format!("{} 退出码 {}: {}", args[0], out.status, tail))
        }
    }
}

/// 解析 sing-box 最新稳定版 tag：跟 releases/latest 的重定向（不用 GitHub API，避开未授权限流）
/// 解析 `scutil --proxy` 输出为 curl 可用的代理 URL（SOCKS 优先，其次 HTTPS/HTTP）。
fn parse_scutil_proxy(out: &str) -> Option<String> {
    let get = |k: &str| {
        out.lines().find_map(|l| {
            let l = l.trim();
            l.strip_prefix(k).and_then(|v| v.trim().strip_prefix(':')).map(|v| v.trim().to_string())
        })
    };
    let enabled = |k: &str| get(k).as_deref() == Some("1");
    if enabled("SOCKSEnable") {
        if let (Some(h), Some(p)) = (get("SOCKSProxy"), get("SOCKSPort")) {
            if !h.is_empty() && p.parse::<u16>().is_ok() {
                return Some(format!("socks5h://{h}:{p}"));
            }
        }
    }
    for (en, host, port) in [("HTTPSEnable", "HTTPSProxy", "HTTPSPort"), ("HTTPEnable", "HTTPProxy", "HTTPPort")] {
        if enabled(en) {
            if let (Some(h), Some(p)) = (get(host), get(port)) {
                if !h.is_empty() && p.parse::<u16>().is_ok() {
                    return Some(format!("http://{h}:{p}"));
                }
            }
        }
    }
    None
}

fn is_hapfq_proxy_url(url: &str, ports: &Ports) -> bool {
    let local = url.contains("127.0.0.1") || url.contains("localhost");
    let port = url.rsplit(':').next().and_then(|p| p.parse::<u16>().ok());
    local && matches!(port, Some(p) if p == ports.socks5 || p == ports.http || p == ports.http_with_pac)
}

/// 当前系统代理（可能是用户已开的其他 VPN 的系统代理模式）。
/// 若系统代理指向 HapFQ 自己的端口但核心没运行，那是死端口，跳过。
#[allow(unreachable_code)] // cfg 分支提前 return 后其余平台代码在本平台不可达，属平台门控形态
async fn macos_system_proxy_url(app: &Shared) -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        let enable_out = run_tool(&["reg", "query", WIN_INET_KEY, "/v", "ProxyEnable"], Duration::from_secs(5)).await.ok()?;
        let server_out = run_tool(&["reg", "query", WIN_INET_KEY, "/v", "ProxyServer"], Duration::from_secs(5)).await.ok()?;
        let (enabled, server) = parse_win_proxy(&enable_out, &server_out);
        if !enabled || server.is_empty() {
            return None;
        }
        // ProxyServer 可能是 http=..;https=.. / socks=.. / 裸 host:port，取一个可用的转 URL
        let first = server.split(';').next().unwrap_or("").trim();
        let (scheme, hostport) = match first.split_once('=') {
            Some(("socks", hp)) => ("socks5h", hp),
            Some((_, hp)) => ("http", hp),
            None => ("http", first),
        };
        let url = format!("{scheme}://{hostport}");
        let ports = app.state.lock().await.ports.clone();
        if is_hapfq_proxy_url(&url, &ports) && !core_running(app).await {
            return None;
        }
        return Some(url);
    }
    if !cfg!(target_os = "macos") {
        return None;
    }
    let out = run_tool(&["scutil", "--proxy"], Duration::from_secs(5)).await.ok()?;
    let url = parse_scutil_proxy(&out)?;
    let ports = app.state.lock().await.ports.clone();
    if is_hapfq_proxy_url(&url, &ports) && !core_running(app).await {
        return None;
    }
    Some(url)
}

/// 归一化代理地址为 curl 可用 URL：无 scheme 时按 http 补（环境变量里常见裸 host:port）。
fn normalize_proxy_url(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    if raw.contains("://") {
        Some(raw.to_string())
    } else {
        Some(format!("http://{raw}"))
    }
}

/// 环境变量代理（https_proxy/http_proxy/all_proxy，大小写都认）。
/// 部署脚本与用户终端常靠它出网（如本机代理软件的端口只配在 git/cargo 环境里、
/// 没写进系统代理时），下载路线漏掉它就会在系统代理未开时只剩直连。
fn env_proxy_url() -> Option<String> {
    for key in ["https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"] {
        if let Ok(v) = std::env::var(key) {
            if let Some(url) = normalize_proxy_url(&v) {
                return Some(url);
            }
        }
    }
    None
}

/// 代理路线的 curl 参数（3.0.5 下载路线）：经当前核心本地 SOCKS 入口
/// 访问 GitHub 官方地址。核心未运行时代理路线不可用（返回 None，
/// 调用方跳过该路线不报错）。3.0.19 起应用内代理设置移除，路线
/// 固定为原「自动」语义。
async fn proxy_route_args(app: &Shared) -> Option<Vec<String>> {
    let socks_port = { app.state.lock().await.ports.socks5 };
    if core_running(app).await {
        Some(curl_proxy_args(Some(&format!("socks5h://127.0.0.1:{socks_port}"))))
    } else {
        None
    }
}

/// GitHub API 检查的路线（3.0.5）：版本检查主路径不变（直连官方 API），
/// 直连失败时回退代理路线（核心运行时经核心 SOCKS），再系统/环境代理。
async fn api_attempts(app: &Shared) -> Vec<(String, Vec<String>)> {
    let socks_port = { app.state.lock().await.ports.socks5 };
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    let mut push = |label: &str, url: Option<String>| {
        let args = curl_proxy_args(url.as_deref());
        if out.iter().any(|(_, a)| *a == args) {
            return;
        }
        out.push((label.to_string(), args));
    };
    push("直连", None);
    if core_running(app).await {
        push("HapFQ SOCKS", Some(format!("socks5h://127.0.0.1:{socks_port}")));
    }
    if let Some(u) = macos_system_proxy_url(app).await {
        push("系统代理", Some(u));
    }
    if let Some(u) = env_proxy_url() {
        push("环境代理", Some(u));
    }
    out
}

/// 订阅抓取路线（纯函数，便于单测）。返回 (路线名, 代理 URL)，代理 URL 为 None 表示直连。
/// proxy 模式：HapFQ SOCKS（核心运行中）-> 系统代理 -> 环境代理 -> 直连；
/// direct 模式：直连 -> 系统代理 -> 环境代理（不走 HapFQ SOCKS，机场面板直连可达时更快也更稳）。
fn subscription_attempts(mode: &str, core_on: bool, socks_port: u16, sys_proxy: Option<String>, env_proxy: Option<String>) -> Vec<(String, Option<String>)> {
    let mut out: Vec<(String, Option<String>)> = Vec::new();
    let mut push = |label: &str, url: Option<String>| {
        if let Some(u) = &url {
            if out.iter().any(|(_, x)| x.as_deref() == Some(u.as_str())) {
                return;
            }
        }
        out.push((label.to_string(), url));
    };
    if mode == "direct" {
        push("直连", None);
        if let Some(u) = sys_proxy {
            push("系统代理", Some(u));
        }
        if let Some(u) = env_proxy {
            push("环境代理", Some(u));
        }
    } else {
        if core_on {
            push("HapFQ SOCKS", Some(format!("socks5h://127.0.0.1:{socks_port}")));
        }
        if let Some(u) = sys_proxy {
            push("系统代理", Some(u));
        }
        if let Some(u) = env_proxy {
            push("环境代理", Some(u));
        }
        push("直连", None);
    }
    out
}

/// 把订阅响应头落到 Subscription：userinfo 解析到新值才覆盖（无头保留旧值，
/// 不把一次无头响应误判成流量清零）；profile-title/url 非空才覆盖。
fn apply_sub_headers(sub: &mut Subscription, h: &hapfq_core::subscription::SubHeaders) {
    // 字段级合并（2.5.0 审计 M1）：部分字段响应不清掉已有流量数据
    if let Some(ui) = h.userinfo {
        sub.userinfo.merge_from(&ui);
    }
    if !h.userinfo_raw.is_empty() {
        sub.info = h.userinfo_raw.clone();
    }
    if !h.profile_title.is_empty() {
        sub.profile_title = h.profile_title.clone();
    }
    if !h.profile_url.is_empty() {
        sub.profile_url = h.profile_url.clone();
    }
}

/// 按 setting.proxyModeWhenSubscribe 选路线抓取订阅，逐条尝试、首个成功即返回。
/// 返回 (正文, 订阅响应头)。
async fn fetch_subscription_routed(app: &Shared, url: &str) -> Result<(String, hapfq_core::subscription::SubHeaders), String> {
    // 私网订阅提示（不拦截）：守护会按导入者的要求去抓内网地址，
    // 日志明说让用户事后可核对（自建局域网订阅是合法场景）
    if subscription_host_is_private(url) {
        log(app, "订阅地址指向私网/本机，已按导入要求继续抓取；若非自建订阅请核对链接来源".into()).await;
    }
    let (mode, socks_port) = {
        let st = app.state.lock().await;
        (st.setting.proxy_mode_when_subscribe.clone(), st.ports.socks5)
    };
    let attempts = subscription_attempts(&mode, core_running(app).await, socks_port, macos_system_proxy_url(app).await, env_proxy_url());
    let mut errs: Vec<String> = Vec::new();
    for (label, proxy) in attempts {
        match fetch_subscription_via(url, proxy.as_deref()).await {
            Ok(r) => {
                log(app, format!("subscription fetch via {label}: {}", url_host_only(&url))).await;
                return Ok(r);
            }
            Err(e) => errs.push(format!("{label}: {e}")),
        }
    }
    Err(errs.join("; "))
}

/// 单条路线抓取：proxy 为 None 时显式 no_proxy（reqwest 默认会读环境变量代理，
/// 直连路线必须关掉它，否则「直连」名不副实）。
/// URL 主机是否为私网/本机（IP 字面量 + localhost；域名解析到
/// 私网的 DNS rebinding 不在此列，订阅抓取另有大小/超时上限）
fn url_host_is_private(url: &reqwest::Url) -> bool {
    let Some(host) = url.host_str() else { return true };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let h = host.trim_start_matches('[').trim_end_matches(']');
    match h.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified(),
        Ok(IpAddr::V6(ip)) => ip.is_loopback() || ip.is_unspecified() || ip.is_unique_local() || ip.is_unicast_link_local(),
        Err(_) => false,
    }
}

async fn fetch_subscription_via(url: &str, proxy: Option<&str>) -> Result<(String, hapfq_core::subscription::SubHeaders), String> {
    // 3.0.5：重定向逐跳复检目标主机——公网订阅 302 到私网/本机
    // 服务时拒绝跟随（初始 URL 是用户自己填的，不在此拦；
    // 导入时另有私网提示）
    let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("重定向次数过多");
        }
        if url_host_is_private(attempt.url()) {
            return attempt.error("订阅重定向指向私网/本机地址，已拒绝");
        }
        attempt.follow()
    });
    let mut b = reqwest::Client::builder()
        .user_agent(concat!("hapfq/", env!("CARGO_PKG_VERSION")))
        .redirect(redirect_policy)
        .timeout(Duration::from_secs(30));
    b = match proxy {
        Some(p) => b.proxy(reqwest::Proxy::all(p).map_err(|e| e.to_string())?),
        None => b.no_proxy(),
    };
    let client = b.build().map_err(|e| e.to_string())?;
    let resp = client.get(url).send().await.map_err(|e| e.to_string())?.error_for_status().map_err(|e| e.to_string())?;
    let headers = hapfq_core::subscription::sub_headers_from_map(resp.headers());
    // 响应大小上限 16MB：防异常订阅源撑爆内存（正常订阅远小于此）
    const MAX_SUB_BYTES: usize = 16 * 1024 * 1024;
    if let Some(len) = resp.content_length() {
        if len as usize > MAX_SUB_BYTES {
            return Err("订阅响应过大（超过 16MB），已拒绝".into());
        }
    }
    // 流式读取累计上限：chunked 响应无 content_length，resp.text() 会先全量缓冲才查大小
    let mut resp = resp;
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        buf.extend_from_slice(&chunk);
        if buf.len() > MAX_SUB_BYTES {
            return Err("订阅响应过大（超过 16MB），已拒绝".into());
        }
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    Ok((text, headers))
}

/// 确保 sing-box 二进制就绪：本地包优先，否则分段并行+断点续传下载固定版本到数据目录。
/// 失败时给出含手动放置路径的中文错误。
/// 固定 sing-box 版本：省掉查 latest 的一次网络往返，升级时改这里即可
const SINGBOX_TAG: &str = "v1.14.9";

/// sing-box v1.14.9 官方资产 SHA-256 钉值（GitHub API digest，2026-12-18 实查，
/// darwin-arm64 已下载交叉验证）。下载/本地包安装前必须校验，防镜像或本地包被换。
/// 升级 SINGBOX_TAG 时必须同步更新本表（单测断言覆盖全部平台资产）。
const SINGBOX_SHA256: &[(&str, &str)] = &[
    ("sing-box-1.14.9-darwin-arm64.tar.gz", "eabde74438348b7e4566515eb76a7b575578fd38578189ecbd98586e50c462b5"),
    ("sing-box-1.14.9-darwin-amd64.tar.gz", "fd04b6a862e146e63d0669d2f94d390e128023a6a0290f25a16f243457d1a4c6"),
    ("sing-box-1.14.9-linux-amd64.tar.gz", "24cadd90f6907ea0c5786a7dd61a3bfc1aa6b6fd0c4455fcf8737b57f6018f33"),
    ("sing-box-1.14.9-linux-arm64.tar.gz", "4b5430e10694163a03abe0781213a4e1d9120394c21b65edcd6337d1b3a0d505"),
    ("sing-box-1.14.9-windows-amd64.zip", "51fe912f6b357aca1863a747e9e521603c922fdc1557eecbef5f1271186c76f1"),
];

/// juicity v0.5.0 官方资产 SHA-256 钉值（GitHub API digest，2026-12-18 实查）。
const JUICITY_SHA256: &[(&str, &str)] = &[
    ("juicity-macos-arm64.zip", "75f5a5ff8cdfd6872fa63479e6bc1ec517fb6ddbe807c39e7657abb4e20f0595"),
    ("juicity-macos-x86_64.zip", "0b97edf3f790ecc26e123156c54fc874a764f79f101a642e13455a0416019f8a"),
    ("juicity-linux-x86_64.zip", "c0c11e8691e6a16b42de7c7a02d83a616fef79e574a88cc3765045c0b91b1e66"),
    ("juicity-linux-arm64.zip", "8f9689dc6a2bcf82a817879ec4d4c0a546b7e77b49866c3ff64af17751103dc6"),
    ("juicity-windows-x86_64.zip", "d4b7b5c6cd18ef62fe31e899dd32cdc1b64be5492e867203658c85b7095359d2"),
];

/// wintun 0.14.1 官方包 SHA-256（2026-12-18 自 wintun.net HTTPS 下载实测钉值）。
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const WINTUN_SHA256: &str = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51";

/// 查钉值表：资产在表中返回期望哈希，不在表返回 None。
fn pinned_sha256<'a>(table: &'a [(&str, &str)], asset: &str) -> Option<&'a str> {
    table.iter().find(|(n, _)| *n == asset).map(|(_, h)| *h)
}

/// 校验文件 SHA-256 与期望一致（大小写不敏感）；读失败或不一致返回中文错误。
fn verify_file_sha256(path: &std::path::Path, expected: &str) -> Result<(), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("读取待校验文件失败: {e}"))?;
    let actual = hapfq_core::selfupdate::sha256_hex(&bytes);
    if actual.eq_ignore_ascii_case(expected) {
        Ok(())
    } else {
        Err(format!("SHA-256 校验失败（期望 {expected}，实际 {actual}），文件可能损坏或被替换"))
    }
}

/// 按钉值表校验资产文件；资产不在表中（不应发生）时放行并由调用方日志说明。
fn verify_pinned_asset(path: &std::path::Path, table: &[(&str, &str)], asset: &str) -> Result<(), String> {
    match pinned_sha256(table, asset) {
        Some(expected) => verify_file_sha256(path, expected),
        None => Ok(()),
    }
}

/// 含凭据的文件（核心配置等）unix 下收紧为 0600
fn restrict_file_perms(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn file_size(p: &std::path::Path) -> u64 {
    std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}

// ---------- 文件备份 / 原子替换（Geo 与核心更新的回滚底座）----------

/// 备份路径：dest 全名后加 .bak（geoip.dat -> geoip.dat.bak，sing-box -> sing-box.bak）
fn backup_path(dest: &std::path::Path) -> PathBuf {
    let mut s = dest.as_os_str().to_os_string();
    s.push(".bak");
    PathBuf::from(s)
}

/// staged 临时路径：dest 同目录、全名后加 .tmp-hapfq，rename 到 dest 即完成替换
fn staged_path(dest: &std::path::Path) -> PathBuf {
    let mut s = dest.as_os_str().to_os_string();
    s.push(".tmp-hapfq");
    PathBuf::from(s)
}

/// 备份 dest 到 dest.bak（覆盖旧备份）。dest 不存在或拷贝失败返回 None。
/// 先拷到临时名再 rename：拷贝中途失败（如磁盘满）不会留下截断的 .bak，
/// 否则回滚时会把半截文件当旧版恢复回去。
fn backup_file(dest: &std::path::Path) -> Option<PathBuf> {
    if !dest.exists() {
        return None;
    }
    let bak = backup_path(dest);
    let tmp = staged_path(&bak);
    if std::fs::copy(dest, &tmp).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return None;
    }
    if std::fs::rename(&tmp, &bak).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return None;
    }
    Some(bak)
}

/// 回滚 dest：有备份则把备份 rename 回 dest（消费备份文件）；
/// 无备份（更新前 dest 不存在）则删除 dest，恢复到「更新前没有这个文件」。
/// 返回回滚是否完成。
fn restore_backup(dest: &std::path::Path, bak: Option<&std::path::Path>) -> bool {
    match bak {
        Some(b) if b.exists() => {
            if std::fs::rename(b, dest).is_ok() {
                return true;
            }
            // rename 跨设备等失败时退回拷贝
            let _ = std::fs::remove_file(dest);
            std::fs::copy(b, dest).is_ok()
        }
        _ => {
            let _ = std::fs::remove_file(dest);
            !dest.exists()
        }
    }
}

/// 把 src 原子替换到 dest：先备份旧 dest，再 copy 到同目录 staged 后 rename。
/// 返回备份路径（dest 原本不存在时为 None），供失败回滚。
fn replace_with_backup(src: &std::path::Path, dest: &std::path::Path) -> Result<Option<PathBuf>, String> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {e}"))?;
    }
    let bak = backup_file(dest);
    if dest.exists() && bak.is_none() {
        return Err("旧文件备份失败".into());
    }
    let staged = staged_path(dest);
    std::fs::copy(src, &staged).map_err(|e| {
        let _ = std::fs::remove_file(&staged);
        format!("写入失败: {e}")
    })?;
    std::fs::rename(&staged, dest).map_err(|e| {
        let _ = std::fs::remove_file(&staged);
        format!("写入失败: {e}")
    })?;
    Ok(bak)
}

/// 批量回滚已替换文件（逆序恢复）。
fn rollback_files(replaced: &[(PathBuf, Option<PathBuf>)]) {
    for (dest, bak) in replaced.iter().rev() {
        restore_backup(dest, bak.as_deref());
    }
}

/// 清除 macOS 隔离标记：浏览器下载的安装包解压出的二进制带 com.apple.quarantine，
/// Gatekeeper 会拦截未公证二进制执行（os error 35）。curl 下载的没有此标记，清除无副作用。
async fn strip_quarantine(path: &std::path::Path) {
    if cfg!(target_os = "macos") {
        let _ = run_tool(&["xattr", "-dr", "com.apple.quarantine", &path.to_string_lossy()], Duration::from_secs(10)).await;
    }
}

/// HEAD 拿总大小（跟重定向取最后一个 content-length）
async fn remote_size(extra: &[String], url: &str) -> Option<u64> {
    let mut args: Vec<String> = vec!["curl".into(), "-sSIL".into(), "--http1.1".into(), "--connect-timeout".into(), "15".into(), "--max-time".into(), "30".into()];
    args.extend(win_curl_extra());
    args.extend(extra.iter().cloned());
    args.push(url.to_string());
    let refs: Vec<&str> = args.iter().map(|a| a.as_str()).collect();
    let out = run_tool(&refs, Duration::from_secs(40)).await.ok()?;
    out.lines().rev().find_map(|l| {
        let l = l.trim().to_ascii_lowercase();
        l.strip_prefix("content-length:").and_then(|v| v.trim().parse::<u64>().ok())
    })
}

/// 单分段下载（断点续传：已下载部分保留，重试只补剩余区间）
async fn download_segment(url: String, extra: Vec<String>, seg_path: PathBuf, start: u64, end: u64) -> Result<(), String> {
    let want = end - start + 1;
    let chunk = seg_path.with_extension("chunk");
    let mut last_err = String::new();
    for _ in 0..5 {
        let cur = file_size(&seg_path);
        if cur >= want {
            return Ok(());
        }
        let range = format!("{}-{}", start + cur, end);
        let mut args: Vec<String> = vec!["curl".into(), "-sS".into(), "-fL".into(), "--http1.1".into(), "--connect-timeout".into(), "15".into(), "--max-time".into(), "900".into(), "--speed-time".into(), "60".into(), "--speed-limit".into(), "5120".into()];
        args.extend(win_curl_extra());
        args.extend(extra.iter().cloned());
        args.push("-r".into());
        args.push(range);
        args.push("-o".into());
        args.push(chunk.to_string_lossy().to_string());
        args.push(url.clone());
        let refs: Vec<&str> = args.iter().map(|a| a.as_str()).collect();
        match run_tool(&refs, Duration::from_secs(960)).await {
            Ok(_) => {
                let bytes = std::fs::read(&chunk).map_err(|e| format!("分段读取失败: {e}"))?;
                use std::io::Write;
                let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&seg_path).map_err(|e| format!("分段写入失败: {e}"))?;
                f.write_all(&bytes).map_err(|e| format!("分段写入失败: {e}"))?;
                let _ = std::fs::remove_file(&chunk);
            }
            Err(e) => {
                last_err = e;
                // 失败的 chunk 可能有部分数据，同样并入已下载部分
                if let Ok(bytes) = std::fs::read(&chunk) {
                    if !bytes.is_empty() {
                        use std::io::Write;
                        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&seg_path) {
                            let _ = f.write_all(&bytes);
                        }
                    }
                }
                let _ = std::fs::remove_file(&chunk);
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
    if file_size(&seg_path) >= want {
        Ok(())
    } else {
        Err(format!("分段 {start}-{end} 未下完: {last_err}"))
    }
}

/// 解压 tar 并把 sing-box 装到 target（以二进制是否存在为准，tar 非零退出不算失败）
async fn install_singbox_from_tar(app: &Shared, tar_path: &std::path::Path, ver: &str, platform: &str, target: &std::path::Path, manual: &str) -> Result<(), String> {
    let tmp_dir = data_dir().join(".singbox-dl");
    let _ = std::fs::create_dir_all(&tmp_dir);
    // Windows 自带 bsdtar 能解 zip；Unix 用 GNU tar 解 tar.gz
    let tar_result = if cfg!(target_os = "windows") {
        run_tool(&["tar", "-xf", &tar_path.to_string_lossy(), "-C", &tmp_dir.to_string_lossy()], Duration::from_secs(60)).await
    } else {
        run_tool(&["tar", "--no-same-owner", "-xzf", &tar_path.to_string_lossy(), "-C", &tmp_dir.to_string_lossy()], Duration::from_secs(60)).await
    };
    let extracted = tmp_dir.join(format!("sing-box-{ver}-{platform}")).join(core_bin_name("sing-box"));
    if !extracted.exists() {
        return Err(format!("sing-box 解压失败: {}。{manual}", tar_result.err().unwrap_or_else(|| "解压后没找到二进制".into())));
    }
    // 换前校验：新二进制必须能跑 version 且解析出版本号，否则不动 target
    // （坏包/错架构包覆盖旧版会让核心直接起不来）
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&extracted, std::fs::Permissions::from_mode(0o755));
    }
    let ext_s = extracted.to_string_lossy().to_string();
    match run_tool(&[&ext_s, "version"], Duration::from_secs(10)).await {
        Ok(out) if parse_singbox_version(&out).is_some() => {}
        Ok(_) => return Err(format!("sing-box 新二进制校验失败（version 输出无法解析），已放弃安装。{manual}")),
        Err(e) => return Err(format!("sing-box 新二进制校验失败（version 跑不起来）: {e}。{manual}")),
    }
    // staged 替换：copy 到同目录临时名 -> chmod -> 备份旧版 -> rename（旧版留 .bak 供回滚）
    let staged = staged_path(target);
    std::fs::copy(&extracted, &staged).map_err(|e| format!("sing-box 安装失败: {e}。{manual}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755));
    }
    if target.exists() && backup_file(target).is_none() {
        let _ = std::fs::remove_file(&staged);
        return Err(format!("sing-box 安装失败: 旧版备份失败。{manual}"));
    }
    std::fs::rename(&staged, target).map_err(|e| {
        let _ = std::fs::remove_file(&staged);
        format!("sing-box 安装失败: {e}。{manual}")
    })?;
    strip_quarantine(target).await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
    log(app, format!("sing-box 已安装到 {}", target.display())).await;
    Ok(())
}

async fn ensure_singbox(app: &Shared) -> Result<PathBuf, String> {
    if let Some(p) = find_singbox() {
        strip_quarantine(&p).await;
        return Ok(p);
    }
    // 全局串行：核心启动与测速并发 ensure 时只下载一次，后来者等锁后复查
    let _guard = app.singbox_lock.lock().await;
    if let Some(p) = find_singbox() {
        strip_quarantine(&p).await;
        return Ok(p);
    }
    ensure_singbox_download(app).await
}

async fn ensure_singbox_download(app: &Shared) -> Result<PathBuf, String> {
    let target = data_dir().join(core_bin_name("sing-box"));
    let platform = singbox_platform().ok_or_else(|| {
        format!("当前平台（{}/{}）没有预置的 sing-box 自动下载资产，请手动下载 sing-box 放到 {} 后重试", std::env::consts::OS, std::env::consts::ARCH, target.display())
    })?;
    let tag = SINGBOX_TAG;
    let ver = tag.trim_start_matches('v');
    let asset = format!("sing-box-{ver}-{platform}.{}", if cfg!(target_os = "windows") { "zip" } else { "tar.gz" });
    let url = format!("https://github.com/SagerNet/sing-box/releases/download/{tag}/{asset}");
    let manual = format!("可手动下载 {url}，把 {asset} 放到 ~/Downloads/HapFQ 后重试（会自动用本地包），或解压后把 {} 放到 {}", "sing-box", target.display());
    let tmp_dir = data_dir().join(".singbox-dl");
    std::fs::create_dir_all(&tmp_dir).map_err(|e| format!("创建下载目录失败: {e}。{manual}"))?;
    let tar_path = tmp_dir.join(&asset);
    // 本地安装包优先：数据目录 / Downloads/HapFQ / Downloads 里有完整包就不用联网
    let home = home_dir();
    let local_candidates = [
        data_dir().join(&asset),
        PathBuf::from(format!("{home}/Downloads/HapFQ/{asset}")),
        PathBuf::from(format!("{home}/Downloads/{asset}")),
        tar_path.clone(),
    ];
    for cand in &local_candidates {
        if file_size(cand) > 1_000_000 {
            // 本地包同样验钉值：被替换/截断的包不安装，跳过改走网络下载
            if let Err(e) = verify_pinned_asset(cand, SINGBOX_SHA256, &asset) {
                log(app, format!("本地 sing-box 包 {} 校验失败，跳过: {e}", cand.display())).await;
                continue;
            }
            log(app, format!("发现本地 sing-box 安装包 {}，校验通过，直接安装", cand.display())).await;
            set_install_step(app, "使用本地 sing-box 安装包…").await;
            match install_singbox_from_tar(app, cand, ver, platform, &target, &manual).await {
                Ok(()) => {
                    set_install_step(app, "").await;
                    return Ok(target);
                }
                Err(e) => log(app, format!("本地包安装失败，改走网络下载: {e}")).await,
            }
        }
    }
    log(app, format!("sing-box 未找到，自动下载 {tag}（{platform}，分段并行+断点续传）…")).await;
    // 下载路线（3.0.5）：按下载路线模式排序逐条尝试（镜像/代理/直连），
    // 分段文件跨同地址路线保留续传；换到不同地址（镜像↔官方）时全清重下，
    // 防镜像同大小错文件混拼。校验标准不降（钉值+真核心 version）。
    let routes = build_download_routes(app, &url, true).await;
    let route_names: Vec<&str> = routes.iter().map(|r| r.label.as_str()).collect();
    log(app, format!("sing-box 下载路线依次尝试: {}", route_names.join(" -> "))).await;
    let seg_dir = tmp_dir.join("segs");
    let _ = std::fs::create_dir_all(&seg_dir);
    let mut last_err = String::new();
    let mut prev_url = String::new();
    for (ri, route) in routes.iter().enumerate() {
    if route.url != prev_url {
        if ri > 0 {
            log(app, format!("sing-box 上一条路线失败，换路线 {} 重试", route.label)).await;
            // 换地址：上一来源可能给了同大小的错文件，分段与成品全清重下
            let _ = std::fs::remove_dir_all(&seg_dir);
            let _ = std::fs::create_dir_all(&seg_dir);
            let _ = std::fs::remove_file(&tar_path);
        }
        prev_url = route.url.clone();
    }
    let label = &route.label;
    let extra = &route.extra;
    let dl_url = &route.url;
    let mut downloaded = false;
    {
        set_install_step(app, format!("下载 sing-box（{label}）…")).await;
        let total = remote_size(extra, dl_url).await;
        let result: Result<(), String> = match total {
            Some(total_bytes) if total_bytes > 0 => {
                // 6 分段并行
                let nseg: u64 = 6;
                let seg_len = total_bytes.div_ceil(nseg);
                let mut handles = Vec::new();
                let mut seg_paths = Vec::new();
                for i in 0..nseg {
                    let start = i * seg_len;
                    if start >= total_bytes {
                        break;
                    }
                    let end = ((i + 1) * seg_len).min(total_bytes) - 1;
                    let seg_path = seg_dir.join(format!("seg{i}.part"));
                    seg_paths.push(seg_path.clone());
                    handles.push(tokio::spawn(download_segment(dl_url.clone(), extra.clone(), seg_path, start, end)));
                }
                // 进度上报
                let done_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                let progress = {
                    let app2 = app.clone();
                    let seg_paths2 = seg_paths.clone();
                    let label2 = label.clone();
                    let done2 = done_flag.clone();
                    tokio::spawn(async move {
                        while !done2.load(std::sync::atomic::Ordering::Relaxed) {
                            let got: u64 = seg_paths2.iter().map(|p| file_size(p)).sum();
                            set_install_step(&app2, format!("下载 sing-box（{label2}）{:.1}/{:.1} MB", got as f64 / 1e6, total_bytes as f64 / 1e6)).await;
                            tokio::time::sleep(Duration::from_secs(2)).await;
                        }
                    })
                };
                let mut seg_err = String::new();
                for h in handles {
                    match h.await {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => seg_err = e,
                        Err(e) => seg_err = format!("分段任务异常: {e}"),
                    }
                }
                done_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                let _ = progress.await;
                if seg_err.is_empty() {
                    // 拼接分段
                    let concat = (|| -> Result<(), String> {
                        use std::io::Write;
                        let mut out = std::fs::File::create(&tar_path).map_err(|e| format!("拼接失败: {e}"))?;
                        for p in &seg_paths {
                            let bytes = std::fs::read(p).map_err(|e| format!("读取分段失败: {e}"))?;
                            out.write_all(&bytes).map_err(|e| format!("拼接失败: {e}"))?;
                        }
                        Ok(())
                    })();
                    match concat {
                        Ok(()) if file_size(&tar_path) == total_bytes => Ok(()),
                        Ok(()) => Err("拼接后大小不符".into()),
                        Err(e) => Err(e),
                    }
                } else {
                    Err(seg_err)
                }
            }
            _ => {
                // 拿不到总大小：单流断点续传
                let mut args: Vec<String> = vec!["curl".into(), "-sS".into(), "-fL".into(), "--http1.1".into(), "-C".into(), "-".into(), "--connect-timeout".into(), "15".into(), "--max-time".into(), "900".into(), "--speed-time".into(), "60".into(), "--speed-limit".into(), "5120".into()];
                args.extend(win_curl_extra());
                args.extend(extra.iter().cloned());
                args.push("-o".into());
                args.push(tar_path.to_string_lossy().to_string());
                args.push(dl_url.clone());
                let refs: Vec<&str> = args.iter().map(|a| a.as_str()).collect();
                run_tool(&refs, Duration::from_secs(960)).await.map(|_| ())
            }
        };
        match result {
            Ok(()) => {
                downloaded = true;
                log(app, format!("sing-box 下载成功（路线: {label}）")).await;
            }
            Err(e) => {
                last_err = e;
                log(app, format!("sing-box 下载尝试失败（{label}）: {last_err}（已下载部分保留，换路线续传）")).await;
            }
        }
    }
    if downloaded {
        // 安装前验钉值：某路线给了同大小错文件时在这里拦下，换路线重下（校验标准不降）
        if let Err(e) = verify_pinned_asset(&tar_path, SINGBOX_SHA256, &asset) {
            last_err = e;
            let _ = std::fs::remove_dir_all(&seg_dir);
            let _ = std::fs::create_dir_all(&seg_dir);
            let _ = std::fs::remove_file(&tar_path);
            if ri + 1 < routes.len() {
                log(app, format!("sing-box 下载包校验失败（{last_err}），换下一条路线重试")).await;
                continue;
            }
            set_install_step(app, "").await;
            return Err(format!("sing-box 下载包校验失败: {last_err}。{manual}"));
        }
        match install_singbox_from_tar(app, &tar_path, ver, platform, &target, &manual).await {
            Ok(()) => {
                set_install_step(app, "").await;
                return Ok(target);
            }
            Err(e) => {
                // 本路线包安装校验失败（解压/version 不过）：换下一条路线重下；全部失败才报错
                last_err = e;
                if ri + 1 < routes.len() {
                    log(app, format!("sing-box 本路线包安装校验失败（{last_err}），换下一条路线重试")).await;
                    continue;
                }
                set_install_step(app, "").await;
                return Err(last_err);
            }
        }
    }
    }
    set_install_step(app, "").await;
    Err(format!("sing-box 下载失败: {last_err}。已下载部分已保留，再点一次安装会续传；也可以把 {asset} 放到 ~/Downloads/HapFQ 后重试。{manual}"))
}

// ---------- Juicity 客户端（官方 juicity-client，固定版本）----------

/// 固定 Juicity 版本（juicity/juicity 最新稳定版，2025-06-30 发布）
const JUICITY_TAG: &str = "v0.5.0";

/// juicity 资产平台名（juicity/juicity release 命名：juicity-{platform}.zip）
fn juicity_platform() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Some("macos-arm64"),
        ("macos", "x86_64") => Some("macos-x86_64"),
        ("linux", "x86_64") => Some("linux-x86_64"),
        ("linux", "aarch64") => Some("linux-arm64"),
        ("windows", "x86_64") => Some("windows-x86_64"),
        _ => None,
    }
}

fn find_juicity() -> Option<PathBuf> {
    find_in_path(&core_bin_name("juicity-client"))
}

/// 从 juicity zip 安装客户端二进制到 target（zip 内 juicity-client 在根目录）
async fn install_juicity_from_zip(zip_path: &std::path::Path, target: &std::path::Path, manual: &str) -> Result<(), String> {
    let tmp_dir = data_dir().join(".juicity-dl").join("x");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).map_err(|e| format!("创建解压目录失败: {e}。{manual}"))?;
    run_tool(&["tar", "-xf", &zip_path.to_string_lossy(), "-C", &tmp_dir.to_string_lossy()], Duration::from_secs(120)).await
        .map_err(|e| format!("解压 juicity 包失败: {e}。{manual}"))?;
    let src = tmp_dir.join(core_bin_name("juicity-client"));
    if !src.exists() {
        return Err(format!("juicity 包内未找到 {}。{manual}", core_bin_name("juicity-client")));
    }
    replace_with_backup(&src, target).map_err(|e| format!("安装 juicity-client 失败: {e}。{manual}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(target, std::fs::Permissions::from_mode(0o755));
    }
    strip_quarantine(target).await;
    Ok(())
}

/// 确保 juicity-client 就绪：本地包优先，否则经 download_file 的多路线下载固定版本。
/// 失败时给出含手动放置路径的中文错误（与 sing-box 同风格）。
async fn ensure_juicity(app: &Shared) -> Result<PathBuf, String> {
    if let Some(p) = find_juicity() {
        strip_quarantine(&p).await;
        return Ok(p);
    }
    let target = data_dir().join(core_bin_name("juicity-client"));
    let platform = juicity_platform().ok_or_else(|| {
        format!("当前平台（{}/{}）没有预置的 juicity 自动下载资产，请手动下载 juicity-client 放到 {} 后重试", std::env::consts::OS, std::env::consts::ARCH, target.display())
    })?;
    let asset = format!("juicity-{platform}.zip");
    let url = format!("https://github.com/juicity/juicity/releases/download/{JUICITY_TAG}/{asset}");
    let manual = format!("可手动下载 {url}，把 {asset} 放到 ~/Downloads/HapFQ 后重试（会自动用本地包），或解压后把 {} 放到 {}", core_bin_name("juicity-client"), target.display());
    let home = home_dir();
    let tmp_dir = data_dir().join(".juicity-dl");
    let zip_path = tmp_dir.join(&asset);
    let local_candidates = [
        data_dir().join(&asset),
        PathBuf::from(format!("{home}/Downloads/HapFQ/{asset}")),
        PathBuf::from(format!("{home}/Downloads/{asset}")),
        zip_path.clone(),
    ];
    for cand in &local_candidates {
        if file_size(cand) > 1_000_000 {
            if let Err(e) = verify_pinned_asset(cand, JUICITY_SHA256, &asset) {
                log(app, format!("本地 juicity 包 {} 校验失败，跳过: {e}", cand.display())).await;
                continue;
            }
            log(app, format!("发现本地 juicity 安装包 {}，校验通过，直接安装", cand.display())).await;
            match install_juicity_from_zip(cand, &target, &manual).await {
                Ok(()) => return Ok(target),
                Err(e) => log(app, format!("本地 juicity 包安装失败，改走网络下载: {e}")).await,
            }
        }
    }
    log(app, format!("juicity-client 未找到，自动下载 {JUICITY_TAG}（{platform}）…")).await;
    set_install_step(app, "下载 juicity-client…").await;
    let dl = download_file(app, &url, &zip_path, 300).await;
    set_install_step(app, "").await;
    dl.map_err(|e| format!("juicity-client 下载失败: {e}。{manual}"))?;
    if let Err(e) = verify_pinned_asset(&zip_path, JUICITY_SHA256, &asset) {
        let _ = std::fs::remove_file(&zip_path);
        return Err(format!("juicity-client 下载包校验失败: {e}。{manual}"));
    }
    install_juicity_from_zip(&zip_path, &target, &manual).await?;
    let _ = std::fs::remove_dir_all(&tmp_dir);
    Ok(target)
}

/// 解析节点服务器地址为 IP（TUN 下 juicity-client 若自己解析节点域名，
/// DNS 会被 TUN 劫持经自身链式出口成环；预解析成 IP 后客户端只拨 IP、SNI 仍用域名）。
/// 解析失败回退原域名（非 TUN 场景客户端自解析可用）。
async fn resolve_server_addr(node: &Node) -> String {
    if node.address.parse::<std::net::IpAddr>().is_ok() {
        return node.address.clone();
    }
    match tokio::net::lookup_host((node.address.as_str(), node.port)).await {
        Ok(addrs) => {
            let ips: Vec<std::net::IpAddr> = addrs.map(|a| a.ip()).collect();
            ips.iter().find(|ip| ip.is_ipv4()).or_else(|| ips.first()).map(|ip| ip.to_string()).unwrap_or_else(|| node.address.clone())
        }
        Err(_) => node.address.clone(),
    }
}

/// 拉起 juicity 链式客户端组（先停旧的）：逐个写配置、spawn、等本地 socks 就绪。
/// 任一失败则全组回滚并报错（带 juicity 日志尾巴）。
async fn start_juicity_clients(app: &Shared, pairs: &[(Node, u16)]) -> Result<(), String> {
    stop_juicity_clients(app).await;
    if pairs.is_empty() {
        return Ok(());
    }
    let bin = ensure_juicity(app).await?;
    let mut procs: Vec<JuicityProc> = Vec::new();
    for (i, (node, port)) in pairs.iter().enumerate() {
        let server_addr = resolve_server_addr(node).await;
        let cfg = hapfq_core::juicity::juicity_client_config(node, *port, &server_addr);
        let cfg_path = data_dir().join(format!("juicity-{i}.json"));
        std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).map_err(|e| e.to_string())?;
        let log_path = data_dir().join(format!("juicity-{i}.log"));
        let mut cmd = tokio::process::Command::new(&bin);
        cmd.args(["run", "-c"])
            .arg(&cfg_path)
            .kill_on_drop(true)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        hapfq_core::no_window_tokio(&mut cmd);
        let mut child = cmd.spawn().map_err(|e| format!("拉起 juicity-client（{}）失败: {e}", node.name))?;
        let writer = std::sync::Arc::new(std::sync::Mutex::new(hapfq_core::core_mgr::RotatingLogWriter::new(log_path, 2 * 1024 * 1024)));
        let mut log_tasks = Vec::new();
        if let Some(out) = child.stdout.take() {
            log_tasks.push(tokio::spawn(hapfq_core::core_mgr::pump_pipe(out, writer.clone())));
        }
        if let Some(err) = child.stderr.take() {
            log_tasks.push(tokio::spawn(hapfq_core::core_mgr::pump_pipe(err, writer)));
        }
        procs.push(JuicityProc { child, port: *port, name: node.name.clone(), log_tasks });
    }
    // 等全部链式口就绪；客户端提前退出立刻带日志报错
    let deadline = std::time::Instant::now() + Duration::from_secs(8);
    let mut fail: Option<String> = None;
    loop {
        let mut all_ready = true;
        for (idx, p) in procs.iter_mut().enumerate() {
            if !p.running() {
                let tail = hapfq_core::core_mgr::read_tail_text(&data_dir().join(format!("juicity-{idx}.log")), 64 * 1024);
                let tail: Vec<&str> = tail.lines().rev().take(5).collect();
                let tail: Vec<&str> = tail.into_iter().rev().collect();
                fail = Some(format!("juicity-client（{}）启动后退出。juicity 日志尾巴: {}", p.name, tail.join(" / ")));
                break;
            }
            if tokio::net::TcpStream::connect(("127.0.0.1", p.port)).await.is_err() {
                all_ready = false;
            }
        }
        if fail.is_some() || all_ready {
            break;
        }
        if std::time::Instant::now() > deadline {
            fail = Some("juicity 链式端口 8 秒内未就绪".into());
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    if let Some(e) = fail {
        for mut p in procs {
            let _ = p.child.kill().await;
            let _ = p.child.wait().await;
            for t in p.log_tasks {
                let _ = t.await;
            }
        }
        return Err(e);
    }
    log(app, format!("juicity 链式客户端已启动: {} 个（本地 socks {}）", procs.len(), procs.iter().map(|p| p.port.to_string()).collect::<Vec<_>>().join(", "))).await;
    *app.juicity.lock().await = procs;
    Ok(())
}

async fn stop_juicity_clients(app: &Shared) {
    let procs = std::mem::take(&mut *app.juicity.lock().await);
    for mut p in procs {
        let _ = p.child.kill().await;
        let _ = p.child.wait().await;
        for t in p.log_tasks {
            let _ = t.await;
        }
    }
}

/// 规则集 .srs 自动下载（缺哪个下哪个，失败只警告：生成器会降级，不引用缺失文件）。
/// geosite-gfw 上游无此文件，用 SagerNet 的 geosite-geolocation-!cn（境外域名集，语义等价）落地为 geosite-gfw.srs。
async fn ensure_rulesets(app: &Shared) {
    let dir = rules_dir();
    let _ = std::fs::create_dir_all(&dir);
    let jobs: [(&str, &str); 4] = [
        ("geosite-cn.srs", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs"),
        ("geoip-cn.srs", "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs"),
        ("geosite-gfw.srs", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-%21cn.srs"),
        // 3.0.5 M18：广告类别规则集（geosite:category-ads-all 的 sing-box 载体）
        ("geosite-category-ads-all.srs", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs"),
    ];
    // 下载走统一通道（应用内代理路线 + GitHub 镜像，单条路线上限 25 秒）：
    // 直连 raw.githubusercontent.com 在国内常卡满超时，三个规则集串行直连能让 TUN 开启干等几分钟。
    // 部署包已自带 rules/*.srs 兜底（deploy 脚本拷入数据目录），这里只是缺失时补下载。
    for (file, url) in jobs {
        let dest = dir.join(file);
        if hapfq_core::singbox_gen::srs_file_valid(&dest) {
            continue;
        }
        // 打包安装随附规则集（exe 同目录 rules/）：先本地拷贝，免首次联网下载
        if let Some(src) = exe_dir().map(|d| d.join("rules").join(file)) {
            if hapfq_core::singbox_gen::srs_file_valid(&src) && std::fs::copy(&src, &dest).is_ok() {
                continue;
            }
        }
        if dest.exists() {
            // 残缺文件（旧版下载中断留下）必须清掉重下，否则永远被当「已有」跳过
            log(app, format!("规则集 {file} 残缺，重新下载")).await;
            let _ = std::fs::remove_file(&dest);
        }
        // 先镜像下载并验 .srs 魔数；内容不对（镜像给了错文件）回退官方地址重下一次
        let mut done = false;
        let mut last_err = String::new();
        for use_mirror in [true, false] {
            match download_file_opts(app, url, &dest, 25, use_mirror).await {
                Ok(_) if hapfq_core::singbox_gen::srs_file_valid(&dest) => {
                    done = true;
                    break;
                }
                Ok(_) => {
                    last_err = "下载内容不是有效的 .srs 规则集".into();
                    let _ = std::fs::remove_file(&dest);
                    if use_mirror && has_mirrors(app).await {
                        log(app, format!("规则集 {file} 镜像内容校验失败，已回退官方地址重试")).await;
                    }
                }
                Err(e) => last_err = e,
            }
            if !use_mirror {
                break;
            }
            // 镜像未配置时官方重试与首轮相同，不必重复
            if !has_mirrors(app).await {
                break;
            }
        }
        if done {
            log(app, format!("规则集 {file} 已下载")).await;
        } else {
            let _ = std::fs::remove_file(&dest);
            log(app, format!("warning: 规则集 {file} 下载失败（{last_err}），规则口将降级运行；可手动下载 {url} 放到 {}", dest.display())).await;
        }
    }
}

/// 用系统 openssl 抓对端证书 SHA256 指纹（Mac 自带 LibreSSL 的 s_client/x509 均支持）
async fn fetch_cert_pin(node: &hapfq_core::Node) -> Option<String> {
    let sni = if node.sni.is_empty() { node.address.clone() } else { node.sni.clone() };
    // IPv6 地址补方括号（openssl -connect 要求 [addr]:port 形式）
    let target = if node.address.contains(':') && !node.address.starts_with('[') {
        format!("[{}]:{}", node.address, node.port)
    } else {
        format!("{}:{}", node.address, node.port)
    };
    let out = tokio::time::timeout(
        Duration::from_secs(8),
        tokio::process::Command::new("openssl")
            .args(["s_client", "-connect", &target, "-servername", &sni, "-showcerts"])
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let start = text.find("-----BEGIN CERTIFICATE-----")?;
    let end = text[start..].find("-----END CERTIFICATE-----")? + start + "-----END CERTIFICATE-----".len();
    let pem = &text[start..end];
    let mut child = tokio::process::Command::new("openssl")
        .args(["x509", "-fingerprint", "-sha256", "-noout"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    use tokio::io::AsyncWriteExt;
    child.stdin.take()?.write_all(pem.as_bytes()).await.ok()?;
    let out2 = tokio::time::timeout(Duration::from_secs(5), child.wait_with_output()).await.ok()?.ok()?;
    let fp = String::from_utf8_lossy(&out2.stdout);
    let hex: String = fp.split('=').nth(1)?.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() == 64 { Some(hex.to_lowercase()) } else { None }
}

/// skip-cert-verify 节点：抓证书指纹并回写到状态里的对应节点（后续启动/测速复用）
async fn ensure_pin(app: &Shared, locator: &str, node: &mut hapfq_core::Node) {
    if !(node.allow_insecure && node.tls && node.security != "reality" && node.cert_pin.is_empty()) {
        return;
    }
    let expected_identity = node.identity_key();
    // 抓指纹是启动路径上唯一的网络等待（单节点上限 8 秒）：先记日志再抓，
    // 恢复/启动期间不留静默空窗（抓到后回写复用，后续启动零等待）
    log(app, format!("抓取证书指纹：{}（skip-cert-verify 节点，最多等 8 秒）", node.name)).await;
    match fetch_cert_pin(node).await {
        Some(pin) => {
            node.cert_pin = pin.clone();
            let mut st = app.state.lock().await;
            // 身份复核：抓指纹期间节点被替换/删除时 locator 可能已指向别的节点，不回写
            if st.identity_at(locator).as_deref() == Some(expected_identity.as_str()) {
                let parts: Vec<&str> = locator.split(':').collect();
                match parts.as_slice() {
                    ["server", id] => {
                        if let Ok(i) = id.parse::<usize>() {
                            if let Some(n) = st.servers.get_mut(i.wrapping_sub(1)) { n.cert_pin = pin; }
                        }
                    }
                    ["sub", sid, id] => {
                        if let (Ok(si), Ok(i)) = (sid.parse::<usize>(), id.parse::<usize>()) {
                            if let Some(n) = st.subscriptions.get_mut(si.wrapping_sub(1)).and_then(|s| s.servers.get_mut(i.wrapping_sub(1))) { n.cert_pin = pin; }
                        }
                    }
                    _ => {}
                }
                let _ = save_state(&st);
                log(app, format!("cert pinned for {} (skip-cert-verify node)", node.name)).await;
            } else {
                log(app, format!("cert pin 未回写：{} 在抓取期间已被替换或删除", node.name)).await;
            }
        }
        None => {
            log(app, format!("warning: {} 需要 skip-cert-verify 但证书指纹抓取失败，将按正常校验连接，自签证书节点可能握手失败", node.name)).await;
        }
    }
}

/// 核心是否在运行：TUN 原生模式下核心在特权 helper 里，问 helper；否则看 CoreManager。
async fn core_running(app: &Shared) -> bool {
    let native = *app.tun_native.lock().await;
    if native {
        return tokio::task::spawn_blocking(helper::status).await.ok().flatten().unwrap_or(false);
    }
    app.core.lock().await.as_mut().map(|c| c.running()).unwrap_or(false)
}

async fn helper_call<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    tokio::task::spawn_blocking(f).await.ok()
}

/// 带超时的 helper 调用：helper 客户端 socket 读超时 20s，无超时
/// 调用最长能吃满 20s。启动对账与 get_tun 状态查询走此路：超时
/// 返回 None 按「未确认/未知」降级，请求不挂起；底层阻塞线程
/// 不被取消、继续跑完（status/version 无副作用，stop 本就是要
/// 停，晚到完成无害）。
async fn helper_call_timeout<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static, secs: u64) -> Option<T> {
    tokio::time::timeout(Duration::from_secs(secs), helper_call(f)).await.ok().flatten()
}

/// TUN 自检失败的回滚：停 TUN（路由恢复）、把 tun_enabled 持久化关掉、记日志。
/// 调用方负责决定核心去留（链式保留 Xray 走 socks；原生需重启非 TUN 核心）。
/// 经 helper 启动 TUN sing-box；若被 Gatekeeper 拦截（隔离标记），自动清除标记、
/// 重装辅助服务（会弹管理员密码框）后重试一次，用户不用去系统设置里点「仍要打开」
async fn helper_start_tun(app: &Shared, cfg: serde_json::Value) -> Result<(), String> {
    let cfg_first = cfg.clone();
    let first = helper_call(move || helper::start(cfg_first)).await.ok_or_else(|| "辅助服务无响应".to_string()).and_then(|r| r);
    match first {
        Ok(()) => Ok(()),
        Err(e) => {
            // Gatekeeper 自动修复只对 macOS 有意义；其他错误直接透传
            let gatekeeper = cfg!(target_os = "macos")
                && (e.contains("os error 35") || e.contains("Gatekeeper") || e.contains("安全策略") || e.contains("Resource temporarily unavailable"));
            if !gatekeeper {
                return Err(e);
            }
            log(app, "TUN 启动被 macOS 安全策略拦截：清除 sing-box 隔离标记并重装辅助服务后重试".into()).await;
            if let Some(sb) = find_singbox() {
                strip_quarantine(&sb).await;
            }
            install_helper(app).await.map_err(|ie| format!("{e}；自动重装辅助服务失败: {ie}"))?;
            helper_call(move || helper::start(cfg)).await.ok_or_else(|| "辅助服务无响应".to_string()).and_then(|r| r)
        }
    }
}

/// 核心崩溃自动重启状态（内存态）：核心异常退出保留偏好由看门狗整轮恢复，
/// 10 分钟内崩溃 ≥5 次熔断（清偏好停重启，手动启动核心重置），防崩溃风暴
/// 反复起停 TUN 抖动全机路由。核心稳定运行满 5 分钟后崩溃计数清零。
#[derive(Default)]
struct CoreCrashState {
    /// 核心运行意图：成功启动后 true，停核心后 false
    intent: bool,
    /// 本次核心启动时刻（稳定运行判定）
    started_at: Option<std::time::Instant>,
    /// 近 10 分钟崩溃时刻（熔断窗口）
    deaths: VecDeque<std::time::Instant>,
}

const CRASH_WINDOW_SECS: u64 = 600;
const CRASH_BREAKER_LIMIT: usize = 5;
const CRASH_STABLE_SECS: u64 = 300;

/// 记录一次崩溃：清掉窗口外旧记录后入队，返回窗口内崩溃数（纯函数）。
fn crash_record_death(deaths: &mut VecDeque<std::time::Instant>, now: std::time::Instant) -> usize {
    while deaths.front().is_some_and(|t| now.duration_since(*t).as_secs() > CRASH_WINDOW_SECS) {
        deaths.pop_front();
    }
    deaths.push_back(now);
    deaths.len()
}

/// 熔断判定（纯函数）：窗口内崩溃数达上限即熔断。
fn crash_breaker_tripped(deaths_in_window: usize) -> bool {
    deaths_in_window >= CRASH_BREAKER_LIMIT
}

/// 稳定运行判定（纯函数）：核心连续运行满 CRASH_STABLE_SECS 后崩溃计数清零。
fn crash_history_expired(started_at: Option<std::time::Instant>, now: std::time::Instant) -> bool {
    started_at.is_some_and(|t| now.duration_since(t).as_secs() >= CRASH_STABLE_SECS)
}

/// 核心事件页面通知：seq 每次递增，页面据此只 toast 一次（与 saveError 同模式）。
#[derive(Default)]
struct CoreNotice {
    seq: u64,
    text: String,
    kind: String,
}

/// TUN 自动恢复重试状态（内存态，守护重启清零——重启后 restore 会重新触发恢复）。
#[derive(Default)]
struct TunRetryState {
    /// 已失败次数（tun_rollback / 原生整轮失败时 +1）
    attempts: u32,
    /// 上次失败时刻（退避节拍基准）
    last: Option<std::time::Instant>,
    /// 最近一次失败原因（socks 探测 / helper 启动错误原文 / TUN 自检归因）
    last_error: String,
    /// 最近一次失败的 unix 秒（状态接口展示）
    last_at: i64,
}

/// 重试间隔（纯函数）：前 8 次失败后每 30 秒重试，之后每 2 分钟一次、不限次。
/// 旧版 8 次上限真机实证不够：更新后 14 分钟仍未恢复且已放弃，用户只能手动开。
fn tun_retry_interval(attempts_done: u32) -> Duration {
    if attempts_done < 8 {
        Duration::from_secs(30)
    } else {
        Duration::from_secs(120)
    }
}

/// 是否到了下一次重试时刻（纯函数）。
fn tun_retry_due(attempts_done: u32, last: Option<std::time::Instant>, now: std::time::Instant) -> bool {
    match last {
        None => true,
        Some(t) => now.duration_since(t) >= tun_retry_interval(attempts_done),
    }
}

/// 下一次尝试是否升级为整轮 start_core 兜底（纯函数）：TUN-only 连续失败 3 次后，
/// 第 4 次走与手动开启完全相同的整轮路径（重启核心、重生成配置、observatory 重新预热）。
/// 真机实证（2026-12-17）：TUN-only 在旧核心上持续失败，手动整轮一次成功——
/// 旧核心的 observatory/DNS 缓存/连接池状态可能持续性拖垮探测，整轮重启能清掉。
fn tun_retry_escalate(attempts_done: u32) -> bool {
    attempts_done > 0 && attempts_done % 3 == 0
}

/// 看门狗 TUN 对账重试的触发条件（纯函数）：偏好开、核心活着、TUN 没在跑。
/// 用户手动关 TUN/停核心会清偏好（tun_pref=false），这里恒为 false——看门狗不得擅自重开。
fn tun_watchdog_should_retry(tun_pref: bool, core_alive: bool, helper_running: bool) -> bool {
    tun_pref && core_alive && !helper_running
}

/// 看门狗「核心不在册」整轮恢复的触发条件（纯函数）：核心不在册且非原生 TUN、
/// TUN 或系统代理偏好开、无抑制标记、不在恢复窗口、不在在线更新安装中。
/// 补 2.3.5 真机坑：旧守护未写意图时新守护跳过恢复，TUN 对账重试又要求核心
/// 活着（tun_watchdog_should_retry 的 core_alive 门控），核心不在册时看门狗
/// 3 分钟毫无动作、TUN 一直「待启动」。手动停核心清活动偏好并写抑制标记，
/// 这里恒为 false——看门狗不得擅自重开；核心在册已死走死亡清理分支，不走这里。
// 纯谓词：每个参数是一个独立门控条件，收结构体反而降低调用点可读性
#[allow(clippy::too_many_arguments)]
fn core_absent_watchdog_should_restore(core_present: bool, tun_native: bool, tun_pref: bool, sys_pref: bool, core_intent: bool, suppressed: bool, restoring: bool, installing: bool) -> bool {
    // core_intent：核心异常退出后保留的运行意图（纯核心模式无 TUN/系统代理偏好可凭）
    !core_present && !tun_native && (tun_pref || sys_pref || core_intent) && !suppressed && !restoring && !installing
}

/// 看门狗系统代理待恢复重试条件（纯函数）：核心活着、纯系统代理模式（TUN 偏好关）、
/// 有待恢复模式、TUN 没在跑、无抑制标记。TUN 偏好开时系统代理让位于 TUN 重试。
fn sysproxy_watchdog_should_retry(core_alive: bool, tun_pref: bool, pending: bool, helper_running: bool, suppressed: bool) -> bool {
    core_alive && !tun_pref && pending && !helper_running && !suppressed
}

/// 记录一次 TUN 恢复失败：计数 +1、记原因与时刻（状态接口/状态栏据此展示）。
async fn tun_retry_note_failure(app: &Shared, reason: &str) {
    let mut rt = app.tun_retry.lock().await;
    rt.attempts += 1;
    rt.last = Some(std::time::Instant::now());
    rt.last_error = reason.to_string();
    rt.last_at = now_secs();
}

/// TUN 恢复成功或用户手动关闭时清重试状态（状态栏不再显示「恢复重试中」）。
async fn tun_retry_reset(app: &Shared) {
    *app.tun_retry.lock().await = TunRetryState::default();
}

/// 解析 `xray api bi`（balancer info）输出：有没有活出口（纯函数）。
/// 形状兼容：任一对象带 "alive": true，或 "selected" 非空数组，即算有活出口；
/// 解析不了返回 false（调用方据此继续等，超时后仍走探测兜底，探测才是最终判据）。
fn balancer_has_live_exit(text: &str) -> bool {
    fn walk(v: &Value) -> bool {
        match v {
            Value::Object(map) => {
                if map.get("alive").and_then(|a| a.as_bool()) == Some(true) {
                    return true;
                }
                if let Some(sel) = map.get("selected").and_then(|s| s.as_array()) {
                    if !sel.is_empty() {
                        return true;
                    }
                }
                map.values().any(walk)
            }
            Value::Array(arr) => arr.iter().any(walk),
            _ => false,
        }
    }
    serde_json::from_str::<Value>(text).map(|v| walk(&v)).unwrap_or(false)
}

/// 自动组 TUN 探测前等 observatory 有活出口：核心刚启动时 balancer 还没探测数据，
/// 此时经 socks 探测可能打到未就绪的出口而误判不通（更新恢复冷启动的典型失败环）。
/// 经 Xray stats API（`xray api bi -tag proxy`）每 2 秒查一次、最多等 cap_secs 秒
/// （常规 60 秒；守护重启恢复路径传 15 秒——恢复要快，超时先按缓存选出口直接探测，
/// 探测本身是最终判据，observatory 后台继续预热）；bi 查不通时不阻塞直接放行。
async fn wait_observatory_alive(app: &Shared, setting: &hapfq_core::setting::Setting, ports: &hapfq_core::setting::Ports, cap_secs: u64) {
    let xray = {
        let t = app.traffic.lock().await;
        t.xray_path.clone()
    }
    .or_else(|| find_xray(setting));
    let Some(xray) = xray else { return };
    let server = format!("127.0.0.1:{}", stats_api_port(ports));
    let deadline = std::time::Instant::now() + Duration::from_secs(cap_secs);
    let mut waited = false;
    loop {
        let mut cmd = tokio::process::Command::new(&xray);
        cmd.args(["api", "bi", &format!("--server={server}"), "-tag", "proxy"]);
        hapfq_core::no_window_tokio(&mut cmd);
        let fut = cmd.output();
        match tokio::time::timeout(Duration::from_secs(3), fut).await {
            Ok(Ok(out)) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout);
                if balancer_has_live_exit(&text) {
                    if waited {
                        log(app, "TUN 恢复：自动组 observatory 已有活出口，继续探测".into()).await;
                    }
                    return;
                }
            }
            _ => {
                // bi 查不了（核心还没起 API/旧版无此命令）：不阻塞，探测本身是最终判据
                return;
            }
        }
        if std::time::Instant::now() >= deadline {
            log(app, format!("TUN 恢复：等 observatory 活出口 {cap_secs} 秒未果，直接探测（探测结果为准）")).await;
            return;
        }
        waited = true;
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

async fn tun_rollback(app: &Shared, reason: &str) {
    let _ = helper_call(helper::stop).await;
    // 3.0.5 M11：停 TUN 后确认 helper 确实停了（3 秒），未确认
    // 明说——残留 TUN 与随后非 TUN 核心并存会双重接管流量
    let stop_deadline = std::time::Instant::now() + Duration::from_secs(3);
    while helper_call(helper::status).await.flatten().unwrap_or(false) && std::time::Instant::now() < stop_deadline {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    if helper_call(helper::status).await.flatten().unwrap_or(false) {
        log(app, "warning: TUN 停止未确认（helper 仍报告运行中），请检查 TUN 状态".into()).await;
        set_core_notice(app, "TUN 停止未确认：辅助服务仍报告 TUN 运行中，请到 TUN 卡检查状态", "error").await;
    }
    *app.tun_native.lock().await = false;
    // 不清 tun_enabled/gateway_enabled 偏好：探测/自检多为瞬时失败（更新后路由未就绪、
    // 节点握手慢），清偏好会让 TUN 永久关掉且更新恢复失效。偏好保留，看门狗退避重试；
    // 只有用户手动关 TUN / 停核心（clear_tun_pref）才清偏好。网关运行时先停，TUN 起来后按偏好恢复。
    app.gateway.lock().await.active = false;
    tun_retry_note_failure(app, reason).await;
    log(app, format!("warning: TUN 本次未开启（{reason}），核心保持 socks 模式可用；TUN 偏好保留，看门狗将自动重试")).await;
}


/// 链式 TUN 启动（核心已在跑时单独调用，不重启核心）：自动组先等 observatory 有活出口
/// （核心刚启动时 balancer 无探测数据、探测会误判不通），再经 socks 双目标探测节点
/// （主目标 + 备用 gstatic，任一通即算通）、生成链式配置、经 helper 启动、
/// 15 秒窗口自检（失败区分 DNS 与流量不通）。成功返回 Ok 并恢复网关；
/// 失败回滚本次 TUN（保留偏好、记失败原因）返回 Err(原因)，由看门狗退避重试。
/// 参数收进结构体（随核心启动上下文走的字段一组），调用点组装一次。
struct TunChainCtx<'a> {
    /// 防回环快照来源：链式时为图内全部原节点（含每一跳服务器），
    /// 无链时与候选一致。locator 仅作占位，快照只用地址/端口。
    candidates: &'a [(String, hapfq_core::node::Node)],
    setting: &'a hapfq_core::setting::Setting,
    ports: &'a hapfq_core::setting::Ports,
    rules: &'a hapfq_core::rules::Rules,
    ext_outbounds: &'a [hapfq_core::rules::ExtOutbound],
    auto_group: bool,
    obs_cap_secs: u64,
    /// 已解析规则集（TUN 层 ruleset: 规则生成用）
    rulesets: &'a [hapfq_core::ruleset::ResolvedRuleset],
    /// 独立进程规则（3.0.32，所有分流模式统一注入）
    process_rules: &'a [hapfq_core::rules::ProcessRule],
}

async fn start_tun_chain(app: &Shared, ctx: &TunChainCtx<'_>) -> Result<(), String> {
    // rescue/手动停核心的抑制标记在启动中途写入时，本轮 TUN 不再拉起（防紧急恢复后被带回）
    if auto_restore_suppressed() {
        log(app, "自动恢复已被抑制（rescue/手动停核心），本轮跳过 TUN 启动".into()).await;
        return Err("自动恢复已被抑制，跳过 TUN 启动".into());
    }
    let TunChainCtx { candidates, setting, ports, rules, ext_outbounds, auto_group, obs_cap_secs, rulesets, process_rules } = *ctx;
    let probe_url = setting.node_probe_url.clone();
    if auto_group {
        wait_observatory_alive(app, setting, ports, obs_cap_secs).await;
    }
    if let Err(e) = hapfq_core::speedtest::probe_urls_dual(Some(ports.socks5), &probe_url, Duration::from_secs(5), 4, Duration::from_secs(2)).await {
        let reason = format!("节点经 socks 探测不通，未开启 TUN（{e}）");
        tun_rollback(app, &reason).await;
        return Err(reason);
    }
    ensure_rulesets(app).await;
    let mut cidrs: Vec<String> = Vec::new();
    let mut domains: Vec<String> = Vec::new();
    let mut node_hosts: Vec<(String, Vec<String>)> = Vec::new();
    for (_, n) in candidates {
        if n.address.parse::<std::net::IpAddr>().is_ok() {
            let ip = n.address.clone();
            cidrs.push(if ip.contains(':') { format!("{ip}/128") } else { format!("{ip}/32") });
        } else {
            domains.push(n.address.clone());
            if let Ok(addrs) = tokio::net::lookup_host((n.address.as_str(), n.port)).await {
                let mut ips: Vec<String> = Vec::new();
                for a in addrs {
                    let ip = a.ip();
                    cidrs.push(if ip.is_ipv6() { format!("{ip}/128") } else { format!("{ip}/32") });
                    ips.push(ip.to_string());
                }
                ips.sort();
                ips.dedup();
                if !ips.is_empty() {
                    node_hosts.push((n.address.clone(), ips));
                }
            }
        }
    }
    cidrs.sort();
    cidrs.dedup();
    domains.sort();
    domains.dedup();
    // 3.0.5：observatory 等待+探测窗口内抑制标记可能被写入
    // （rescue/手动停核心），拉起 TUN 前再复检一次
    if auto_restore_suppressed() {
        log(app, "自动恢复已被抑制（rescue/手动停核心），本轮跳过 TUN 启动".into()).await;
        return Err("自动恢复已被抑制，跳过 TUN 启动".into());
    }
    let gen_ctx = hapfq_core::chain::GenCtx { rulesets, chain: None, process_rules };
    let chain = hapfq_core::singbox_gen::generate_singbox_tun_chain_ctx(setting, ports.socks5, &cidrs, &domains, &node_hosts, &rules_dir(), rules, ext_outbounds, &gen_ctx);
    match helper_start_tun(app, chain).await {
        Ok(()) => {
            // 自检窗口 15 秒：helper 启动后路由/DNS 接管要几秒才稳，窗口内每 2 秒双目标探一次
            match hapfq_core::speedtest::probe_tun_traffic_window(&probe_url, Duration::from_secs(15)).await {
                Ok(()) => {
                    log(app, format!("TUN chain started ({} node IPs excluded), self-check passed", cidrs.len())).await;
                    gateway_on_tun_up(app).await;
                    Ok(())
                }
                Err(reason) => {
                    tun_rollback(app, &reason).await;
                    Err(reason)
                }
            }
        }
        Err(e) => {
            let reason = format!("TUN 启动失败: {e}");
            tun_rollback(app, &reason).await;
            Err(reason)
        }
    }
}

/// TUN 恢复的一次尝试（看门狗与重启恢复共用）：链式家族只补开 TUN（不重启核心）；
/// 原生家族 TUN 与核心一体，整轮 start_core。成功（helper 确认 TUN 在跑）返回 Ok；
/// 失败返回 Err(原因)——链式路径的失败已由 tun_rollback 记入重试状态，
/// 原生整轮的 core 级失败在这里补记，保证状态接口永远有最近失败原因。
async fn tun_retry_once(app: &Shared, obs_cap_secs: u64) -> Result<(), String> {
    let (candidates, setting, ports, rules_text, custom_text, proc_rules, native, auto_group) = {
        let st = app.state.lock().await;
        let locator = st.connected.clone().unwrap_or_default();
        let auto_group = locator.starts_with("auto:");
        // 链式时快照与原生判定都按图走（快照含两跳、原生按主家族）；
        // 建图失败退回候选口径（start_core 会报建图错误）
        let graph = hapfq_core::chain::build_chain_graph(&st, &locator).ok();
        let cands = match &graph {
            Some(g) => g.all_nodes().into_iter().map(|n| (String::new(), n)).collect::<Vec<_>>(),
            None => {
                if auto_group {
                    st.auto_candidates(&locator)
                } else {
                    match st.connected_node() {
                        Some(n) => vec![(locator.clone(), n)],
                        None => Vec::new(),
                    }
                }
            }
        };
        let native = match &graph {
            Some(g) => hapfq_core::chain::main_family(g) == hapfq_core::chain::Family::Singbox,
            None => cands.first().map(|(_, n)| n.uses_singbox()).unwrap_or(false),
        };
        (cands, st.setting.clone(), st.ports.clone(), st.rules_text.clone(), st.custom_rules_text.clone(), st.process_rules.clone().unwrap_or_default(), native, auto_group)
    };
    if candidates.is_empty() {
        let reason = "没有可用节点（未连接节点或自动组无候选），TUN 恢复暂缓".to_string();
        tun_retry_note_failure(app, &reason).await;
        return Err(reason);
    }
    if native {
        if let Err(e) = start_core(app).await {
            let reason = format!("原生 TUN 整轮重启失败: {e}");
            tun_retry_note_failure(app, &reason).await;
            return Err(reason);
        }
    } else {
        let (rules, ext_outbounds) = match (parse_rules(&rules_text), ext_outbounds_merged(&rules_text, &custom_text)) {
            (Ok(r), Ok(e)) => (r, e),
            (Err(e), _) | (_, Err(e)) => {
                let reason = format!("分流规则解析失败，TUN 恢复暂缓: {e}");
                tun_retry_note_failure(app, &reason).await;
                return Err(reason);
            }
        };
        let _op = app.core_op_lock.lock().await;
        let resolved_rs = resolved_rulesets(app).await;
        let chain_result = start_tun_chain(app, &TunChainCtx { candidates: &candidates, setting: &setting, ports: &ports, rules: &rules, ext_outbounds: &ext_outbounds, auto_group, obs_cap_secs, rulesets: &resolved_rs, process_rules: &proc_rules }).await;
        drop(_op);
        chain_result?;
    }
    if helper_call(helper::status).await.flatten().unwrap_or(false) {
        Ok(())
    } else {
        let reason = "TUN 启动后辅助服务状态未运行".to_string();
        tun_retry_note_failure(app, &reason).await;
        Err(reason)
    }
}

/// start_core 入口：标记进行中（巡检跳过），失败时统一回滚系统代理，
/// 避免旧核已停、新核失败后系统代理还指向死端口（重启/切节点/订阅重载同理）
async fn start_core(app: &Shared) -> Result<(), String> {
    start_core_tun(app, true).await
}

/// allow_tun=false 时本轮不尝试 TUN（原生 TUN 回滚后以非 TUN 模式重启核心用，
/// 避免回滚保留偏好后递归无限重试；偏好保留由看门狗有限重试兜底）
/// starting 计数 RAII 守卫：Drop 时递减，panic 也不漏（看门狗不会被永久跳过）
struct StartingGuard(Shared);
impl Drop for StartingGuard {
    fn drop(&mut self) {
        let app = self.0.clone();
        // runtime 关闭期 Drop 里 tokio::spawn 会 panic：用 try_current 兜底
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let mut g = app.starting.lock().await;
                *g = g.saturating_sub(1);
            });
        }
    }
}

async fn start_core_tun(app: &Shared, allow_tun: bool) -> Result<(), String> {
    // 下载类预热移到锁外：sing-box/rulesets/juicity 下载与证书指纹抓取可达分钟级，
    // 持锁下载会让 stop_core/停机排队分钟级（launchd 强杀留孤儿）。预热失败不报错，
    // 锁内原路径会重试并给出正式错误。
    prewarm_core_assets(app).await;
    let _op = app.core_op_lock.lock().await;
    start_core_tun_locked(app, allow_tun).await
}

/// 锁外预热核心启动要用的下载物：sing-box 二进制、规则集、juicity 客户端、证书指纹。
async fn prewarm_core_assets(app: &Shared) {
    // 按链式图预热（2.5.0）：主家族/provider 家族的 sing-box、图内 juicity、
    // 图内 Xray 节点钉扎；建图失败时退回候选口径（start_core_inner 会再报建图错误）
    let (graph, cands, tun_pref, loc_by_identity) = {
        let st = app.state.lock().await;
        let locator = st.connected.clone().unwrap_or_default();
        let graph = hapfq_core::chain::build_chain_graph(&st, &locator).ok();
        let cands = if locator.starts_with("auto:") {
            st.auto_candidates(&locator)
        } else {
            st.connected_node().map(|n| vec![(locator.clone(), n)]).unwrap_or_default()
        };
        let loc_by_identity = locator_by_identity(&st);
        (graph, cands, st.tun_enabled, loc_by_identity)
    };
    if cands.is_empty() {
        return;
    }
    let (need_singbox, need_juicity, pin_nodes): (bool, bool, Vec<Node>) = match &graph {
        Some(g) => {
            let providers = hapfq_core::chain::plan_providers(g);
            let need_sb = hapfq_core::chain::main_family(g) == hapfq_core::chain::Family::Singbox
                || providers.iter().any(|k| g.entities.get(k).map(|e| e.family == hapfq_core::chain::Family::Singbox).unwrap_or(false));
            let all = g.all_nodes();
            let need_j = all.iter().any(|n| n.protocol == Protocol::Juicity);
            let pins: Vec<Node> = all.into_iter().filter(|n| n.protocol != Protocol::Juicity && !n.uses_singbox()).collect();
            (need_sb, need_j, pins)
        }
        None => {
            let sb = cands[0].1.uses_singbox();
            let j = cands.iter().any(|(_, n)| n.protocol == Protocol::Juicity);
            let pins: Vec<Node> = if sb { Vec::new() } else { cands.iter().map(|(_, n)| n.clone()).collect() };
            (sb, j, pins)
        }
    };
    if need_singbox || tun_pref {
        let _ = ensure_singbox(app).await;
        ensure_rulesets(app).await;
    }
    if need_juicity {
        let _ = ensure_juicity(app).await;
    }
    for n in &pin_nodes {
        if let Some(loc) = loc_by_identity.get(&n.identity_key()) {
            let mut n = n.clone();
            ensure_pin(app, loc, &mut n).await;
        }
    }
}

/// 身份键 → locator 全表（钉扎/链式临时核心按身份找节点定位用）。
fn locator_by_identity(st: &State) -> std::collections::HashMap<String, String> {
    let mut m = std::collections::HashMap::new();
    for (i, n) in st.servers.iter().enumerate() {
        m.insert(n.identity_key(), format!("server:{}", i + 1));
    }
    for (mi, sub) in st.subscriptions.iter().enumerate() {
        for (i, n) in sub.servers.iter().enumerate() {
            m.insert(n.identity_key(), format!("sub:{}:{}", mi + 1, i + 1));
        }
    }
    m
}

/// 拉起跨家族链式 provider 核心（2.5.0）：每个 provider 实体一个核心进程，
/// 本地 SOCKS 入站供主核心/上层 provider 拨号。配置写 chain-provider-<i>.json、
/// 日志 chain-provider-<i>.log；逐个等端口就绪（5 秒），任一失败杀掉已拉起的
/// 并报错（调用方 fail-stop 停旧核，不留半链黑洞）。
async fn start_chain_providers(app: &Shared, cc: &hapfq_core::chain::ChainContext, setting: &Setting) -> Result<(), String> {
    stop_chain_providers(app).await;
    let mut keys: Vec<&String> = cc.provider_ports.keys().collect();
    keys.sort();
    let mut started: Vec<(String, tokio::process::Child)> = Vec::new();
    for (idx, key) in keys.iter().enumerate() {
        let port = cc.provider_ports[*key];
        let entity = &cc.graph.entities[*key];
        let label = entity.label.clone();
        let result: Result<tokio::process::Child, String> = async {
            let (cfg, bin) = match entity.family {
                hapfq_core::chain::Family::Singbox => {
                    let bin = ensure_singbox(app).await?;
                    (hapfq_core::singbox_gen::build_singbox_provider(cc, key, port, setting).map_err(|e| e.to_string())?, bin)
                }
                _ => {
                    let bin = find_xray(setting).ok_or_else(|| "core binary not found (looked for xray)".to_string())?;
                    (hapfq_core::xray_gen::build_xray_provider(cc, key, port, setting).map_err(|e| e.to_string())?, bin)
                }
            };
            let cfg_path = data_dir().join(format!("chain-provider-{idx}.json"));
            std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).map_err(|e| e.to_string())?;
            restrict_file_perms(&cfg_path);
            let log_path = data_dir().join(format!("chain-provider-{idx}.log"));
            let log_file = std::fs::File::create(&log_path).map_err(|e| e.to_string())?;
            let log_err = log_file.try_clone().map_err(|e| e.to_string())?;
            let mut cmd = tokio::process::Command::new(&bin);
            cmd.arg("run")
                .arg("-c")
                .arg(&cfg_path)
                .stdin(std::process::Stdio::null())
                .stdout(log_file)
                .stderr(log_err)
                .kill_on_drop(true);
            hapfq_core::no_window_tokio(&mut cmd);
            let mut child = cmd.spawn().map_err(|e| format!("拉起 provider 核心失败: {e}"))?;
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            loop {
                if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                    break;
                }
                if let Ok(Some(status)) = child.try_wait() {
                    return Err(format!("provider 核心启动后退出（{status}），请看 chain-provider-{idx}.log"));
                }
                if std::time::Instant::now() > deadline {
                    let _ = child.kill().await;
                    return Err(format!("provider SOCKS 端口 {port} 在 5 秒内未就绪，请看 chain-provider-{idx}.log"));
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
            Ok(child)
        }
        .await;
        match result {
            Ok(child) => {
                log(app, format!("链式 provider 已启动: {label}（127.0.0.1:{port}）")).await;
                started.push(((*key).clone(), child));
            }
            Err(e) => {
                for (_, mut c) in started {
                    let _ = c.kill().await;
                    let _ = c.wait().await;
                }
                return Err(format!("链式 provider「{label}」启动失败: {e}"));
            }
        }
    }
    *app.chain_providers.lock().await = started;
    Ok(())
}

async fn stop_chain_providers(app: &Shared) {
    let mut v = app.chain_providers.lock().await;
    for (_, mut child) in v.drain(..) {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
}

async fn start_core_tun_locked(app: &Shared, allow_tun: bool) -> Result<(), String> {
    *app.starting.lock().await += 1;
    let _starting = StartingGuard(app.clone());
    let result = start_core_inner(app, allow_tun).await;
    if result.is_err() {
        // 启动失败不留 juicity 链式客户端/provider 占端口（TUN 回滚递归的内层失败同理，
        // 外层成功路径会在 start_core_inner 里重新拉起）
        stop_juicity_clients(app).await;
        stop_chain_providers(app).await;
        // 启动失败（含配置生成失败）：系统代理自动关闭防死端口陷阱，
        // 偏好转入待恢复证据，核心恢复后按偏好自动恢复；页面 toast 明示
        rollback_sysproxy_if_down(app, true, Some("核心启动失败，系统代理已自动关闭")).await;
    } else {
        // 启动成功：有待恢复证据则按偏好立即恢复系统代理（TUN 接管时作废证据）
        restore_sysproxy_pending(app).await;
    }
    result
}

async fn start_core_inner(app: &Shared, allow_tun: bool) -> Result<(), String> {
    // 旧 TUN 先停：路由恢复后再重配，避免新旧两套路由叠加。
    // 3.0.32：stop 失败/未确认停稳就中止启动，不带残留 TUN 双重接管
    if helper_call(helper::status).await.flatten().unwrap_or(false) {
        if let Some(Err(e)) = helper_call(helper::stop).await {
            return Err(format!("旧 TUN 停止失败，启动中止（防双重接管）：{e}"));
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while helper_call(helper::status).await.flatten().unwrap_or(false) && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        if helper_call(helper::status).await.flatten().unwrap_or(false) {
            return Err("旧 TUN 停止未确认（辅助服务仍报告运行中），启动中止（防双重接管）；请稍后重试".into());
        }
    }
    *app.tun_native.lock().await = false;
    let (candidates, node, locator, setting, ports, rules_text, custom_text, proc_rules, tun_enabled) = {
        let st = app.state.lock().await;
        let locator = st.connected.clone().unwrap_or_default();
        if locator.starts_with("auto:") {
            let cands = st.auto_candidates(&locator);
            if cands.is_empty() {
                return Err("自动组没有可用节点：先对该组做一次真测速".into());
            }
            let first = cands[0].1.clone();
            (cands, first, locator, st.setting.clone(), st.ports.clone(), st.rules_text.clone(), st.custom_rules_text.clone(), st.process_rules.clone().unwrap_or_default(), st.tun_enabled && allow_tun)
        } else {
            let node = st.connected_node().ok_or_else(|| "no connected node: connect a node first".to_string())?;
            (vec![(locator.clone(), node.clone())], node, locator, st.setting.clone(), st.ports.clone(), st.rules_text.clone(), st.custom_rules_text.clone(), st.process_rules.clone().unwrap_or_default(), st.tun_enabled && allow_tun)
        }
    };
    let rules = parse_rules(&rules_text)?;
    let ext_outbounds = ext_outbounds_merged(&rules_text, &custom_text)?;
    let auto = locator.starts_with("auto:");
    if auto {
        log(app, format!("auto group {locator}: {} candidates, fastest {}", candidates.len(), node.name)).await;
    }
    restore_stage_if_active(app, &format!("正在启动核心（出口 {}）…", node.name)).await;
    // 流量历史归因映射（用转换前的真实节点：juicity 流量记 juicity 节点名下）
    let node_tags = build_node_tags(&candidates, auto);
    // 链式代理图（2.5.0）：主实体 + 全部前置跳（环路/缺失/超深在建图时报错）。
    // 无链时图只含主实体，生成 ctx.chain=None，产出与旧版一致。
    let mut graph = {
        let st = app.state.lock().await;
        hapfq_core::chain::build_chain_graph(&st, &locator)?
    };
    let has_chain = graph.has_chain();
    if has_chain {
        let main_key = graph.main_key.clone();
        log(app, format!("链式代理：{}", graph.chain_display(&main_key))).await;
    }
    let resolved_rs = resolved_rulesets(app).await;
    let eff_rules = hapfq_core::rules::effective_rules_from(&setting.pac_mode, &rules);
    for name in hapfq_core::rules::referenced_rulesets(&eff_rules) {
        match resolved_rs.iter().find(|r| r.name == name) {
            Some(r) if r.file.is_none() => log(app, format!("warning: 规则集 {name} 尚未下载成功，引用它的规则本轮不生效")).await,
            None => log(app, format!("warning: 规则引用了不存在的规则集 {name}，相关规则本轮不生效")).await,
            _ => {}
        }
    }
    // Xray 侧未完整生效汇总（条目不可用被跳过/部分展开/超上限）：照常启动，
    // 跳过原因明说（规则集状态与页面警告同口径，永不因规则集阻断启动）；
    // sing-box 家族原生全集生效，不报 Xray 口径警告
    if hapfq_core::chain::main_family(&graph) == hapfq_core::chain::Family::Xray {
        for w in hapfq_core::rules::xray_ruleset_warnings(&eff_rules, &resolved_rs) {
            log(app, format!("warning: {w}")).await;
        }
    }
    // TUN 防回环快照来源：图内全部原节点（含每一跳服务器），变换前取
    let snapshot_nodes: Vec<Node> = graph.all_nodes();
    // 端口分配：juicity 链式口与跨家族 provider 口统一从链式段分配
    let juicity_originals: Vec<Node> = snapshot_nodes.iter().filter(|n| n.protocol == Protocol::Juicity).cloned().collect();
    let mut provider_keys: Vec<String> = if has_chain { hapfq_core::chain::plan_providers(&graph).into_iter().collect() } else { Vec::new() };
    provider_keys.sort();
    // 3.0.5：端口段不足明确报错，不再索引越界 panic
    let chain_ports = hapfq_core::juicity::alloc_chain_ports(juicity_originals.len() + provider_keys.len(), &hapfq_core::juicity::reserved_ports(&ports))?;
    let mut juicity_port_of: std::collections::HashMap<String, u16> = Default::default();
    let mut juicity_pairs: Vec<(Node, u16)> = Vec::new();
    for (i, n) in juicity_originals.iter().enumerate() {
        juicity_port_of.insert(n.identity_key(), chain_ports[i]);
        juicity_pairs.push((n.clone(), chain_ports[i]));
    }
    let mut provider_ports: std::collections::HashMap<String, u16> = Default::default();
    for (i, k) in provider_keys.iter().enumerate() {
        provider_ports.insert(k.clone(), chain_ports[juicity_originals.len() + i]);
    }
    graph.apply_juicity_transform(&juicity_port_of);
    // 证书钉扎：图内 Xray 家族原节点按身份找 locator 钉扎后写回
    // （skip-cert 节点经前置拨号时同样需要钉扎；sing-box 家族原生支持 insecure 不钉）
    {
        let loc_by_identity = {
            let st = app.state.lock().await;
            locator_by_identity(&st)
        };
        for e in graph.entities.values_mut() {
            for n in e.nodes.iter_mut() {
                if n.protocol != Protocol::Juicity && !n.uses_singbox() {
                    if let Some(loc) = loc_by_identity.get(&n.identity_key()) {
                        ensure_pin(app, loc, n).await;
                    }
                }
            }
        }
    }
    let chain_ctx = if has_chain { Some(hapfq_core::chain::ChainContext { graph: graph.clone(), provider_ports: provider_ports.clone() }) } else { None };
    let gen_ctx = hapfq_core::chain::GenCtx { rulesets: &resolved_rs, chain: chain_ctx.as_ref(), process_rules: &proc_rules };
    let gen_nodes: Vec<Node> = graph.main().nodes.clone();
    let node = gen_nodes[0].clone();
    if let Err(e) = start_juicity_clients(app, &juicity_pairs).await {
        // 旧 juicity 组已被停掉：旧核心若继续跑，链式出口是黑洞而 UI 显示运行中。
        // 停旧核心走 fail-stop，start_core 外层回滚系统代理，看门狗按崩溃语义恢复
        let taken_old = app.core.lock().await.take();
        if let Some(mut old) = taken_old {
            old.stop().await;
        }
        return Err(e);
    }
    // 跨家族 provider 核心：主核心启动前拉起并等端口就绪；失败 fail-stop 同 juicity 路径
    if let Some(cc) = &chain_ctx {
        if let Err(e) = start_chain_providers(app, cc, &setting).await {
            stop_chain_providers(app).await;
            let taken_old = app.core.lock().await.take();
        if let Some(mut old) = taken_old {
                old.stop().await;
            }
            return Err(e);
        }
    }
    if tun_enabled && !helper_call(helper::installed).await.unwrap_or(false) {
        return Err("TUN 辅助服务未安装：点页面「安装 TUN 辅助服务」后重试".into());
    }
    std::fs::create_dir_all(data_dir()).map_err(|e| e.to_string())?;
    let node_name = node.name.clone();
    // 核心选择：主实体家族决定主核心（anytls/hysteria2/tuic 走 sing-box，
    // 其余走 Xray；juicity 主实体经链式变换走 Xray；跨家族前置由 provider 承接）
    let singbox_family = hapfq_core::chain::main_family(&graph) == hapfq_core::chain::Family::Singbox;
    let (cfg_path, core_path) = if singbox_family {
        let core_path = ensure_singbox(app).await?;
        ensure_rulesets(app).await;
        // sing-box 路径不做证书钉扎：tls.insecure 原生支持 skip-cert-verify
        let cfg = if auto {
            hapfq_core::singbox_gen::generate_singbox_auto_ctx(&gen_nodes, &setting, &ports, &rules_dir(), &rules, &ext_outbounds, &gen_ctx, hapfq_core::singbox_gen::next_rr_index()).map_err(|e| e.to_string())?
        } else {
            hapfq_core::singbox_gen::generate_singbox_ctx(&node, &setting, &ports, &rules_dir(), &rules, &ext_outbounds, &gen_ctx).map_err(|e| e.to_string())?
        };
        let cfg_path = data_dir().join("singbox.json");

        if tun_enabled {
            // TUN 原生模式：整套 sing-box 配置（含 TUN 入站）交给特权 helper 以 root 运行
            let cfg = hapfq_core::singbox_gen::add_tun_inbound_ctx(cfg, &setting, &rules_dir(), &rules, &gen_ctx);
            std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).map_err(|e| e.to_string())?;
            restrict_file_perms(&cfg_path);
            // helper 启动失败（如 TUN 设备创建被拒）不能把核心留在停机状态：
            // 回滚 TUN 并以非 TUN 模式重启核心，socks 照常可用
            if auto_restore_suppressed() {
                log(app, "自动恢复已被抑制（rescue/手动停核心），本轮跳过 TUN 启动".into()).await;
                return Box::pin(start_core_tun_locked(app, false)).await;
            }
            // 3.0.5 H1：原生 TUN 启动前先停旧的本地核心并确认退出——
            // 旧核心还占着 SOCKS/HTTP 口时 helper 的 sing-box bind 冲突
            // 起不来（切节点/重启核心必现）。停不掉则 fail-stop 报错，
            // 不双核心抢端口。start_core_inner 持 core_op_lock，停核
            // 只能内联（stop_core 会重入死锁）。
            let taken_old = app.core.lock().await.take();
        if let Some(mut old) = taken_old {
                if !stop_taken_core_confirmed(&mut old).await {
                    return Err("旧核心进程未能停止，TUN 启动中止（防双核心抢端口）；请稍后重试或重启守护".into());
                }
                log(app, "TUN 原生启动前已停旧核心".into()).await;
            }
            match helper_start_tun(app, cfg).await {
                Ok(()) => {}
                Err(e) => {
                    tun_rollback(app, &format!("TUN 启动失败: {e}")).await;
                    return Box::pin(start_core_tun_locked(app, false)).await;
                }
            }
            *app.tun_native.lock().await = true;
            let deadline = std::time::Instant::now() + Duration::from_secs(8);
            loop {
                if helper_call(helper::status).await.flatten().unwrap_or(false) && tokio::net::TcpStream::connect(("127.0.0.1", ports.socks5)).await.is_ok() {
                    break;
                }
                if std::time::Instant::now() > deadline {
                    tun_rollback(app, &format!("TUN 核心 socks 端口 {} 8 秒内未就绪", ports.socks5)).await;
                    return Box::pin(start_core_tun_locked(app, false)).await;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            // TUN 自检：先经 socks 双目标确认节点本身通，再在 15 秒窗口内直连确认 TUN 真的在捕获流量。
            // 任一失败都回滚 TUN 并以非 TUN 模式重启核心——宁可退回 socks，也不留断网的 TUN。
            let probe_url = setting.node_probe_url.clone();
            let socks_probe = hapfq_core::speedtest::probe_urls_dual(Some(ports.socks5), &probe_url, Duration::from_secs(5), 3, Duration::from_secs(1)).await;
            let tun_check = match &socks_probe {
                Ok(()) => hapfq_core::speedtest::probe_tun_traffic_window(&probe_url, Duration::from_secs(15)).await,
                Err(_) => Ok(()),
            };
            if socks_probe.is_err() || tun_check.is_err() {
                let reason = match socks_probe {
                    Err(e) => format!("节点经 socks 探测不通（{e}）"),
                    Ok(()) => tun_check.unwrap_err(),
                };
                tun_rollback(app, &reason).await;
                return Box::pin(start_core_tun_locked(app, false)).await;
            }
            log(app, "TUN self-check passed (traffic captured)".into()).await;
            {
                // 与非原生路径一致记运行意图（崩溃恢复/稳定判定共用）
                let mut cc = app.core_crash.lock().await;
                cc.intent = true;
                cc.started_at = Some(std::time::Instant::now());
            }
            log(app, format!("core started (TUN native): {} via sing-box helper (socks {})", node_name, ports.socks5)).await;
            traffic_set_source(app, TrafficSource::Singbox, None, CLASH_API_PORT, node_tags).await;
            gateway_on_tun_up(app).await;
            return Ok(());
        }
        std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).map_err(|e| e.to_string())?;
        restrict_file_perms(&cfg_path);
        (cfg_path, core_path)
    } else {
        // gen_nodes 已含图内钉扎（无链时候选原节点亦在图内钉扎过）
        let cfg = if auto {
            hapfq_core::xray_gen::generate_xray_auto_ctx(&gen_nodes, &setting, &ports, &rules, &ext_outbounds, &gen_ctx).map_err(|e| e.to_string())?
        } else {
            hapfq_core::xray_gen::generate_xray_ctx(&node, &setting, &ports, &rules, &ext_outbounds, &gen_ctx).map_err(|e| e.to_string())?
        };
        let cfg_path = data_dir().join("core.json");
        std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).map_err(|e| e.to_string())?;
        restrict_file_perms(&cfg_path);
        let core_path = find_xray(&setting).ok_or_else(|| {
            format!("core binary not found (looked for xray). Config written to {}. Put xray next to the daemon or set setting.corePath.", cfg_path.display())
        })?;
        (cfg_path, core_path)
    };
    // 先停旧核再起新核：否则新核 bind SOCKS 口失败，而等待循环连上旧核误报成功，旧核成孤儿占着端口。
    // 3.0.5 M11：停后确认进程退出（2 秒），停不掉 fail-stop，不双核心抢端口
    let taken_old = app.core.lock().await.take();
        if let Some(mut old) = taken_old {
        if !stop_taken_core_confirmed(&mut old).await {
            return Err("旧核心进程未能停止，启动中止（防双核心抢端口）；请稍后重试或重启守护".into());
        }
    }
    let mut mgr = CoreManager::new(&core_path, &cfg_path);
    mgr.start().await.map_err(|e| e.to_string())?;
    // 等端口就绪；核心若提前退出，立刻带 core.log 尾巴报错（不再假装运行中）
    let deadline = std::time::Instant::now() + Duration::from_secs(8);
    loop {
        // 连上且本核心进程活着才算就绪：端口被外来进程占用时 connect 会误报成功
        if mgr.running() && tokio::net::TcpStream::connect(("127.0.0.1", ports.socks5)).await.is_ok() {
            break;
        }
        if !mgr.running() {
            let tail = mgr.log_tail(20);
            return Err(format!("核心启动后立即退出，请看日志页的核心日志找原因。核心日志尾部：\n{tail}"));
        }
        if std::time::Instant::now() > deadline {
            let tail = mgr.log_tail(20);
            return Err(format!("SOCKS 端口 {} 在 8 秒内未就绪。core.log 尾巴：\n{tail}", ports.socks5));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    *app.core.lock().await = Some(mgr);
    {
        // 核心成功起来：记运行意图与启动时刻（崩溃自动重启与稳定判定用）
        let mut cc = app.core_crash.lock().await;
        cc.intent = true;
        cc.started_at = Some(std::time::Instant::now());
    }
    // 流量采集源：Xray 家族（含 TUN 链式，流量经 Xray socks 入站）走 StatsService；sing-box 家族走 clash_api
    if singbox_family {
        traffic_set_source(app, TrafficSource::Singbox, None, CLASH_API_PORT, node_tags.clone()).await;
    } else {
        traffic_set_source(app, TrafficSource::Xray, Some(core_path.clone()), stats_api_port(&ports), node_tags.clone()).await;
    }
    if tun_enabled {
        restore_stage_if_active(app, "核心已起，正在开启 TUN…").await;
        // TUN 失败不拖垮核心启动（socks 照常可用），失败原因已记入重试状态、看门狗退避重试。
        // 快照来源用图内全部原节点：链式时含两跳服务器（防回环不能漏前置跳）
        let snapshot_candidates: Vec<(String, Node)> = snapshot_nodes.iter().map(|n| (String::new(), n.clone())).collect();
        let _ = start_tun_chain(app, &TunChainCtx { candidates: &snapshot_candidates, setting: &setting, ports: &ports, rules: &rules, ext_outbounds: &ext_outbounds, auto_group: auto, obs_cap_secs: 60, rulesets: &resolved_rs, process_rules: &proc_rules }).await;
    }
    log(app, format!("core started: {} via {} (socks {})", node_name, core_path.display(), ports.socks5)).await;
    Ok(())
}

/// 同步关系统代理并清状态（停机时用，不能等后台任务）
async fn turn_off_sysproxy_now(app: &Shared) {
    let (state_on, ports) = {
        let st = app.state.lock().await;
        (st.sys_proxy_on, st.ports.clone())
    };
    let sys_on = state_on;
    if !sys_on {
        return;
    }
    match set_system_proxy(false, "global", &ports).await {
        Ok(()) => {
            let mut st = app.state.lock().await;
            st.sys_proxy_on = false;
            let _ = save_state(&st);
            drop(st);
            log(app, "system proxy turned off".into()).await;
        }
        Err(e) => log(app, format!("warning: 关闭系统代理失败: {e}")).await,
    }
}

/// 后台关系统代理：管理员密码框可能要等用户点，不能堵住当前响应
fn turn_off_sysproxy_bg(app: &Shared) {
    let app2 = app.clone();
    tokio::spawn(async move {
        turn_off_sysproxy_now(&app2).await;
    });
}

/// 系统代理回滚判定：系统代理开着但核心不在跑 -> 必须关（防全机指向死端口）
fn sysproxy_needs_rollback(sys_on: bool, core_running: bool) -> bool {
    sys_on && !core_running
}

/// 启动失败/核心死亡后统一回滚：核心不在跑时关系统代理
/// 设置核心事件页面通知（seq 递增，页面按 seq 只 toast 一次）。
async fn set_core_notice(app: &Shared, text: &str, kind: &str) {
    let mut n = app.core_notice.lock().await;
    n.seq += 1;
    n.text = text.to_string();
    n.kind = kind.to_string();
}

/// 系统代理待恢复证据是否该生成（纯函数）：TUN 偏好开着时实际恢复模式是
/// TUN（互斥，TUN 优先），再生成系统代理证据会让页面误报「系统代理将
/// 恢复」；rescue/手动停核心抑制态下同样不生成（恢复已被明确暂停，
/// 页面应显示已停而非将开启）。2026-12-18 真机：TUN 开着 rescue 后
/// 页面误报系统代理将恢复，实际恢复的是 TUN。
fn sysproxy_pending_should_preserve(tun_pref: bool, suppressed: bool) -> bool {
    !tun_pref && !suppressed
}

/// 页面「系统代理将按偏好自动恢复」提示是否该显示（纯函数）：证据在、
/// TUN 偏好关、未被抑制三者齐备才显示，保证提示与实际将恢复的模式一致。
fn sysproxy_pending_display(pending: bool, tun_pref: bool, suppressed: bool) -> bool {
    pending && sysproxy_pending_should_preserve(tun_pref, suppressed)
}

/// 系统代理回滚：核心不在跑时关系统代理防全机指向死端口（2.6.0 修复：
/// 旧版只关 OS 代理并清状态，用户切系统代理模式撞上核心启动失败后
/// 全机无代理且无提示）。preserve_pref=true 时把模式转入待恢复证据，
/// 核心恢复启动成功后按偏好自动恢复（与 TUN 恢复语义一致）；熔断时
/// preserve_pref=false，不再擅自恢复。TUN 偏好开或抑制态下不生成证据
/// （实际恢复模式是 TUN / 已明确暂停恢复）。notice 非空时页面 toast 明示。
async fn rollback_sysproxy_if_down(app: &Shared, preserve_pref: bool, notice: Option<&str>) {
    let (sys_on, mode, tun_pref) = {
        let st = app.state.lock().await;
        (st.sys_proxy_on, st.sys_proxy_mode.clone(), st.tun_enabled)
    };
    if sysproxy_needs_rollback(sys_on, core_running(app).await) {
        let preserve = preserve_pref && sysproxy_pending_should_preserve(tun_pref, auto_restore_suppressed());
        *app.sysproxy_restore_mode.lock().await = if preserve { Some(mode) } else { None };
        log(app, "核心未运行，自动关系统代理防断网".into()).await;
        turn_off_sysproxy_bg(app);
        if let Some(text) = notice {
            set_core_notice(app, text, "err").await;
        }
    }
}

/// 系统代理待恢复处置判定（纯函数）：有待恢复证据时，TUN 已接管或
/// TUN 偏好开着（实际恢复模式是 TUN，互斥 TUN 优先）则证据作废；
/// 核心在跑且未被抑制则立即按偏好恢复；其余等待。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SysproxyRestore {
    Restore,
    ClearPending,
    Wait,
}

fn sysproxy_restore_decision(pending: bool, core_running: bool, tun_running: bool, tun_pref: bool, suppressed: bool) -> SysproxyRestore {
    if !pending {
        SysproxyRestore::Wait
    } else if tun_running || tun_pref {
        SysproxyRestore::ClearPending
    } else if core_running && !suppressed {
        SysproxyRestore::Restore
    } else {
        SysproxyRestore::Wait
    }
}

/// 核心启动成功后按偏好恢复系统代理：待恢复证据在、TUN 未接管、未被
/// 抑制时立即设置；设置失败保留证据（看门狗退避重试兜底）。
async fn restore_sysproxy_pending(app: &Shared) {
    let pending = app.sysproxy_restore_mode.lock().await.clone();
    let tun_running = helper_call(helper::status).await.flatten().unwrap_or(false);
    let tun_pref = app.state.lock().await.tun_enabled;
    match sysproxy_restore_decision(pending.is_some(), core_running(app).await, tun_running, tun_pref, auto_restore_suppressed()) {
        SysproxyRestore::Restore => {
            let mode = pending.as_deref().unwrap_or("global");
            let ports = app.state.lock().await.ports.clone();
            match set_system_proxy(true, mode, &ports).await {
                Ok(()) => {
                    {
                        let mut st = app.state.lock().await;
                        st.sys_proxy_on = true;
                        st.sys_proxy_mode = mode.to_string();
                        let _ = save_state(&st);
                    }
                    *app.sysproxy_restore_mode.lock().await = None;
                    log(app, format!("核心已恢复，系统代理已按偏好恢复（{mode}）")).await;
                    set_core_notice(app, "核心已恢复，系统代理已按偏好恢复", "ok").await;
                }
                Err(e) => log(app, format!("warning: 恢复系统代理失败（待恢复证据保留，看门狗将重试）: {e}")).await,
            }
        }
        SysproxyRestore::ClearPending => {
            *app.sysproxy_restore_mode.lock().await = None;
            let mut st = app.state.lock().await;
            if st.sys_proxy_on {
                st.sys_proxy_on = false;
                let _ = save_state(&st);
            }
        }
        SysproxyRestore::Wait => {}
    }
}

/// 停核心。clear_tun_pref=true 时连 TUN 开关一并关掉（用户点「停止」的语义：
/// 全关，与系统代理停核自动关一致）；TUN 开关切换引起的内部重启传 false 保留新值。
async fn stop_core(app: &Shared, clear_tun_pref: bool) {
    let _op = app.core_op_lock.lock().await;
    stop_core_locked(app, clear_tun_pref).await
}

async fn stop_core_locked(app: &Shared, clear_tun_pref: bool) {
    // 停核前冲刷最后一截流量增量进历史（核心还活着时采样才有数）
    sample_traffic_inner(app, true).await;
    // 核心停止：TUN 字节缓存一并清（连接页随核心停进入 none 模式，不留旧字节）
    app.tun_bytes_cache.lock().await.clear();
    // TUN 先停（sing-box 退出时恢复路由），再停核心；helper stop 内含网关恢复
    if helper_call(helper::status).await.flatten().unwrap_or(false) {
        match helper_call(helper::stop).await {
            Some(Ok(())) => log(app, "TUN stopped (routes restored)".into()).await,
            Some(Err(e)) => log(app, format!("warning: TUN 停止失败: {e}")).await,
            None => log(app, "warning: TUN 停止无响应".into()).await,
        }
    }
    *app.tun_native.lock().await = false;
    app.gateway.lock().await.active = false;
    if clear_tun_pref {
        let mut st = app.state.lock().await;
        if st.tun_enabled || st.gateway_enabled {
            st.tun_enabled = false;
            st.gateway_enabled = false;
            let _ = save_state(&st);
            drop(st);
            log(app, "TUN 开关已随核心停止关闭".into()).await;
        }
        // 用户停核心清偏好：重试状态一并清，看门狗不再擅自重开 TUN
        tun_retry_reset(app).await;
    }
    let taken_c = app.core.lock().await.take();
        if let Some(mut c) = taken_c {
        c.stop().await;
    }
    stop_juicity_clients(app).await;
    stop_chain_providers(app).await;
    // 停核心即清运行意图：看门狗崩溃重启只认异常退出，不认主动停核
    // （内部重启流程随后 start 成功会重新置位）
    {
        let mut cc = app.core_crash.lock().await;
        cc.intent = false;
        cc.started_at = None;
    }
    // 流量：本次运行量并入历史总量落盘
    app.traffic.lock().await.merge_and_clear();
    log(app, "core stopped".into()).await;
    // 系统代理是我们打开的：核心停了必须关掉，否则全机流量指向死端口断网（后台关，不堵响应）
    turn_off_sysproxy_bg(app);
}

/// 启动核心（网页核心开关与托盘共用）：语义与原 post_core 完全一致。
async fn core_start(app: &Shared) -> Result<(), String> {
    // 在线更新安装中不许手动启停核心：安装任务已停核并写好恢复意图，
    // 此时启核会与安装器替换守护竞态，恢复意图也会被打乱
    if app.selfupdate.lock().await.phase == UpdatePhase::Installing {
        return Err("在线更新安装中，核心将在新守护起来后自动恢复".into());
    }
    // 手动启动重置崩溃熔断计数（熔断后靠手动启动恢复自动重启资格）
    app.core_crash.lock().await.deaths.clear();
    // 手动启动核心即解除自动恢复抑制：标记带手动停核心快照时，先按快照回写
    // TUN/网关/系统代理偏好再整轮恢复（核心开关关→开 = 重启，TUN 随之回来）；
    // rescue 标记不带快照，只清标记，TUN 仍需用户手动开启。
    let marker = read_no_auto_restore_in(&data_dir());
    let snapshot = marker.as_ref().filter(|m| m.restore_on_manual_start && m.prefs.any()).map(|m| m.prefs.clone());
    // 3.0.5 M7：rescue 标记（不带手动启动快照）下手动启动核心只起
    // 核心、TUN 保持关闭——标记留到启动完成后再清，启动途中
    // start_core_inner 凭抑制跳过 TUN；起完清标记并明说，TUN 由
    // 用户手动开（开 TUN 本身也会清标记）。快照标记照旧先清。
    let rescue_marker = marker.as_ref().map(|m| !m.restore_on_manual_start).unwrap_or(false);
    if marker.is_some() && !rescue_marker {
        clear_no_auto_restore();
    }
    if let Some(snap) = snapshot {
        {
            let mut st = app.state.lock().await;
            st.tun_enabled = snap.tun_enabled;
            st.gateway_enabled = snap.gateway_enabled;
            st.sys_proxy_on = snap.sys_proxy_on;
            st.sys_proxy_mode = snap.sys_proxy_mode.clone();
            let _ = save_state(&st);
        }
        return run_restore(&app, snap.sys_proxy_on, &snap.sys_proxy_mode, format!("手动启动核心：按停核心前状态恢复（TUN={} 系统代理={} {}）", snap.tun_enabled, snap.sys_proxy_on, snap.sys_proxy_mode)).await;
    }
    // 核心已在跑时再次启动 = 重启：保留 TUN/网关偏好，核心起来后按偏好恢复 TUN
    // （start_core_inner 停旧 TUN→起新核→按 tun_enabled 重开 TUN 链，全程不清偏好；
    // 只有 DELETE「关核心」才清活动偏好并留手动启动快照）。明说一句，免得用户以为重启会关 TUN。
    if core_start_action(core_running(&app).await) == CoreStartAction::RestartPreservePrefs {
        log(&app, "核心已在运行：按重启处理（保留 TUN/网关偏好，TUN 随核心重启恢复）".into()).await;
    }
    let r = start_core(&app).await;
    if rescue_marker && r.is_ok() {
        clear_no_auto_restore();
        log(&app, "救援后手动启动核心：核心已启动，TUN 保持关闭（需要时手动开 TUN）".into()).await;
        set_core_notice(&app, "救援后核心已启动，TUN 保持关闭；需要时在 TUN 卡手动开启", "info").await;
    }
    r
}

async fn post_core(AxState(app): AxState<Shared>) -> Response {
    match core_start(&app).await {
        Ok(()) => get_state(AxState(app)).await,
        Err(e) => {
            // 3.0.5 M9：启动失败日志 + 页面通知双通道，不只回响应
            log(&app, format!("核心启动失败: {e}")).await;
            set_core_notice(&app, &format!("核心启动失败：{e}"), "error").await;
            fail(e)
        }
    }
}

/// 停止核心（网页核心开关与托盘共用）：语义与原 delete_core 完全一致。
async fn core_stop(app: &Shared) -> Result<(), String> {
    if app.selfupdate.lock().await.phase == UpdatePhase::Installing {
        return Err("在线更新安装中，核心将在新守护起来后自动恢复".into());
    }
    // 3.0.5 M8：停核心 bump 恢复代际，进行中的恢复轮次复核到
    // 代际变化即让位，不再把核心拉回来
    app.restore_gen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    // 手动停核心：活动 TUN/系统代理偏好照常清（停核一步全关、看门狗与守护
    // 重启都不擅自重开），但停核心前的 TUN/网关/系统代理状态留进抑制标记
    // 快照——下次手动启动核心时按快照一起带回，核心开关关→开即重启语义。
    // 恢复窗口内停核心同理（误触也不丢状态）：快照照留，恢复意图清掉。
    let restoring = app.restoring.lock().await.is_some();
    let snapshot = {
        let st = app.state.lock().await;
        let pending_mode = app.sysproxy_restore_mode.lock().await.clone();
        let sys_on = st.sys_proxy_on || pending_mode.is_some();
        let sys_mode = pending_mode.unwrap_or_else(|| st.sys_proxy_mode.clone());
        manual_stop_restore_prefs(st.tun_enabled, st.gateway_enabled, sys_on, &sys_mode)
    };
    if let Some(snap) = snapshot {
        let reason = if restoring { "恢复窗口内手动停核心" } else { "手动停核心" };
        suppress_auto_restore_with_prefs(reason, snap);
        log(&app, format!("{reason}：已保存 TUN/系统代理状态并写自动恢复抑制标记（守护重启不擅自恢复，下次手动启动核心时一起带回）")).await;
    }
    *app.sysproxy_restore_mode.lock().await = None;
    if restoring {
        *app.restoring.lock().await = None;
    }
    stop_core(&app, stop_clear_pref_during_restore(restoring)).await;
    Ok(())
}

async fn delete_core(AxState(app): AxState<Shared>) -> Response {
    match core_stop(&app).await {
        Ok(()) => get_state(AxState(app)).await,
        Err(e) => fail(e),
    }
}

// ---------- 测速 ----------
#[derive(Deserialize)]
struct LatencyQuery {
    #[serde(default)]
    locator: String,
    #[serde(default)]
    all: String,
    /// tcp（默认）| http（真测速）
    #[serde(default)]
    method: String,
    /// 只测某条订阅（1 起）；与 all/locator 三选一
    #[serde(default)]
    sub: String,
}

/// 真测速执行体（手动与定时自动共用）：并发 4 个临时核心实例（与既有全部真测速一致，
/// 串行限速避免打爆机场），经节点发 HTTP 请求计时；临时核心与在跑核心互不影响。
/// 进度写 app.speedtest 供页面轮询；结果落 http_latencies 并保存。
/// 真测速 running 标志的 Drop 守卫：任务被取消或 panic 时也把 running 复位，
/// 不让状态永远卡在「测速中」。started_at 对得上才复位，不误伤新一轮。
struct SpeedtestGuard {
    app: Shared,
    started_at: i64,
}

impl Drop for SpeedtestGuard {
    fn drop(&mut self) {
        let app = self.app.clone();
        let started = self.started_at;
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            h.spawn(async move {
                let mut sp = app.speedtest.lock().await;
                if sp.running && sp.started_at == started {
                    sp.running = false;
                    sp.finished_at = now_secs();
                    if sp.last_error.is_empty() {
                        sp.last_error = "测速被取消或异常终止".into();
                    }
                }
            });
        }
    }
}

async fn run_http_speedtest(app: &Shared, targets: Vec<(String, hapfq_core::Node)>, setting: &Setting, source: &str) -> Result<Vec<(String, String)>, String> {
    let total_targets = targets.len();
    let started_at = now_secs();
    {
        let mut sp = app.speedtest.lock().await;
        if sp.running {
            return Err("真测速正在进行中，请等本轮完成".into());
        }
        *sp = SpeedtestStatus { running: true, done: 0, total: total_targets, started_at, finished_at: sp.finished_at, source: source.to_string(), last_error: String::new() };
    }
    let _guard = SpeedtestGuard { app: app.clone(), started_at };
    let finish = |app: Shared, err: String| async move {
        let mut sp = app.speedtest.lock().await;
        sp.running = false;
        sp.finished_at = now_secs();
        sp.last_error = err;
    };
    let xray_path = find_xray(setting);
    // 链式节点的前置可能跨家族/含 juicity：有链式目标时三家族核心都预备
    let any_chain = targets.iter().any(|(_, n)| !n.dialer.is_empty());
    let singbox_path = if any_chain || targets.iter().any(|(_, n)| n.uses_singbox()) {
        match ensure_singbox(app).await {
            Ok(p) => Some(p),
            Err(e) => {
                log(app, format!("warning: 真测速需要 sing-box 但就绪失败: {e}")).await;
                None
            }
        }
    } else {
        None
    };
    let juicity_path = if any_chain || targets.iter().any(|(_, n)| n.protocol == Protocol::Juicity) {
        match ensure_juicity(app).await {
            Ok(p) => Some(p),
            Err(e) => {
                log(app, format!("warning: 真测速需要 juicity-client 但就绪失败: {e}")).await;
                None
            }
        }
    } else {
        None
    };
    // 家族可用性：某家族核心缺失时该家族节点跳过（保留旧延迟），不写 timeout——
    // 基础设施错误与节点超时分开；全部家族都不可用才整轮报错
    let can_run = |n: &hapfq_core::Node| -> bool {
        if !n.dialer.is_empty() {
            // 链式：具体家族需求由任务内建图预检判定（缺核心按 infra 跳过）
            return xray_path.is_some() || singbox_path.is_some();
        }
        if n.protocol == Protocol::Juicity {
            return juicity_path.is_some() && xray_path.is_some();
        }
        if n.uses_singbox() { singbox_path.is_some() } else { xray_path.is_some() }
    };
    if !targets.iter().any(|(_, n)| can_run(n)) {
        finish(app.clone(), "测速核心未就绪（xray/sing-box 缺失或下载失败）".into()).await;
        return Err("测速核心未就绪（xray/sing-box 缺失或下载失败），本轮未写入延迟".into());
    }
    let test_url = if setting.node_probe_url.is_empty() { "https://www.google.com/generate_204".to_string() } else { setting.node_probe_url.clone() };
    let sem = Arc::new(tokio::sync::Semaphore::new(4));
    let mut set = tokio::task::JoinSet::new();
    for (loc, node) in targets {
        let sem = sem.clone();
        let xray_path = xray_path.clone();
        let singbox_path = singbox_path.clone();
        let juicity_path = juicity_path.clone();
        let test_url = test_url.clone();
        let setting2 = setting.clone();
        let app2 = app.clone();
        set.spawn(async move {
            let _permit = sem.acquire().await.ok();
            let mut node = node;
            let identity = node.identity_key();
            let lat: Option<String> = if !node.dialer.is_empty() {
                // 链式节点测整链延迟（临时链：前置跳 + 本节点）
                match build_temp_chain(&app2, &loc, &setting2).await {
                    Ok(setup) => {
                        let cores = hapfq_core::speedtest::ChainTempCores {
                            xray: xray_path.as_deref(),
                            singbox: singbox_path.as_deref(),
                            juicity: juicity_path.as_deref(),
                        };
                        Some(match hapfq_core::speedtest::http_ping_chain(&setup.ctx, &setting2, &cores, &setup.juicity_pairs, &test_url, Duration::from_secs(10)).await {
                            Ok(d) => format!("{}ms", d.as_millis()),
                            Err(e) => { log(&app2, format!("http ping chain {loc} ({}) failed: {e}", node.name)).await; "timeout".to_string() }
                        })
                    }
                    Err(TempChainErr::Infra(e)) => {
                        log(&app2, format!("http ping chain {loc} ({}) skipped (infra): {e}", node.name)).await;
                        None
                    }
                    Err(TempChainErr::Other(e)) => {
                        log(&app2, format!("http ping chain {loc} ({}) failed: {e}", node.name)).await;
                        Some("timeout".to_string())
                    }
                }
            } else if node.protocol == Protocol::Juicity {
                match (&juicity_path, &xray_path) {
                    (Some(j), Some(x)) => {
                        let server_addr = resolve_server_addr(&node).await;
                        Some(match hapfq_core::speedtest::http_ping_juicity(&node, j, x, &server_addr, &test_url, Duration::from_secs(8)).await {
                            Ok(d) => format!("{}ms", d.as_millis()),
                            Err(e) => { log(&app2, format!("http ping {loc} ({}) failed: {e}", node.name)).await; "timeout".to_string() }
                        })
                    }
                    _ => None,
                }
            } else if node.uses_singbox() {
                match &singbox_path {
                    Some(p) => Some(match hapfq_core::speedtest::http_ping_singbox(&node, p, &setting2, &test_url, Duration::from_secs(8)).await {
                        Ok(d) => format!("{}ms", d.as_millis()),
                        Err(e) => { log(&app2, format!("http ping {loc} ({}) failed: {e}", node.name)).await; "timeout".to_string() }
                    }),
                    None => None,
                }
            } else {
                ensure_pin(&app2, &loc, &mut node).await;
                match &xray_path {
                    Some(p) => Some(match hapfq_core::speedtest::http_ping(&node, p, &test_url, Duration::from_secs(8)).await {
                        Ok(d) => format!("{}ms", d.as_millis()),
                        Err(e) => { log(&app2, format!("http ping {loc} ({}) failed: {e}", node.name)).await; "timeout".to_string() }
                    }),
                    None => None,
                }
            };
            (loc, identity, lat)
        });
    }
    let mut results: Vec<(String, String, String)> = Vec::new();
    let mut completed = 0usize;
    let mut skipped_infra = 0usize;
    while let Some(joined) = set.join_next().await {
        completed += 1;
        if let Ok((loc, identity, lat)) = joined {
            match lat {
                Some(lat) => results.push((loc, identity, lat)),
                None => skipped_infra += 1,
            }
        }
        let mut sp = app.speedtest.lock().await;
        sp.done = completed;
    }
    if skipped_infra > 0 {
        log(app, format!("真测速跳过 {skipped_infra} 个节点（对应家族核心未就绪，保留旧延迟）")).await;
    }
    // 回写前按身份复核：测速期间节点被订阅更新替换/删除时，旧结果不能写到新节点头上
    let mut written: Vec<(String, String)> = Vec::new();
    let mut discarded = 0usize;
    {
        let mut st = app.state.lock().await;
        for (loc, identity, lat) in results {
            if st.identity_at(&loc).as_deref() == Some(identity.as_str()) {
                st.http_latencies.insert(loc.clone(), lat.clone());
                written.push((loc, lat));
            } else {
                discarded += 1;
            }
        }
        let _ = save_state(&st);
    }
    if discarded > 0 {
        log(app, format!("真测速丢弃 {discarded} 条结果（节点在测速期间已被替换或删除）")).await;
    }
    let ok_count = written.iter().filter(|(_, l)| l != "timeout").count();
    write_meta("auto-speedtest.json", &json!({"finishedAt": now_secs(), "attemptedAt": now_secs(), "total": total_targets, "ok": ok_count, "source": source}));
    finish(app.clone(), String::new()).await;
    Ok(written)
}


async fn get_speedtest_status(AxState(app): AxState<Shared>) -> Response {
    let (sp, reset) = {
        let mut sp = app.speedtest.lock().await;
        // 看门狗：running 超过预算视为卡死自动复位；预算按节点数估（4 并发×8 秒/节点+10 分钟余量），
        // 固定 30 分钟会在 1000 节点全超时时误复位并放行第二轮并发
        let budget = (sp.total as i64 * 8 / 4 + 600).max(1800);
        let reset = sp.running && sp.started_at > 0 && now_secs() - sp.started_at > budget;
        if reset {
            sp.running = false;
            sp.finished_at = now_secs();
            sp.last_error = "测速超过预算时间未结束，已自动复位".into();
        }
        (sp.clone(), reset)
    };
    if reset {
        log(&app, "真测速状态看门狗：running 超过预算时间，已自动复位".into()).await;
    }
    ok(json!({
        "running": sp.running, "done": sp.done, "total": sp.total,
        "startedAt": sp.started_at, "finishedAt": sp.finished_at,
        "source": sp.source, "lastError": sp.last_error
    }))
}

/// 定时自动真测速：每分钟检查，间隔到期则对全部订阅节点跑一轮真测速（只更新延迟标记，不删节点）。
async fn auto_speedtest_loop(app: Shared) {
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let (interval, targets, setting) = {
            let st = app.state.lock().await;
            let interval = st.setting.auto_speedtest_interval_hours;
            if interval <= 0 {
                continue;
            }
            let meta = read_meta("auto-speedtest.json");
            let last_finished = meta.get("finishedAt").and_then(|v| v.as_i64()).unwrap_or(0);
            let last_attempt = meta.get("attemptedAt").and_then(|v| v.as_i64()).unwrap_or(0);
            if !speedtest_due(interval, last_finished, now_secs()) {
                continue;
            }
            // 基础设施失败退避：上次尝试失败后 1 小时内不重试（防每分钟重复完整下载核心）
            if last_attempt > last_finished && now_secs() - last_attempt < 3600 {
                continue;
            }
            let mut locs: Vec<String> = Vec::new();
            for (si, s) in st.subscriptions.iter().enumerate() {
                locs.extend((1..=s.servers.len()).map(|i| format!("sub:{}:{}", si + 1, i)));
            }
            let targets: Vec<(String, hapfq_core::Node)> = locs.into_iter().filter_map(|l| st.resolve(&l).ok().map(|n| (l, n))).collect();
            (interval, targets, st.setting.clone())
        };
        if targets.is_empty() {
            continue;
        }
        log(&app, format!("定时自动真测速开始：{} 个订阅节点（间隔 {interval} 小时）", targets.len())).await;
        match run_http_speedtest(&app, targets, &setting, "auto").await {
            Ok(results) => {
                let ok_count = results.iter().filter(|(_, l)| l != "timeout").count();
                log(&app, format!("定时自动真测速完成：{} 个节点，{} 个可用", results.len(), ok_count)).await;
            }
            Err(e) => {
                if e.contains("正在进行中") {
                    log(&app, format!("定时自动真测速跳过: {e}")).await;
                } else {
                    // 基础设施失败：记 attemptedAt 退避 1 小时，保留上次成功时间
                    let mut meta = read_meta("auto-speedtest.json");
                    if let Some(obj) = meta.as_object_mut() {
                        obj.insert("attemptedAt".into(), json!(now_secs()));
                        obj.insert("lastError".into(), json!(e));
                    }
                    write_meta("auto-speedtest.json", &meta);
                    log(&app, format!("定时自动真测速失败: {e}（1 小时后重试）")).await;
                }
            }
        }
    }
}

async fn get_latency(AxState(app): AxState<Shared>, Query(q): Query<LatencyQuery>) -> Response {
    let method = if q.method == "http" { "http" } else { "tcp" };
    // 先收集目标并释放锁，测速期间不阻塞其他请求
    let (targets, setting) = {
        let st = app.state.lock().await;
        let locs: Vec<String> = if let Ok(si) = q.sub.parse::<usize>() {
            match st.subscriptions.get(si.wrapping_sub(1)) {
                Some(s) => (1..=s.servers.len()).map(|i| format!("sub:{si}:{i}")).collect(),
                None => return fail("订阅不存在"),
            }
        } else if q.all == "1" {
            let mut v: Vec<String> = (1..=st.servers.len()).map(|i| format!("server:{i}")).collect();
            for (si, s) in st.subscriptions.iter().enumerate() {
                v.extend((1..=s.servers.len()).map(|i| format!("sub:{}:{}", si + 1, i)));
            }
            v
        } else if !q.locator.is_empty() {
            vec![q.locator.clone()]
        } else {
            return fail("需要指定节点或选择全部测速");
        };
        let targets: Vec<(String, hapfq_core::Node)> = locs.into_iter().filter_map(|l| st.resolve(&l).ok().map(|n| (l, n))).collect();
        (targets, st.setting.clone())
    };
    let mut results = Vec::new();
    if method == "tcp" {
        // 与真测速共用 running 标志：双标签页/与真测速并发全测会叠加临时负载与回写竞态
        {
            let mut sp = app.speedtest.lock().await;
            if sp.running {
                return fail("测速进行中，请等本轮完成后再测");
            }
            sp.running = true;
            sp.done = 0;
            sp.total = targets.len();
            sp.started_at = now_secs();
            sp.source = "tcp".into();
        }
        struct TcpGuard(Shared);
        impl Drop for TcpGuard {
            fn drop(&mut self) {
                let app = self.0.clone();
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        let mut sp = app.speedtest.lock().await;
                        sp.running = false;
                        sp.done = sp.total;
                        sp.finished_at = now_secs();
                    });
                }
            }
        }
        let _tcp_guard = TcpGuard(app.clone());
        // 先测后写：测速期间不占状态锁；回写前按身份复核，节点被换掉的结果丢弃。
        // 并发 16 路（串行时 500 节点全超时要 42 分钟且请求全程挂起）
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(hapfq_core::speedtest::TCPING_CONCURRENCY));
        let mut set = tokio::task::JoinSet::new();
        for (loc, node) in targets {
            let sem = std::sync::Arc::clone(&sem);
            let app2 = app.clone();
            let setting2 = setting.clone();
            set.spawn(async move {
                let _permit = sem.acquire().await.ok();
                // Juicity 是 QUIC/UDP 协议，TCP 握手测不出连通性：标记 udp，以真测速为准
                let lat: Option<String> = if node.protocol == Protocol::Juicity {
                    Some("udp".to_string())
                } else if !node.dialer.is_empty() {
                    // 链式节点：以前置实体为临时链主实体，经整链对本节点服务器
                    // 做 TCP 握手（测的是整链 TCP 延迟，不是直连延迟）
                    let dialer_loc = {
                        let st = app2.state.lock().await;
                        dialer_ref_to_locator(&st, &node.dialer)
                    };
                    match dialer_loc {
                        None => Some("timeout".to_string()),
                        Some(dloc) => match build_temp_chain(&app2, &dloc, &setting2).await {
                            Ok(setup) => {
                                let xray_p = find_xray(&setting2);
                                let singbox_p = match ensure_singbox(&app2).await { Ok(p) => Some(p), Err(e) => { log(&app2, format!("warning: sing-box 未就绪，真测速链式临时核心可能拉不起：{e}")).await; None } };
                                let juicity_p = match ensure_juicity(&app2).await { Ok(p) => Some(p), Err(e) => { log(&app2, format!("warning: juicity-client 未就绪，真测速链式临时核心可能拉不起：{e}")).await; None } };
                                let cores = hapfq_core::speedtest::ChainTempCores { xray: xray_p.as_deref(), singbox: singbox_p.as_deref(), juicity: juicity_p.as_deref() };
                                match hapfq_core::speedtest::start_temp_socks_chain(&setup.ctx, &setting2, &cores, &setup.juicity_pairs).await {
                                    Ok(ts) => {
                                        let r = hapfq_core::speedtest::tcping_via_socks(ts.port, &node.address, node.port, Duration::from_secs(5)).await;
                                        ts.stop().await;
                                        Some(match r {
                                            Ok(d) => format!("{}ms", d.as_millis()),
                                            Err(_) => "timeout".to_string(),
                                        })
                                    }
                                    Err(e) => {
                                        log(&app2, format!("tcping chain {loc} ({}) failed: {e}", node.name)).await;
                                        Some("timeout".to_string())
                                    }
                                }
                            }
                            Err(TempChainErr::Infra(e)) => {
                                log(&app2, format!("tcping chain {loc} ({}) skipped (infra): {e}", node.name)).await;
                                None
                            }
                            Err(TempChainErr::Other(e)) => {
                                log(&app2, format!("tcping chain {loc} ({}) failed: {e}", node.name)).await;
                                Some("timeout".to_string())
                            }
                        },
                    }
                } else {
                    Some(match hapfq_core::speedtest::tcping(&node, Duration::from_secs(5)).await {
                        Ok(d) => format!("{}ms", d.as_millis()),
                        Err(_) => "timeout".to_string(),
                    })
                };
                (loc, node.identity_key(), lat)
            });
        }
        let mut raw: Vec<(String, String, Option<String>)> = Vec::new();
        while let Some(joined) = set.join_next().await {
            if let Ok(item) = joined {
                raw.push(item);
            }
        }
        let mut st = app.state.lock().await;
        for (loc, identity, lat) in raw {
            // lat=None 为链式 infra 跳过：保留旧延迟不写
            if let Some(lat) = lat {
                if st.identity_at(&loc).as_deref() == Some(identity.as_str()) {
                    st.latencies.insert(loc.clone(), lat.clone());
                    results.push(json!({"locator": loc, "latency": lat}));
                }
            }
        }
        let _ = save_state(&st);
    } else {
        match run_http_speedtest(&app, targets, &setting, "manual").await {
            Ok(rs) => {
                for (loc, lat) in rs {
                    results.push(json!({"locator": loc, "latency": lat}));
                }
            }
            Err(e) => return fail(e),
        }
    }
    ok(json!({"results": results, "method": method}))
}

// ---------- 设置 / 端口 / 分流规则 / 分组 ----------
async fn get_settings(AxState(app): AxState<Shared>) -> Response {
    ok(serde_json::to_value(&app.state.lock().await.setting).unwrap())
}
async fn put_settings(AxState(app): AxState<Shared>, headers: axum::http::HeaderMap, Json(mut s): Json<Setting>) -> Response {
    if let Some(r) = installing_gate(&app).await {
        return r;
    }
    // DNS hosts 保存前校验：写错的行号直接报给页面，不落盘坏数据
    if let Err(e) = s.dns_hosts_entries() {
        return fail(e);
    }
    if let Err(e) = s.validate_auto_speedtest_interval() {
        return fail(e);
    }
    if let Err(e) = s.validate_enums() {
        return fail(e);
    }
    // 3.0.5 M19/M16：网关 DNS 上游与登录有效期校验
    if let Err(e) = s.validate_gateway_dns() {
        return fail(e);
    }
    if let Err(e) = s.validate_token_ttl() {
        return fail(e);
    }
    // 下载加速/应用内代理校验并归一化镜像前缀（高级设置保存会原样带回这些字段）
    match s.validate_net_settings() {
        Ok(mirror) => s.github_mirror = mirror,
        Err(e) => return fail(e),
    }
    // 仅界面类开关变化不重启核心（2.6.0 托盘开关；3.0.0-rc.1 页面
    // 打开方式同属界面类，与核心配置无关，保存后托盘轮询即跟随）
    let (tray_only, gateway_dns_changed) = {
        let st = app.state.lock().await;
        let mut old = st.setting.clone();
        let mut new = s.clone();
        old.tray_enabled = false;
        new.tray_enabled = false;
        old.page_open_mode = String::new();
        new.page_open_mode = String::new();
        // 3.0.5：网关 DNS 上游只影响网关 DNS 中继、登录有效期只
        // 影响鉴权，都不进核心配置——同属不重启核心的变更
        let gw_changed = old.gateway_dns_upstream != new.gateway_dns_upstream;
        old.gateway_dns_upstream = String::new();
        new.gateway_dns_upstream = String::new();
        old.token_ttl_days = 0;
        new.token_ttl_days = 0;
        // 下载路线模式由 /api/net/route-mode 独立保存，不进核心配置
        old.download_route_mode = String::new();
        new.download_route_mode = String::new();
        (old == new, gw_changed)
    };
    // 打开方式切换的窗口显隐动作（3.0.0-rc.4，判定见
    // hapfq_core::tray::window_visibility_action）：切到浏览器
    // 隐藏应用窗口（在应用窗口里保存的再开浏览器标签落过去），
    // 切回应用窗口显示窗口。保存来源由页面凭 window.ipc 带
    // X-HapFQ-Surface 头标识（浏览器页面无此头）
    let from_window = headers.get("x-hapfq-surface").and_then(|v| v.to_str().ok()) == Some("window");
    let (old_mode, new_mode) = {
        let st = app.state.lock().await;
        (
            hapfq_core::tray::normalized_page_open_mode(&st.setting.page_open_mode).to_string(),
            hapfq_core::tray::normalized_page_open_mode(&s.page_open_mode).to_string(),
        )
    };
    let presence = if app.window_visible.load(std::sync::atomic::Ordering::SeqCst) {
        hapfq_core::tray::WindowPresence::Visible
    } else {
        hapfq_core::tray::WindowPresence::Hidden
    };
    let window_action = hapfq_core::tray::window_visibility_action(
        &new_mode,
        presence,
        hapfq_core::tray::WindowTrigger::SettingsSaved { from_window, mode_changed: old_mode != new_mode },
    );
    if window_action == hapfq_core::tray::WindowAction::Show {
        // 显示窗口要靠托盘进程：切回应用窗口模式顺带打开托盘
        // 开关（与 post_tray_show_window 同口径），托盘起来后
        // 轮询取走 show 待办显示窗口
        s.tray_enabled = true;
    }
    let mut st = app.state.lock().await;
    let old_setting = st.setting.clone();
    // 下载路线模式由 /api/net/route-mode 独立维护：设置页保存不带此
    // 字段的表单时不得把它重置回自动，保留存量值
    s.download_route_mode = old_setting.download_route_mode.clone();
    st.setting = s;
    // 3.0.5 M9：保存失败回滚内存设置并明说，不假装已保存
    if let Err(e) = save_state(&st) {
        st.setting = old_setting;
        return fail(format!("设置保存失败：{e}"));
    }
    drop(st);
    // 窗口显隐动作落待办（保存成功后执行，托盘下轮轮询取走）：
    // 浏览器模式一律置隐藏待办确保窗口收起（显隐证据同步写
    // 不可见、清恢复待办，更新接管不得在浏览器模式复活窗口）；
    // 切回窗口模式置 show 待办并清隐藏类待办（最新意图优先）
    match window_action {
        hapfq_core::tray::WindowAction::HideAndOpenBrowser => {
            pend_window_hide(&app, true);
            log(&app, "打开方式已切到浏览器：应用窗口将隐藏并打开浏览器页面".into()).await;
        }
        hapfq_core::tray::WindowAction::HideOnly => {
            pend_window_hide(&app, false);
            log(&app, "打开方式为浏览器：应用窗口将隐藏".into()).await;
        }
        hapfq_core::tray::WindowAction::Show => {
            app.hide_window_pending.store(false, std::sync::atomic::Ordering::SeqCst);
            app.open_browser_pending.store(false, std::sync::atomic::Ordering::SeqCst);
            app.window_req_at.store(now_ms(), std::sync::atomic::Ordering::SeqCst);
            app.show_window_pending.store(true, std::sync::atomic::Ordering::SeqCst);
            log(&app, "打开方式已切回应用窗口：应用窗口将显示".into()).await;
        }
        _ => {
            if new_mode == "browser" {
                // 判定为无动作但模式是浏览器（如窗口证据为隐藏
                // 而托盘侧窗口其实开着）：仍置隐藏待办兜底确保
                // 收起，托盘对已隐藏窗口隐藏是安全空转
                pend_window_hide(&app, false);
            }
        }
    }
    // 保存即生效：核心运行中则重启。start_core_inner 每次都重新克隆 setting 并重建
    // xray/sing-box/TUN 配置，故新字段（logLevel/mux/portSharing/tunExcludeProcesses 等）一并覆盖
    log(&app, "设置已保存".into()).await;
    let mut warning = String::new();
    if !tray_only {
        if let Err(e) = restart_if_running(&app).await {
            warning = format!("设置已保存，但核心重启失败：{e}");
        }
    }
    // 3.0.5 M19：网关 DNS 上游变更且网关运行中 → 重建 DNS 中继即时生效
    if gateway_dns_changed && app.gateway.lock().await.active {
        match gateway_apply_on(&app).await {
            Ok(_) => log(&app, "网关 DNS 上游已更新并生效".into()).await,
            Err(e) => {
                log(&app, format!("warning: 网关 DNS 上游更新后重建失败: {e}")).await;
                if warning.is_empty() {
                    warning = format!("设置已保存，但网关 DNS 重建失败：{e}");
                }
            }
        }
    }
    let mut v = serde_json::to_value(&app.state.lock().await.setting).unwrap_or_else(|_| json!({}));
    if !warning.is_empty() {
        if let Some(obj) = v.as_object_mut() {
            obj.insert("warning".into(), json!(warning));
        }
    }
    ok(v)
}
async fn get_ports(AxState(app): AxState<Shared>) -> Response {
    ok(serde_json::to_value(&app.state.lock().await.ports).unwrap())
}
/// 端口当前能否绑定（被其他程序占用则 false）。改端口保存前预检，
/// 避免新端口被占时核心起不来、系统代理还被改指向死端口。
fn port_free(port: u16) -> bool {
    std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
}

async fn put_ports(AxState(app): AxState<Shared>, Json(p): Json<Ports>) -> Response {
    if let Some(r) = installing_gate(&app).await {
        return r;
    }
    if let Err(e) = p.validate() {
        return fail(e);
    }
    let (old, sys_on, sys_mode) = {
        let st = app.state.lock().await;
        (st.ports.clone(), st.sys_proxy_on, st.sys_proxy_mode.clone())
    };
    let running = core_running(&app).await;
    // 页面口迁移判定（3.0.5 M5）：以「存储口≠实际监听口」为准，
    // 不只看本次是否改了存储口——环境覆盖解除后存储口与监听口
    // 分叉时，保存任意端口都应触发迁移，不再永久分叉。预检按
    // 实际 bind IP 探（局域网模式 0.0.0.0 被占不再误放行）。
    let bind_sa = app.bind_addr.parse::<SocketAddr>().ok();
    let bind_port = bind_sa.map(|a| a.port()).unwrap_or(0);
    let bind_ip = bind_sa.map(|a| a.ip().to_string()).unwrap_or_else(|| "127.0.0.1".to_string());
    let ui_migrate = p.ui_port != bind_port;
    if ui_migrate && !app.env_override && !port_free_on(&bind_ip, p.ui_port) {
        return fail(format!("页面端口 {} 已被其他程序占用，未保存。请换一个空闲端口。", p.ui_port));
    }
    // 预检：核心在跑时现端口是自家核心占着的（重启会释放），跳过；其余新端口被占直接拒绝、不落盘
    let own = [old.socks5, old.http, old.http_with_pac];
    for (name, port) in [("SOCKS 端口", p.socks5), ("HTTP 端口", p.http), ("规则端口", p.http_with_pac)] {
        if running && own.contains(&port) {
            continue;
        }
        if !port_free(port) {
            return fail(format!("{name} {port} 已被其他程序占用，未保存。请换一个空闲端口（避开其他代理软件的端口）。"));
        }
    }
    {
        let mut st = app.state.lock().await;
        st.ports = p.clone();
        // 3.0.5 M9：保存失败明说且不继续（内存已改、盘上没改时
        // 继续重启核心会用未落盘的端口，守护重启后又变回去）
        if let Err(e) = save_state(&st) {
            st.ports = old.clone();
            return fail(format!("端口保存失败：{e}"));
        }
    }
    // 页面口迁移时不单独重启核心/重写系统代理：守护重启的恢复快照
    // 会按新端口拉起核心/TUN/系统代理；先重启核心再重启守护既多余
    // 又会撞上 TUN 链异步收尾的 starting 计数（真机：改四口保存报
    // 「守护重启失败（核心正在启动中）」）。迁移失败时核心仍在旧口
    // 运行、系统代理仍指向旧口（一致），手动重启守护后全部生效。
    let defer_core_restart = ui_migrate && !app.env_override;
    if defer_core_restart {
        log(&app, format!("ports changed: socks {} http {} rule {}（页面口迁移中，核心随守护重启按新口恢复）", p.socks5, p.http, p.http_with_pac)).await;
    }
    // 核心在跑则以新端口重启；重启失败回滚到原端口并恢复核心，系统代理只在核心确认运行后才重写
    if running && !defer_core_restart {
        if let Err(e) = start_core(&app).await {
            {
                let mut st = app.state.lock().await;
                st.ports = old.clone();
                if let Err(e2) = save_state(&st) {
                    log(&app, format!("warning: 端口回滚落盘失败: {e2}")).await;
                }
            }
            let restored = start_core(&app).await;
            let mut note = String::new();
            if sys_on && restored.is_ok() {
                let mode = if sys_mode == "rule" { "rule" } else { "global" };
                if let Err(e2) = set_system_proxy(true, mode, &old).await {
                    log(&app, format!("warning: 端口回滚后系统代理重写失败: {e2}")).await;
                    note = format!("但系统代理重写失败（{e2}），请在页面重新开关系统代理。");
                }
            }
            if let Err(e2) = &restored {
                note = format!("但核心恢复启动也失败（{e2}），请手动重启核心。");
            }
            // 恢复失败时 start_core 已回滚关系统代理，不再指向死端口
            return fail(format!("新端口启动核心失败（{e}），已恢复原端口（socks {} http {} 规则 {}）。{note}", old.socks5, old.http, old.http_with_pac));
        }
    }
    if sys_on && !defer_core_restart {
        let mode = if sys_mode == "rule" { "rule" } else { "global" };
        match set_system_proxy(true, mode, &p).await {
            Ok(()) => log(&app, format!("ports changed: socks {} http {} rule {}; system proxy rewritten ({mode})", p.socks5, p.http, p.http_with_pac)).await,
            Err(e) => return fail(format!("端口已保存且核心已重启，但系统代理重写失败：{e}")),
        }
    } else if !defer_core_restart {
        log(&app, format!("ports changed: socks {} http {} rule {}", p.socks5, p.http, p.http_with_pac)).await;
    }
    // 页面口迁移（3.0.5 M5/M6）：存储口≠监听口即重启守护迁移——
    // 重启前写迁移标记，新口 bind 失败时新守护回退旧口并回滚
    // 存储口；HAPFQ_ADDR 环境覆盖时监听口以环境为准、只落盘明示
    // （覆盖判定用启动时定死的 app.env_override，不重读环境）。
    if ui_migrate {
        if app.env_override {
            log(&app, format!("页面端口已保存为 {}，但 HAPFQ_ADDR 环境覆盖中，监听口仍以环境为准", p.ui_port)).await;
            return ok(json!({"uiPort": p.ui_port, "uiPortRestarting": false, "uiPortEnvOverride": true}));
        }
        if !write_port_migrate_marker(bind_port, p.ui_port, false) {
            log(&app, "warning: 页面口迁移标记落盘失败，新口若被占将无法自动回退旧口".into()).await;
        }
        log(&app, format!("页面端口 {} -> {}，重启守护迁移监听口", bind_port, p.ui_port)).await;
        match daemon_restart(&app).await {
            Ok(()) => return ok(json!({"uiPort": p.ui_port, "uiPortRestarting": true})),
            Err(e) => return fail(format!("页面端口已保存，但守护重启失败（{e}）：请手动重启守护使新页面口生效")),
        }
    }
    get_ports(AxState(app)).await
}
async fn get_rules(AxState(app): AxState<Shared>) -> Response {
    let (rules, mode, proc_rules) = {
        let st = app.state.lock().await;
        (st.rules_text.clone(), st.setting.pac_mode.clone(), st.process_rules.clone().unwrap_or_default())
    };
    let gfw = read_meta("gfwlist-meta.json");
    let geo = read_meta("geo-meta.json");
    ok(json!({
        "rules": rules,
        "mode": mode,
        "processRules": proc_rules,
        "gfwlistUpdatedAt": gfw.get("updatedAt").cloned().unwrap_or(json!(0)),
        "gfwlistDomainCount": gfw.get("domainCount").cloned().unwrap_or(json!(0)),
        "geoUpdatedAt": geo.get("updatedAt").cloned().unwrap_or(json!(0)),
    }))
}
#[derive(Deserialize)]
struct RulesBody {
    rules: String,
}
async fn put_rules(AxState(app): AxState<Shared>, Json(b): Json<RulesBody>) -> Response {
    // 3.0.5：一次报全部行错误（parse_rules_all），页面逐条展示，
    // 不再改一处报一处
    let parsed = match hapfq_core::rules::parse_rules_all(&b.rules) {
        Ok(r) => r,
        Err(errors) => {
            let first = errors.first().cloned().unwrap_or_else(|| "规则解析失败".to_string());
            return (StatusCode::BAD_REQUEST, Json(json!({"ok": false, "error": first, "errors": errors}))).into_response();
        }
    };
    // 3.0.32：进程规则独立存储，文本里再写 process: 行明确拒绝并指引到
    // 进程规则卡（单数据源；老文本粘贴进来不会静默失效或双份）
    let proc_lines = hapfq_core::rules::process_rule_lines(&b.rules);
    if !proc_lines.is_empty() {
        let errors: Vec<String> = proc_lines.iter().map(|n| format!("第 {n} 行：进程规则已独立存储（所有分流模式生效），请在下方「进程规则」卡里添加，不要写进规则文本")).collect();
        let first = errors.first().cloned().unwrap_or_default();
        return (StatusCode::BAD_REQUEST, Json(json!({"ok": false, "error": first, "errors": errors}))).into_response();
    }
    // geosite 类别可用性警告（3.0.5 M18）：类别不在内置表或规则
    // 文件缺失时该规则不生效，保存时明说，不静默失效
    let mut warnings: Vec<String> = Vec::new();
    {
        let avail = hapfq_core::singbox_gen::geo_availability(&data_dir().join("rules"));
        for cat in hapfq_core::rules::geosite_categories(&parsed) {
            match hapfq_core::singbox_gen::geosite_category_support(&cat, &avail) {
                hapfq_core::singbox_gen::GeositeSupport::Mapped => {}
                hapfq_core::singbox_gen::GeositeSupport::MissingFile => {
                    warnings.push(format!("geosite:{cat} 的规则文件缺失，该规则暂不生效（更新 Geo 数据后自动生效）"));
                }
                hapfq_core::singbox_gen::GeositeSupport::Unknown => {
                    warnings.push(format!("geosite:{cat} 不在内置类别中，该规则不生效（内置：cn、gfw、geolocation-!cn、category-ads-all、private）"));
                }
            }
        }
    }
    // ruleset: 引用的规则集必须存在（2.5.0）：拼错名字在保存时就拦下并明说，
    // 不留到启动时才发现规则集缺失
    {
        let st = app.state.lock().await;
        let known: Vec<&str> = st.rulesets.iter().map(|r| r.name.as_str()).collect();
        for name in hapfq_core::rules::referenced_rulesets(&parsed) {
            if !known.contains(&name.as_str()) {
                return fail(format!("规则引用了不存在的规则集「{name}」：请先在下方「规则集订阅」添加，或修正规则中的名称"));
            }
        }
    }
    let mut st = app.state.lock().await;
    let (old_custom, old_text, old_mode) = (st.custom_rules_text.clone(), st.rules_text.clone(), st.setting.pac_mode.clone());
    st.custom_rules_text = b.rules.clone();
    st.rules_text = b.rules;
    st.setting.pac_mode = "rules".into();
    if let Err(e) = save_state(&st) {
        st.custom_rules_text = old_custom;
        st.rules_text = old_text;
        st.setting.pac_mode = old_mode;
        return fail(format!("规则保存失败：{e}"));
    }
    drop(st);
    log(&app, "分流规则已保存".into()).await;
    if let Err(e) = restart_if_running(&app).await {
        warnings.push(format!("规则已保存，但核心重启失败：{e}"));
    }
    // 响应带 warning（与 get_rules 同形 + warning 字段）
    let (rules, mode, proc_rules) = {
        let st = app.state.lock().await;
        (st.rules_text.clone(), st.setting.pac_mode.clone(), st.process_rules.clone().unwrap_or_default())
    };
    let gfw = read_meta("gfwlist-meta.json");
    let geo = read_meta("geo-meta.json");
    let mut v = json!({
        "rules": rules,
        "mode": mode,
        "processRules": proc_rules,
        "gfwlistUpdatedAt": gfw.get("updatedAt").cloned().unwrap_or(json!(0)),
        "gfwlistDomainCount": gfw.get("domainCount").cloned().unwrap_or(json!(0)),
        "geoUpdatedAt": geo.get("updatedAt").cloned().unwrap_or(json!(0)),
    });
    if !warnings.is_empty() {
        if let Some(obj) = v.as_object_mut() {
            obj.insert("warning".into(), json!(warnings.join("；")));
        }
    }
    ok(v)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProcessRulesBody {
    process_rules: Vec<hapfq_core::rules::ProcessRule>,
}

/// 整表替换独立进程规则（3.0.32）：不触碰分流模式与规则文本，
/// 在白名单等预设模式下添加进程规则不再被静默切成自定义。
async fn put_process_rules(AxState(app): AxState<Shared>, Json(b): Json<ProcessRulesBody>) -> Response {
    let (ext_names, exclude) = {
        let st = app.state.lock().await;
        let ext = ext_outbounds_merged(&st.rules_text, &st.custom_rules_text).unwrap_or_default();
        (ext.iter().map(|e| e.name.clone()).collect::<Vec<_>>(), st.setting.tun_exclude_processes.clone())
    };
    if let Err(e) = hapfq_core::rules::validate_process_rules(&b.process_rules, &ext_names) {
        return fail(e);
    }
    let mut warnings: Vec<String> = Vec::new();
    let excluded: Vec<String> = exclude.split(',').map(|s| hapfq_core::rules::normalize_process_name(s.trim())).filter(|s| !s.is_empty()).collect();
    for p in &b.process_rules {
        let key = hapfq_core::rules::normalize_process_name(&p.name);
        if excluded.contains(&key) || matches!(key.as_str(), "xray" | "sing-box" | "hapfq-sing-box" | "juicity-client") {
            warnings.push(format!("进程 {} 在 TUN 防回环排除名单内，排除优先，此规则不生效", p.name));
        }
    }
    let old = {
        let mut st = app.state.lock().await;
        let old = st.process_rules.clone();
        st.process_rules = Some(b.process_rules.clone());
        if let Err(e) = save_state(&st) {
            st.process_rules = old;
            return fail(format!("进程规则保存失败：{e}"));
        }
        old
    };
    let _ = old;
    log(&app, format!("进程规则已保存（{} 条，所有分流模式生效）", b.process_rules.len())).await;
    if let Err(e) = restart_if_running(&app).await {
        warnings.push(format!("进程规则已保存，但核心重启失败：{e}"));
    }
    let mut v = json!({"processRules": b.process_rules});
    if !warnings.is_empty() {
        if let Some(o) = v.as_object_mut() {
            o.insert("warning".into(), json!(warnings.join("；")));
        }
    }
    ok(v)
}

// ---------- 规则集订阅与进程/前置端点（2.5.0）----------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RulesetBody {
    name: String,
    url: String,
    #[serde(default)]
    interval_hours: u32,
}

fn validate_ruleset_body(b: &RulesetBody) -> Result<(), String> {
    if let Err(e) = hapfq_core::ruleset::valid_ruleset_name(&b.name) {
        return Err(e);
    }
    let url = b.url.trim();
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("规则集地址须为 http(s) 链接".into());
    }
    if ![0u32, 6, 12, 24, 72].contains(&b.interval_hours) {
        return Err("更新间隔只支持 6/12/24/72 小时或仅手动（0）".into());
    }
    Ok(())
}

async fn get_rulesets(AxState(app): AxState<Shared>) -> Response {
    let resolved = resolved_rulesets(&app).await;
    let st = app.state.lock().await;
    let list: Vec<Value> = st
        .rulesets
        .iter()
        .map(|r| {
            let rs = resolved.iter().find(|x| x.name == r.name);
            json!({
                "name": r.name, "url": r.url, "intervalHours": r.interval_hours,
                "format": r.format, "updatedAt": r.updated_at, "entryCount": r.entry_count,
                "lastError": r.last_error,
                "unsupported": rs.map(|x| x.unsupported).unwrap_or(0),
                "xrayDropped": rs.map(|x| x.xray_dropped).unwrap_or(0),
                "warning": rs.map(|x| x.warning.clone()).unwrap_or_default(),
                "entriesError": rs.map(|x| x.entries_error.clone()).unwrap_or_default(),
            })
        })
        .collect();
    ok(json!({"rulesets": list}))
}

async fn post_ruleset(AxState(app): AxState<Shared>, Json(b): Json<RulesetBody>) -> Response {
    if let Err(e) = validate_ruleset_body(&b) {
        return fail(e);
    }
    {
        let mut st = app.state.lock().await;
        if st.rulesets.iter().any(|r| r.name == b.name) {
            return fail(format!("规则集「{}」已存在", b.name));
        }
        st.rulesets.push(hapfq_core::ruleset::RulesetSub {
            name: b.name.clone(),
            url: b.url.trim().to_string(),
            interval_hours: b.interval_hours,
            ..Default::default()
        });
        let _ = save_state(&st);
    }
    log(&app, format!("规则集 {} 已添加，开始首次更新", b.name)).await;
    // 首次更新同步完成：失败也保留订阅（状态里有错误，可改地址后重试）
    match update_ruleset(&app, &b.name).await {
        Ok(out) => ok(json!({"name": b.name, "format": out.format, "entryCount": out.entry_count, "note": out.note})),
        Err(e) => ok(json!({"name": b.name, "firstUpdateError": e})),
    }
}

async fn put_ruleset(AxState(app): AxState<Shared>, Json(b): Json<RulesetBody>) -> Response {
    if let Err(e) = validate_ruleset_body(&b) {
        return fail(e);
    }
    let url_changed = {
        let mut st = app.state.lock().await;
        let Some(sub) = st.rulesets.iter_mut().find(|r| r.name == b.name) else {
            return fail(format!("规则集 {} 不存在", b.name));
        };
        let changed = sub.url != b.url.trim();
        sub.url = b.url.trim().to_string();
        sub.interval_hours = b.interval_hours;
        let _ = save_state(&st);
        changed
    };
    if url_changed {
        match update_ruleset(&app, &b.name).await {
            Ok(out) => return ok(json!({"name": b.name, "format": out.format, "entryCount": out.entry_count, "note": out.note})),
            Err(e) => return ok(json!({"name": b.name, "updateError": e})),
        }
    }
    ok(json!({"name": b.name}))
}

#[derive(Deserialize)]
struct RulesetNameBody {
    name: String,
}

/// 删除规则集：被任一规则文本引用时拦截并指出引用处（哪份文本第几行）。
async fn delete_ruleset(AxState(app): AxState<Shared>, Json(b): Json<RulesetNameBody>) -> Response {
    let mut st = app.state.lock().await;
    if !st.rulesets.iter().any(|r| r.name == b.name) {
        return fail(format!("规则集 {} 不存在", b.name));
    }
    let mut refs: Vec<String> = Vec::new();
    for (label, text) in [("当前生效规则", &st.rules_text), ("自定义规则文本", &st.custom_rules_text)] {
        for (i, line) in text.lines().enumerate() {
            let t = line.trim();
            if t.starts_with('#') {
                continue;
            }
            if let Some(rest) = t.strip_prefix("ruleset:") {
                let name_part = rest.split("->").next().unwrap_or("").trim();
                if name_part == b.name {
                    refs.push(format!("{label}第 {} 行", i + 1));
                }
            }
        }
    }
    if !refs.is_empty() {
        return fail(format!("规则集「{}」正被引用（{}），请先删除对应 ruleset: 规则行再删除规则集", b.name, refs.join("、")));
    }
    st.rulesets.retain(|r| r.name != b.name);
    let _ = save_state(&st);
    drop(st);
    let _ = std::fs::remove_file(ruleset_srs_path(&b.name));
    let _ = std::fs::remove_file(ruleset_json_path(&b.name));
    let _ = std::fs::remove_file(ruleset_txt_path(&b.name));
    log(&app, format!("规则集 {} 已删除", b.name)).await;
    ok(json!({"name": b.name}))
}

async fn post_ruleset_update(AxState(app): AxState<Shared>, Json(b): Json<RulesetNameBody>) -> Response {
    match update_ruleset(&app, &b.name).await {
        Ok(out) => ok(json!({"name": b.name, "format": out.format, "entryCount": out.entry_count, "changed": out.changed, "note": out.note})),
        Err(e) => fail(e),
    }
}

/// 本机运行进程名枚举（进程规则选择器）：macOS/Linux ps、Windows tasklist。
/// 枚举失败返回空列表 + error 说明，前端降级为纯手动输入并明说。
async fn get_processes(AxState(app): AxState<Shared>) -> Response {
    let _ = &app;
    let (names, source, error) = enumerate_processes().await;
    ok(json!({"processes": names, "source": source, "error": error}))
}

async fn enumerate_processes() -> (Vec<String>, String, String) {
    #[cfg(target_os = "windows")]
    {
        match run_tool(&["tasklist", "/FO", "CSV", "/NH"], Duration::from_secs(10)).await {
            Ok(out) => (hapfq_core::process::parse_tasklist_csv(&out), "tasklist".into(), String::new()),
            Err(e) => (Vec::new(), "tasklist".into(), format!("进程枚举失败: {e}")),
        }
    }
    #[cfg(target_os = "macos")]
    {
        match run_tool(&["ps", "-axo", "comm="], Duration::from_secs(10)).await {
            Ok(out) => (hapfq_core::process::parse_ps_output(&out), "ps".into(), String::new()),
            Err(e) => (Vec::new(), "ps".into(), format!("进程枚举失败: {e}")),
        }
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        match run_tool(&["ps", "-eo", "comm="], Duration::from_secs(10)).await {
            Ok(out) => (hapfq_core::process::parse_ps_output(&out), "ps".into(), String::new()),
            Err(e) => (Vec::new(), "ps".into(), format!("进程枚举失败: {e}")),
        }
    }
}

#[derive(Deserialize)]
struct DialerBody {
    locator: String,
    /// ""=清除前置；"node:<identity>"/"auto:sub:N"/"auto:grp:N" 引用编码；
    /// 或目标节点/自动组的 locator（服务端转成引用编码）
    dialer: String,
}

/// 设置/清除前置节点（链式代理，2.5.0）：locator 可为节点或自动组。
/// 校验：目标存在、自引用/环路拒绝（报路径）；应用后若当前连接的链路
/// 无法构建则回滚。保存后核心在跑则重载（走既有重启路径）。
async fn put_node_dialer(AxState(app): AxState<Shared>, Json(b): Json<DialerBody>) -> Response {
    let locator = b.locator.trim().to_string();
    let dialer_raw = b.dialer.trim().to_string();
    let mut st = app.state.lock().await;
    // dialer 归一为引用编码：locator 形态（server:/sub:/auto:）转实体键
    let dialer_ref = if dialer_raw.is_empty() || dialer_raw.starts_with("node:") {
        dialer_raw.clone()
    } else if dialer_raw.starts_with("auto:") {
        hapfq_core::chain::normalize_auto_locator(&dialer_raw)
    } else {
        match hapfq_core::chain::entity_key_of_locator(&st, &dialer_raw) {
            Ok(k) => k,
            Err(e) => return fail(e),
        }
    };
    if let Err(e) = hapfq_core::chain::validate_dialer_set(&st, &locator, &dialer_ref) {
        return fail(e);
    }
    // 暂存应用 → 复核当前连接链路可构建 → 失败回滚
    let backup_dialer: Option<(bool, String)> = if locator.starts_with("auto:") {
        let key = hapfq_core::chain::normalize_auto_locator(&locator);
        let old = st.auto_dialers.get(&key).cloned().unwrap_or_default();
        if dialer_ref.is_empty() {
            st.auto_dialers.remove(&key);
        } else {
            st.auto_dialers.insert(key, dialer_ref.clone());
        }
        Some((true, old))
    } else {
        let Some(identity) = st.identity_at(&locator) else {
            return fail(format!("节点 {locator} 不存在"));
        };
        let mut old = String::new();
        let mut applied = false;
        let mut apply_to = |n: &mut Node| {
            if n.identity_key() == identity {
                old = n.dialer.clone();
                n.dialer = dialer_ref.clone();
                applied = true;
            }
        };
        for n in st.servers.iter_mut() {
            apply_to(n);
        }
        for sub in st.subscriptions.iter_mut() {
            for n in sub.servers.iter_mut() {
                apply_to(n);
            }
        }
        if !applied {
            return fail(format!("节点 {locator} 不存在"));
        }
        Some((false, old))
    };
    if let Some(conn) = st.connected.clone() {
        if let Err(e) = hapfq_core::chain::build_chain_graph(&st, &conn) {
            // 回滚
            if let Some((is_auto, old)) = backup_dialer {
                if is_auto {
                    let key = hapfq_core::chain::normalize_auto_locator(&locator);
                    if old.is_empty() {
                        st.auto_dialers.remove(&key);
                    } else {
                        st.auto_dialers.insert(key, old);
                    }
                } else {
                    let identity = st.identity_at(&locator);
                    if let Some(identity) = identity {
                        for n in st.servers.iter_mut() {
                            if n.identity_key() == identity {
                                n.dialer = old.clone();
                            }
                        }
                        for sub in st.subscriptions.iter_mut() {
                            for n in sub.servers.iter_mut() {
                                if n.identity_key() == identity {
                                    n.dialer = old.clone();
                                }
                            }
                        }
                    }
                }
            }
            return fail(format!("设置后当前连接的链路无法构建，已取消本次设置: {e}"));
        }
    }
    let _ = save_state(&st);
    drop(st);
    let label = {
        let st = app.state.lock().await;
        let key = hapfq_core::chain::entity_key_of_locator(&st, &locator).unwrap_or_else(|_| locator.clone());
        hapfq_core::chain::chain_display_from_state(&st, &key)
    };
    log(&app, format!("前置节点已更新: {locator} -> {}", if dialer_ref.is_empty() { "（无）".into() } else { label.clone() })).await;
    let mut v = json!({"locator": locator, "dialer": dialer_ref, "chain": label});
    if let Err(e) = restart_if_running(&app).await {
        if let Some(o) = v.as_object_mut() { o.insert("warning".into(), json!(format!("前置已保存，但核心重启失败（运行中核心仍是旧链路）：{e}"))); }
    }
    ok(v)
}

// ---------- 分流预设 / GFWList / Geo 与核心更新（1.2.0）----------

/// 数据目录里的元数据 JSON（更新时间、域名数等）：state 之外的最小改动落点，
/// 读不到或损坏一律当空对象，页面显示「尚未更新」。
fn read_meta(name: &str) -> Value {
    std::fs::read_to_string(data_dir().join(name))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}))
}

/// 写元数据 JSON（tmp+rename 原子写）：恢复意图在停机路径写，
/// 断电撕裂会让意图 JSON 损坏。返回是否落盘成功（3.0.5 M13：
/// 恢复意图/抑制标记等关键写凭返回值决定要不要明说失败）。
fn write_meta(name: &str, v: &Value) -> bool {
    let dir = data_dir();
    if std::fs::create_dir_all(&dir).is_err() {
        return false;
    }
    let tmp = dir.join(format!("{name}.tmp-hapfq"));
    if std::fs::write(&tmp, serde_json::to_string(v).unwrap_or_default()).is_ok() {
        return std::fs::rename(&tmp, dir.join(name)).is_ok();
    }
    false
}

/// 常量时间字节比较（3.0.5）：旧版明文密码比对用，长度不同直接 false
fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// 窗口回退状态置位并落盘（3.0.5 M22）：守护重启后回退状态不丢，
/// 浏览器页仍放行（回退期间托盘不再重拉窗口，丢状态会把浏览器
/// 重新锁死在提示页）
fn set_window_fallback(app: &Shared, on: bool) {
    app.window_fallback.store(on, std::sync::atomic::Ordering::SeqCst);
    write_meta("window-fallback.json", &json!({ "fallback": on, "at": now_secs() }));
}

/// 停已取出的旧核心并确认进程确实退出（3.0.5 M11）：stop 后轮询
/// 2 秒，仍活着再停一轮；仍活着返回 false，调用方不得在此基础
/// 上起新核心（双核心抢端口）。start_core_inner 持 core_op_lock，
/// 停核只能内联（stop_core 会重入死锁），故本函数只收已 take 的
/// CoreManager，不碰 app.core 锁。
async fn stop_taken_core_confirmed(old: &mut CoreManager) -> bool {
    old.stop().await;
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while old.running() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if old.running() {
        old.stop().await;
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        while old.running() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    !old.running()
}

/// 页面口迁移标记（3.0.5 M6）：改页面口重启守护前写
/// {from,to,at}；新守护 bind to 失败时回退 from 并回滚存储口，
/// bind 成功删标记。from=当前实际监听口，to=新存储口。
/// reset3025=true 表示标记由 3.0.25 一次性端口强制重置写入：
/// bind 回退时还要清掉重置完成标记，下次启动重试整组重置，
/// 不留「三口已重置、页面口回旧值」的半迁移态。
fn write_port_migrate_marker(from: u16, to: u16, reset3025: bool) -> bool {
    write_meta("port-migrate.json", &json!({ "from": from, "to": to, "at": now_secs(), "reset3025": reset3025 }))
}

fn read_port_migrate_marker() -> Option<(u16, u16)> {
    let v = read_meta("port-migrate.json");
    let from = v.get("from").and_then(|x| x.as_u64())? as u16;
    let to = v.get("to").and_then(|x| x.as_u64())? as u16;
    if from == 0 || to == 0 || from == to {
        return None;
    }
    Some((from, to))
}

fn read_port_migrate_marker_reset3025() -> bool {
    read_meta("port-migrate.json").get("reset3025").and_then(|x| x.as_bool()).unwrap_or(false)
}

fn clear_port_migrate_marker() {
    let _ = std::fs::remove_file(data_dir().join("port-migrate.json"));
}

/// bind 失败时的回退判定（纯函数，3.0.5 M6）：有迁移标记且当前
/// 要 bind 的口正是标记的 to（新口被占）→ 回退 from；其余不回退。
fn port_bind_fallback(marker: Option<(u16, u16)>, bind_port: u16) -> Option<u16> {
    match marker {
        Some((from, to)) if to == bind_port && from != bind_port => Some(from),
        _ => None,
    }
}

/// 端口在指定 IP 上能否绑定（3.0.5 M5）：预检与实际 bind 同 IP，
/// 局域网模式下 0.0.0.0 被占而 127.0.0.1 空闲时不再误放行
fn port_free_on(ip: &str, port: u16) -> bool {
    std::net::TcpListener::bind((ip, port)).is_ok()
}

/// 3.0.25 一次性端口强制重置判定（纯函数）：已完成→Done；
/// 四口已是目标值→AlreadyDefaults（只补完成标记）；目标新口
/// 任一被占→Blocked（不重置、不写标记，下次启动重试）；
/// 其余→Reset(目标端口)。与现存档值相同的目标口不预检
/// （可能是自家旧核心占着，值不变无风险）。
#[derive(Debug, PartialEq)]
enum PortsReset3025 {
    Done,
    AlreadyDefaults,
    Reset(Ports),
    Blocked(u16),
}

fn ports_reset_3025_decision(done: bool, ports: &Ports, env_override: bool, free: impl Fn(u16) -> bool) -> PortsReset3025 {
    if done {
        return PortsReset3025::Done;
    }
    let target = ports.force_reset_3025(env_override);
    if target == *ports {
        return PortsReset3025::AlreadyDefaults;
    }
    let current = [ports.ui_port, ports.socks5, ports.http, ports.http_with_pac];
    for p in [target.ui_port, target.socks5, target.http, target.http_with_pac] {
        if current.contains(&p) {
            continue;
        }
        if !free(p) {
            return PortsReset3025::Blocked(p);
        }
    }
    PortsReset3025::Reset(target)
}

/// 守护启动 bind 之前执行 3.0.25 一次性端口强制重置：存档四口
/// 无条件回 1949 系（自定义也覆盖），只做一次（ports_reset_3025
/// 落盘标记），之后用户改口照常保存。新口被占或落盘失败则整组
/// 不重置、按原存档口正常启动，绝不因重置起不来。
fn maybe_force_reset_ports_3025(st: &mut State, env_override: bool) {
    let bind_ip = if st.setting.allow_lan_ui { "0.0.0.0" } else { "127.0.0.1" };
    let decision = ports_reset_3025_decision(st.ports_reset_3025, &st.ports, env_override, |p| {
        if p == hapfq_core::setting::DEFAULT_UI_PORT && !env_override {
            port_free_on(bind_ip, p)
        } else {
            port_free(p)
        }
    });
    match decision {
        PortsReset3025::Done => {}
        PortsReset3025::AlreadyDefaults => {
            st.ports_reset_3025 = true;
            if let Err(e) = save_state(st) {
                st.ports_reset_3025 = false;
                append_daemon_log(&format!("[{}] hapfq 3.0.25 端口重置标记落盘失败: {e}（端口已是 1949 系，下次启动再补标记）", chrono_like()));
            }
        }
        PortsReset3025::Blocked(p) => {
            eprintln!("hapfq 3.0.25 端口强制重置跳过：新端口 {p} 已被其他程序占用，本次按原存档端口启动，下次启动重试");
            append_daemon_log(&format!("[{}] hapfq 3.0.25 端口强制重置跳过：新端口 {p} 被占用，未重置未写标记，下次启动重试", chrono_like()));
        }
        PortsReset3025::Reset(target) => {
            let old = st.ports.clone();
            let ui_changed = target.ui_port != old.ui_port;
            if ui_changed {
                // 先写迁移标记：新页面口 bind 时被抢占可回退旧口并清重置标记重试
                write_port_migrate_marker(old.ui_port, target.ui_port, true);
            }
            st.ports = target.clone();
            st.ports_reset_3025 = true;
            if let Err(e) = save_state(st) {
                st.ports = old;
                st.ports_reset_3025 = false;
                if ui_changed {
                    clear_port_migrate_marker();
                }
                eprintln!("hapfq 3.0.25 端口强制重置落盘失败: {e}，本次按原存档端口启动，下次启动重试");
                append_daemon_log(&format!("[{}] hapfq 3.0.25 端口强制重置落盘失败: {e}，已回滚，下次启动重试", chrono_like()));
                return;
            }
            append_daemon_log(&format!(
                "[{}] hapfq 3.0.25 端口强制重置完成：页面 {}->{}, SOCKS {}->{}, HTTP {}->{}, 规则 {}->{}（一次性，之后改口照常保存）",
                chrono_like(), old.ui_port, target.ui_port, old.socks5, target.socks5, old.http, target.http, old.http_with_pac, target.http_with_pac
            ));
        }
    }
}

/// 下载路线测速缓存（10 分钟有效；key 含镜像串+核心状态+代理配置，
/// 任一变化自动失效重测）
#[derive(Default)]
struct RouteProbeCache {
    key: String,
    at: Option<std::time::Instant>,
    at_secs: i64,
    probes: Vec<RouteProbe>,
}

/// 当前配置的镜像列表（解析 Setting.github_mirror；存量坏值按无镜像处理，不阻断下载）
async fn github_mirrors(app: &Shared) -> Vec<String> {
    let raw = app.state.lock().await.setting.github_mirror.clone();
    parse_github_mirrors(&raw).unwrap_or_default()
}

/// 是否配置了镜像（内容校验失败时决定要不要回退官方重下）
async fn has_mirrors(app: &Shared) -> bool {
    !github_mirrors(app).await.is_empty()
}

/// 镜像改写（含测试注入基址）：可镜像的 GitHub URL 走 apply_github_mirror；
/// 测试注入的 API 基址（HAPFQ_GITHUB_API_BASE 本地模拟服务）下的资产 URL 也允许改写，
/// 这样本地模拟服务能验证多镜像下载与回退；生产环境无此基址，不受影响。
fn mirror_rewrite_dl(url: &str, mirror: &str) -> Option<String> {
    if is_mirrorable_github_url(url) {
        return Some(apply_github_mirror(url, mirror));
    }
    if asset_extra_prefix().map(|p| url.starts_with(&p)).unwrap_or(false) {
        return Some(format!("{}/{}", mirror.trim_end_matches('/'), url));
    }
    None
}

/// 下载 URL 候选（多镜像）：按测速排序逐个镜像、最后官方兜底；
/// 不可镜像的 URL（API 检查等）只有官方一个。返回 (URL, 镜像名)，官方为 None。
fn mirror_candidates(url: &str, ranked: &[String]) -> Vec<(String, Option<String>)> {
    mirror_candidates_multi(url, ranked)
}

/// 测速探针目标 URL：geoip.dat 的 release 资产（range 取前 512KB 计时）。
/// 用 release 资产形态测速而非 raw 小文件：大文件下载（核心、Geo .dat）走的正是
/// releases/download 重定向链，64KB 小样本测不出镜像对大文件的吞吐与重定向支持，
/// 曾出现「测速最快、.dat 却下不完」。测试注入基址时用基址下的 probe.bin。
fn mirror_probe_url() -> String {
    if let Some(p) = asset_extra_prefix() {
        return format!("{}probe.bin", p);
    }
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat".to_string()
}

/// 对一条路线测速：range 请求取前 512KB，10 秒超时判不可用。
/// 返回 (耗时 ms, 吞吐 KB/s)；失败为 (None, None)。
async fn probe_one_route(url: &str, extra: &[String]) -> (Option<u64>, Option<u64>) {
    let mut args: Vec<String> = vec![
        "curl".into(), "-sS".into(), "-fL".into(), "--http1.1".into(),
        "--connect-timeout".into(), "5".into(), "--max-time".into(), "10".into(),
        "-r".into(), "0-524287".into(),
        "-o".into(), null_dev().into(),
        "-w".into(), "%{time_total} %{size_download}".into(),
    ];
    args.extend(win_curl_extra());
    args.extend(extra.iter().cloned());
    args.push(url.to_string());
    let refs: Vec<&str> = args.iter().map(|a| a.as_str()).collect();
    if let Ok(out) = run_tool(&refs, Duration::from_secs(13)).await {
        let mut it = out.split_whitespace();
        let secs: f64 = it.next().and_then(|s| s.parse().ok()).unwrap_or(0.0);
        let bytes: f64 = it.next().and_then(|s| s.parse().ok()).unwrap_or(0.0);
        if secs > 0.0 && bytes > 0.0 {
            let ms = (secs * 1000.0).round() as u64;
            let kbps = (bytes / secs / 1024.0).round() as u64;
            return (Some(ms.max(1)), Some(kbps));
        }
    }
    (None, None)
}

/// 空设备路径（curl -o 丢弃响应体用）
fn null_dev() -> &'static str {
    if cfg!(target_os = "windows") { "NUL" } else { "/dev/null" }
}

/// 路线测速缓存键：镜像串 + 代理路线可用性 + 代理参数指纹，
/// 任一变化（改镜像、核心启停、改端口/手动代理）都重测。
fn route_probe_key(mirrors: &[String], proxy_args: &Option<Vec<String>>) -> String {
    format!("{}|{}", mirrors.join(";"), proxy_args.as_ref().map(|a| a.join(" ")).unwrap_or_default())
}

/// 测速全部下载路线并写缓存（3.0.5）：每个镜像（直连传输）、代理路线
/// （可用时，经核心 SOCKS/手动代理打官方探针）、官方直连，同表测速。
/// 并发封顶 8。返回测速结果（镜像输入序 → 代理 → 直连）。
async fn probe_routes_now(app: &Shared) -> Vec<RouteProbe> {
    let mirrors = github_mirrors(app).await;
    let proxy_args = proxy_route_args(app).await;
    let target = mirror_probe_url();
    let direct_args = curl_proxy_args(None);
    // (id, kind, url, extra)
    let mut jobs: Vec<(String, RouteKind, String, Vec<String>)> = Vec::new();
    for m in &mirrors {
        if let Some(u) = mirror_rewrite_dl(&target, m) {
            jobs.push((m.clone(), RouteKind::Mirror, u, direct_args.clone()));
        }
    }
    if let Some(pa) = &proxy_args {
        jobs.push((ROUTE_PROXY_ID.to_string(), RouteKind::Proxy, target.clone(), pa.clone()));
    }
    jobs.push((ROUTE_DIRECT_ID.to_string(), RouteKind::Direct, target.clone(), direct_args));
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
    let mut handles = Vec::new();
    for (id, kind, url, extra) in jobs {
        let sem2 = sem.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem2.acquire().await.ok();
            let (ms, kbps) = probe_one_route(&url, &extra).await;
            RouteProbe { id, kind, ms, kbps }
        }));
    }
    let mut probes = Vec::new();
    for h in handles {
        if let Ok(p) = h.await {
            probes.push(p);
        }
    }
    // 保持默认序存缓存（排序由 rank_download_routes 做）
    let order = |p: &RouteProbe| match p.kind {
        RouteKind::Mirror => mirrors.iter().position(|m| m == &p.id).unwrap_or(usize::MAX),
        RouteKind::Proxy => mirrors.len(),
        RouteKind::Direct => mirrors.len() + 1,
    };
    probes.sort_by_key(order);
    {
        let mut cache = app.route_probe.lock().await;
        cache.key = route_probe_key(&mirrors, &proxy_args);
        cache.at = Some(std::time::Instant::now());
        cache.at_secs = now_secs();
        cache.probes = probes.clone();
    }
    let mode = app.state.lock().await.setting.normalized_download_route_mode();
    let ranked = rank_download_routes(mode, &mirrors, &probes, proxy_args.is_some());
    let desc: Vec<String> = probes
        .iter()
        .map(|p| match (p.ms, p.kbps) {
            (Some(ms), Some(k)) => format!("{} {ms}ms {k}KB/s", route_display_label(&p.id)),
            _ => format!("{} 不可用", route_display_label(&p.id)),
        })
        .collect();
    let ranked_labels: Vec<String> = ranked.iter().map(|id| route_display_label(id)).collect();
    log(app, format!("下载路线测速完成：{}；下载顺序 {}", desc.join("；"), ranked_labels.join(" -> "))).await;
    probes
}

/// 按当前下载路线模式排序的路线 id（下载尝试顺序）：缓存 10 分钟内复用，
/// 过期或配置变化时先测速再排序。direct 模式不测速、只有直连一条。
async fn ranked_route_ids(app: &Shared) -> Vec<String> {
    let (mode, mirrors) = {
        let st = app.state.lock().await;
        (st.setting.normalized_download_route_mode(), parse_github_mirrors(&st.setting.github_mirror).unwrap_or_default())
    };
    if mode == "direct" {
        return vec![ROUTE_DIRECT_ID.to_string()];
    }
    let proxy_args = proxy_route_args(app).await;
    let key = route_probe_key(&mirrors, &proxy_args);
    {
        let cache = app.route_probe.lock().await;
        let fresh = cache.key == key && cache.at.map(|t| t.elapsed() < Duration::from_secs(600)).unwrap_or(false);
        if fresh {
            return rank_download_routes(mode, &mirrors, &cache.probes, proxy_args.is_some());
        }
    }
    let probes = probe_routes_now(app).await;
    rank_download_routes(mode, &mirrors, &probes, proxy_args.is_some())
}

/// 一条可执行的下载路线：目标 URL + curl 代理参数 + 展示名。
#[derive(Clone, Debug, PartialEq)]
struct DlRoute {
    id: String,
    label: String,
    url: String,
    extra: Vec<String>,
}

/// 路线 id 列表 → 可执行路线（纯函数）：镜像路线改写 URL（不可镜像的
/// URL 或 use_mirror=false 时跳过镜像）、代理路线用官方 URL+代理参数
/// （proxy_args 为 None 时跳过）、直连用官方 URL+直连参数。
/// 结果为空时兜底一条官方直连，保证下载永远有路可试。
fn routes_for_url(url: &str, ranked_ids: &[String], proxy_args: Option<&[String]>, use_mirror: bool) -> Vec<DlRoute> {
    let mut out: Vec<DlRoute> = Vec::new();
    for id in ranked_ids {
        match id.as_str() {
            ROUTE_PROXY_ID => {
                if let Some(pa) = proxy_args {
                    out.push(DlRoute { id: id.clone(), label: route_display_label(id), url: url.to_string(), extra: pa.to_vec() });
                }
            }
            ROUTE_DIRECT_ID => {
                out.push(DlRoute { id: id.clone(), label: route_display_label(id), url: url.to_string(), extra: curl_proxy_args(None) });
            }
            mirror => {
                if use_mirror {
                    if let Some(u) = mirror_rewrite_dl(url, mirror) {
                        out.push(DlRoute { id: id.clone(), label: route_display_label(id), url: u, extra: curl_proxy_args(None) });
                    }
                }
            }
        }
    }
    if out.is_empty() {
        out.push(DlRoute { id: ROUTE_DIRECT_ID.to_string(), label: route_display_label(ROUTE_DIRECT_ID), url: url.to_string(), extra: curl_proxy_args(None) });
    }
    out
}

/// 为目标 URL 构建按下载路线模式排序的执行路线（全部下载共用：
/// 本体更新、核心、Geo、规则集、GFWList 同一路线选择）。
async fn build_download_routes(app: &Shared, url: &str, use_mirror: bool) -> Vec<DlRoute> {
    let ranked = ranked_route_ids(app).await;
    let proxy_args = proxy_route_args(app).await;
    routes_for_url(url, &ranked, proxy_args.as_deref(), use_mirror)
}

/// 通用文件下载：按下载路线模式排序逐条路线尝试，curl -fL 落临时文件后改名，
/// 避免半截文件被当成品。timeout_secs 为单条路线上限。
async fn download_file(app: &Shared, url: &str, dest: &std::path::Path, timeout_secs: u64) -> Result<u64, String> {
    download_file_opts(app, url, dest, timeout_secs, true).await
}

/// download_file 的可选镜像版：use_mirror=false 时只走官方地址
/// （调用方内容校验失败后回退官方重下时用）。
async fn download_file_opts(app: &Shared, url: &str, dest: &std::path::Path, timeout_secs: u64, use_mirror: bool) -> Result<u64, String> {
    download_file_opts_via(app, url, dest, timeout_secs, use_mirror).await.map(|(size, _)| size)
}

/// 同 download_file_opts，另返回实际命中的路线展示名（镜像地址 /
/// 代理 → GitHub 官方 / 官方直连），供进度展示与日志核对。
/// 路线按下载路线模式排序逐条尝试（3.0.5），失败换下一条。
async fn download_file_opts_via(app: &Shared, url: &str, dest: &std::path::Path, timeout_secs: u64, use_mirror: bool) -> Result<(u64, String), String> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {e}"))?;
    }
    let tmp = dest.with_extension("dl-tmp");
    let routes = build_download_routes(app, url, use_mirror).await;
    let mut errs: Vec<String> = Vec::new();
    for (ri, route) in routes.iter().enumerate() {
        if ri > 0 {
            log(app, format!("上一条路线下载失败，换路线 {} 重试: {url}", route.label)).await;
        }
        // 速度下限：30 秒内平均低于 10KB/s 判死换路线，死路线不再烧满 --max-time
        // --max-filesize 512MB 兜底：异常大响应不撑爆磁盘（3.0.5）
        let mut args: Vec<String> = vec!["curl".into(), "-sS".into(), "-fL".into(), "--connect-timeout".into(), "15".into(), "--http1.1".into(), "--max-time".into(), timeout_secs.to_string(), "--max-filesize".into(), "536870912".into(), "--speed-limit".into(), "10240".into(), "--speed-time".into(), "30".into()];
        args.extend(win_curl_extra());
        args.extend(route.extra.iter().cloned());
        args.push("-o".into());
        args.push(tmp.to_string_lossy().to_string());
        args.push(route.url.clone());
        let refs: Vec<&str> = args.iter().map(|a| a.as_str()).collect();
        match run_tool(&refs, Duration::from_secs(timeout_secs + 30)).await {
            Ok(_) => {
                let size = file_size(&tmp);
                if size == 0 {
                    errs.push(format!("{}: 下载结果为空", route.label));
                    continue;
                }
                if let Err(e) = std::fs::rename(&tmp, dest) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(format!("保存下载文件失败: {e}"));
                }
                log(app, format!("download ok via {}: {url} ({size} B)", route.label)).await;
                return Ok((size, route.label.clone()));
            }
            Err(e) => errs.push(format!("{}: {e}", route.label)),
        }
    }
    let _ = std::fs::remove_file(&tmp);
    Err(errs.join("; "))
}

// ---------- 大文件续传下载（Geo .dat 等） ----------
// 背景：geoip.dat 约 16.6MB、geosite.dat 约 11.8MB（2026-12-18 实测），旧路径
// 每条路线 180 秒上限且不续传：镜像以 15KB/s 涓流时速度下限（30 秒 <10KB/s）
// 不触发、180 秒上限先到，换路线从零再来，大文件永远下不完。
// 新路径：HEAD 拿总大小 -> curl -C - 跨路线续传（同总大小才续，防不同构建混拼）
// -> 停滞看门狗（启动 15 秒宽限后，10 秒无新增字节判死换路线，保留已下部分）
// -> 进度经 mpsc 回报（已下载/总大小/当前来源）。校验门不在此层（调用方照旧）。

/// 从 curl -I 输出取最后一个 Content-Length（重定向链以最终响应为准）。
fn parse_last_content_length(headers: &str) -> Option<u64> {
    let mut found = None;
    for line in headers.lines() {
        let t = line.trim();
        // 镜像可能返回含多字节 UTF-8 的头行：固定字节切片会 panic，改安全取片
        if t.len() > 15 && t.get(..15).is_some_and(|h| h.eq_ignore_ascii_case("content-length:")) {
            if let Ok(n) = t[15..].trim().parse::<u64>() {
                found = Some(n);
            }
        }
    }
    found
}

#[derive(Debug, PartialEq)]
enum ResumeAction {
    /// 无已下部分，正常下载
    Fresh,
    /// 已下部分可续（同候选，或总大小一致）
    Resume,
    /// 已下部分已达总大小，直接完成
    Complete,
    /// 已下部分来源总大小不一致（疑似不同构建），丢弃重下
    Discard,
}

fn resume_action(tmp_size: u64, tmp_total: Option<u64>, same_candidate: bool, cand_total: Option<u64>) -> ResumeAction {
    if tmp_size == 0 {
        return ResumeAction::Fresh;
    }
    if let Some(t) = cand_total {
        if tmp_size >= t {
            return if same_candidate || tmp_total == Some(t) { ResumeAction::Complete } else { ResumeAction::Discard };
        }
    }
    if same_candidate {
        return ResumeAction::Resume;
    }
    match (tmp_total, cand_total) {
        (Some(a), Some(b)) if a == b => ResumeAction::Resume,
        _ => ResumeAction::Discard,
    }
}

/// 停滞看门狗：启动后 15 秒宽限（连接/重定向），之后 10 秒无新增字节判死。
struct StallWatch {
    started_ms: u64,
    last_growth_ms: u64,
    last_size: u64,
}

impl StallWatch {
    fn new(now_ms: u64, start_size: u64) -> Self {
        Self { started_ms: now_ms, last_growth_ms: now_ms, last_size: start_size }
    }
    /// 观察当前文件大小；返回 true 表示应杀掉本条路线换下一条。
    fn observe(&mut self, now_ms: u64, size: u64) -> bool {
        if size > self.last_size {
            self.last_size = size;
            self.last_growth_ms = now_ms;
        }
        now_ms.saturating_sub(self.started_ms) > 15_000 && now_ms.saturating_sub(self.last_growth_ms) > 10_000
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// HEAD 拿总大小（跟随重定向，取最终 Content-Length）；失败返回 None（不阻断下载）。
async fn head_content_length(url: &str, extra: &[String]) -> Option<u64> {
    let mut args: Vec<String> = vec!["curl".into(), "-sSIL".into(), "--http1.1".into(), "--connect-timeout".into(), "10".into(), "--max-time".into(), "20".into()];
    args.extend(win_curl_extra());
    args.extend(extra.iter().cloned());
    args.push(url.to_string());
    let refs: Vec<&str> = args.iter().map(|a| a.as_str()).collect();
    let out = run_tool(&refs, Duration::from_secs(25)).await.ok()?;
    parse_last_content_length(&out)
}

/// Geo .dat 的 jsDelivr 备用来源（Loyalsoldier 的 release 分支，CDN 直达不经
/// releases 重定向链）。注意：jsDelivr 对 GitHub 文件有 20MB 上限，.dat 超限时
/// 该候选会失败并自动落到下一候选；@release 分支可能比 latest release 落后一个
/// 构建，内容仍经调用方校验门（大小 + 真核心解析）把关。
fn geo_jsdelivr_url(name: &str) -> Option<String> {
    match name {
        "geoip.dat" | "geosite.dat" => Some(format!("https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/{name}")),
        _ => None,
    }
}

/// 大文件续传下载：路线按下载路线模式排序逐条尝试（3.0.5），
/// extra_candidates（如 jsDelivr）作为直连路线插在官方直连之前。
/// 停滞看门狗触发或路线失败时换下一条并续传（总大小一致才续）。
/// 进度经 progress 通道回报 (已下载, 总大小, 路线)。返回 (大小, 命中路线)。
async fn download_file_resumable(
    app: &Shared,
    url: &str,
    dest: &std::path::Path,
    extra_candidates: &[(String, String)],
    use_mirror: bool,
    progress: Option<tokio::sync::mpsc::UnboundedSender<(u64, u64, String)>>,
) -> Result<(u64, String), String> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {e}"))?;
    }
    let tmp = dest.with_extension("dl-tmp");
    let err_file = dest.with_extension("dl-err");
    let mut routes = build_download_routes(app, url, use_mirror).await;
    // extra 候选（jsDelivr 等）插在官方直连之前
    if !extra_candidates.is_empty() {
        let pos = routes.iter().position(|r| r.id == ROUTE_DIRECT_ID).unwrap_or(routes.len());
        for (i, (u, label)) in extra_candidates.iter().enumerate() {
            routes.insert(pos + i, DlRoute { id: format!("extra:{label}"), label: label.clone(), url: u.clone(), extra: curl_proxy_args(None) });
        }
    }
    let mut errs: Vec<String> = Vec::new();
    let mut tmp_total: Option<u64> = None;
    let mut tmp_cand: Option<usize> = None;
    for (ci, route) in routes.iter().enumerate() {
        let cand_url = &route.url;
        let via = &route.label;
        let extra = &route.extra;
        // 本路线总大小：经本路线 HEAD 拿（失败不阻断，续传判定退化为同路线续）
        let cand_total = head_content_length(cand_url, extra).await;
        {
            let mut retried_fresh = false;
            loop {
                let tmp_size = file_size(&tmp);
                match resume_action(tmp_size, tmp_total, tmp_cand == Some(ci), cand_total) {
                    ResumeAction::Complete => {
                        let size = tmp_size;
                        if let Err(e) = std::fs::rename(&tmp, dest) {
                            let _ = std::fs::remove_file(&tmp);
                            return Err(format!("保存下载文件失败: {e}"));
                        }
                        log(app, format!("download ok via {via}（续传已完整）: {url} ({size} B)")).await;
                        return Ok((size, via.clone()));
                    }
                    ResumeAction::Discard => {
                        let _ = std::fs::remove_file(&tmp);
                        tmp_total = cand_total;
                        tmp_cand = Some(ci);
                    }
                    ResumeAction::Fresh | ResumeAction::Resume => {
                        if tmp_total.is_none() {
                            tmp_total = cand_total;
                        }
                        tmp_cand = Some(ci);
                    }
                }
                let start_size = file_size(&tmp);
                let total = cand_total.unwrap_or(0);
                if let Some(tx) = &progress {
                    let _ = tx.send((start_size, total, via.clone()));
                }
                let mut args: Vec<String> = vec!["curl".into(), "-sS".into(), "-fL".into(), "--http1.1".into(), "--connect-timeout".into(), "15".into(), "--speed-limit".into(), "10240".into(), "--speed-time".into(), "30".into()];
                if start_size > 0 {
                    args.push("-C".into());
                    args.push("-".into());
                }
                args.extend(win_curl_extra());
                args.extend(extra.iter().cloned());
                args.push("-o".into());
                args.push(tmp.to_string_lossy().to_string());
                args.push(cand_url.clone());
                let err_out = std::fs::File::create(&err_file).ok();
                let mut cmd = tokio::process::Command::new(&args[0]);
                cmd.args(&args[1..]).stdout(std::process::Stdio::null()).kill_on_drop(true);
                hapfq_core::no_window_tokio(&mut cmd);
                if let Some(f) = err_out {
                    cmd.stderr(std::process::Stdio::from(f));
                }
                let mut child = match cmd.spawn() {
                    Ok(c) => c,
                    Err(e) => {
                        errs.push(format!("{via}: 启动 curl 失败: {e}"));
                        break;
                    }
                };
                let t0 = now_ms();
                let mut watch = StallWatch::new(t0, start_size);
                let mut last_sent = start_size;
                let outcome: Result<i32, String> = loop {
                    match child.try_wait() {
                        Ok(Some(st)) => break Ok(st.code().unwrap_or(-1)),
                        Ok(None) => {}
                        Err(e) => {
                            let _ = child.kill().await;
                            let _ = child.wait().await;
                            break Err(format!("等待 curl 失败: {e}"));
                        }
                    }
                    let size = file_size(&tmp);
                    if size != last_sent {
                        last_sent = size;
                        if let Some(tx) = &progress {
                            let _ = tx.send((size, total, via.clone()));
                        }
                    }
                    let now = now_ms();
                    if watch.observe(now, size) {
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                        break Err(format!("路线停滞（10 秒无新增数据，已下 {} B，保留续传）", size));
                    }
                    if now.saturating_sub(t0) > 900_000 {
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                        break Err("单条路线超过 900 秒上限".into());
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                };
                let size = file_size(&tmp);
                if let Some(tx) = &progress {
                    let _ = tx.send((size, total, via.clone()));
                }
                match outcome {
                    Ok(0) => {
                        if size == 0 {
                            errs.push(format!("{via}: 下载结果为空"));
                            break;
                        }
                        if total > 0 && size < total {
                            errs.push(format!("{via}: 文件不完整（{size}/{total} B），换路线续传"));
                            break;
                        }
                        if let Err(e) = std::fs::rename(&tmp, dest) {
                            let _ = std::fs::remove_file(&tmp);
                            return Err(format!("保存下载文件失败: {e}"));
                        }
                        log(app, format!("download ok via {via}: {url} ({size} B)")).await;
                        return Ok((size, via.clone()));
                    }
                    Ok(code) => {
                        let tail = std::fs::read_to_string(&err_file).unwrap_or_default();
                        let tail = tail.trim().chars().rev().take(160).collect::<String>().chars().rev().collect::<String>();
                        // 续传不被支持（33）或续传时服务器回 416（-f 下为 22）：删已下部分同路线重下一次
                        if start_size > 0 && (code == 33 || code == 22) && !retried_fresh {
                            retried_fresh = true;
                            let _ = std::fs::remove_file(&tmp);
                            tmp_total = cand_total;
                            log(app, format!("{via} 不支持续传或区间无效，已清除已下部分重下: {url}")).await;
                            continue;
                        }
                        errs.push(format!("{via}: {}（curl 退出码 {code}）{}", curl_exit_human(Some(code)), if tail.is_empty() { String::new() } else { format!(": {tail}") }));
                        break;
                    }
                    Err(e) => {
                        errs.push(format!("{via}: {e}"));
                        break;
                    }
                }
            }
        }
        if ci + 1 < routes.len() {
            log(app, format!("路线 {via} 失败，换下一条路线（已下 {} B 保留续传）: {url}", file_size(&tmp))).await;
        }
    }
    let _ = std::fs::remove_file(&tmp);
    let _ = std::fs::remove_file(&err_file);
    Err(errs.join("; "))
}

/// 通用文本抓取（GitHub API 等小响应）：curl 输出到 stdout。
/// 版本检查主路径不变（直连官方 API），直连失败回退代理路线（3.0.5）；
/// API 地址不走镜像（改写规则只认文件下载主机）。
async fn fetch_text_via_attempts(app: &Shared, url: &str) -> Result<String, String> {
    let attempts = api_attempts(app).await;
    let candidates = mirror_candidates(url, &github_mirrors(app).await);
    let mut errs: Vec<String> = Vec::new();
    for (ci, (cand_url, _)) in candidates.iter().enumerate() {
        if ci > 0 {
            log(app, format!("镜像抓取失败，已回退官方地址重试: {url}")).await;
        }
        for (label, extra) in &attempts {
            let mut args: Vec<String> = vec!["curl".into(), "-sS".into(), "-fL".into(), "--http1.1".into(), "--connect-timeout".into(), "10".into(), "--max-time".into(), "30".into(), "-H".into(), format!("User-Agent: hapfq/{VERSION}")];
            args.extend(win_curl_extra());
            args.extend(extra.iter().cloned());
            args.push(cand_url.clone());
            let refs: Vec<&str> = args.iter().map(|a| a.as_str()).collect();
            match run_tool(&refs, Duration::from_secs(40)).await {
                Ok(s) => return Ok(s),
                Err(e) => errs.push(format!("{label}: {e}")),
            }
        }
    }
    Err(errs.join("; "))
}

/// 切离自定义模式前把当前规则文本存进 custom_rules_text，
/// 之后切回「自定义」能原样恢复（预设/GFWList 覆盖不再丢用户规则）。
fn preserve_custom(st: &mut State) {
    if pac_is_custom(&st.setting.pac_mode) {
        st.custom_rules_text = st.rules_text.clone();
    }
}

/// 把预设模式应用到状态（纯状态迁移，便于单测）：写规则文本 + 记模式名。
/// mode=rules 走恢复路径：有存档的自定义文本就恢复它，没有则以当前文本为自定义种子。
/// 其余模式先 preserve_custom 保存自定义，再覆盖为预设文本。
fn apply_preset(st: &mut State, mode: &str) -> Result<String, String> {
    if mode == "rules" {
        let text = if st.custom_rules_text.trim().is_empty() {
            st.rules_text.clone()
        } else {
            st.custom_rules_text.clone()
        };
        parse_rules(&text)?;
        st.custom_rules_text = text.clone();
        st.rules_text = text.clone();
        st.setting.pac_mode = "rules".to_string();
        return Ok(text);
    }
    let text = preset_rules(mode).ok_or_else(|| format!("未知分流模式: {mode}（应为 whitelist/blacklist/gfwlist/global/rules）"))?;
    parse_rules(&text)?;
    preserve_custom(st);
    st.rules_text = text.clone();
    st.setting.pac_mode = mode.to_string();
    Ok(text)
}

/// 重置分流规则为当前模式的出厂预设（纯状态迁移，便于单测）：重置针对当前
/// 模式标签——预设模式恢复各自预设文本、模式不变、自定义存档不动；自定义
/// 模式无预设，回出厂初始（白名单预设 + whitelist）并清自定义存档，之后点
/// 「自定义」以默认文本为种子，不把改乱的旧规则带回来。gfwlist 有缓存域名
/// 清单时由调用方传入清单生成的文本（与点 GFWList 预设按钮同口径），无缓存
/// 用预设兜底文本。规则集订阅与进程规则不在此列。
fn reset_rules_default(st: &mut State, gfwlist_cached: Option<String>) -> Result<String, String> {
    let (mut text, mode) = preset_for_mode(&st.setting.pac_mode);
    if mode == "gfwlist" {
        if let Some(cached) = gfwlist_cached {
            text = cached;
        }
    }
    parse_rules(&text)?;
    if pac_is_custom(&st.setting.pac_mode) {
        st.custom_rules_text.clear();
    }
    st.rules_text = text.clone();
    st.setting.pac_mode = mode.to_string();
    Ok(text)
}

#[derive(Deserialize)]
struct PresetBody {
    mode: String,
}

async fn put_rules_preset(AxState(app): AxState<Shared>, Json(b): Json<PresetBody>) -> Response {
    // 切到 GFWList 模式时优先用单独更新缓存的域名清单生成规则（无缓存走预设兜底文本）
    if b.mode == "gfwlist" {
        if let Some(domains) = gfwlist_cached_domains() {
            let text = gfwlist_rules_text(&domains);
            if parse_rules(&text).is_ok() {
                let save_err = {
                    let mut st = app.state.lock().await;
                    preserve_custom(&mut st);
                    st.rules_text = text.clone();
                    st.setting.pac_mode = "gfwlist".into();
                    save_state(&st).err()
                };
                log(&app, format!("分流模式切换为 gfwlist（用缓存域名清单 {} 个）", domains.len())).await;
                let mut v = json!({"rules": text, "mode": "gfwlist", "processRules": app.state.lock().await.process_rules.clone().unwrap_or_default()});
                let mut warns: Vec<String> = Vec::new();
                if let Some(e) = save_err {
                    warns.push(format!("模式已切换，但保存失败（重启后可能回退）：{e}"));
                }
                if let Err(e) = restart_if_running(&app).await {
                    warns.push(format!("模式已切换，但核心重启失败：{e}"));
                }
                if !warns.is_empty() {
                    if let Some(o) = v.as_object_mut() {
                        o.insert("warning".into(), json!(warns.join("；")));
                    }
                }
                return ok(v);
            }
        }
    }
    let (text, save_err) = {
        let mut st = app.state.lock().await;
        match apply_preset(&mut st, &b.mode) {
            Ok(t) => {
                let e = save_state(&st).err();
                (t, e)
            }
            Err(e) => return fail(e),
        }
    };
    log(&app, format!("分流模式切换为 {}", b.mode)).await;
    let mut v = json!({"rules": text, "mode": b.mode, "processRules": app.state.lock().await.process_rules.clone().unwrap_or_default()});
    let mut warns: Vec<String> = Vec::new();
    if let Some(e) = save_err {
        warns.push(format!("模式已切换，但保存失败（重启后可能回退）：{e}"));
    }
    if let Err(e) = restart_if_running(&app).await {
        warns.push(format!("模式已切换，但核心重启失败：{e}"));
    }
    if !warns.is_empty() {
        if let Some(o) = v.as_object_mut() {
            o.insert("warning".into(), json!(warns.join("；")));
        }
    }
    ok(v)
}

async fn post_rules_reset_default(AxState(app): AxState<Shared>) -> Response {
    let gfwlist_cached = gfwlist_cached_domains().map(|d| gfwlist_rules_text(&d));
    let (text, mode, save_err) = {
        let mut st = app.state.lock().await;
        match reset_rules_default(&mut st, gfwlist_cached) {
            Ok(t) => {
                let e = save_state(&st).err();
                (t, st.setting.pac_mode.clone(), e)
            }
            Err(e) => return fail(e),
        }
    };
    log(&app, format!("分流规则已重置为 {mode} 默认预设")).await;
    let mut v = json!({"rules": text, "mode": mode, "processRules": app.state.lock().await.process_rules.clone().unwrap_or_default()});
    let mut warns: Vec<String> = Vec::new();
    if let Some(e) = save_err {
        warns.push(format!("规则已重置，但保存失败（重启后可能回退）：{e}"));
    }
    if let Err(e) = restart_if_running(&app).await {
        warns.push(format!("规则已重置，但核心重启失败：{e}"));
    }
    if !warns.is_empty() {
        if let Some(o) = v.as_object_mut() {
            o.insert("warning".into(), json!(warns.join("；")));
        }
    }
    ok(v)
}

const GFWLIST_URL: &str = "https://raw.githubusercontent.com/gfwlist/gfwlist/master/gfwlist.txt";
const GFWLIST_MAX_DOMAINS: usize = 20000;

/// 从一行 GFWList 规则提取域名：||domain^、|http://domain/...、.domain、*.domain 等；
/// @@ 白名单、! 注释、[ 头、/正则/ 返回 None（由调用方计数）。
fn gfwlist_extract_domain(line: &str) -> Option<String> {
    let s = line.trim();
    if s.is_empty() || s.starts_with('!') || s.starts_with('[') || s.starts_with("@@") || s.starts_with('/') {
        return None;
    }
    let s = s.strip_prefix("||").or_else(|| s.strip_prefix('|')).unwrap_or(s);
    let s = match s.split_once("://") {
        Some((_, rest)) => rest,
        None => s,
    };
    let s = s.trim_start_matches("*.");
    let end = s.find(['/', '^', '*', ':', '?', '#', ' ']).unwrap_or(s.len());
    let host = s[..end].trim().trim_start_matches("*.").trim_start_matches('.').to_ascii_lowercase();
    if host.is_empty() || !host.contains('.') || host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    if !host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
        return None;
    }
    if host.starts_with('.') || host.ends_with('.') || host.split('.').any(|l| l.is_empty() || l.starts_with('-') || l.ends_with('-')) {
        return None;
    }
    Some(host)
}

struct GfwlistParsed {
    domains: Vec<String>,
    skipped_whitelist: usize,
    skipped_other: usize,
    /// 超上限被截断的域名数（3.0.5：截断明说，不静默丢）
    truncated: usize,
}

/// 解析解码后的 GFWList 全文：提取域名、去重排序、封顶。
fn parse_gfwlist(text: &str) -> GfwlistParsed {
    let mut set = std::collections::BTreeSet::new();
    let mut skipped_whitelist = 0usize;
    let mut skipped_other = 0usize;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("@@") {
            skipped_whitelist += 1;
            continue;
        }
        match gfwlist_extract_domain(t) {
            Some(d) => {
                set.insert(d);
            }
            None => {
                if !t.is_empty() && !t.starts_with('!') && !t.starts_with('[') {
                    skipped_other += 1;
                }
            }
        }
    }
    let mut domains: Vec<String> = set.into_iter().collect();
    let truncated = domains.len().saturating_sub(GFWLIST_MAX_DOMAINS);
    domains.truncate(GFWLIST_MAX_DOMAINS);
    GfwlistParsed { domains, skipped_whitelist, skipped_other, truncated }
}

fn gfwlist_rules_text(domains: &[String]) -> String {
    let mut s = format!("# GFWList 自动生成（域名 {} 个）；手动编辑保存后转为自定义模式\ngeoip:private -> direct\ngeosite:category-ads-all -> block\n", domains.len());
    for d in domains {
        s.push_str(&format!("suffix:{d} -> proxy\n"));
    }
    s.push_str("default -> direct\n");
    s
}

/// GFWList 域名缓存（单独更新时落盘；切到 GFWList 模式时优先用缓存生成规则，
/// 这样在更新页单独刷新 GFWList 不必先切换分流模式）
fn gfwlist_cached_domains() -> Option<Vec<String>> {
    let v = read_meta("gfwlist-domains.json");
    let arr = v.get("domains")?.as_array()?;
    let domains: Vec<String> = arr.iter().filter_map(|d| d.as_str().map(|s| s.to_string())).collect();
    if domains.is_empty() { None } else { Some(domains) }
}

/// 下载 GFWList 并缓存域名：成功返回 (域名数, 跳过白名单数, 跳过其他数, 是否已应用为当前规则)。
/// apply=true（分流页按钮）或当前已是 gfwlist 模式时立即应用为当前规则；
/// apply=false（更新页单独更新）且不在 gfwlist 模式时只刷新缓存，不擅自切换用户分流模式。
async fn update_gfwlist(app: &Shared, apply: bool) -> Result<(usize, usize, usize, bool), String> {
    let tmp = data_dir().join(".gfwlist-dl.txt");
    download_file(app, GFWLIST_URL, &tmp, 120).await?;
    let raw = std::fs::read_to_string(&tmp).map_err(|e| format!("读取 GFWList 失败: {e}"))?;
    let _ = std::fs::remove_file(&tmp);
    // gfwlist.txt 是整份 base64；解码失败则按明文处理（镜像站偶有明文版）
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    let decoded = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .decode(&compact)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or(raw)
    };
    let parsed = parse_gfwlist(&decoded);
    if parsed.domains.is_empty() {
        return Err("GFWList 解析后没有可用域名（下载内容可能异常）".into());
    }
    let text = gfwlist_rules_text(&parsed.domains);
    parse_rules(&text)?;
    let n = parsed.domains.len();
    write_meta("gfwlist-domains.json", &json!({"domains": parsed.domains}));
    let applied = {
        let mut st = app.state.lock().await;
        if apply || st.setting.pac_mode == "gfwlist" {
            preserve_custom(&mut st);
            st.rules_text = text;
            st.setting.pac_mode = "gfwlist".into();
            let _ = save_state(&st);
            true
        } else {
            false
        }
    };
    write_meta("gfwlist-meta.json", &json!({
        "updatedAt": now_secs(),
        "domainCount": n,
        "skippedWhitelist": parsed.skipped_whitelist,
        "skippedOther": parsed.skipped_other,
        "truncated": parsed.truncated,
    }));
    log(app, format!("GFWList 已更新：{n} 个域名（跳过白名单 {}、其他 {}{}{}）", parsed.skipped_whitelist, parsed.skipped_other, if parsed.truncated > 0 { format!("、超上限截断 {}", parsed.truncated) } else { String::new() }, if applied { "" } else { "；仅刷新缓存，未切换分流模式" })).await;
    if applied {
        if let Err(e) = restart_if_running(app).await {
            log(app, format!("warning: GFWList 已应用，但核心重启失败（运行中核心仍是旧规则）：{e}")).await;
        }
    }
    Ok((n, parsed.skipped_whitelist, parsed.skipped_other, applied))
}

async fn post_gfwlist_update(AxState(app): AxState<Shared>, body: axum::body::Bytes) -> Response {
    // body 可选：{"switchMode":false} 表示只刷新缓存（更新页单独更新）；
    // 无 body（分流页按钮）按旧语义立即应用
    let apply = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|v| v.get("switchMode").and_then(|b| b.as_bool()))
        .unwrap_or(true);
    match update_gfwlist(&app, apply).await {
        Ok((n, wl, other, applied)) => ok(json!({
            "domainCount": n,
            "skippedWhitelist": wl,
            "skippedOther": other,
            "updatedAt": now_secs(),
            "applied": applied,
            "mode": "gfwlist",
        })),
        Err(e) => fail(format!("GFWList 更新失败: {e}")),
    }
}

/// GFWList 自动更新：与订阅自动更新同节奏（每分钟检查），仅 gfwlist 模式下执行。
async fn gfwlist_auto_update_loop(app: Shared) {
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let due = {
            let st = app.state.lock().await;
            let enabled = st.setting.pac_mode == "gfwlist"
                && st.setting.pac_auto_update_mode == "autoUpdate"
                && st.setting.pac_auto_update_interval_hour > 0;
            if !enabled {
                false
            } else {
                let last = read_meta("gfwlist-meta.json").get("updatedAt").and_then(|v| v.as_i64()).unwrap_or(0);
                now_secs() - last >= st.setting.pac_auto_update_interval_hour * 3600
            }
        };
        if due {
            // 失败退避 1 小时（与订阅自动更新同理，防故障源每分钟重试刷日志）
            let last_fail = read_meta("gfwlist-meta.json").get("lastFailAt").and_then(|v| v.as_i64()).unwrap_or(0);
            if now_secs() - last_fail >= 3600 {
                match update_gfwlist(&app, true).await {
                    Ok((n, _, _, _)) => log(&app, format!("auto-update GFWList: {n} domains")).await,
                    Err(e) => {
                        let mut meta = read_meta("gfwlist-meta.json");
                        meta["lastFailAt"] = json!(now_secs());
                        write_meta("gfwlist-meta.json", &meta);
                        log(&app, format!("auto-update GFWList failed: {e}（1 小时后重试）")).await;
                    }
                }
            }
        }
    }
}

/// Geo 真核心校验门（Xray）：用待验目录里的 .dat 跑一次 `xray run -test`，
/// 配置引用 geosite:cn / geolocation-!cn / geoip:cn 三个类别，.dat 损坏或类别缺失都会被拦下。
/// 本机没有 Xray 二进制时跳过该门（只剩大小校验）。
async fn geo_xray_gate(app: &Shared, dl_dir: &std::path::Path) -> Result<(), String> {
    let setting = app.state.lock().await.setting.clone();
    let Some(xray) = find_xray(&setting) else { return Ok(()) };
    let cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1", "port": 18080, "protocol": "socks", "settings": {"udp": true}}],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIP", "finalRules": [{"action": "allow"}]}},
            {"tag": "block", "protocol": "blackhole"}
        ],
        "routing": {"domainStrategy": "AsIs", "rules": [
            {"type": "field", "domain": ["geosite:cn"], "outboundTag": "direct"},
            {"type": "field", "domain": ["geosite:geolocation-!cn"], "outboundTag": "block"},
            {"type": "field", "ip": ["geoip:cn"], "outboundTag": "direct"}
        ]}
    });
    let cfg_path = dl_dir.join(".xray-gate.json");
    std::fs::write(&cfg_path, cfg.to_string()).map_err(|e| format!("写 Xray 校验配置失败: {e}"))?;
    let xray_s = xray.to_string_lossy().to_string();
    let cfg_s = cfg_path.to_string_lossy().to_string();
    let asset = dl_dir.to_string_lossy().to_string();
    run_tool_env(&[&xray_s, "run", "-test", "-c", &cfg_s], &[("XRAY_LOCATION_ASSET", &asset)], Duration::from_secs(30))
        .await
        .map(|_| ())
        .map_err(|e| format!("新 Geo 数据未通过 Xray 真核心校验: {e}"))
}

/// Geo 真核心校验门（sing-box）：三个 .srs 以 local rule_set 引用跑 `sing-box check`，
/// 魔数对但内容残缺的 .srs 会在这里被拦下。本机没有 sing-box 二进制时跳过该门。
async fn geo_singbox_gate(dl_dir: &std::path::Path) -> Result<(), String> {
    let Some(sb) = find_singbox() else { return Ok(()) };
    let rs = |tag: &str, file: &str| json!({"type": "local", "tag": tag, "format": "binary", "path": dl_dir.join(file).to_string_lossy()});
    let cfg = json!({
        "log": {"level": "warn"},
        "dns": {"servers": [{"type": "local", "tag": "dns-local"}], "final": "dns-local"},
        "outbounds": [
            {"type": "direct", "tag": "direct"},
            {"type": "block", "tag": "block"}
        ],
        "route": {
            "rule_set": [
                rs("geosite-cn", "geosite-cn.srs"),
                rs("geoip-cn", "geoip-cn.srs"),
                rs("geosite-gfw", "geosite-gfw.srs"),
                rs("geosite-category-ads-all", "geosite-category-ads-all.srs")
            ],
            "rules": [{"rule_set": "geosite-cn", "action": "route", "outbound": "direct"}],
            "final": "direct",
            "default_domain_resolver": "dns-local"
        }
    });
    let cfg_path = dl_dir.join(".singbox-gate.json");
    std::fs::write(&cfg_path, cfg.to_string()).map_err(|e| format!("写 sing-box 校验配置失败: {e}"))?;
    let sb_s = sb.to_string_lossy().to_string();
    let cfg_s = cfg_path.to_string_lossy().to_string();
    run_tool(&[&sb_s, "check", "-c", &cfg_s], Duration::from_secs(30))
        .await
        .map(|_| ())
        .map_err(|e| format!("新 Geo 数据未通过 sing-box 真核心校验: {e}"))
}

/// Geo 更新每文件进度（页面轮询显示：状态/大小/失败时各路线错误摘要）
#[derive(Clone, Default)]
struct GeoFileProgress {
    name: String,
    /// pending / downloading / redownloading / done / failed
    status: String,
    size: u64,
    error: String,
    /// 实际命中的下载来源（镜像名或「官方」），页面进度展示用
    via: String,
    /// 下载中已下载字节（续传累计），页面进度百分比用
    downloaded: u64,
    /// 文件总大小（HEAD 取得，未知为 0）
    total: u64,
}

#[derive(Clone, Default)]
struct GeoUpdateStatus {
    running: bool,
    /// idle / downloading / verifying / installing / done / failed
    phase: String,
    files: Vec<GeoFileProgress>,
    error: String,
    updated_at: i64,
}

fn geo_status_json(st: &GeoUpdateStatus) -> Value {
    json!({
        "running": st.running,
        "phase": if st.phase.is_empty() { "idle" } else { &st.phase },
        "files": st.files.iter().map(|f| json!({"name": f.name, "status": f.status, "size": f.size, "error": f.error, "via": f.via, "downloaded": f.downloaded, "total": f.total})).collect::<Vec<_>>(),
        "error": st.error,
        "updatedAt": st.updated_at,
    })
}

async fn geo_set_file(app: &Shared, name: &str, status: &str, size: u64, error: &str) {
    geo_set_file_via(app, name, status, size, error, "").await;
}

async fn geo_set_file_via(app: &Shared, name: &str, status: &str, size: u64, error: &str, via: &str) {
    let mut st = app.geo_update.lock().await;
    if let Some(f) = st.files.iter_mut().find(|f| f.name == name) {
        f.status = status.to_string();
        if size > 0 {
            f.size = size;
        }
        f.error = error.to_string();
        if !via.is_empty() {
            f.via = via.to_string();
        }
    }
}

/// 下载进度回报：只更新 downloaded/total/via，不动 status（状态机归 geo_set_file）。
async fn geo_set_progress(app: &Shared, name: &str, downloaded: u64, total: u64, via: &str) {
    let mut st = app.geo_update.lock().await;
    if let Some(f) = st.files.iter_mut().find(|f| f.name == name) {
        f.downloaded = downloaded;
        if total > 0 {
            f.total = total;
        }
        if !via.is_empty() {
            f.via = via.to_string();
        }
    }
}

async fn geo_fail(app: &Shared, dl_dir: &std::path::Path, msg: String) {
    let _ = std::fs::remove_dir_all(dl_dir);
    let mut st = app.geo_update.lock().await;
    st.running = false;
    st.phase = "failed".into();
    st.error = msg;
    log(app, format!("Geo 更新失败: {}", st.error)).await;
}

/// Geo 下载地址：HAPFQ_GEO_DOWNLOAD_BASE 可覆盖为本地模拟服务（e2e 验证并行与换路线用，
/// 与 HAPFQ_GITHUB_API_BASE 同为测试钩子）；未设置走官方地址（再经镜像改写）。
fn geo_job_url(name: &str, official: &str) -> String {
    match std::env::var("HAPFQ_GEO_DOWNLOAD_BASE").ok().filter(|s| !s.trim().is_empty()) {
        Some(base) => format!("{}/{name}", base.trim_end_matches('/')),
        None => official.to_string(),
    }
}

/// Geo 数据更新：Xray 的 geoip/geosite .dat（Loyalsoldier 规则库）+ sing-box 三个 .srs。
/// geosite-gfw.srs 的实际来源是 SagerNet sing-geosite 的 geolocation-!cn 规则集
/// （与 ensure_rulesets 的随附兜底一致，SagerNet 未单独发布 geosite-gfw 资产）。
///
/// 流程：5 个文件下载到 .geo-dl（大文件优先、最多 3 路并发；续传下载器跨路线
/// 保留已下部分，停滞 10 秒换路线，.dat 另有 jsDelivr 备用候选；进度含
/// 已下载/总大小百分比与当前来源，经 /api/geo/update/status 实时可见）
/// -> 基础校验（.srs 魔数 / .dat 大小）
/// -> 真核心校验门（Xray -test + sing-box check，有二进制才跑）
/// -> 逐个备份 .bak 后 staged 原子替换 -> 核心运行中则重启，重启失败回滚全部文件再重启。
/// 任一阶段失败都不动（或恢复）目标文件，不会留下新旧混杂的半套数据。
async fn post_geo_update(AxState(app): AxState<Shared>) -> Response {
    {
        let mut st = app.geo_update.lock().await;
        if st.running {
            return ok(json!({"started": false, "status": geo_status_json(&st)}));
        }
        st.running = true;
        st.phase = "downloading".into();
        st.error = String::new();
        st.files = ["geoip.dat", "geosite.dat", "geosite-cn.srs", "geoip-cn.srs", "geosite-gfw.srs", "geosite-category-ads-all.srs"]
            .iter()
            .map(|n| GeoFileProgress { name: n.to_string(), status: "pending".into(), size: 0, error: String::new(), via: String::new(), downloaded: 0, total: 0 })
            .collect();
    }
    let app2 = app.clone();
    tokio::spawn(async move { run_geo_update(app2).await });
    let st = app.geo_update.lock().await;
    ok(json!({"started": true, "status": geo_status_json(&st)}))
}

async fn get_geo_update_status(AxState(app): AxState<Shared>) -> Response {
    let st = app.geo_update.lock().await;
    ok(geo_status_json(&st))
}

async fn run_geo_update(app: Shared) {
    let dl_dir = data_dir().join(".geo-dl");
    let _ = std::fs::remove_dir_all(&dl_dir);
    let _ = std::fs::create_dir_all(&dl_dir);
    // (文件名, 官方 URL, 是否 .srs)
    let jobs: [(&str, &str, bool); 6] = [
        ("geoip.dat", "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat", false),
        ("geosite.dat", "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat", false),
        ("geosite-cn.srs", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs", true),
        ("geoip-cn.srs", "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs", true),
        ("geosite-gfw.srs", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-%21cn.srs", true),
        ("geosite-category-ads-all.srs", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs", true),
    ];
    // 阶段一：5 个文件下载（大文件优先占位、最多 3 路并发，避免 5 路抢带宽
    // 把 .dat 拖进涓流）。任一失败直接收工，目标文件一个不动。
    // .dat 走续传下载器（跨路线保留已下部分 + 停滞看门狗 + jsDelivr 备用候选），
    // .srs 小文件同样走续传下载器（进度与换路线逻辑统一）。
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(3));
    let test_base = std::env::var("HAPFQ_GEO_DOWNLOAD_BASE").ok().filter(|s| !s.trim().is_empty()).is_some();
    let mut handles = Vec::new();
    for (name, official, _) in jobs {
        let app2 = app.clone();
        let dl2 = dl_dir.clone();
        let sem2 = sem.clone();
        let url = geo_job_url(name, official);
        handles.push(tokio::spawn(async move {
            let _permit = sem2.acquire_owned().await;
            geo_set_file(&app2, name, "downloading", 0, "").await;
            let tmp = dl2.join(name);
            let extra: Vec<(String, String)> = if test_base {
                Vec::new()
            } else {
                geo_jsdelivr_url(name).map(|u| vec![(u, "jsDelivr".to_string())]).unwrap_or_default()
            };
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(u64, u64, String)>();
            let app3 = app2.clone();
            let fwd = tokio::spawn(async move {
                while let Some((d, t, via)) = rx.recv().await {
                    geo_set_progress(&app3, name, d, t, &via).await;
                }
            });
            let r = download_file_resumable(&app2, &url, &tmp, &extra, true, Some(tx)).await;
            let _ = fwd.await;
            match r {
                Ok((size, via)) => {
                    geo_set_progress(&app2, name, size, size, &via).await;
                    geo_set_file_via(&app2, name, "done", size, "", &via).await;
                    Ok(())
                }
                Err(e) => {
                    geo_set_file(&app2, name, "failed", 0, &e).await;
                    Err(format!("{name}: {e}"))
                }
            }
        }));
    }
    let mut dl_errs: Vec<String> = Vec::new();
    for h in handles {
        match h.await {
            Ok(Err(e)) => dl_errs.push(e),
            Err(e) => dl_errs.push(format!("下载任务异常: {e}")),
            Ok(Ok(())) => {}
        }
    }
    if !dl_errs.is_empty() {
        geo_fail(&app, &dl_dir, format!("Geo 下载失败（{} 个文件）: {}", dl_errs.len(), dl_errs.join(" | "))).await;
        return;
    }
    {
        let mut st = app.geo_update.lock().await;
        st.phase = "verifying".into();
    }
    // 阶段二：基础校验。镜像给了错文件时回退官方地址重下一次再验（校验标准不降）
    let mut files: Vec<Value> = Vec::new();
    for (name, url, is_srs) in jobs {
        let tmp = dl_dir.join(name);
        let check = |p: &std::path::Path| {
            if is_srs {
                hapfq_core::singbox_gen::srs_file_valid(p)
            } else {
                file_size(p) > 100_000
            }
        };
        if !check(&tmp) && has_mirrors(&app).await {
            log(&app, format!("Geo 文件 {name} 镜像内容校验失败，已回退官方地址重试")).await;
            geo_set_file(&app, name, "redownloading", 0, "镜像内容校验失败，回退官方地址重下").await;
            let _ = std::fs::remove_file(&tmp);
            let _ = std::fs::remove_file(tmp.with_extension("dl-tmp"));
            if let Err(e) = download_file_resumable(&app, &geo_job_url(name, url), &tmp, &[], false, None).await.map(|(sz, _)| sz) {
                geo_set_file(&app, name, "failed", 0, &e).await;
                geo_fail(&app, &dl_dir, format!("Geo 更新失败（{name}）: 官方地址重下失败: {e}")).await;
                return;
            }
            geo_set_file_via(&app, name, "done", file_size(&tmp), "", "官方").await;
        }
        let size = file_size(&tmp);
        if !check(&tmp) {
            geo_set_file(&app, name, "failed", size, "下载内容校验不通过").await;
            geo_fail(&app, &dl_dir, format!("Geo 更新失败（{name}）: 下载内容校验不通过（{size} B）")).await;
            return;
        }
        geo_set_file(&app, name, "done", size, "").await;
        files.push(json!({"name": name, "size": size, "url": url}));
    }
    // 阶段三：真核心校验门
    if let Err(e) = geo_xray_gate(&app, &dl_dir).await {
        geo_fail(&app, &dl_dir, format!("Geo 更新失败: {e}")).await;
        return;
    }
    if let Err(e) = geo_singbox_gate(&dl_dir).await {
        geo_fail(&app, &dl_dir, format!("Geo 更新失败: {e}")).await;
        return;
    }
    {
        let mut st = app.geo_update.lock().await;
        st.phase = "installing".into();
    }
    // 阶段四：备份 + staged 原子替换；中途失败回滚已替换的文件。
    // 替换段持 core_op_lock：并发 start_core 不会读到替换中间态（阶段五重启在锁外走 start_core）
    let _geo_op = app.core_op_lock.lock().await;
    let mut replaced: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    for (name, _, is_srs) in jobs {
        let src = dl_dir.join(name);
        let dest = if is_srs { rules_dir().join(name) } else { data_dir().join(name) };
        match replace_with_backup(&src, &dest) {
            Ok(bak) => replaced.push((dest, bak)),
            Err(e) => {
                rollback_files(&replaced);
                geo_fail(&app, &dl_dir, format!("Geo 更新失败（{name}）: {e}（已回滚）")).await;
                return;
            }
        }
    }
    drop(_geo_op);
    // 阶段五：重启核心让新数据生效；重启失败回滚全部文件并再重启一次
    if core_running(&app).await {
        if let Err(e) = start_core(&app).await {
            rollback_files(&replaced);
            match start_core(&app).await {
                Ok(()) => geo_fail(&app, &dl_dir, format!("Geo 更新后核心重启失败，已回滚旧数据: {e}")).await,
                Err(e2) => geo_fail(&app, &dl_dir, format!("Geo 更新后核心重启失败且回滚后仍无法启动: {e}; 回滚后: {e2}")).await,
            }
            return;
        }
    }
    let _ = std::fs::remove_dir_all(&dl_dir);
    let updated_at = now_secs();
    write_meta("geo-meta.json", &json!({"updatedAt": updated_at, "files": files}));
    log(&app, "Geo 数据已更新（geoip/geosite .dat + 3 个 .srs）".into()).await;
    let mut st = app.geo_update.lock().await;
    st.running = false;
    st.phase = "done".into();
    st.updated_at = updated_at;
}

/// 解析 `xray version` 输出首行版本（形如 "Xray 26.11.9 (Xray, Penetrates Everything.) ..."）
fn parse_xray_version(out: &str) -> Option<String> {
    let line = out.lines().next()?;
    let mut it = line.split_whitespace();
    it.next()?; // "Xray"
    it.next().map(|s| s.to_string())
}

/// 解析 `sing-box version` 输出（形如 "sing-box version 1.14.9"）
fn parse_singbox_version(out: &str) -> Option<String> {
    let line = out.lines().next()?;
    line.split_whitespace().last().map(|s| s.to_string())
}

async fn binary_version(path: &std::path::Path, args: &[&str], parse: fn(&str) -> Option<String>) -> String {
    let p = path.to_string_lossy().to_string();
    let mut full: Vec<&str> = vec![&p];
    full.extend(args.iter().copied());
    match run_tool(&full, Duration::from_secs(10)).await {
        Ok(out) => parse(&out).unwrap_or_else(|| "unknown".into()),
        Err(_) => "unknown".into(),
    }
}

/// 查 GitHub releases/latest 的 tag_name；失败返回 None（页面显示「查询失败」，不阻塞）。
async fn latest_github_tag(app: &Shared, repo: &str) -> Option<String> {
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let text = fetch_text_via_attempts(app, &url).await.ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    v.get("tag_name")?.as_str().map(|s| s.to_string())
}

/// GitHub API 基址：HAPFQ_GITHUB_API_BASE 可覆盖（本地模拟 Release 服务做 e2e 时用）
fn github_api_base() -> String {
    std::env::var("HAPFQ_GITHUB_API_BASE").ok().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| "https://api.github.com".into())
}

/// 资产 URL 白名单的额外前缀：仅当 API 基址被覆盖（测试）时放行该基址下的下载
fn asset_extra_prefix() -> Option<String> {
    std::env::var("HAPFQ_GITHUB_API_BASE").ok().filter(|s| !s.trim().is_empty()).map(|b| format!("{}/", b.trim_end_matches('/')))
}

/// 资产选择用的平台标识：默认本机 OS/ARCH；HAPFQ_UPDATE_OS/HAPFQ_UPDATE_ARCH
/// 仅供本地模拟 Release 服务做 e2e 时覆盖（Linux 上验证 macOS 资产选择与下载链）。
fn update_platform() -> (String, String) {
    let os = std::env::var("HAPFQ_UPDATE_OS").ok().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| std::env::consts::OS.to_string());
    let arch = std::env::var("HAPFQ_UPDATE_ARCH").ok().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| std::env::consts::ARCH.to_string());
    (os, arch)
}

/// 拉取 HapFQ 最新 Release 全量 JSON 并选出本平台资产。
/// 路线与版本检查一致：核心在跑先经 HapFQ SOCKS、失败回退系统代理/直连。
async fn fetch_latest_release(app: &Shared) -> Option<(String, Option<ReleaseAsset>)> {
    let url = format!("{}/repos/{APP_REPO}/releases/latest", github_api_base());
    let text = fetch_text_via_attempts(app, &url).await.ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    let tag = v.get("tag_name")?.as_str()?.to_string();
    let assets = parse_release_assets(&v);
    let (os, arch) = update_platform();
    let asset = select_asset(&assets, &os, &arch);
    Some((tag, asset))
}

/// HapFQ 本体版本检查：查 GitHub Releases 最新版（复用 latest_github_tag 的路线：
/// 核心在跑先经 HapFQ SOCKS、失败回退系统代理/直连）。结果记内存 + meta 落盘。
async fn check_app_update(app: &Shared) -> Result<String, String> {
    {
        let mut u = app.update_check.lock().await;
        if u.checking {
            // 已有检查在进行（后台或手动）：返回当前已知结果，调用方展示「检查中」状态，不报错
            return Ok(u.latest.clone().unwrap_or_default());
        }
        u.checking = true;
        u.last_attempt_at = now_secs();
    }
    let result = fetch_latest_release(app).await;
    let mut u = app.update_check.lock().await;
    u.checking = false;
    match result {
        Some((tag, asset)) => {
            // tag 前缀剥离大小写不敏感（v1.8.1 / V1.8.1 都认）
            let ver = tag.trim_start_matches(['v', 'V']).to_string();
            u.latest = Some(ver.clone());
            u.checked_at = now_secs();
            u.last_success_at = u.checked_at;
            u.last_error = String::new();
            u.asset = asset;
            write_meta("update-check.json", &json!({
                "latest": ver, "checkedAt": u.checked_at, "lastAttempt": u.last_attempt_at, "lastSuccess": u.last_success_at,
                "asset": u.asset.as_ref().map(|a| json!({"name": a.name, "size": a.size, "url": a.url, "digest": a.digest}))
            }));
            Ok(ver)
        }
        None => {
            // 失败只记 last_error 与尝试时间：成功时间不动，1 小时后即可重试（不推迟整天）
            u.last_error = "GitHub API 不可达".into();
            write_meta("update-check.json", &json!({"latest": u.latest, "checkedAt": u.checked_at, "lastAttempt": u.last_attempt_at, "lastSuccess": u.last_success_at}));
            Err("查不到 HapFQ 最新版（GitHub API 不可达）".into())
        }
    }
}

/// 在线安装通道：macos-helper（helper 支持 update）/ windows-task（更新任务）/
/// windows-uac（回退管理员拉起）/ manual（只能手动打开安装包）/ unsupported
async fn install_channel(app: &Shared) -> &'static str {
    let _ = app;
    #[cfg(target_os = "macos")]
    {
        let caps = helper_call(helper::caps).await.unwrap_or_default();
        if caps.iter().any(|c| c == "update") {
            return "macos-helper";
        }
        "manual"
    }
    #[cfg(target_os = "windows")]
    {
        if helper::win_update_task_ready() {
            return "windows-task";
        }
        "windows-uac"
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        "unsupported"
    }
}

fn selfupdate_value(s: &SelfUpdateState, channel: &str) -> Value {
    let percent = if s.total_bytes > 0 { (s.downloaded_bytes as f64 * 100.0 / s.total_bytes as f64).min(100.0) } else { 0.0 };
    json!({
        "phase": s.phase.as_str(),
        "targetVersion": s.target_version,
        "downloadedBytes": s.downloaded_bytes,
        "totalBytes": s.total_bytes,
        "percent": (percent * 10.0).round() / 10.0,
        "error": s.error,
        "installerName": s.installer_name,
        "downloadVia": s.download_via,
        "installerPath": if s.installer_name.is_empty() { String::new() } else { updates_dir().join(&s.installer_name).display().to_string() },
        "installChannel": channel,
        "busy": s.phase.busy()
    })
}

fn update_status_value(u: &UpdateCheckState) -> Value {
    json!({
        "current": VERSION,
        "latest": u.latest,
        "updateAvailable": u.latest.as_deref().map(|l| version_newer(l, VERSION)).unwrap_or(false),
        "localAhead": u.latest.as_deref().map(|l| version_newer(VERSION, l)).unwrap_or(false),
        "releaseUrl": APP_RELEASE_URL,
        "checkedAt": u.checked_at,
        "lastAttemptAt": u.last_attempt_at,
        "lastSuccessAt": u.last_success_at,
        "checking": u.checking,
        "lastError": u.last_error,
        "asset": u.asset.as_ref().map(|a| json!({"name": a.name, "size": a.size, "hasDigest": a.digest.is_some()}))
    })
}

async fn get_update_status(AxState(app): AxState<Shared>) -> Response {
    // 运行时自愈：本地装包升版后旧 failed/ready 残留，状态查询时即清
    heal_selfupdate(&mut *app.selfupdate.lock().await);
    let mut v = update_status_value(&app.update_check.lock().await.clone());
    let channel = install_channel(&app).await;
    v["selfUpdate"] = selfupdate_value(&app.selfupdate.lock().await.clone(), channel);
    v["autoUpdateDownload"] = json!(app.state.lock().await.setting.auto_update_download);
    ok(v)
}

// ---------- 下载加速与应用内代理（更新页/设置页卡片的数据接口）----------

fn net_value(s: &Setting) -> Value {
    json!({
        "githubMirror": s.github_mirror,
        "downloadRouteMode": s.normalized_download_route_mode(),
        "autoUpdateDownload": s.auto_update_download
    })
}

/// 下载路线状态（3.0.5）：全部路线（镜像+代理+直连）的最近测速、
/// 当前模式下的下载排序与可用性。available=false 表示当前模式/状态下
/// 不参与下载（仅官方直连模式下的镜像与代理、核心未运行时的代理），
/// note 给页面展示原因。旧 mirrors 数组保留兼容（由路线测速派生）。
async fn routes_value(app: &Shared) -> Value {
    let mirrors = github_mirrors(app).await;
    // 先取模式再释放 state 锁：proxy_route_args 内部会再锁 state，
    // 持锁跨 await 调它会自死锁（tokio Mutex 不可重入，3.0.5 真机：
    // 页面一打开更新页 /api/net 就把 state 锁死、全站接口挂起）
    let mode = app.state.lock().await.setting.normalized_download_route_mode();
    let proxy_args = proxy_route_args(app).await;
    let core_on = core_running(app).await;
    let cache = app.route_probe.lock().await;
    let ranked = rank_download_routes(mode, &mirrors, &cache.probes, proxy_args.is_some());
    let rank_of = |id: &str| ranked.iter().position(|r| r == id).map(|i| i + 1).unwrap_or(0);
    let probe_of = |id: &str| cache.probes.iter().find(|p| p.id == id);
    let mut routes: Vec<Value> = Vec::new();
    for m in &mirrors {
        let p = probe_of(m);
        let (available, note) = if mode == "direct" {
            (false, "仅官方直连模式下不使用")
        } else {
            (true, "")
        };
        routes.push(json!({
            "id": m,
            "kind": "mirror",
            "label": route_display_label(m),
            "ms": p.and_then(|p| p.ms),
            "kbps": p.and_then(|p| p.kbps),
            "ok": p.map(|p| p.ms.is_some()).unwrap_or(false),
            "tested": p.is_some(),
            "available": available,
            "note": note,
            "rank": rank_of(m),
        }));
    }
    {
        let p = probe_of(ROUTE_PROXY_ID);
        let (available, note) = if mode == "direct" {
            (false, "仅官方直连模式下不使用")
        } else if proxy_args.is_none() {
            (false, "核心未运行")
        } else {
            (true, "")
        };
        routes.push(json!({
            "id": ROUTE_PROXY_ID,
            "kind": "proxy",
            "label": route_display_label(ROUTE_PROXY_ID),
            "ms": p.and_then(|p| p.ms),
            "kbps": p.and_then(|p| p.kbps),
            "ok": p.map(|p| p.ms.is_some()).unwrap_or(false),
            "tested": p.is_some(),
            "available": available,
            "note": note,
            "rank": rank_of(ROUTE_PROXY_ID),
        }));
    }
    {
        let p = probe_of(ROUTE_DIRECT_ID);
        routes.push(json!({
            "id": ROUTE_DIRECT_ID,
            "kind": "direct",
            "label": route_display_label(ROUTE_DIRECT_ID),
            "ms": p.and_then(|p| p.ms),
            "kbps": p.and_then(|p| p.kbps),
            "ok": p.map(|p| p.ms.is_some()).unwrap_or(false),
            "tested": p.is_some(),
            "available": true,
            "note": "",
            "rank": rank_of(ROUTE_DIRECT_ID),
        }));
    }
    // 旧 mirrors 数组（兼容旧页面字段）：rank 为镜像组内名次
    let mirror_ranked: Vec<&String> = ranked.iter().filter(|id| mirrors.contains(id)).collect();
    let items: Vec<Value> = mirrors
        .iter()
        .map(|m| {
            let p = probe_of(m);
            json!({
                "mirror": m,
                "ms": p.and_then(|p| p.ms),
                "kbps": p.and_then(|p| p.kbps),
                "ok": p.map(|p| p.ms.is_some()).unwrap_or(false),
                "tested": p.is_some(),
                "rank": mirror_ranked.iter().position(|r| *r == m).map(|i| i + 1).unwrap_or(0),
            })
        })
        .collect();
    json!({
        "routes": routes,
        "routeTestedAt": cache.at_secs,
        "coreOn": core_on,
        "mirrors": items,
        "mirrorTestedAt": cache.at_secs,
    })
}

async fn get_net(AxState(app): AxState<Shared>) -> Response {
    let mut v = net_value(&app.state.lock().await.setting);
    let rv = routes_value(&app).await;
    v["routes"] = rv["routes"].clone();
    v["routeTestedAt"] = rv["routeTestedAt"].clone();
    v["coreOn"] = rv["coreOn"].clone();
    v["mirrors"] = rv["mirrors"].clone();
    v["mirrorTestedAt"] = rv["mirrorTestedAt"].clone();
    ok(v)
}

#[derive(Deserialize)]
struct MirrorBody {
    mirror: String,
}

async fn put_net_mirror(AxState(app): AxState<Shared>, Json(b): Json<MirrorBody>) -> Response {
    // 多镜像：分号/逗号/换行分隔，任一项非法报错指出哪一个
    let normalized = match normalize_github_mirrors(&b.mirror) {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    {
        let mut st = app.state.lock().await;
        st.setting.github_mirror = normalized.clone();
        let _ = save_state(&st);
    }
    // 列表变更：路线测速缓存失效，下次下载重新测速排序
    {
        let mut cache = app.route_probe.lock().await;
        cache.key.clear();
        cache.at = None;
        cache.at_secs = 0;
        cache.probes.clear();
    }
    let count = parse_github_mirrors(&normalized).map(|v| v.len()).unwrap_or(0);
    log(&app, if normalized.is_empty() { "GitHub 加速镜像已清空（直连官方）".into() } else { format!("GitHub 加速镜像已设置（{count} 个）: {normalized}") }).await;
    get_net(AxState(app)).await
}

/// 立即测速全部下载路线并返回排序结果（页面「测试路线」按钮，3.0.5）。
/// 无镜像也可测（代理+直连两行）；路径沿用 /api/net/mirror-test。
async fn post_net_mirror_test(AxState(app): AxState<Shared>) -> Response {
    probe_routes_now(&app).await;
    let rv = routes_value(&app).await;
    let mode = app.state.lock().await.setting.normalized_download_route_mode();
    ok(json!({
        "routes": rv["routes"].clone(),
        "routeTestedAt": rv["routeTestedAt"].clone(),
        "coreOn": rv["coreOn"].clone(),
        "downloadRouteMode": mode,
        "mirrors": rv["mirrors"].clone(),
        "mirrorTestedAt": rv["mirrorTestedAt"].clone(),
    }))
}

#[derive(Deserialize)]
struct RouteModeBody {
    mode: String,
}

/// 保存下载路线模式（3.0.5）：自动/优先镜像/优先代理/仅官方直连。
/// 模式只影响排序分组，测速缓存不失效（排序在读取时按模式重算）。
async fn put_net_route_mode(AxState(app): AxState<Shared>, Json(b): Json<RouteModeBody>) -> Response {
    if let Err(e) = hapfq_core::netroute::validate_download_route_mode(&b.mode) {
        return fail(e);
    }
    {
        let mut st = app.state.lock().await;
        st.setting.download_route_mode = b.mode.clone();
        if let Err(e) = save_state(&st) {
            return fail(format!("下载路线保存失败：{e}"));
        }
    }
    let label = match b.mode.as_str() {
        "mirror" => "优先镜像",
        "proxy" => "优先代理",
        "direct" => "仅官方直连",
        _ => "自动",
    };
    log(&app, format!("下载路线已保存（{label}）")).await;
    get_net(AxState(app)).await
}

#[derive(Deserialize)]
struct AutoUpdateBody {
    enabled: bool,
}

async fn put_net_auto_update(AxState(app): AxState<Shared>, Json(b): Json<AutoUpdateBody>) -> Response {
    {
        let mut st = app.state.lock().await;
        st.setting.auto_update_download = b.enabled;
        if let Err(e) = save_state(&st) {
            return fail(format!("自动升级开关保存失败：{e}"));
        }
    }
    log(&app, if b.enabled { "自动升级已开启（发现新版自动后台下载，安装等你确认）".into() } else { "自动升级已关闭".into() }).await;
    if b.enabled {
        // 开启即查一次：有新版马上后台下载，不等下一个周期
        let app2 = app.clone();
        tokio::spawn(async move {
            let _ = check_app_update(&app2).await;
            maybe_auto_download(&app2).await;
        });
    }
    get_net(AxState(app)).await
}

async fn post_update_check(AxState(app): AxState<Shared>) -> Response {
    match check_app_update(&app).await {
        Ok(_) => {
            // 手动检查发现新版且自动升级开着：顺手后台下载
            let app2 = app.clone();
            tokio::spawn(async move { maybe_auto_download(&app2).await });
            get_update_status(AxState(app)).await
        }
        Err(e) => fail(e),
    }
}

// ---------- 本体在线更新：下载（核心运行中经代理）-> 校验 -> 停核心/TUN -> 安装 -> 新守护恢复 ----------

/// 推进更新阶段（走状态机，非法转移拒绝）并落盘
async fn selfupdate_advance(app: &Shared, event: UpdateEvent) -> Result<UpdatePhase, String> {
    let mut s = app.selfupdate.lock().await;
    match update_transition(s.phase, event) {
        Some(next) => {
            s.phase = next;
            s.persist();
            Ok(next)
        }
        None => Err(format!("更新状态不允许此操作（当前阶段 {}）", s.phase.as_str())),
    }
}

async fn selfupdate_fail(app: &Shared, event: UpdateEvent, msg: String) {
    let mut s = app.selfupdate.lock().await;
    if let Some(next) = update_transition(s.phase, event) {
        s.phase = next;
    } else {
        s.phase = UpdatePhase::Failed;
    }
    s.error = msg;
    s.persist();
}

/// 下载任务：现查 Release 拿资产（保证 digest 最新）-> 白名单 -> curl 多路线下载（进度轮询、可取消）
/// -> SHA-256/大小校验 -> 改名为正式安装包进入 Ready。核心全程不停。
async fn selfupdate_download_task(app: Shared) {
    let fail = |app: &Shared, msg: String| {
        let app2 = app.clone();
        async move {
            log(&app2, format!("在线更新下载失败: {msg}")).await;
            selfupdate_fail(&app2, UpdateEvent::DownloadFail, msg).await;
        }
    };
    let Some((tag, asset)) = fetch_latest_release(&app).await else {
        fail(&app, "查不到最新版信息（GitHub API 不可达），请稍后重试".into()).await;
        return;
    };
    let ver = tag.trim_start_matches(['v', 'V']).to_string();
    if !version_newer(&ver, VERSION) {
        selfupdate_fail(&app, UpdateEvent::DownloadFail, format!("已是最新版本（v{VERSION}），无需更新")).await;
        return;
    }
    let Some(asset) = asset else {
        fail(&app, "最新版没有适用于本平台的安装包".into()).await;
        return;
    };
    if !asset_url_allowed(&asset.url, asset_extra_prefix().as_deref()) {
        fail(&app, "下载地址不在官方仓库白名单内，已拒绝".into()).await;
        return;
    }
    {
        let mut u = app.update_check.lock().await;
        u.latest = Some(ver.clone());
        u.asset = Some(asset.clone());
    }
    let dir = updates_dir();
    if let Err(e) = std::fs::create_dir_all(&dir) {
        fail(&app, format!("创建更新目录失败: {e}")).await;
        return;
    }
    let Some(asset_name) = sanitize_asset_name(&asset.name) else {
        fail(&app, "更新资产文件名不合法，已拒绝下载".into()).await;
        return;
    };
    let part = dir.join(format!("{asset_name}.part"));
    let dest = dir.join(&asset_name);
    {
        let mut s = app.selfupdate.lock().await;
        s.target_version = ver.clone();
        s.total_bytes = asset.size;
        s.downloaded_bytes = 0;
        s.installer_name = asset_name.clone();
        s.error = String::new();
        // 3.0.5 M2：期望哈希/大小随状态落盘，停核安装前凭它复算
        s.expected_sha256 = asset.digest.as_deref().map(|d| d.trim().trim_start_matches("sha256:").to_string()).unwrap_or_default();
        s.expected_size = asset.size;
        s.persist();
    }
    log(&app, format!("在线更新：开始下载 {}（{} B）", asset.name, asset.size)).await;
    // 下载路线（3.0.5）：按下载路线模式排序逐条路线下载+校验，停滞/失败
    // 换下一条并续传，校验失败删文件换路线重下（校验标准不降）。
    // 3.0.5 M2：资产无 digest 时只能验大小——镜像给同大小的错文件验不出来，
    // 无 digest 只走官方地址路线（代理/直连），不经镜像。
    let has_digest = asset.digest.as_deref().map(|d| !d.trim().is_empty()).unwrap_or(false);
    if !has_digest {
        log(&app, "在线更新：该资产无 SHA-256 摘要，只走官方地址下载（不经镜像）".into()).await;
    }
    let last_fail: String;
    {
        match selfupdate_try_download(&app, &asset, &part, has_digest).await {
            DlOutcome::Verified(size) => {
                if selfupdate_advance(&app, UpdateEvent::DownloadOk).await.is_err() {
                    return;
                }
                if let Err(e) = std::fs::rename(&part, &dest) {
                    let _ = std::fs::remove_file(&part);
                    selfupdate_fail(&app, UpdateEvent::VerifyFail, format!("保存安装包失败: {e}")).await;
                    return;
                }
                {
                    let mut s = app.selfupdate.lock().await;
                    s.downloaded_bytes = size;
                    s.total_bytes = size;
                }
                if let Err(e) = selfupdate_advance(&app, UpdateEvent::VerifyOk).await {
                    log(&app, format!("在线更新：校验通过但状态推进失败: {e}")).await;
                }
                log(&app, format!("在线更新：校验通过，{} 已就绪，等待安装", asset.name)).await;
                // 清理 updates/ 里旧版本的安装包（只留当前就绪的这个），防逐版累积
                if let Ok(rd) = std::fs::read_dir(&dir) {
                    for e in rd.flatten() {
                        let n = e.file_name().to_string_lossy().to_string();
                        if n != asset_name && (n.ends_with(".pkg") || n.ends_with("setup.exe") || n.ends_with(".part")) {
                            let _ = std::fs::remove_file(e.path());
                        }
                    }
                }
                return;
            }
            DlOutcome::Cancelled => {
                let _ = std::fs::remove_file(&part);
                if let Err(e) = selfupdate_advance(&app, UpdateEvent::Cancel).await {
                    log(&app, format!("在线更新：取消后状态推进失败: {e}")).await;
                }
                log(&app, "在线更新：下载已取消".into()).await;
                return;
            }
            DlOutcome::Failed(msg) => {
                last_fail = msg;
                log(&app, format!("在线更新：下载失败（{last_fail}）")).await;
            }
        }
    }
    // 3.0.5 M15：网络类失败保留 .part，下次下载断点续传（校验失败
    // 已在 try_download 内删文件，不会拿坏文件续）
    fail(&app, format!("{last_fail}（已下载部分保留，下次下载将续传）")).await;
}

/// 本体更新一轮下载：多路线下载（进度轮询、可取消）+ SHA-256/大小校验。
/// 校验通过返回 Verified(字节数)（文件仍在 .part，调用方改名）；阶段推进由调用方做，
/// 这样换路线重试时仍停留在 Downloading 阶段，不与状态机打架。
enum DlOutcome {
    Verified(u64),
    Failed(String),
    Cancelled,
}

/// 本体更新下载（3.0.5 下载路线）：按下载路线模式排序逐条路线尝试，
/// 停滞看门狗触发或路线失败时换下一条并续传（.part 跨路线保留，
/// 同一资产总大小一致才续）；每条路线下载完成后立即校验（流式
/// SHA-256 + 大小），校验失败删文件换下一条路线重下。
/// use_mirror=false（资产无 digest）时只走官方地址路线（代理/直连）。
async fn selfupdate_try_download(app: &Shared, asset: &ReleaseAsset, part: &std::path::Path, use_mirror: bool) -> DlOutcome {
    let routes = build_download_routes(app, &asset.url, use_mirror).await;
    let route_names: Vec<&str> = routes.iter().map(|r| r.label.as_str()).collect();
    log(app, format!("在线更新：下载路线依次尝试: {}", route_names.join(" -> "))).await;
    let mut last_err = String::new();
    // 3.0.5 M15：断点续传——.part 跨路线/跨下载轮次保留，curl -C - 续下；
    // .part 比资产还大说明不是同一文件，删掉重下。
    if asset.size > 0 && file_size(part) > asset.size {
        let _ = std::fs::remove_file(part);
    }
    for route in &routes {
        if app.selfupdate_cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return DlOutcome::Cancelled;
        }
        let label = &route.label;
        {
            let mut s = app.selfupdate.lock().await;
            s.download_via = label.clone();
        }
        let mut downloaded = false;
        if asset.size > 0 && file_size(part) == asset.size {
            downloaded = true;
            log(app, "在线更新：已下载部分完整，直接校验".into()).await;
        }
        if !downloaded {
            let resume_from = file_size(part);
            app.selfupdate.lock().await.downloaded_bytes = resume_from;
            if resume_from > 0 {
                log(app, format!("在线更新：断点续传（已下 {resume_from} B，经 {label}）")).await;
            }
            let mut args: Vec<String> = vec!["-sS".into(), "-fL".into(), "--http1.1".into(), "--connect-timeout".into(), "15".into(), "--max-time".into(), "1800".into()];
            if resume_from > 0 {
                args.push("-C".into());
                args.push("-".into());
            }
            args.extend(win_curl_extra());
            args.extend(route.extra.iter().cloned());
            args.push("-o".into());
            args.push(part.to_string_lossy().to_string());
            args.push(route.url.clone());
            let mut cmd = tokio::process::Command::new("curl");
            cmd.args(&args).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::piped()).kill_on_drop(true);
            hapfq_core::no_window_tokio(&mut cmd);
            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    last_err = format!("{label}: 启动 curl 失败 {e}");
                    continue;
                }
            };
            // 进度轮询 + 停滞看门狗（3.0.5 M15）：启动 15 秒宽限后，
            // 10 秒无新增字节判死换路线（保留已下部分续传）；
            // 取消标记置位则杀掉 curl。
            let mut cancelled = false;
            let mut stalled = false;
            let spawn_at = std::time::Instant::now();
            let mut last_size = resume_from;
            let mut last_growth = std::time::Instant::now();
            let status = loop {
                if app.selfupdate_cancel.load(std::sync::atomic::Ordering::Relaxed) {
                    let _ = child.kill().await;
                    cancelled = true;
                    break None;
                }
                match child.try_wait() {
                    Ok(Some(st)) => break Some(st),
                    Ok(None) => {
                        let n = file_size(part);
                        app.selfupdate.lock().await.downloaded_bytes = n;
                        if n > last_size {
                            last_size = n;
                            last_growth = std::time::Instant::now();
                        } else if spawn_at.elapsed() > Duration::from_secs(15) && last_growth.elapsed() > Duration::from_secs(10) {
                            let _ = child.kill().await;
                            let _ = child.wait().await;
                            stalled = true;
                            last_err = format!("{label}: 下载停滞（10 秒无新增字节），已换路线续传");
                            break None;
                        }
                        tokio::time::sleep(Duration::from_millis(300)).await;
                    }
                    Err(e) => {
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                        last_err = format!("{label}: {e}");
                        break None;
                    }
                }
            };
            if cancelled {
                return DlOutcome::Cancelled;
            }
            if stalled {
                log(app, format!("在线更新：{last_err}")).await;
                continue;
            }
            match status {
                Some(st) if st.success() && file_size(part) > 0 => {
                    downloaded = true;
                    log(app, format!("在线更新：下载完成（经 {label}，{} B），开始校验", file_size(part))).await;
                }
                Some(st) => {
                    last_err = format!("{label}: {}（curl 退出码 {:?}）", curl_exit_human(st.code()), st.code());
                    // 续传被服务端拒绝（416 等）：.part 与服务端不一致，删掉从零下
                    if resume_from > 0 && st.code() == Some(33) {
                        let _ = std::fs::remove_file(part);
                    }
                    continue;
                }
                None => continue,
            }
        }
        if !downloaded {
            continue;
        }
        // 校验：流式 SHA-256（有 digest）+ 大小（3.0.5 M2）；失败删文件换路线重下
        let part2 = part.to_path_buf();
        let expected_sha = asset.digest.as_deref().map(|d| d.trim().trim_start_matches("sha256:").to_string()).unwrap_or_default();
        let expected_size = asset.size;
        let verify = tokio::task::spawn_blocking(move || {
            let size = std::fs::metadata(&part2).map(|m| m.len()).unwrap_or(0);
            (size, hapfq_core::selfupdate::verify_install_file(&part2, &expected_sha, expected_size))
        })
        .await
        .unwrap_or((0, Err("校验任务异常".to_string())));
        match verify.1 {
            Ok(()) => return DlOutcome::Verified(verify.0),
            Err(e) => {
                let _ = std::fs::remove_file(part);
                last_err = format!("{label}: 安装包校验失败：{e}");
                log(app, format!("在线更新：{last_err}，换下一条路线重下")).await;
                continue;
            }
        }
    }
    DlOutcome::Failed(format!("下载失败: {last_err}"))
}

/// 启动本体更新下载（手动按钮与自动升级共用）：互斥检查 + 状态机推进 + 拉起任务。
async fn start_selfupdate_download(app: &Shared) -> Result<(), String> {
    if *app.starting.lock().await > 0 {
        return Err("核心正在启动中，请等启动完成后再更新".into());
    }
    if app.speedtest.lock().await.running {
        return Err("真测速正在进行中，请等本轮完成后再更新".into());
    }
    selfupdate_advance(app, UpdateEvent::StartDownload).await?;
    app.selfupdate_cancel.store(false, std::sync::atomic::Ordering::Relaxed);
    {
        let mut s = app.selfupdate.lock().await;
        s.started_at = now_secs();
        s.error = String::new();
        s.persist();
    }
    let app2 = app.clone();
    tokio::spawn(async move { selfupdate_download_task(app2).await });
    Ok(())
}

async fn post_update_download(AxState(app): AxState<Shared>) -> Response {
    if let Err(e) = start_selfupdate_download(&app).await {
        return fail(e);
    }
    get_update_status(AxState(app)).await
}

/// 自动升级：开关开启且已知有新版、当前不在下载/安装、且未就绪同一版本时，
/// 后台启动下载（走镜像/代理路线）。失败静默：错误留在状态里供页面显示，
/// 下次检查周期（每小时节拍）自动重试。安装仍等用户点「重启并安装」。
async fn maybe_auto_download(app: &Shared) {
    if !app.state.lock().await.setting.auto_update_download {
        return;
    }
    let (latest, phase, target, started_at) = {
        let u = app.update_check.lock().await;
        let s = app.selfupdate.lock().await;
        (u.latest.clone(), s.phase, s.target_version.clone(), s.started_at)
    };
    let Some(latest) = latest else { return };
    if !version_newer(&latest, VERSION) {
        return;
    }
    if phase.busy() || phase == UpdatePhase::Installing {
        return;
    }
    if phase == UpdatePhase::Ready && target == latest {
        return;
    }
    // 失败后至少隔 1 小时再重试，避免每小时节拍内连环打 GitHub
    if phase == UpdatePhase::Failed && now_secs() - started_at < 3600 {
        return;
    }
    match start_selfupdate_download(app).await {
        Ok(()) => log(app, format!("自动升级：发现新版本 v{latest}，已开始后台下载（下载完成后等你点「重启并安装」）")).await,
        Err(e) => log(app, format!("自动升级：本轮未启动下载（{e}），下个周期再试")).await,
    }
}

async fn post_update_cancel(AxState(app): AxState<Shared>) -> Response {
    app.selfupdate_cancel.store(true, std::sync::atomic::Ordering::Relaxed);
    get_update_status(AxState(app)).await
}

/// 安装通道（3.0.5 H2）：接管判定按通道分流——更新任务看状态
/// 文件心跳，UAC 看安装器进程存活，macOS 看 helper 结果文件。
/// 变体按平台 cfg 构造，非本平台变体在本平台构建下未构造。
#[derive(Clone, Copy, PartialEq)]
#[allow(dead_code)]
enum InstallChannel {
    WinTask,
    WinUac,
    MacHelper,
}

/// 安装触发（平台分发）：macOS 经 helper update；Windows 经更新任务或 UAC 回退。
/// 返回 Ok(通道) 表示安装已拉起（守护即将被替换）；Err 时守护与核心保持原状（由调用方恢复）。
/// nonce 随请求下发，状态/结果文件凭它对账（旧残留不冒充本次）。
async fn selfupdate_trigger_install(app: &Shared, installer: &std::path::Path, target: &str, nonce: u64) -> Result<InstallChannel, String> {
    #[cfg(target_os = "macos")]
    {
        let _ = app; // macOS 通道不读状态（Windows 通道用它取页面口）
        let caps = helper_call(helper::caps).await.unwrap_or_default();
        if !caps.iter().any(|c| c == "update") {
            return Err("TUN 辅助服务是旧版本，不支持在线安装：请点「手动打开安装包」装一次新版，之后即可在线更新".into());
        }
        let pkg = installer.display().to_string();
        let asset_name = installer.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        let target = target.to_string();
        helper_call(move || helper::update(&pkg, &asset_name, &target, nonce)).await.ok_or_else(|| "辅助服务无响应".to_string()).and_then(|r| r)?;
        return Ok(InstallChannel::MacHelper);
    }
    #[cfg(target_os = "windows")]
    {
        if helper::win_update_task_ready() {
            let setup = installer.display().to_string();
            let target = target.to_string();
            let asset_name = installer.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            // 3.0.5 M4：请求带当前页面口，SYSTEM 侧探活不再猜端口
            let ui_port = app.state.lock().await.ports.ui_port;
            helper_call(move || helper::win_request_update(&setup, &target, nonce, ui_port, &asset_name)).await.ok_or_else(|| "更新任务通道无响应".to_string()).and_then(|r| r)?;
            return Ok(InstallChannel::WinTask);
        }
        // 回退：以管理员身份拉起安装器（UAC 弹窗由用户点确认）
        let ps = format!("Start-Process '{}' -Verb RunAs -ArgumentList '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART'", installer.display().to_string().replace('\'', "''"));
        let mut cmd = tokio::process::Command::new("powershell");
        cmd.args(["-NoProfile", "-Command", &ps]);
        hapfq_core::no_window_tokio(&mut cmd);
        let out = cmd.output().await.map_err(|e| e.to_string())?;
        if out.status.success() {
            return Ok(InstallChannel::WinUac);
        }
        Err("以管理员身份启动安装器失败（UAC 被取消？），可点「手动打开安装包」重试".into())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (app, installer, target, nonce);
        Err("当前系统不支持在线安装".into())
    }
}

/// Windows 安装器进程是否存活（UAC 通道接管判定用）：tasklist 按
/// 安装包文件名查。查不到/命令失败按不存在处理（判定函数另有
/// 20 秒宽限，不会误杀刚拉起的安装器）。
#[cfg(target_os = "windows")]
async fn win_setup_alive(installer_name: &str) -> bool {
    let filter = format!("IMAGENAME eq {installer_name}");
    match run_tool(&["tasklist", "/FI", &filter, "/NH"], Duration::from_secs(5)).await {
        Ok(out) => out.to_lowercase().contains(&installer_name.to_lowercase()),
        Err(_) => false,
    }
}

/// 安装接管等待（3.0.5 H2/M1/M14）：安装成功则本进程被新守护
/// 替换（永不返回）；返回即失败原因。按通道判定：
/// - 更新任务：状态文件 nonce 对账 + 10 秒心跳，明确失败/任务
///   未启动/心跳停滞都立即返回，总上限 900 秒（心跳活着不误杀慢安装）；
/// - UAC：安装器进程存活判定，进程退出且 20 秒宽限后版本未变
///   （本进程未被替换）即失败，总上限 600 秒；
/// - macOS：helper 结果文件 nonce 对账，明确失败立即返回。
async fn wait_install_takeover(channel: InstallChannel, target: &str, nonce: u64, installer_name: &str) -> String {
    use hapfq_core::selfupdate::{win_update_verdict, WinUpdateVerdict};
    let start = tokio::time::Instant::now();
    let mut seen_running = false;
    let mut done_since: Option<tokio::time::Instant> = None;
    // UAC 通道：见过安装器存活才开始计「已退出」宽限，防 tasklist
    // 偶发查不到/安装器解压期进程名切换误判失败（仅 Windows 臂使用）
    #[allow(unused_mut, unused_variables)]
    let mut setup_seen_alive = false;
    #[allow(unused_mut, unused_variables)]
    let mut setup_gone_since: Option<tokio::time::Instant> = None;
    loop {
        match channel {
            InstallChannel::WinTask => {
                // WinTask 通道只在 Windows 产生；非 Windows 构建下此臂不可达
                #[cfg(not(target_os = "windows"))]
                {
                    let _ = nonce;
                    if start.elapsed() > Duration::from_secs(900) {
                        return "新守护未在 900 秒内接管".into();
                    }
                }
                #[cfg(target_os = "windows")]
                {
                let verdict = helper::win_update_state_raw().map(|s| win_update_verdict(&s, nonce)).unwrap_or(WinUpdateVerdict::Unknown);
                match verdict {
                    WinUpdateVerdict::Failed(e) => return format!("安装失败：{e}"),
                    WinUpdateVerdict::Done => {
                        let since = *done_since.get_or_insert_with(tokio::time::Instant::now);
                        if since.elapsed() > Duration::from_secs(20) {
                            return "安装已完成但新守护未接管（旧守护仍在运行，端口可能被占）".into();
                        }
                    }
                    WinUpdateVerdict::Running(at) => {
                        seen_running = true;
                        if now_secs() - at > 30 {
                            return "更新任务心跳停滞（30 秒无状态刷新，安装器可能已退出或卡死）".into();
                        }
                    }
                    WinUpdateVerdict::Unknown => {
                        if !seen_running && start.elapsed() > Duration::from_secs(15) {
                            return "更新任务未启动（触发后 15 秒内无运行状态，计划任务 HapFQUpdate 可能异常）".into();
                        }
                    }
                }
                if start.elapsed() > Duration::from_secs(900) {
                    return "新守护未在 900 秒内接管（安装可能仍在进行，请看 %ProgramData%\\HapFQ\\update-install.log）".into();
                }
                }
            }
            InstallChannel::WinUac => {
                #[cfg(target_os = "windows")]
                {
                    let alive = win_setup_alive(installer_name).await;
                    if alive {
                        setup_seen_alive = true;
                        setup_gone_since = None;
                    } else if setup_seen_alive && setup_gone_since.is_none() {
                        setup_gone_since = Some(tokio::time::Instant::now());
                    }
                    let gone_secs = setup_gone_since.map(|t| t.elapsed().as_secs()).unwrap_or(0);
                    match hapfq_core::selfupdate::uac_update_verdict(VERSION, target, alive, setup_seen_alive, gone_secs, start.elapsed().as_secs()) {
                        // Done 只可能发生在重装同版本等边缘：本进程还在
                        // 即接管失败（成功路径本进程已被替换）
                        hapfq_core::selfupdate::UacVerdict::Done => {
                            if !alive {
                                return "安装已完成但新守护未接管（旧守护仍在运行，端口可能被占）".into();
                            }
                        }
                        hapfq_core::selfupdate::UacVerdict::Failed(e) => return format!("安装失败：{e}"),
                        hapfq_core::selfupdate::UacVerdict::Pending => {}
                    }
                }
                #[cfg(not(target_os = "windows"))]
                {
                    let _ = (target, installer_name);
                    if start.elapsed() > Duration::from_secs(600) {
                        return "新守护未在 600 秒内接管".into();
                    }
                }
            }
            InstallChannel::MacHelper => {
                let verdict = helper::update_result_raw().map(|s| win_update_verdict(&s, nonce)).unwrap_or(WinUpdateVerdict::Unknown);
                match verdict {
                    WinUpdateVerdict::Failed(e) => return format!("安装失败：{e}"),
                    WinUpdateVerdict::Done => {
                        let since = *done_since.get_or_insert_with(tokio::time::Instant::now);
                        if since.elapsed() > Duration::from_secs(20) {
                            return "安装已完成但新守护未接管（旧守护仍在运行，端口可能被占）".into();
                        }
                    }
                    WinUpdateVerdict::Running(at) => {
                        seen_running = true;
                        // helper 只在开始写一次 running（无心跳，终态由
                        // sh 包装落盘）：慢速磁盘安装可能数分钟，只在
                        // 接近总上限时才判卡死，不误杀慢安装
                        if now_secs() - at > 570 {
                            return "安装器长时间无结果（近 10 分钟），可能卡在系统安装环节".into();
                        }
                    }
                    WinUpdateVerdict::Unknown => {
                        if !seen_running && start.elapsed() > Duration::from_secs(30) {
                            return "辅助服务未开始安装（触发后 30 秒内无结果文件）".into();
                        }
                    }
                }
                if start.elapsed() > Duration::from_secs(600) {
                    return "新守护未在 600 秒内接管".into();
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// 安装任务：先写恢复意图并停核心/关系统代理，再触发安装；
/// 若 180 秒后旧守护还在（安装没把守护换掉），判定安装失败并按意图恢复核心/系统代理。
async fn selfupdate_install_task(app: Shared) {
    let (installer, target, expected_sha, expected_size) = {
        let s = app.selfupdate.lock().await;
        (updates_dir().join(&s.installer_name), s.target_version.clone(), s.expected_sha256.clone(), s.expected_size)
    };
    // 平台能力先检：通道不可用时不许停核心（旧 helper 提示手动装一次，核心保持运行）
    #[cfg(target_os = "macos")]
    {
        let caps = helper_call(helper::caps).await.unwrap_or_default();
        if !caps.iter().any(|c| c == "update") {
            selfupdate_fail(&app, UpdateEvent::InstallFail, "TUN 辅助服务是旧版本，不支持在线安装：请点「手动打开安装包」装一次新版，之后即可在线更新（核心未停）".into()).await;
            return;
        }
    }
    // 3.0.5 M2：停核前复算安装包哈希/大小——下载校验通过后文件
    // 若被替换/截断，在这里拦住，核心不停、不进安装
    {
        let path = installer.clone();
        let verify = tokio::task::spawn_blocking(move || hapfq_core::selfupdate::verify_install_file(&path, &expected_sha, expected_size)).await;
        match verify {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                selfupdate_fail(&app, UpdateEvent::InstallFail, format!("安装包校验失败（{e}），核心未停；请重新下载")).await;
                return;
            }
            Err(e) => {
                selfupdate_fail(&app, UpdateEvent::InstallFail, format!("安装包校验任务异常（{e}），核心未停；请重试")).await;
                return;
            }
        }
    }
    let nonce = now_ms().saturating_mul(1000) + (u64::from_str_radix(&random_hex(2), 16).unwrap_or(0) % 1000);
    app.selfupdate.lock().await.install_nonce = nonce;
    // 恢复意图快照（与守护重启同语义）：新守护起来后 restore_after_restart 自动恢复
    let (running, tun_enabled, sys_on, sys_mode) = write_restart_intent(&app).await;
    log(&app, format!("在线更新：安装包已就绪，停核心/关系统代理后安装 v{target}（恢复意图：核心={running} TUN={tun_enabled} 系统代理={sys_on} {sys_mode}）")).await;
    stop_core(&app, false).await;
    turn_off_sysproxy_now(&app).await;
    match selfupdate_trigger_install(&app, &installer, &target, nonce).await {
        Ok(channel) => {
            log(&app, "在线更新：安装已拉起，等待新守护接管…".into()).await;
            // 守护看门狗：安装成功则本进程会被新守护替换（走不到这里之后）。
            // 按通道判定接管（3.0.5 H2/M1/M14）：明确失败立即报出原因并恢复核心，
            // 不再干等超时让页面无声卡住（2026-12-20 真机：setup 未完成
            // 文件替换，页面只剩「等待接管」无任何原因）。
            let installer_name = installer.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            let fail_msg = wait_install_takeover(channel, &target, nonce, &installer_name).await;
            log(&app, format!("在线更新：{fail_msg}，判定安装失败并恢复核心")).await;
            selfupdate_fail(&app, UpdateEvent::InstallFail, format!("{fail_msg}。日志：/tmp/hapfq-install.log（Mac）或 %ProgramData%\\HapFQ\\update-install.log（Windows）；可点「手动打开安装包」重试，或双击桌面紧急恢复")).await;
            restore_after_restart(&app).await;
        }
        Err(e) => {
            log(&app, format!("在线更新：安装触发失败: {e}，恢复核心")).await;
            selfupdate_fail(&app, UpdateEvent::InstallFail, e).await;
            restore_after_restart(&app).await;
        }
    }
}

async fn post_update_install(AxState(app): AxState<Shared>) -> Response {
    // 与核心启动/真测速互斥：进行中停核安装会把半成品状态带进恢复意图
    if *app.starting.lock().await > 0 {
        return fail("核心正在启动中，请等启动完成后再安装更新");
    }
    if app.speedtest.lock().await.running {
        return fail("真测速正在进行中，请等本轮完成后再安装更新");
    }
    if let Err(e) = selfupdate_advance(&app, UpdateEvent::StartInstall).await {
        return fail(e);
    }
    let app2 = app.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        selfupdate_install_task(app2).await;
    });
    get_update_status(AxState(app)).await
}

/// 手动兜底：打开已下载的安装包（旧 helper / 自动安装失败时用）
async fn post_update_open_installer(AxState(app): AxState<Shared>) -> Response {
    let name = app.selfupdate.lock().await.installer_name.clone();
    if name.is_empty() {
        return fail("还没有已下载的安装包");
    }
    let Some(safe_name) = sanitize_asset_name(&name) else {
        return fail("安装包文件名不合法");
    };
    let ext = if cfg!(target_os = "windows") { "exe" } else { "pkg" };
    let path = match validate_installer_path(&updates_dir().join(&safe_name), ext, None) {
        Ok(p) => p,
        Err(e) => return fail(format!("安装包不可用：{e}")),
    };
    #[cfg(target_os = "macos")]
    {
        match tokio::process::Command::new("open").arg(&path).status().await {
            Ok(s) if s.success() => ok(json!({"opened": true})),
            _ => fail("打开安装包失败，请到数据目录 updates/ 里手动双击"),
        }
    }
    #[cfg(target_os = "windows")]
    {
        let mut cmd = tokio::process::Command::new("cmd");
        cmd.args(["/C", "start", "", &path.display().to_string()]);
        hapfq_core::no_window_tokio(&mut cmd);
        match cmd.status().await {
            Ok(s) if s.success() => ok(json!({"opened": true})),
            _ => fail("打开安装包失败，请到数据目录 updates/ 里手动双击"),
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = path;
        fail("当前系统不支持打开安装包")
    }
}

/// 本体版本检查后台循环：启动后稍候先查一次（到期才查），之后每小时看一次到期与否；
/// 成功 24 小时一次、失败 1 小时退避（update_check_due）；失败静默。
async fn app_update_loop(app: Shared) {
    tokio::time::sleep(Duration::from_secs(30)).await;
    loop {
        let (last_success, last_attempt) = {
            let u = app.update_check.lock().await;
            (u.last_success_at, u.last_attempt_at)
        };
        // 自动升级开启时成功检查也缩短到 1 小时：否则新版发布后最长 24 小时才被发现，
        // 自动下载无从触发（2026-12-17 真机：2.2.6 已发布、页面仍显示已是最新）
        let success_interval = if app.state.lock().await.setting.auto_update_download { 3600 } else { 24 * 3600 };
        if update_check_due(last_success, last_attempt, now_secs(), success_interval) {
            if let Ok(ver) = check_app_update(&app).await {
                if version_newer(&ver, VERSION) {
                    log(&app, format!("HapFQ 有新版本 v{ver}（当前 v{VERSION}）：{APP_RELEASE_URL}")).await;
                }
            }
        }
        // 自动升级节拍：已知新版且未就绪时后台下载（失败内部按 1 小时退避）
        maybe_auto_download(&app).await;
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
}

/// 一键重启守护：先优雅停核心/关系统代理，再拉起新守护进程后退出。
/// Mac：launchd KeepAlive 会自动拉起，兜底脚本再 kickstart/bootstrap/直跑；
/// Windows：隐藏脚本等 1 秒后经 run-hidden.vbs 拉起。改监听地址后用它生效。
/// 重启守护前等核心启动/真测速收尾：预算内每 250ms 探一次，
/// 全闲即放行；超时按仍忙的那一项报错（文案与旧即时拒绝一致）。
async fn wait_restart_ready(app: &Shared, budget: Duration) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + budget;
    loop {
        if *app.starting.lock().await == 0 && !app.speedtest.lock().await.running {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            if *app.starting.lock().await > 0 {
                return Err("核心正在启动中，请等启动完成后再重启守护".into());
            }
            return Err("真测速正在进行中，请等本轮完成后再重启守护".into());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}
/// 重启守护（网页与托盘共用）：校验后异步停核、写恢复意图、拉起新守护并退出。
async fn daemon_restart(app: &Shared) -> Result<(), String> {
    if app.selfupdate.lock().await.phase == UpdatePhase::Installing {
        return Err("在线更新安装中，守护即将被新版本替换，无需手动重启".into());
    }
    // 与核心启动/真测速互斥：进行中重启会把半成品状态带进恢复快照。
    // 等其收尾再重启（最长 30 秒），等不到才报错——改端口保存流程
    // 会先重启核心（TUN 链异步收尾），立刻拒绝会把迁移打回手动。
    wait_restart_ready(app, Duration::from_secs(30)).await?;
    let app2 = app.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(400)).await;
        // 重启前快照运行状态落盘：新守护 bind 成功后按它自动恢复核心/TUN/系统代理
        let (running, tun_enabled, sys_on, sys_mode) = write_restart_intent(&app2).await;
        log(&app2, format!("守护重启：停核心、关系统代理后重启守护进程（恢复意图：核心={running} TUN={tun_enabled} 系统代理={sys_on} {sys_mode}）")).await;
        // 保留 TUN 偏好停核心（不像用户点「停止」那样清掉开关），新守护起核心时 TUN 随之恢复
        stop_core(&app2, false).await;
        turn_off_sysproxy_now(&app2).await;
        // 托盘随守护停机终止（新守护起来后按设置重新拉起；process::exit 不跑 Drop，须显式杀；
        // 先立停机标志防看护循环在退出前把托盘又拉起来）
        app2.shutting_down.store(true, std::sync::atomic::Ordering::SeqCst);
        kill_tray(&app2).await;
        // 探活口用重启后的目标监听口：页面口刚变更时新守护绑新口，
        // 按旧口探活会误判守护未起（HAPFQ_ADDR 覆盖时仍以实际绑口为准；
        // 覆盖判定用启动时定死的 env_override）
        let probe_port = if app2.env_override {
            app2.bind_addr.parse::<SocketAddr>().map(|a| a.port()).unwrap_or(hapfq_core::setting::DEFAULT_UI_PORT)
        } else {
            app2.state.lock().await.ports.ui_port
        };
        // 3.0.5 M6：页面口迁移重启时新守护可能因新口被占回退旧口，
        // restarter 双口探活（新口或回退口任一应答即算起来），
        // 否则会反复拉起守护撞「已在运行」探活白等
        let fallback_port = if app2.env_override { None } else { read_port_migrate_marker().map(|(from, _)| from) };
        spawn_daemon_restarter(&format!("127.0.0.1:{probe_port}"), fallback_port);
        std::process::exit(0);
    });
    Ok(())
}

async fn post_daemon_restart(AxState(app): AxState<Shared>) -> Response {
    match daemon_restart(&app).await {
        Ok(()) => ok(json!({"restarting": true})),
        Err(e) => fail(e),
    }
}

/// 恢复意图快照 JSON（纯函数）：coreRunning/tunEnabled/gatewayEnabled/sysProxyOn/sysProxyMode/windowVisible/at。
/// windowVisible（3.0.0-rc.1）：更新/重启前应用窗口开着，接管后自动重新显示。
fn restart_intent_json(running: bool, tun: bool, gw: bool, sys_on: bool, sys_mode: &str, window_visible: bool, at: i64) -> Value {
    json!({"coreRunning": running, "tunEnabled": tun, "gatewayEnabled": gw, "sysProxyOn": sys_on, "sysProxyMode": sys_mode, "windowVisible": window_visible, "at": at})
}

/// 写恢复意图：快照当前运行状态落盘，新守护起来后 restore_after_restart 按它自动恢复。
/// 三处共用：在线更新安装、守护重启接口、SIGTERM 优雅停机（手动 .pkg 安装时 postinstall
/// bootout 旧守护走 SIGTERM——此前这条路不写意图，新守护无意图静默返回，核心永不自启，
/// 用户等 9 分钟后手动点开关又误关核心连 TUN 偏好一起清掉，2026-12-17 23:09 真机事故）。
/// 返回 (核心运行中, TUN 偏好, 系统代理开, 系统代理模式) 供调用方记日志。
async fn write_restart_intent(app: &Shared) -> (bool, bool, bool, String) {
    let running = core_running(app).await;
    let (tun_enabled, gateway_enabled, sys_on, sys_mode) = {
        let st = app.state.lock().await;
        (st.tun_enabled, st.gateway_enabled, st.sys_proxy_on, st.sys_proxy_mode.clone())
    };
    let window_visible = app.window_visible.load(std::sync::atomic::Ordering::SeqCst);
    // 3.0.5 M13：意图写失败明说（新守护将走隐式恢复兜底，不静默丢恢复）
    if !write_meta("restart-intent.json", &restart_intent_json(running, tun_enabled, gateway_enabled, sys_on, &sys_mode, window_visible, now_secs())) {
        log(app, "warning: 恢复意图写入失败，新守护将按偏好走隐式恢复".into()).await;
    }
    (running, tun_enabled, sys_on, sys_mode)
}

/// 恢复阶段文案更新（状态接口与页面「恢复中」显示用）。
/// 阶段更新保留首次进入恢复的起始时刻（显示兜底上限从恢复开始计）。
async fn restore_stage(app: &Shared, stage: &str) {
    let mut g = app.restoring.lock().await;
    match &mut *g {
        Some((text, _)) => *text = stage.to_string(),
        None => *g = Some((stage.to_string(), std::time::Instant::now())),
    }
}

/// 恢复进行中才更新阶段（start_core 内部钩子用：手动启动不误标「恢复中」）。
async fn restore_stage_if_active(app: &Shared, stage: &str) {
    let mut g = app.restoring.lock().await;
    if let Some((text, _)) = &mut *g {
        *text = stage.to_string();
    }
}

/// 恢复中显示兜底上限（秒）：恢复动作正常在数十秒内落定（RestoreGuard
/// 退出即清标记、TUN 真运行即按运行证据落定）；超过上限仍未落定按
/// 显示落定处理（不再显示恢复中，改按运行证据/重试/待启动归类），
/// 防恢复任务异常挂起时页面与托盘无限期「恢复中」。仅影响显示归类，
/// 看门狗与停核心语义仍看原始恢复标记。
const RESTORING_DISPLAY_CAP_SECS: u64 = 600;

fn restoring_display_within_cap(elapsed_secs: u64) -> bool {
    elapsed_secs < RESTORING_DISPLAY_CAP_SECS
}

/// 恢复中显示文案（页面状态接口与托盘快照共用）：恢复标记在且未超
/// 显示兜底上限才返回阶段文案。
async fn restoring_display(app: &Shared) -> Option<String> {
    app.restoring.lock().await.as_ref().and_then(|(text, started)| {
        restoring_display_within_cap(started.elapsed().as_secs()).then(|| text.clone())
    })
}

/// 恢复守卫：Drop 时清 restoring（panic/早退也不让页面永远卡在「恢复中」）。
struct RestoreGuard(Shared);
impl Drop for RestoreGuard {
    fn drop(&mut self) {
        let app = self.0.clone();
        tokio::spawn(async move {
            *app.restoring.lock().await = None;
        });
    }
}

/// 停核心是否清 TUN/网关偏好（纯函数）：恢复窗口内用户点停核心多为误触
/// （以为核心还没起来），保留偏好只停本次运行；恢复完成后的手动停核心仍清偏好。
fn stop_clear_pref_during_restore(restoring: bool) -> bool {
    !restoring
}

/// 手动启动核心的语义（纯函数）：核心已在跑时再次启动 = 重启，保留 TUN/网关偏好
/// 并在核心起来后按偏好恢复 TUN；只有明确点「关核心」（DELETE）才清偏好。
/// 2026-12-17 23:20 真机：恢复尾巴用户点开关想开核心，重启路径清了 TUN 偏好，
/// 随后核心起来 TUN 不起。重启路径全程 stop_core(false) 语义，偏好不动。
#[derive(Debug, PartialEq)]
enum CoreStartAction {
    Start,
    RestartPreservePrefs,
}

fn core_start_action(core_running_now: bool) -> CoreStartAction {
    if core_running_now {
        CoreStartAction::RestartPreservePrefs
    } else {
        CoreStartAction::Start
    }
}

/// 恢复意图有效期：在线更新的下载+安装在慢网络下可能超过 10 分钟，
/// 过期太短会让新守护放弃恢复（核心/TUN 不自动回来）；放宽到 30 分钟。
const RESTART_INTENT_TTL_SECS: i64 = 1800;

/// 恢复意图是否过期（纯函数）。
fn intent_expired(at: i64, now: i64) -> bool {
    // at 在未来（时钟回拨写出的意图）视为无效：校正后真实年龄可能已远超 TTL
    at > now + 300 || now - at > RESTART_INTENT_TTL_SECS
}

/// 自动恢复抑制标记：rescue 紧急恢复、手动停核心时写入。标记存在即抑制
/// 守护启动隐式恢复与看门狗整轮恢复，直到用户下次手动启动核心或手动开 TUN
/// 时清除——不用时间过期兜底，避免 rescue 后超过时限又擅自把 TUN 带回来。
/// 手动停核心的标记可带停核心前偏好快照：核心停着时不自动恢复，用户下次
/// 手动启动核心时按快照把 TUN/网关/系统代理一起带回（核心开关关→开即重启语义）；
/// rescue 标记不带可恢复快照，手动启动核心只清标记，TUN 仍需用户手动开启。
const NO_AUTO_RESTORE_FILE: &str = "no-auto-restore.json";

/// 停核心前偏好快照（手动停核心标记与手动启动恢复共用）。
#[derive(Clone, Debug, PartialEq)]
struct RestorePrefsSnapshot {
    tun_enabled: bool,
    gateway_enabled: bool,
    sys_proxy_on: bool,
    sys_proxy_mode: String,
}

impl RestorePrefsSnapshot {
    fn any(&self) -> bool {
        self.tun_enabled || self.sys_proxy_on
    }
}

/// 手动停核心是否值得留快照（纯函数）：TUN 或系统代理开着才留，
/// 网关只随 TUN 恢复；两者都关时停核心就是全关，不写标记。
/// TUN 与系统代理互斥、TUN 优先：TUN 开着时快照不带系统代理，
/// 否则手动启动恢复会先生成系统代理待恢复证据、页面误报将开启系统代理。
fn manual_stop_restore_prefs(tun_enabled: bool, gateway_enabled: bool, sys_proxy_on: bool, sys_proxy_mode: &str) -> Option<RestorePrefsSnapshot> {
    let snap = RestorePrefsSnapshot {
        tun_enabled,
        gateway_enabled: gateway_enabled && tun_enabled,
        sys_proxy_on: sys_proxy_on && !tun_enabled,
        sys_proxy_mode: if sys_proxy_mode.is_empty() { "global".to_string() } else { sys_proxy_mode.to_string() },
    };
    snap.any().then_some(snap)
}

/// 自动恢复抑制标记（文件内容）：at/reason 供日志与诊断辨认来源，
/// restore_on_manual_start + prefs 只给手动停核心用。
#[derive(Clone, Debug, PartialEq)]
struct NoAutoRestoreMarker {
    at: i64,
    reason: String,
    restore_on_manual_start: bool,
    prefs: RestorePrefsSnapshot,
}

/// 抑制标记 JSON（纯函数）。
fn no_auto_restore_json(marker: &NoAutoRestoreMarker) -> Value {
    json!({
        "at": marker.at,
        "reason": marker.reason,
        "restoreOnManualStart": marker.restore_on_manual_start,
        "tunEnabled": marker.prefs.tun_enabled,
        "gatewayEnabled": marker.prefs.gateway_enabled,
        "sysProxyOn": marker.prefs.sys_proxy_on,
        "sysProxyMode": marker.prefs.sys_proxy_mode,
    })
}

/// 从 JSON 还原抑制标记（纯函数）：旧版标记只有 at/reason，按 rescue 语义
/// （不带手动启动快照）兼容；字段缺失取安全默认值。
fn no_auto_restore_from_value(v: &Value) -> NoAutoRestoreMarker {
    let mode = v.get("sysProxyMode").and_then(|x| x.as_str()).unwrap_or("global");
    NoAutoRestoreMarker {
        at: v.get("at").and_then(|x| x.as_i64()).unwrap_or(0),
        reason: v.get("reason").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        restore_on_manual_start: v.get("restoreOnManualStart").and_then(|x| x.as_bool()).unwrap_or(false),
        prefs: RestorePrefsSnapshot {
            tun_enabled: v.get("tunEnabled").and_then(|x| x.as_bool()).unwrap_or(false),
            gateway_enabled: v.get("gatewayEnabled").and_then(|x| x.as_bool()).unwrap_or(false),
            sys_proxy_on: v.get("sysProxyOn").and_then(|x| x.as_bool()).unwrap_or(false),
            sys_proxy_mode: if mode.is_empty() { "global".to_string() } else { mode.to_string() },
        },
    }
}

/// 抑制标记文件路径（纯函数，入参为数据目录便于单测）。
fn no_auto_restore_path_in(dir: &Path) -> PathBuf {
    dir.join(NO_AUTO_RESTORE_FILE)
}

/// 隐式恢复判定（纯函数）：无恢复意图时是否按 TUN/系统代理偏好自动恢复。
/// 依据：手动停核心会清活动偏好并写抑制标记、手动关 TUN/系统代理会清对应偏好，
/// 偏好开着出现在守护启动时只可能是升级装包（旧守护未写意图）、强杀或崩溃，
/// 自动恢复符合用户预期；抑制标记存在则尊重 rescue/手动停核心的明确意图，不恢复。
#[derive(Debug, PartialEq)]
enum ImplicitRestore {
    Restore,
    SkipNoPref,
    SkipSuppressed,
}

fn implicit_restore_decision(tun_pref: bool, sys_pref: bool, marker_present: bool) -> ImplicitRestore {
    if !tun_pref && !sys_pref {
        return ImplicitRestore::SkipNoPref;
    }
    if marker_present {
        ImplicitRestore::SkipSuppressed
    } else {
        ImplicitRestore::Restore
    }
}

/// 隐式恢复意图构造（纯函数）：无显式意图时按偏好拼与显式意图同形状的快照，
/// coreRunning 恒 true（TUN/系统代理开着必然伴随核心曾运行）；两者都关返回 None。
/// TUN 优先归一：TUN 开着时意图不带系统代理（互斥，实际恢复模式是 TUN）。
fn implicit_restart_intent(tun_enabled: bool, gateway_enabled: bool, sys_proxy_on: bool, sys_proxy_mode: &str, window_visible: bool, at: i64) -> Option<Value> {
    if !tun_enabled && !sys_proxy_on {
        return None;
    }
    let mode = if sys_proxy_mode.is_empty() { "global" } else { sys_proxy_mode };
    Some(restart_intent_json(true, tun_enabled, gateway_enabled && tun_enabled, sys_proxy_on && !tun_enabled, mode, window_visible, at))
}

/// 写抑制标记到指定目录（文件操作，可测）：tmp+rename 原子写，
/// 返回是否落盘成功（3.0.5 M13：写失败要明说，不能静默丢抑制）
fn write_no_auto_restore_in(dir: &Path, marker: &NoAutoRestoreMarker) -> bool {
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    let tmp = dir.join("no-auto-restore.json.tmp-hapfq");
    if std::fs::write(&tmp, serde_json::to_string(&no_auto_restore_json(marker)).unwrap_or_default()).is_ok() {
        return std::fs::rename(&tmp, no_auto_restore_path_in(dir)).is_ok();
    }
    false
}

/// 读抑制标记：文件不存在返回 None；存在但内容损坏时仍返回标记
/// （at=0、reason 空、按 rescue 语义不带快照）——标记存在即抑制，
/// 坏内容不能让 rescue 停掉的 TUN 被自动带回来。
fn read_no_auto_restore_in(dir: &Path) -> Option<NoAutoRestoreMarker> {
    let path = no_auto_restore_path_in(dir);
    if !path.is_file() {
        return None;
    }
    let v: Value = std::fs::read_to_string(&path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_else(|| json!({}));
    Some(no_auto_restore_from_value(&v))
}

/// 清抑制标记：返回标记此前是否存在（调用方决定要不要记日志）。
fn clear_no_auto_restore_in(dir: &Path) -> bool {
    std::fs::remove_file(no_auto_restore_path_in(dir)).is_ok()
}

/// 写抑制标记并删恢复意图（指定数据目录版）：rescue 共用（不带手动启动
/// 快照）。同步文件操作，rescue 的同步上下文也能直接调用。
fn suppress_auto_restore_in(dir: &Path, reason: &str) {
    let marker = NoAutoRestoreMarker {
        at: now_secs(),
        reason: reason.to_string(),
        restore_on_manual_start: false,
        prefs: RestorePrefsSnapshot { tun_enabled: false, gateway_enabled: false, sys_proxy_on: false, sys_proxy_mode: "global".to_string() },
    };
    if !write_no_auto_restore_in(dir, &marker) {
        append_daemon_log(&format!("[{}] warning: 自动恢复抑制标记写入失败（{reason}），守护重启后可能自动恢复核心/TUN", chrono_like()));
    }
    let _ = std::fs::remove_file(dir.join("restart-intent.json"));
}

/// 写带偏好快照的抑制标记并删恢复意图：手动停核心共用，
/// 下次手动启动核心时按快照恢复 TUN/网关/系统代理。
fn suppress_auto_restore_with_prefs(reason: &str, prefs: RestorePrefsSnapshot) {
    let marker = NoAutoRestoreMarker { at: now_secs(), reason: reason.to_string(), restore_on_manual_start: true, prefs };
    if !write_no_auto_restore_in(&data_dir(), &marker) {
        append_daemon_log(&format!("[{}] warning: 自动恢复抑制标记写入失败（{reason}），守护重启后可能自动恢复核心/TUN", chrono_like()));
    }
    let _ = std::fs::remove_file(data_dir().join("restart-intent.json"));
}

/// 清抑制标记（数据目录版）：手动启动核心、手动开 TUN、显式意图恢复时调用。
fn clear_no_auto_restore() -> bool {
    clear_no_auto_restore_in(&data_dir())
}

/// 自动恢复当前是否被抑制（标记存在即抑制）：隐式恢复与看门狗共用。
fn auto_restore_suppressed() -> bool {
    read_no_auto_restore_in(&data_dir()).is_some()
}

/// 恢复执行体（显式意图恢复、隐式恢复、看门狗整轮恢复、手动启动快照恢复共用）：
/// 置恢复阶段、起核心、TUN 未随核心恢复时立即重试一次、按需恢复系统代理，全程日志带耗时。
/// sys_on=true 时先把模式记入 sysproxy_restore_mode：核心启动失败的回滚会清
/// State.sys_proxy_on，待恢复证据保留在运行时字段里供看门狗下轮继续恢复。
/// 返回核心是否启动成功（系统代理恢复失败不算核心失败，日志明说且保留待恢复模式）。
async fn run_restore(app: &Shared, sys_on: bool, sys_mode: &str, begin_log: String) -> Result<(), String> {
    // 3.0.5 M8：整轮串行 + 代际。两轮恢复不并发（守护重启恢复与
    // 在线更新失败恢复可能撞车）；用户恢复窗口内停核心 bump 代际，
    // 本轮在每个 await 后复核，代际变了即让位并撤销已起的核心，
    // 不把用户刚停掉的核心又拉回来。
    let _restore_op = app.restore_op_lock.lock().await;
    let my_gen = app.restore_gen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
    let gen_stale = |app: &Shared| app.restore_gen.load(std::sync::atomic::Ordering::SeqCst) != my_gen;
    // 恢复全程可见：阶段文案进状态接口（页面核心开关显示「恢复中」），每步日志带耗时，
    // 杜绝 9 分钟静默让用户以为卡死（2026-12-17 23:09 真机事故）。
    let restore_t0 = std::time::Instant::now();
    restore_stage(app, "正在恢复核心…").await;
    let _restore_guard = RestoreGuard(app.clone());
    // TUN 偏好开着时不生成系统代理待恢复证据：实际恢复模式是 TUN，
    // 证据在恢复窗口内会让页面误报「系统代理将恢复」（互斥 TUN 优先）
    let tun_pref_at_entry = app.state.lock().await.tun_enabled;
    if sys_on && sysproxy_pending_should_preserve(tun_pref_at_entry, false) {
        let mode = if sys_mode == "rule" { "rule" } else { "global" };
        *app.sysproxy_restore_mode.lock().await = Some(mode.to_string());
    }
    log(app, begin_log).await;
    let result = match start_core(app).await {
        Ok(()) => {
            if gen_stale(app) {
                // 用户在恢复窗口内停了核心：撤销本轮刚起的核心，尊重停核
                log(app, "守护重启恢复：恢复期间用户已停核心，本轮让位并停回核心".into()).await;
                stop_core(app, false).await;
                *app.restoring.lock().await = None;
                return Ok(());
            }
            log(app, format!("守护重启恢复：核心已启动（耗时 {} 秒）", restore_t0.elapsed().as_secs())).await;
            // TUN 偏好开但没随核心恢复（冷启动探测瞬时失败）：不等看门狗 30 秒节拍，
            // 立即补开一次（observatory 等待缩短到 15 秒 + 双目标探测）；仍失败则看门狗退避重试
            let tun_pref = app.state.lock().await.tun_enabled;
            if tun_pref && !helper_call(helper::status).await.flatten().unwrap_or(false) {
                restore_stage(app, "核心已起，正在恢复 TUN…").await;
                log(app, "守护重启恢复：TUN 未随核心恢复，立即重试开启".into()).await;
                match tun_retry_once(app, 15).await {
                    Ok(()) => {
                        tun_retry_reset(app).await;
                        log(app, "守护重启恢复：TUN 立即重试成功，已恢复".into()).await;
                    }
                    Err(e) => log(app, format!("守护重启恢复：TUN 立即重试未成功（{e}），看门狗将退避重试")).await,
                }
            }
            if sys_on && !gen_stale(app) {
                if helper_call(helper::status).await.flatten().unwrap_or(false) {
                    // TUN 已接管全机流量：系统代理待恢复证据作废，状态同步为关（互斥）
                    *app.sysproxy_restore_mode.lock().await = None;
                    let mut st = app.state.lock().await;
                    if st.sys_proxy_on {
                        st.sys_proxy_on = false;
                        let _ = save_state(&st);
                    }
                    drop(st);
                    log(app, "守护重启恢复：TUN 已恢复，系统代理不重复开启".into()).await;
                } else {
                    let mode = if sys_mode == "rule" { "rule" } else { "global" };
                    let ports = app.state.lock().await.ports.clone();
                    match set_system_proxy(true, mode, &ports).await {
                        Ok(()) => {
                            let mut st = app.state.lock().await;
                            st.sys_proxy_on = true;
                            st.sys_proxy_mode = mode.to_string();
                            let _ = save_state(&st);
                            drop(st);
                            *app.sysproxy_restore_mode.lock().await = None;
                            log(app, format!("守护重启恢复：系统代理已恢复（{mode}）")).await;
                        }
                        Err(e) => log(app, format!("守护重启恢复：系统代理恢复失败: {e}（待恢复模式已保留，看门狗将重试）")).await,
                    }
                }
            }
            log(app, format!("守护重启恢复完成（总耗时 {} 秒）", restore_t0.elapsed().as_secs())).await;
            Ok(())
        }
        Err(e) => {
            log(app, format!("守护重启恢复：核心自动启动失败: {e}（可点页面核心开关手动启动；偏好保留时看门狗将退避重试）")).await;
            Err(e)
        }
    };
    if !gen_stale(app) {
        *app.restoring.lock().await = None;
    }
    result
}

/// 新守护启动后的重启恢复：按重启前快照自动起核心并恢复系统代理模式，完成后清意图。
/// 意图超过 30 分钟视为过期（守护长时间没起来时不擅自恢复旧状态）。
/// 无意图时走隐式恢复：TUN 或系统代理偏好开着且无抑制标记则按偏好自动恢复（2.3.6，
/// 补旧版守护未写意图的过渡坑）；两者都关的冷启动不恢复。
/// 隐式恢复（无恢复意图或意图过期时）：偏好开着且无抑制标记则按偏好恢复。
async fn implicit_restore(app: &Shared) {
    // 无恢复意图：正常冷启动（TUN 与系统代理偏好都关）不恢复。任一偏好开着
    // 却没有意图时，只可能是旧版守护被 bootout/强杀未写意图（2.3.4 及更早
    // 手动装包、Windows 安装器强杀）或守护崩溃——手动停核心会清活动偏好并写
    // 抑制标记、手动关 TUN/系统代理会清对应偏好，偏好开着就是「升级前在用
    // 代理」的证据，按隐式意图恢复，核心数秒起，不等看门狗慢带；
    // 抑制标记存在（rescue/手动停核心）则跳过，尊重明确意图。
    // 系统代理证据以 State.sys_proxy_on 为准：旧守护优雅停机会关系统代理并清
    // 该状态，纯系统代理模式从旧版优雅停机过渡时无证据可恢复（2.3.5 起的
    // 显式意图路径覆盖此情形）；强杀/崩溃时状态仍在，隐式恢复照常带回。
    let (tun_pref, gw_pref, sys_pref, sys_mode) = {
        let st = app.state.lock().await;
        (st.tun_enabled, st.gateway_enabled, st.sys_proxy_on, st.sys_proxy_mode.clone())
    };
    let marker = read_no_auto_restore_in(&data_dir());
    // 窗口恢复与核心恢复解耦（3.0.0-rc.1）：核心偏好都关/被抑制
    // 时窗口证据仍可单独恢复显示（窗口开着与核心开着是两回事）
    let window_visible = read_window_visible_meta();
    match implicit_restore_decision(tun_pref, sys_pref, marker.is_some()) {
        ImplicitRestore::SkipNoPref => {
            pend_window_restore(app, window_visible).await;
            return;
        }
        ImplicitRestore::SkipSuppressed => {
            let reason = marker.as_ref().map(|m| m.reason.as_str()).filter(|r| !r.is_empty()).unwrap_or("未注明原因");
            log(app, format!("隐式恢复：无恢复意图但存在自动恢复抑制标记（{reason}），跳过自动恢复（点页面核心开关手动启动即可）")).await;
            pend_window_restore(app, window_visible).await;
            return;
        }
        ImplicitRestore::Restore => {}
    }
    let implicit = implicit_restart_intent(tun_pref, gw_pref, sys_pref, &sys_mode, window_visible, now_secs());
    let Some(implicit) = implicit else {
        pend_window_restore(app, window_visible).await;
        return;
    };
    let sys_on = implicit.get("sysProxyOn").and_then(|v| v.as_bool()).unwrap_or(false);
    let mode = implicit.get("sysProxyMode").and_then(|v| v.as_str()).unwrap_or("global").to_string();
    let begin_log = match (tun_pref, sys_on) {
        (true, true) => "隐式恢复：无意图但 TUN 与系统代理偏好开，按偏好自动恢复核心、TUN 与系统代理（旧版守护未写意图/强杀场景）".to_string(),
        (true, false) => "隐式恢复：无意图但 TUN 偏好开，按偏好自动恢复核心与 TUN（旧版守护未写意图/强杀场景）".to_string(),
        _ => format!("隐式恢复：无意图但系统代理偏好开，按偏好自动恢复核心与系统代理（{mode}，旧版守护未写意图/强杀场景）"),
    };
    let _ = run_restore(app, sys_on, &mode, begin_log).await;
    pend_window_restore(app, implicit.get("windowVisible").and_then(|v| v.as_bool()).unwrap_or(false)).await;
    return;
}

async fn restore_after_restart(app: &Shared) {
    let intent = read_meta("restart-intent.json");
    let at = intent.get("at").and_then(|v| v.as_i64()).unwrap_or(0);
    if at <= 0 {
        implicit_restore(app).await;
        return;
    }
    let clear = || {
        let _ = std::fs::remove_file(data_dir().join("restart-intent.json"));
    };
    if intent_expired(at, now_secs()) {
        // 3.0.5 M8：意图过期不再直接丢弃恢复——转隐式恢复判定
        // （偏好开着且无抑制标记仍按偏好恢复，窗口证据同样带回）
        log(app, "守护重启恢复意图已过期（超过 30 分钟），转隐式恢复判定".into()).await;
        clear();
        implicit_restore(app).await;
        return;
    }
    // 窗口恢复先于核心判定（3.0.0-rc.1）：更新前核心关着但窗口
    // 开着时，接管后窗口仍应回来。显隐证据取较新者（rc.2）：
    // 安装窗口期内开关窗口只更新 window-visible.json
    let meta = read_meta("window-visible.json");
    let evidence = hapfq_core::tray::window_evidence_newer(
        intent.get("windowVisible").and_then(|v| v.as_bool()).unwrap_or(false),
        at,
        meta.get("visible").and_then(|v| v.as_bool()).unwrap_or(false),
        meta.get("at").and_then(|v| v.as_i64()).unwrap_or(0),
    );
    pend_window_restore(app, evidence).await;
    if !intent.get("coreRunning").and_then(|v| v.as_bool()).unwrap_or(false) {
        clear();
        return;
    }
    // 显式意图恢复不受抑制标记影响（意图是更新/重启流程的明确快照），但顺手清标记
    if clear_no_auto_restore() {
        log(app, "守护重启恢复：显式恢复意图优先，已清除自动恢复抑制标记".into()).await;
    }
    let sys_on = intent.get("sysProxyOn").and_then(|v| v.as_bool()).unwrap_or(false);
    let sys_mode = intent.get("sysProxyMode").and_then(|v| v.as_str()).unwrap_or("global").to_string();
    // 意图里的 TUN/网关偏好回写状态：旧守护停机路径（或旧版本）可能已把偏好清掉，
    // 只读意图不回写的话 start_core 读到的是「关」，TUN 永远不恢复、看门狗也不重试。
    {
        let tun_intent = intent.get("tunEnabled").and_then(|v| v.as_bool()).unwrap_or(false);
        let gw_intent = intent.get("gatewayEnabled").and_then(|v| v.as_bool()).unwrap_or(false);
        let mut st = app.state.lock().await;
        let mut changed = false;
        if tun_intent && !st.tun_enabled {
            st.tun_enabled = true;
            changed = true;
        }
        if gw_intent && !st.gateway_enabled {
            st.gateway_enabled = true;
            changed = true;
        }
        if changed {
            let _ = save_state(&st);
            log(app, format!("守护重启恢复：按恢复意图回写 TUN 偏好（TUN={tun_intent} 网关={gw_intent}）")).await;
        }
    }
    let _ = run_restore(app, sys_on, &sys_mode, format!("守护重启恢复：开始恢复（意图：核心运行中 TUN={} 系统代理={sys_on} {sys_mode}），用已存测速结果选出口立即启动", intent.get("tunEnabled").and_then(|v| v.as_bool()).unwrap_or(false))).await;
    clear();
}

/// Windows 守护重启拉起脚本（纯函数，便于单测钉住引号）：探活等守护自起 -> 拉起 -> 复探重试。
/// Launch 必须给 wscript 的脚本路径加引号：Start-Process 的 -ArgumentList 不会自动给
/// 带空格参数加引号，`C:\Program Files\...` 不加引号会被 wscript 截成 `C:\Program`
/// （2026-12-20 真机：托盘守护重启后守护回不来 + WScript「没有文件扩展名」错误框）。
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn win_restarter_script(port: u16, fallback_port: Option<u16>, dir_s: &str, exe_s: &str) -> String {
    // 双口探活（3.0.5 M6）：新口被占回退旧口时旧口应答也算起来
    let ports = match fallback_port {
        Some(fb) if fb != port => format!("$ports=@({port},{fb})"),
        _ => format!("$ports=@({port})"),
    };
    format!(
        "{ports}; function Probe {{ foreach($p in $ports){{ try {{ $r=Invoke-RestMethod -Uri \"http://127.0.0.1:$p/api/version\" -TimeoutSec 2; if($null -ne $r.data.version){{ return $true }} }} catch {{ }} }}; return $false }}; function Launch {{ $vbs=Join-Path '{dir_s}' 'run-hidden.vbs'; if (Test-Path $vbs) {{ Start-Process wscript.exe -ArgumentList ('\"' + $vbs + '\"') }} else {{ Start-Process '{exe_s}' }} }}; Start-Sleep -Seconds 1; for($i=0;$i -lt 10;$i++){{ if(Probe){{exit 0}}; Start-Sleep -Milliseconds 500 }}; Launch; for($i=0;$i -lt 20;$i++){{ if(Probe){{exit 0}}; Start-Sleep -Milliseconds 500 }}; Launch; for($i=0;$i -lt 20;$i++){{ if(Probe){{exit 0}}; Start-Sleep -Milliseconds 500 }}"
    )
}

fn spawn_daemon_restarter(bind_addr: &str, fallback_port: Option<u16>) {
    let port = bind_addr.parse::<SocketAddr>().map(|a| a.port()).unwrap_or(hapfq_core::setting::DEFAULT_UI_PORT);
    #[cfg(target_os = "windows")]
    {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                // PowerShell 单引号字符串转义：' 双写为 ''
                let dir_s = dir.display().to_string().replace('\'', "''");
                let exe_s = exe.display().to_string().replace('\'', "''");
                // 三段兜底（对齐 Mac）：先探活等守护自起 -> 拉起 -> 探活重试 -> 再拉起 -> 探活重试；
                // 探活校验响应含 version 字段，防把别的服务误判为守护已起
                let script = win_restarter_script(port, fallback_port, &dir_s, &exe_s);
                let mut cmd = std::process::Command::new("powershell");
                cmd.args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &script]);
                hapfq_core::no_window(&mut cmd);
                let _ = cmd.spawn();
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Ok(exe) = std::env::current_exe() {
            // sh 单引号转义：' -> '\''
            let exe_s = exe.display().to_string().replace('\'', "'\\''");
            // 按实际监听端口探活并校验响应含 version；三段兜底：等 KeepAlive -> kickstart/bootstrap/直跑 -> 复探。
            // 双口探活（3.0.5 M6）：页面口迁移回退旧口时旧口应答也算起来
            let probe_ports = match fallback_port {
                Some(fb) if fb != port => format!("{port} {fb}"),
                _ => format!("{port}"),
            };
            let script = format!(
                "probe() {{ for p in {probe_ports}; do curl -sf --max-time 2 http://127.0.0.1:$p/api/version 2>/dev/null | grep -q '\"version\"' && return 0; done; return 1; }}; sleep 1; for i in 1 2 3 4 5 6 7 8 9 10; do probe && exit 0; sleep 0.5; done; launchctl kickstart -k gui/$(id -u)/com.hapfq 2>/dev/null || launchctl bootstrap gui/$(id -u) /Library/LaunchAgents/com.hapfq.plist 2>/dev/null || nohup '{exe_s}' >>/tmp/hapfq-daemon.log 2>&1 & sleep 2; for i in 1 2 3 4 5 6 7 8 9 10; do probe && exit 0; sleep 0.5; done"
            );
            let _ = std::process::Command::new("/bin/sh").args(["-c", &script]).spawn();
        }
    }
}

/// 一键诊断报告：守护端生成脱敏文本（不含订阅链接与节点凭据），浏览器下载。
async fn get_diagnostics(AxState(app): AxState<Shared>) -> Response {
    let (ports, setting, counts, connected, tun_enabled, sys_on, sys_mode, sub_addresses) = {
        let st = app.state.lock().await;
        let sub_nodes: usize = st.subscriptions.iter().map(|s| s.servers.len()).sum();
        (
            st.ports.clone(),
            st.setting.clone(),
            (st.servers.len(), st.subscriptions.len(), sub_nodes),
            st.connected.clone().unwrap_or_else(|| "未连接".into()),
            st.tun_enabled,
            st.sys_proxy_on,
            st.sys_proxy_mode.clone(),
            st.subscriptions.iter().map(|s| s.address.clone()).collect::<Vec<String>>(),
        )
    };
    let running = core_running(&app).await;
    let sp = system_proxy_status(&app).await;
    let tun_running = helper_call(helper::status).await.flatten().unwrap_or(false);
    let xray_ver = match find_xray(&setting) {
        Some(p) => binary_version(&p, &["version"], parse_xray_version).await,
        None => "未找到".into(),
    };
    let sb_ver = match find_singbox() {
        Some(p) => binary_version(&p, &["version"], parse_singbox_version).await,
        None => "未找到".into(),
    };
    let sp_status = app.speedtest.lock().await.clone();
    let upd = app.update_check.lock().await.clone();
    // rescue 自检项（只读版）：守护响应、直连连通、系统代理读回
    let direct_code = {
        let mut args: Vec<String> = vec!["curl".into(), "-s".into(), "--http1.1".into(), "--max-time".into(), "5".into()];
        args.extend(win_curl_extra());
        args.extend(["https://www.baidu.com".into(), "-o".into(), if cfg!(target_os = "windows") { "NUL".into() } else { "/dev/null".into() }, "-w".into(), "%{http_code}".into()]);
        let refs: Vec<&str> = args.iter().map(|a| a.as_str()).collect();
        run_tool(&refs, Duration::from_secs(8)).await.map(|s| s.trim().to_string()).unwrap_or_else(|_| "失败".into())
    };
    // 守护日志优先读落盘文件尾部（跨重启/更新都在，内存环重启即丢）；文件读不到时回退内存环
    let daemon_lines: Vec<String> = {
        let file_text = std::fs::read_to_string(daemon_log_path()).unwrap_or_default();
        let lines: Vec<String> = file_text.lines().map(|s| s.to_string()).collect();
        if lines.is_empty() {
            app.logs.lock().await.iter().cloned().collect()
        } else {
            lines
        }
    };
    let daemon_tail: Vec<&String> = daemon_lines.iter().rev().take(200).collect();
    let core_text = read_core_log_tail();
    let core_lines: Vec<&str> = core_text.lines().collect();
    let core_tail: Vec<&&str> = core_lines.iter().rev().take(200).collect();
    let mut report = String::new();
    report.push_str("# HapFQ 诊断报告\n\n");
    report.push_str("> 提示：本报告含日志段落（已自动脱敏），分享前请再看一眼，确认没有不想公开的内容。\n\n");
    report.push_str(&format!("- 生成时间（Unix 秒）：{}\n", now_secs()));
    report.push_str(&format!("- HapFQ 版本：{VERSION}\n"));
    report.push_str(&format!("- 操作系统：{} {}\n", std::env::consts::OS, std::env::consts::ARCH));
    report.push_str(&format!("- 守护监听：{}（局域网访问管理页面：{}）\n", app.bind_addr, if bind_is_lan(&app.bind_addr) { "开" } else { "关" }));
    report.push_str(&format!("- 核心版本：Xray {xray_ver} / sing-box {sb_ver}\n"));
    report.push_str(&format!("- 本体最新版：{}（检查于 {}）\n", upd.latest.as_deref().unwrap_or("未查到"), upd.checked_at));
    report.push_str(&format!("- 端口：SOCKS {} / HTTP {} / 规则 {} / 页面 {}\n", ports.socks5, ports.http, ports.http_with_pac, ports.ui_port));
    report.push_str(&format!("- 核心运行：{}；当前连接：{}\n", if running { "运行中" } else { "未运行" }, connected));
    report.push_str(&format!("- TUN：开关 {} / 实际运行 {}\n", if tun_enabled { "开" } else { "关" }, if tun_running { "是" } else { "否" }));
    {
        let rt = app.tun_retry.lock().await;
        if rt.attempts > 0 {
            report.push_str(&format!("- TUN 自动恢复重试：已失败 {} 次；最近失败原因：{}\n", rt.attempts, rt.last_error));
        }
    }
    report.push_str(&format!("- 守护日志文件：{}（落盘，2MB 轮转）\n", daemon_log_path().display()));
    {
        let gw = app.gateway.lock().await;
        let gw_pref = app.state.lock().await.gateway_enabled;
        report.push_str(&format!("- 网关模式：偏好 {} / 实际激活 {}{}\n",
            if gw_pref { "开" } else { "关" },
            if gw.active { "是" } else { "否" },
            if gw.last_error.is_empty() { String::new() } else { format!("（最近错误：{}）", gw.last_error) }));
    }
    report.push_str(&format!("- 系统代理（状态记录）：{} {}\n", if sys_on { "开" } else { "关" }, sys_mode));
    report.push_str(&format!("- 系统代理（读回）：{}\n", sp));
    report.push_str(&format!("- 节点计数：手动 {} 个，订阅 {} 条共 {} 个节点（不含链接与凭据）\n", counts.0, counts.1, counts.2));
    report.push_str(&format!("- 定时自动测速：间隔 {} 小时；最近一轮 {}（{}/{}，来源 {}）\n", setting.auto_speedtest_interval_hours, sp_status.finished_at, sp_status.done, sp_status.total, if sp_status.source.is_empty() { "无" } else { &sp_status.source }));
    report.push_str(&format!("- 分流模式：{}；DNS 模式：{}；局域网共享代理：{}\n", setting.pac_mode, setting.dns_mode, if setting.port_sharing { "开" } else { "关" }));
    report.push_str("\n## rescue 自检项（只读）\n\n");
    report.push_str("- 守护响应：✓（本报告由守护生成）\n");
    report.push_str(&format!("- 直连自检（百度）：{}\n", if direct_code == "200" { "✓ 200".to_string() } else { format!("✗ 返回 {direct_code}") }));
    report.push_str(&format!("- TUN 进程状态：{}\n", if tun_running { "运行中" } else { "未运行" }));
    report.push_str("\n## 守护日志（最近 200 行，已脱敏）\n\n```\n");
    for l in daemon_tail.iter().rev() {
        report.push_str(&redact_sensitive_with(l, &sub_addresses));
    }
    report.push_str("```\n\n## 核心日志（最近 200 行，已脱敏）\n\n```\n");
    for l in core_tail.iter().rev() {
        report.push_str(&redact_core_line_with(l, &sub_addresses));
        report.push('\n');
    }
    report.push_str("```\n");
    let filename = format!("hapfq-diagnostics-{}.md", yyyymmdd(now_secs()));
    (
        [
            (header::CONTENT_TYPE, "text/markdown; charset=utf-8".to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{filename}\"")),
        ],
        report,
    )
        .into_response()
}

/// TUN 特权 helper 内的 sing-box 固定副本：安装脚本把它复制到
/// /Library/PrivilegedHelperTools/hapfq-sing-box，helper 以同目录副本运行 TUN 核心。
/// 在线更新只换数据目录副本，这份不跟着变——重装辅助服务时才刷新。
fn tun_singbox_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        let base = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into());
        PathBuf::from(base).join("HapFQ").join("hapfq-sing-box.exe")
    }
    #[cfg(not(target_os = "windows"))]
    PathBuf::from("/Library/PrivilegedHelperTools/hapfq-sing-box")
}

async fn get_core_updates(AxState(app): AxState<Shared>) -> Response {
    let setting = app.state.lock().await.setting.clone();
    let xray_path = find_xray(&setting);
    let sb_path = find_singbox();
    let xray_current = match &xray_path {
        Some(p) => binary_version(p, &["version"], parse_xray_version).await,
        None => "unknown".into(),
    };
    let sb_current = match &sb_path {
        Some(p) => binary_version(p, &["version"], parse_singbox_version).await,
        None => "unknown".into(),
    };
    // TUN helper 副本的实际版本（文件不存在或跑不出 version 时为 null）
    let tun_sb = tun_singbox_path();
    let tun_current: Value = if tun_sb.exists() {
        let p = tun_sb.to_string_lossy().to_string();
        match run_tool(&[&p, "version"], Duration::from_secs(10)).await {
            Ok(out) => parse_singbox_version(&out).map(Value::String).unwrap_or(Value::Null),
            Err(_) => Value::Null,
        }
    } else {
        Value::Null
    };
    let xray_latest = latest_github_tag(&app, "XTLS/Xray-core").await;
    let sb_latest = latest_github_tag(&app, "SagerNet/sing-box").await;
    let recorded = read_meta("core-versions.json");
    ok(json!({
        "xray": {
            "current": xray_current,
            "latest": xray_latest,
            "path": xray_path.map(|p| p.to_string_lossy().to_string()),
            "recorded": recorded.get("xray").cloned().unwrap_or(json!(null)),
        },
        "singbox": {
            "current": sb_current,
            "latest": sb_latest,
            "path": sb_path.map(|p| p.to_string_lossy().to_string()),
            "recorded": recorded.get("singbox").cloned().unwrap_or(json!(null)),
        },
        "tunSingbox": {"current": tun_current},
        "geoUpdatedAt": read_meta("geo-meta.json").get("updatedAt").cloned().unwrap_or(json!(0)),
        "gfwlistUpdatedAt": read_meta("gfwlist-meta.json").get("updatedAt").cloned().unwrap_or(json!(0)),
        "gfwlistDomainCount": read_meta("gfwlist-meta.json").get("domainCount").cloned().unwrap_or(json!(0)),
    }))
}

fn xray_asset_name() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Some("Xray-macos-arm64-v8a.zip"),
        ("macos", "x86_64") => Some("Xray-macos-64.zip"),
        ("linux", "x86_64") => Some("Xray-linux-64.zip"),
        ("linux", "aarch64") => Some("Xray-linux-arm64-v8a.zip"),
        ("windows", "x86_64") => Some("Xray-windows-64.zip"),
        _ => None,
    }
}

fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// 下载并安装最新 Xray：官方 .dgst 校验 SHA-256 后解压，装到数据目录（find 顺序最前）。
async fn update_xray_binary(app: &Shared) -> Result<String, String> {
    let tag = latest_github_tag(app, "XTLS/Xray-core").await.ok_or("查不到 Xray 最新版（GitHub API 不可达）")?;
    let asset = xray_asset_name().ok_or_else(|| format!("当前平台（{}/{}）没有预置的 Xray 资产", std::env::consts::OS, std::env::consts::ARCH))?;
    let base = format!("https://github.com/XTLS/Xray-core/releases/download/{tag}");
    let dl_dir = data_dir().join(".core-dl");
    let _ = std::fs::create_dir_all(&dl_dir);
    let zip_path = dl_dir.join(asset);
    let dgst_path = dl_dir.join(format!("{asset}.dgst"));
    // 先镜像下载并按官方 dgst 验 SHA-256；校验不过回退官方地址重下一次（校验标准不降）
    for use_mirror in [true, false] {
        download_file_opts(app, &format!("{base}/{asset}"), &zip_path, 600, use_mirror).await?;
        download_file_opts(app, &format!("{base}/{asset}.dgst"), &dgst_path, 120, use_mirror).await?;
        let dgst = std::fs::read_to_string(&dgst_path).map_err(|e| format!("读取 dgst 失败: {e}"))?;
        let expected = dgst
            .lines()
            .find_map(|l| l.trim().strip_prefix("SHA2-256="))
            .map(|s| s.trim().to_ascii_lowercase())
            .ok_or("dgst 里没有 SHA2-256 行")?;
        let bytes = std::fs::read(&zip_path).map_err(|e| format!("读取 Xray 包失败: {e}"))?;
        if sha256_hex_bytes(&bytes) == expected {
            break;
        }
        if use_mirror && has_mirrors(app).await {
            log(app, "Xray 镜像包 SHA-256 校验失败，已回退官方地址重试".into()).await;
            continue;
        }
        return Err("Xray 包 SHA-256 校验不通过，已放弃安装".into());
    }
    let xdir = dl_dir.join("xrayx");
    let _ = std::fs::remove_dir_all(&xdir);
    let _ = std::fs::create_dir_all(&xdir);
    let zip_s = zip_path.to_string_lossy().to_string();
    let xdir_s = xdir.to_string_lossy().to_string();
    // Windows 自带 bsdtar 解 zip；Unix 先 unzip 后 python3 兜底
    if cfg!(target_os = "windows") {
        run_tool(&["tar", "-xf", &zip_s, "-C", &xdir_s], Duration::from_secs(120)).await.map_err(|e| format!("Xray 解压失败: {e}"))?;
    } else if run_tool(&["unzip", "-o", "-q", &zip_s, "-d", &xdir_s], Duration::from_secs(120)).await.is_err() {
        run_tool(&["python3", "-m", "zipfile", "-e", &zip_s, &xdir_s], Duration::from_secs(120)).await.map_err(|e| format!("Xray 解压失败: {e}"))?;
    }
    let bin = xdir.join(core_bin_name("xray"));
    if !bin.exists() {
        return Err("Xray 解压后没找到二进制".into());
    }
    // 换前校验：新二进制必须能跑 version 且解析出版本号，否则不动 target
    {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755));
        }
    }
    let bin_s = bin.to_string_lossy().to_string();
    match run_tool(&[&bin_s, "version"], Duration::from_secs(10)).await {
        Ok(out) if parse_xray_version(&out).is_some() => {}
        Ok(_) => return Err("Xray 新二进制校验失败（version 输出无法解析），已放弃安装".into()),
        Err(e) => return Err(format!("Xray 新二进制校验失败（version 跑不起来）: {e}")),
    }
    let target = data_dir().join(core_bin_name("xray"));
    let staged = data_dir().join(".xray-new");
    std::fs::copy(&bin, &staged).map_err(|e| format!("Xray 安装失败: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755));
    }
    // 旧版留 .bak：新版若启动失败，post_core_update 据此回滚
    if target.exists() && backup_file(&target).is_none() {
        let _ = std::fs::remove_file(&staged);
        return Err("Xray 安装失败: 旧版备份失败".into());
    }
    std::fs::rename(&staged, &target).map_err(|e| {
        let _ = std::fs::remove_file(&staged);
        format!("Xray 安装失败: {e}")
    })?;
    strip_quarantine(&target).await;
    // 顺带同步包内的 geo 数据（与新核心同源）；但用户经 Geo 更新装过 Loyalsoldier 数据时
    // 不覆盖——官方包内 geo 会把用户选的规则库换掉，Geo 更新的成果就白做了
    let geo_updated = read_meta("geo-meta.json").get("updatedAt").and_then(|v| v.as_i64()).unwrap_or(0);
    if geo_updated > 0 {
        log(app, "Xray 包内 geo 数据未同步：保留用户经 Geo 更新安装的数据".into()).await;
    } else {
        for f in ["geoip.dat", "geosite.dat"] {
            let src = xdir.join(f);
            if file_size(&src) > 100_000 {
                let _ = std::fs::copy(&src, data_dir().join(f));
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dl_dir);
    Ok(tag.trim_start_matches('v').to_string())
}

/// 下载并安装最新 sing-box（复用 install_singbox_from_tar）。
/// 校验：与钉值版本相同时验钉值；更新版本验 GitHub API 资产 digest；
/// API 没给 digest 时记日志并维持解压+version 校验（不静默降级为不校验）。
async fn update_singbox_binary(app: &Shared) -> Result<String, String> {
    let release_text = fetch_text_via_attempts(app, "https://api.github.com/repos/SagerNet/sing-box/releases/latest").await
        .map_err(|_| "查不到 sing-box 最新版（GitHub API 不可达）".to_string())?;
    let release: Value = serde_json::from_str(&release_text).map_err(|_| "查不到 sing-box 最新版（GitHub API 响应无法解析）".to_string())?;
    let tag = release.get("tag_name").and_then(|v| v.as_str()).ok_or("查不到 sing-box 最新版（GitHub API 无 tag_name）")?.to_string();
    let platform = singbox_platform().ok_or_else(|| format!("当前平台（{}/{}）没有预置的 sing-box 资产", std::env::consts::OS, std::env::consts::ARCH))?;
    let ver = tag.trim_start_matches('v');
    let asset = format!("sing-box-{ver}-{platform}.{}", if cfg!(target_os = "windows") { "zip" } else { "tar.gz" });
    let url = format!("https://github.com/SagerNet/sing-box/releases/download/{tag}/{asset}");
    let dl_dir = data_dir().join(".core-dl");
    let _ = std::fs::create_dir_all(&dl_dir);
    let tar_path = dl_dir.join(&asset);
    download_file(app, &url, &tar_path, 600).await?;
    // 校验下载包：钉值优先，其次 API digest（verify_asset 含大小兜底）
    if tag == SINGBOX_TAG {
        if let Err(e) = verify_pinned_asset(&tar_path, SINGBOX_SHA256, &asset) {
            let _ = std::fs::remove_file(&tar_path);
            return Err(format!("sing-box 下载包校验失败: {e}"));
        }
    } else {
        let assets = parse_release_assets(&release);
        match assets.iter().find(|a| a.name == asset) {
            Some(meta) => {
                let bytes = std::fs::read(&tar_path).map_err(|e| format!("读取 sing-box 包失败: {e}"))?;
                if let Err(e) = verify_asset(bytes.len() as u64, &hapfq_core::selfupdate::sha256_hex(&bytes), meta) {
                    let _ = std::fs::remove_file(&tar_path);
                    return Err(format!("sing-box 下载包校验失败: {e}"));
                }
                if meta.digest.is_none() {
                    log(app, "sing-box 官方资产未提供 SHA-256 digest，已按文件大小校验并继续解压校验".into()).await;
                }
            }
            None => {
                log(app, "sing-box 官方资产元数据里没有本平台资产，维持解压+version 校验".into()).await;
            }
        }
    }
    let target = data_dir().join(core_bin_name("sing-box"));
    install_singbox_from_tar(app, &tar_path, ver, platform, &target, "可手动下载后把 sing-box 放到数据目录").await?;
    let _ = std::fs::remove_dir_all(&dl_dir);
    Ok(ver.to_string())
}

/// 把核心二进制回滚到更新前备份（xray.bak / sing-box.bak，更新时由 backup_file 留下）。
/// 备份不存在返回 false（调用方如实提示无可回滚）。
fn restore_core_backup(core: &str) -> bool {
    let target = match core {
        "xray" => data_dir().join(core_bin_name("xray")),
        "sing-box" => data_dir().join(core_bin_name("sing-box")),
        _ => return false,
    };
    let bak = backup_path(&target);
    if !bak.exists() {
        return false;
    }
    restore_backup(&target, Some(&bak))
}

#[derive(Deserialize)]
struct CoreUpdateBody {
    core: String,
}

async fn post_core_update(AxState(app): AxState<Shared>, Json(b): Json<CoreUpdateBody>) -> Response {
    if app.selfupdate.lock().await.phase == UpdatePhase::Installing {
        return fail("在线更新安装中，请等新守护起来后再更新核心");
    }
    if !matches!(b.core.as_str(), "xray" | "sing-box") {
        return fail("core 应为 xray 或 sing-box");
    }
    // 更新全程立忙碌标志：看门狗核心不在册恢复见此让路，防下载窗口抢跑用旧二进制起核
    struct CoreUpdateBusyGuard(Shared);
    impl Drop for CoreUpdateBusyGuard {
        fn drop(&mut self) {
            self.0.core_update_busy.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
    app.core_update_busy.store(true, std::sync::atomic::Ordering::SeqCst);
    let _busy = CoreUpdateBusyGuard(app.clone());
    let was_running = core_running(&app).await;
    if was_running {
        // 先停后换：运行中的二进制不能原地覆盖；保留 TUN 开关，换完按原状态重启
        stop_core(&app, false).await;
    }
    let result = if b.core == "xray" {
        update_xray_binary(&app).await
    } else {
        update_singbox_binary(&app).await
    };
    match result {
        Ok(version) => {
            let key = if b.core == "xray" { "xray" } else { "singbox" };
            let mut rec = read_meta("core-versions.json");
            rec[key] = json!({"version": version, "updatedAt": now_secs()});
            write_meta("core-versions.json", &rec);
            log(&app, format!("{} 已更新到 {version}", b.core)).await;
            if was_running {
                if let Err(e) = start_core(&app).await {
                    // 新版启动失败：回滚旧版二进制再启动，不能把用户留在核心起不来的状态
                    if restore_core_backup(&b.core) {
                        return match start_core(&app).await {
                            Ok(()) => {
                                log(&app, format!("{} 新版 {version} 启动失败，已回滚旧版: {e}", b.core)).await;
                                fail(format!("{} 已更新到 {version}，但新版启动失败，已回滚旧版并恢复运行: {e}", b.core))
                            }
                            Err(e2) => fail(format!("{} 已更新到 {version}，新版启动失败且回滚旧版后仍无法启动: {e}; 回滚后: {e2}", b.core)),
                        };
                    }
                    return fail(format!("{} 已更新到 {version}，但核心重启失败（无旧版备份可回滚）: {e}", b.core));
                }
            }
            let mut data = json!({"core": b.core, "version": version, "restarted": was_running});
            // TUN 的 sing-box 是 helper 里的固定副本，在线更新换不到它——必须明说
            if b.core == "sing-box" && tun_singbox_path().exists() {
                data["tunHelperNote"] = json!("TUN 辅助服务内的 sing-box 副本仍是旧版，在 TUN 卡片点「重装辅助服务」后 TUN 才用新版");
            }
            ok(data)
        }
        Err(e) => {
            if was_running {
                let _ = start_core(&app).await;
            }
            fail(format!("{} 更新失败: {e}", b.core))
        }
    }
}

/// 核心运行中则重启应用新配置（3.0.5 M9）：失败不再静默——日志 +
/// 页面通知双通道，并把错误回给调用方（设置/规则保存据此带 warning）
async fn restart_if_running(app: &Shared) -> Result<(), String> {
    if core_running(app).await {
        if let Err(e) = start_core(app).await {
            log(app, format!("核心重启失败: {e}")).await;
            set_core_notice(app, &format!("核心重启失败：{e}"), "error").await;
            return Err(e);
        }
    }
    Ok(())
}

async fn get_outbounds(AxState(app): AxState<Shared>) -> Response {
    ok(json!({"outbounds": app.state.lock().await.outbounds}))
}
fn validate_outbound(g: &OutboundGroup) -> Result<(), String> {
    if g.name.trim().is_empty() || g.name.chars().count() > 64 {
        return Err("出站组名称不能为空且最多 64 字".into());
    }
    if !matches!(g.strategy.as_str(), "leastPing" | "pinned") {
        return Err(format!("出站组策略不合法：{}（应为 leastPing 或 pinned）", g.strategy));
    }
    if g.members.len() > 500 {
        return Err("出站组成员数量超出上限".into());
    }
    Ok(())
}

async fn post_outbound(AxState(app): AxState<Shared>, Json(g): Json<OutboundGroup>) -> Response {
    if let Err(e) = validate_outbound(&g) {
        return fail(e);
    }
    let mut st = app.state.lock().await;
    if st.outbounds.iter().any(|o| o.name == g.name) {
        return fail(format!("出口 {} 已存在", g.name));
    }
    st.outbounds.push(g);
    let _ = save_state(&st);
    ok(json!({"outbounds": st.outbounds}))
}
async fn put_outbound(AxState(app): AxState<Shared>, Json(g): Json<OutboundGroup>) -> Response {
    if let Err(e) = validate_outbound(&g) {
        return fail(e);
    }
    let mut st = app.state.lock().await;
    if let Some(o) = st.outbounds.iter_mut().find(|o| o.name == g.name) {
        *o = g;
    } else {
        st.outbounds.push(g);
    }
    let _ = save_state(&st);
    ok(json!({"outbounds": st.outbounds}))
}
#[derive(Deserialize)]
struct DeleteOutbound {
    name: String,
}
async fn delete_outbound(AxState(app): AxState<Shared>, Json(b): Json<DeleteOutbound>) -> Response {
    let mut st = app.state.lock().await;
    st.outbounds.retain(|o| o.name != b.name);
    let _ = save_state(&st);
    ok(json!({"outbounds": st.outbounds}))
}

#[derive(Deserialize)]
struct SubscriptionBody {
    address: String,
}

/// 更新一条订阅：拉取 -> 解析 -> 替换节点；连接中的节点按 (name,address,port,protocol)
/// 在新列表中找回并修正 locator，找不到则断开连接并停核；核心在跑且节点还在则以新参数重载。
/// 返回 (节点数, 跳过明细)：跳过明细供页面提示「跳过 N 条无法解析」
/// 及前几条原因（3.0.5；真实总数用 skipped_total 还原）
async fn update_subscription(app: &Shared, address: &str) -> Result<(usize, Vec<String>), String> {
    // per-订阅互斥：手动与定时并发更新同一订阅只跑一轮，后到者直接报错不双写
    {
        let mut set = app.sub_inflight.lock().await;
        if !set.insert(address.to_string()) {
            return Err("该订阅正在更新中，请稍后再试".into());
        }
    }
    struct SubInflightGuard(Shared, String);
    impl Drop for SubInflightGuard {
        fn drop(&mut self) {
            let app = self.0.clone();
            let addr = std::mem::take(&mut self.1);
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    app.sub_inflight.lock().await.remove(&addr);
                });
            }
        }
    }
    let _guard = SubInflightGuard(app.clone(), address.to_string());
    let (body, headers) = match fetch_subscription_routed(app, address).await {
        Ok(v) => v,
        Err(e) => {
            log(app, format!("subscription {address} update failed: {e}")).await;
            return Err(e);
        }
    };
    let (nodes, skipped) = parse_subscription_report(&body, address);
    if nodes.is_empty() {
        let first = skipped.first().cloned().unwrap_or_default();
        log(app, format!("subscription {address} update failed: no parseable nodes ({} skipped: {first})", skipped.len())).await;
        return Err(format!("订阅里没有可解析的节点（跳过 {} 条：{first}）", skipped.len()));
    }
    let skipped_count = hapfq_core::subscription::skipped_total(&skipped);
    // 去重 + 按该订阅的过滤设置过滤；过滤为 0 时报错且保留旧列表（不进下面的替换）
    let (inc, exc) = {
        let st = app.state.lock().await;
        st.subscriptions
            .iter()
            .find(|s| s.address == address)
            .map(|s| (s.filter_include.clone(), s.filter_exclude.clone()))
            .unwrap_or_default()
    };
    let (nodes, deduped, filtered) = prepare_subscription_nodes(nodes, &inc, &exc)?;
    let n = nodes.len();
    let mut reload = false;
    let mut stop = false;
    {
        let mut st = app.state.lock().await;
        let Some(si) = st.subscriptions.iter().position(|s| s.address == address) else {
            let mut sub = Subscription { address: address.to_string(), remarks: String::new(), servers: nodes, status: "updated".into(), auto_select: false, updated_at: now_secs(), ..Default::default() };
            apply_sub_headers(&mut sub, &headers);
            st.subscriptions.push(sub);
            let _ = save_state(&st);
            return Ok((n, skipped));
        };
        // 连接节点保活：先记下旧节点身份（名字四元组 + 身份键；去重后保留的可能是
        // 同身份的另一个名字，四元组对不上时用身份键兜底找回）
        let connected_identity = st.connected.as_deref().and_then(|loc| {
            let parts: Vec<&str> = loc.split(':').collect();
            if let ["sub", sid, id] = parts.as_slice() {
                if sid.parse::<usize>().ok() == Some(si + 1) {
                    if let Ok(i) = id.parse::<usize>() {
                        return st.subscriptions[si]
                            .servers
                            .get(i.wrapping_sub(1))
                            .map(|n| (n.name.clone(), n.address.clone(), n.port, n.protocol, n.identity_key()));
                    }
                }
            }
            None
        });
        // 按身份键重映射延迟/连接/outbound 引用（同身份继承旧延迟，消失的清除）
        st.replace_subscription_by_identity(si, nodes);
        st.subscriptions[si].status = "updated".into();
        st.subscriptions[si].updated_at = now_secs();
        apply_sub_headers(&mut st.subscriptions[si], &headers);
        if st.connected.as_deref() == Some(format!("auto:sub:{}", si + 1).as_str()) {
            reload = true;
        }
        if let Some((name, addr, port, proto, idkey)) = connected_identity {
            match st.subscriptions[si]
                .servers
                .iter()
                .position(|x| x.name == name && x.address == addr && x.port == port && x.protocol == proto)
                .or_else(|| st.subscriptions[si].servers.iter().position(|x| x.identity_key() == idkey))
            {
                Some(idx) => {
                    st.connected = Some(format!("sub:{}:{}", si + 1, idx + 1));
                    reload = true;
                }
                None => {
                    st.connected = None;
                    stop = true;
                }
            }
        }
        let _ = save_state(&st);
    }
    if stop {
        stop_core(app, true).await;
        log(app, format!("subscription {address} updated: connected node disappeared, core stopped")).await;
    } else if reload && core_running(app).await {
        match start_core(app).await {
            Ok(()) => log(app, format!("subscription {address} updated: {n} nodes ({deduped} deduped, {filtered} filtered, {skipped_count} skipped), core reloaded")).await,
            Err(e) => log(app, format!("subscription {address} updated but core reload failed: {e}")).await,
        }
    } else {
        log(app, format!("subscription {address} updated: {n} nodes ({deduped} deduped, {filtered} filtered, {skipped_count} skipped)")).await;
    }
    Ok((n, skipped))
}

async fn put_subscription(AxState(app): AxState<Shared>, Json(b): Json<SubscriptionBody>) -> Response {
    // 更新一条订阅
    match update_subscription(&app, &b.address).await {
        Ok((_, skipped)) => {
            // 响应同 get_state 形 + 跳过数/明细（页面据此提示「跳过 N 条」）
            let mut v = state_json(&app).await;
            if let Some(obj) = v.as_object_mut() {
                obj.insert("skippedCount".into(), json!(hapfq_core::subscription::skipped_total(&skipped)));
                obj.insert("skipped".into(), json!(skipped.iter().take(10).collect::<Vec<_>>()));
            }
            ok(v)
        }
        Err(e) => fail(e),
    }
}

#[derive(Deserialize)]
struct SubIdBody {
    #[serde(default, rename = "subscriptionId")]
    subscription_id: usize,
}

/// 手动去重一条订阅：按节点身份合并重复节点，延迟与连接指向同步重映射。
async fn post_subscription_dedupe(AxState(app): AxState<Shared>, Json(b): Json<SubIdBody>) -> Response {
    if b.subscription_id == 0 {
        return fail("subscriptionId 不合法");
    }
    let (removed, remaining) = {
        let mut st = app.state.lock().await;
        if b.subscription_id > st.subscriptions.len() {
            return fail("订阅不存在");
        }
        let removed = st.dedupe_subscription(b.subscription_id - 1);
        let remaining = st.subscriptions[b.subscription_id - 1].servers.len();
        let _ = save_state(&st);
        (removed, remaining)
    };
    log(&app, format!("subscription {} dedupe: {removed} removed, {remaining} remain", b.subscription_id)).await;
    let mut v = { let st = app.state.lock().await; state_value(&st, false) };
    if let Some(obj) = v.as_object_mut() {
        obj.insert("deduped".into(), json!(removed));
        obj.insert("remaining".into(), json!(remaining));
    }
    ok(v)
}

#[derive(Deserialize)]
struct SubFilterBody {
    #[serde(default, rename = "subscriptionId")]
    subscription_id: usize,
    #[serde(default)]
    include: String,
    #[serde(default)]
    exclude: String,
}

/// 保存订阅过滤关键词并立即应用到当前节点列表。
/// 若过滤后为 0：过滤设置照常保存，但当前列表保留不动并明确警告（下次更新订阅时
/// 若仍为 0 将报错保留旧列表），避免一次误填清仓。连接节点被过滤掉时停核。
async fn put_subscription_filter(AxState(app): AxState<Shared>, Json(b): Json<SubFilterBody>) -> Response {
    if b.subscription_id == 0 {
        return fail("subscriptionId 不合法");
    }
    let si = b.subscription_id - 1;
    let (applied, removed, remaining, stop) = {
        let mut st = app.state.lock().await;
        if si >= st.subscriptions.len() {
            return fail("订阅不存在");
        }
        let connected_before = st.connected.clone();
        // 先试算：过滤后为 0 且现列表非空 -> 只存设置不应用
        let (would_keep, _) = filter_nodes(st.subscriptions[si].servers.clone(), &b.include, &b.exclude);
        st.subscriptions[si].filter_include = b.include.clone();
        st.subscriptions[si].filter_exclude = b.exclude.clone();
        if would_keep.is_empty() && !st.subscriptions[si].servers.is_empty() {
            let remaining = st.subscriptions[si].servers.len();
            let _ = save_state(&st);
            (false, 0, remaining, false)
        } else {
            let (removed, remaining) = st.filter_subscription(si);
            let stop = connected_before.is_some() && st.connected.is_none();
            let _ = save_state(&st);
            (true, removed, remaining, stop)
        }
    };
    if stop {
        stop_core(&app, true).await;
        log(&app, format!("subscription {} filter removed the connected node, core stopped", b.subscription_id)).await;
    }
    log(&app, format!("subscription {} filter saved (include={:?} exclude={:?}): applied={applied} removed={removed} remain={remaining}", b.subscription_id, b.include, b.exclude)).await;
    let mut v = { let st = app.state.lock().await; state_value(&st, false) };
    if let Some(obj) = v.as_object_mut() {
        obj.insert("filterApplied".into(), json!(applied));
        obj.insert("filtered".into(), json!(removed));
        obj.insert("remaining".into(), json!(remaining));
        if !applied {
            obj.insert("filterWarning".into(), json!("过滤关键词已保存，但当前节点会被全部过滤掉，已保留现有列表；更新订阅时若仍为 0 将报错并保留旧列表，请检查关键词"));
        }
    }
    ok(v)
}

async fn post_update_all_subscriptions(AxState(app): AxState<Shared>) -> Response {
    let addresses: Vec<String> = app.state.lock().await.subscriptions.iter().map(|s| s.address.clone()).collect();
    let mut results = Vec::new();
    for addr in addresses {
        match update_subscription(&app, &addr).await {
            Ok((n, skipped)) => results.push(json!({"address": addr, "ok": true, "nodes": n, "skippedCount": hapfq_core::subscription::skipped_total(&skipped)})),
            Err(e) => results.push(json!({"address": addr, "ok": false, "error": e})),
        }
    }
    ok(json!({"results": results}))
}

/// 后台自动更新：每分钟检查一次，到期的订阅依次更新
/// 巡检判定：核心在册但已死、且不在启动中 -> 立即清理（停 TUN/关系统代理）
fn should_cleanup_dead_core(core_present: bool, core_alive: bool, starting: bool) -> bool {
    core_present && !core_alive && !starting
}

/// TUN 显示「运行中」的双查判定：helper 在跑，且（原生模式或链式核心活着）
fn tun_display_running(helper_running: bool, tun_native: bool, core_alive: bool) -> bool {
    helper_running && (tun_native || core_alive)
}

/// helper 运行观测兜底窗（秒）：托盘状态接口 3 秒超时观测不到时，
/// 用最近一次成功观测落定（防 helper 偶发慢响应让托盘 TUN 状态在
/// 运行中/待启动间抖动）；超窗按未运行处理。
const HELPER_OBSERVE_TTL_SECS: i64 = 15;

/// helper 运行观测落定（纯函数）：本轮观测到即用观测值；观测超时
/// （None）时用窗内最近一次成功观测，超窗或从未观测到按未运行。
fn helper_running_effective(observed: Option<bool>, last: Option<(bool, i64)>, now: i64) -> bool {
    match observed {
        Some(v) => v,
        None => last.filter(|(_, at)| now.saturating_sub(*at) <= HELPER_OBSERVE_TTL_SECS).map(|(v, _)| v).unwrap_or(false),
    }
}

/// TUN 抑制显示判定（纯函数）：自动恢复抑制标记存在且 TUN 未运行即 suppressed。
/// rescue 后标记拦住看门狗，TUN 实际已停；页面据此显示「已停（救援后）」
/// 而不是误导的「待启动」（待启动暗示守护会自动把它拉起来，实际不会）。
fn tun_suppressed_display(marker_present: bool, running: bool) -> bool {
    marker_present && !running
}

/// TUN 恢复重试显示判定（纯函数）：抑制时看门狗不会重试，recovering 恒 false。
fn tun_recovering_display(enabled: bool, running: bool, attempts: u32, suppressed: bool) -> bool {
    enabled && !running && attempts > 0 && !suppressed
}

/// TUN 显示状态归类（纯函数，与页面状态栏同口径）：
/// 未安装 / 运行中 / 已停（救援后，抑制）/ 恢复中 / 恢复重试中 / 待启动 / 已关闭。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TunDisplayState {
    NotInstalled,
    Running,
    Suppressed,
    Restoring,
    Recovering,
    PendingStart,
    Off,
}

fn tun_display_state(installed: bool, running: bool, enabled: bool, restoring: bool, recovering: bool, suppressed: bool) -> TunDisplayState {
    if !installed {
        TunDisplayState::NotInstalled
    } else if running {
        TunDisplayState::Running
    } else if suppressed && enabled {
        TunDisplayState::Suppressed
    } else if restoring {
        TunDisplayState::Restoring
    } else if recovering {
        TunDisplayState::Recovering
    } else if enabled {
        TunDisplayState::PendingStart
    } else {
        TunDisplayState::Off
    }
}

/// 显示状态的接口字符串（/api/tun displayState 字段，页面状态栏据此渲染）。
fn tun_display_state_name(state: TunDisplayState) -> &'static str {
    match state {
        TunDisplayState::NotInstalled => "notInstalled",
        TunDisplayState::Running => "running",
        TunDisplayState::Suppressed => "suppressed",
        TunDisplayState::Restoring => "restoring",
        TunDisplayState::Recovering => "recovering",
        TunDisplayState::PendingStart => "pendingStart",
        TunDisplayState::Off => "off",
    }
}

/// 核心存活巡检（5 秒）：核心运行中死亡时自动停 TUN、关系统代理、关 TUN 开关，
/// 避免 TUN 继续捕获流量转发到死端口造成全机黑洞；残留 TUN（核心不在册）同样清理
/// 核心异常退出统一处置：停 TUN/网关恢复路由、回滚系统代理防断网；
/// 未熔断时保留 TUN/网关/系统代理偏好与运行意图，看门狗核心不在册分支
/// 随即整轮自动重启；10 分钟内崩溃达上限熔断——清偏好停重启，防崩溃
/// 风暴反复起停 TUN 抖动全机路由（手动启动核心重置计数）。
async fn handle_core_death(app: &Shared, what: &str) {
    stop_juicity_clients(app).await;
    // 3.0.32：stop 失败明示且不假报已停（tun_native 保留，看门狗残留
    // TUN 分支还能继续清理），不静默留残留 TUN 双重接管
    match helper_call(helper::stop).await {
        Some(Ok(())) | None => *app.tun_native.lock().await = false,
        Some(Err(e)) => {
            log(app, format!("warning: 核心死亡处置时 TUN 停止失败：{e}")).await;
            set_core_notice(app, "TUN 停止失败：辅助服务未确认停止，请到 TUN 卡检查状态", "error").await;
        }
    }
    app.gateway.lock().await.active = false;
    let (deaths, tripped) = {
        let mut cc = app.core_crash.lock().await;
        cc.started_at = None;
        let n = crash_record_death(&mut cc.deaths, std::time::Instant::now());
        (n, crash_breaker_tripped(n))
    };
    if tripped {
        {
            let mut st = app.state.lock().await;
            if st.tun_enabled || st.gateway_enabled {
                st.tun_enabled = false;
                st.gateway_enabled = false;
                let _ = save_state(&st);
            }
        }
        *app.sysproxy_restore_mode.lock().await = None;
        app.core_crash.lock().await.intent = false;
        log(app, format!("{what}已退出（异常）：10 分钟内崩溃 {deaths} 次，已熔断自动重启并关闭 TUN/网关（请看核心日志找原因，手动启动核心可重置）")).await;
    } else {
        log(app, format!("{what}已退出（异常）：保留 TUN/系统代理偏好，看门狗将自动重启（10 分钟内第 {deaths} 次崩溃）")).await;
    }
    tun_retry_reset(app).await;
    // 系统代理回滚防断网：未熔断时偏好转入待恢复证据（核心恢复后自动恢复），
    // 熔断时不保留；两种情形页面都 toast 明示
    let notice = if tripped { "核心多次崩溃已熔断，系统代理已自动关闭" } else { "核心异常退出，系统代理已自动关闭，看门狗将自动重启" };
    rollback_sysproxy_if_down(app, !tripped, Some(notice)).await;
}

/// 常驻 loop 监督：loop panic 后记录日志并重启该 loop（原裸 spawn 时 loop 死亡
/// 无人知晓，看门狗死亡 = 核心/TUN 残留无人清理的黑洞风险）。
fn spawn_supervised<F, Fut>(name: &'static str, app: Shared, f: F)
where
    F: Fn(Shared) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        loop {
            if app.shutting_down.load(std::sync::atomic::Ordering::SeqCst) {
                return;
            }
            let handle = tokio::spawn(f(app.clone()));
            match handle.await {
                Ok(()) => {
                    if app.shutting_down.load(std::sync::atomic::Ordering::SeqCst) {
                        return;
                    }
                    log(&app, format!("后台任务「{name}」意外结束，1 秒后重启")).await;
                }
                Err(e) => {
                    log(&app, format!("后台任务「{name}」异常退出（{e}），1 秒后重启")).await;
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
}

async fn core_watchdog_loop(app: Shared) {
    // 休眠唤醒检测基准：墙钟 vs 单调时钟（休眠期单调时钟不走、墙钟照走）
    let mut last_wall = now_secs();
    let mut last_mono = std::time::Instant::now();
    let mut last_sysproxy_check = std::time::Instant::now() - Duration::from_secs(120);
    let mut wake_pending = false;
    // 核心假死探测：进程活着但 socks 端口不响应（休眠唤醒/网络切换后常见），
    // 每 60 秒 TCP 连一次 socks，连续 3 次失败按核心死亡处置自动重启
    let mut last_socks_probe = std::time::Instant::now() - Duration::from_secs(120);
    let mut socks_fail_streak: u32 = 0;
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        if app.shutting_down.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        {
            let wall = now_secs();
            let mono = std::time::Instant::now();
            if wake_detected(wall - last_wall, mono.duration_since(last_mono).as_secs()) {
                log(&app, format!("检测到系统休眠唤醒（墙钟跳变 {} 秒）：执行对账（系统代理读回、TUN 流量复查、网关重绑）", wall - last_wall)).await;
                wake_pending = true;
                // 网关 DNS 中继绑在旧局域网 IP 上：强制下轮对账重绑（helper 侧同 IP 幂等）
                let mut gw = app.gateway.lock().await;
                gw.active = false;
                gw.last_attempt = 0;
            }
            last_wall = wall;
            last_mono = mono;
        }
        if *app.starting.lock().await > 0 {
            continue;
        }
        // 核心死亡
        let (core_present, core_alive) = {
            let mut c = app.core.lock().await;
            match c.as_mut() {
                Some(cm) => (true, cm.running()),
                None => (false, false),
            }
        };
        // 核心稳定运行满 5 分钟：崩溃计数清零（偶发崩溃不累积熔断）
        if core_alive {
            let mut cc = app.core_crash.lock().await;
            if crash_history_expired(cc.started_at, std::time::Instant::now()) {
                cc.deaths.clear();
            }
        }
        // 死亡清理持 core_op_lock（try_lock，拿不到说明启停进行中，本轮跳过）：
        // 防清理分支在用户重启窗口内 take() 摘掉刚起的新核心
        let death_guard = app.core_op_lock.try_lock().ok();
        if death_guard.is_some() {
            // Juicity 链式客户端死亡：链式出口已断，按核心死亡同等语义处置（自动重启整轮）
            let juicity_dead = {
                let mut js = app.juicity.lock().await;
                !js.is_empty() && js.iter_mut().any(|p| !p.running())
            };
            if juicity_dead && (core_present || *app.tun_native.lock().await) {
                let taken_c = app.core.lock().await.take();
        if let Some(mut c) = taken_c {
                    c.stop().await;
                }
                handle_core_death(&app, "juicity 链式客户端").await;
                continue;
            }
            // 跨家族链式 provider 死亡：链路已断，按核心死亡同等语义处置（2.5.0）
            let provider_dead = {
                let mut ps = app.chain_providers.lock().await;
                !ps.is_empty() && ps.iter_mut().any(|(_, c)| matches!(c.try_wait(), Ok(Some(_))))
            };
            if provider_dead && (core_present || *app.tun_native.lock().await) {
                let taken_c = app.core.lock().await.take();
        if let Some(mut c) = taken_c {
                    c.stop().await;
                }
                handle_core_death(&app, "链式 provider 核心").await;
                continue;
            }
            // 3.0.5 H1：持锁后复算核心在册/存活（循环头探针到拿锁之间
            // 可能刚完成一次原生 TUN 启动，旧核心已被停并摘册）；原生
            // 模式核心在 helper 里，本地无核心不是死亡，不进清理分支
            let (core_present_now, core_alive_now) = {
                let mut g = app.core.lock().await;
                (g.is_some(), g.as_mut().map(|c| c.running()).unwrap_or(false))
            };
            if !*app.tun_native.lock().await && should_cleanup_dead_core(core_present_now, core_alive_now, false) {
                let _ = app.core.lock().await.take();
                handle_core_death(&app, "核心进程").await;
                continue;
            }
            // 核心假死：进程活着但 socks 端口连续 3 次（60 秒一轮）连不上，按死亡处置
            let native_now = *app.tun_native.lock().await;
            if (core_alive || native_now) && last_socks_probe.elapsed() >= Duration::from_secs(60) {
                last_socks_probe = std::time::Instant::now();
                let socks_port = app.state.lock().await.ports.socks5;
                let probe = tokio::time::timeout(Duration::from_secs(2), tokio::net::TcpStream::connect(("127.0.0.1", socks_port))).await;
                if matches!(probe, Ok(Ok(_))) {
                    socks_fail_streak = 0;
                } else {
                    socks_fail_streak += 1;
                    log(&app, format!("核心假死探测：socks 端口 {socks_port} 第 {socks_fail_streak} 次连不上")).await;
                    if socks_fail_streak >= 3 {
                        socks_fail_streak = 0;
                        let taken_c = app.core.lock().await.take();
        if let Some(mut c) = taken_c {
                            c.stop().await;
                        }
                        handle_core_death(&app, "核心进程（假死）").await;
                        continue;
                    }
                }
            } else if !core_alive && !native_now {
                socks_fail_streak = 0;
            }
        }
        drop(death_guard);
        // 原生 TUN 的 sing-box 死亡 / 残留 TUN（helper 在跑但核心不在册）
        let mut helper_running = helper_call(helper::status).await.flatten().unwrap_or(false);
        if helper_running {
            let native = *app.tun_native.lock().await;
            let core_present = app.core.lock().await.is_some();
            // 原生 TUN 稳定运行满 5 分钟同样清崩溃计数
            if native {
                let mut cc = app.core_crash.lock().await;
                if crash_history_expired(cc.started_at, std::time::Instant::now()) {
                    cc.deaths.clear();
                }
            }
            if !native && !core_present && *app.starting.lock().await == 0 {
                log(&app, "检测到残留 TUN（核心未运行）：自动停止".into()).await;
                let _ = helper_call(helper::stop).await;
                helper_running = false;
            }
        } else if *app.tun_native.lock().await {
            *app.tun_native.lock().await = false;
            app.gateway.lock().await.active = false;
            // 原生 TUN sing-box 死亡同样计入崩溃熔断：反复起停抖动路由时熔断停重试
            let (deaths, tripped) = {
                let mut cc = app.core_crash.lock().await;
                cc.started_at = None;
                let n = crash_record_death(&mut cc.deaths, std::time::Instant::now());
                (n, crash_breaker_tripped(n))
            };
            if tripped && !auto_restore_suppressed() {
                {
                    let mut st = app.state.lock().await;
                    if st.tun_enabled || st.gateway_enabled {
                        st.tun_enabled = false;
                        st.gateway_enabled = false;
                        let _ = save_state(&st);
                    }
                }
                app.core_crash.lock().await.intent = false;
                log(&app, format!("TUN sing-box 已退出（异常）：10 分钟内崩溃 {deaths} 次，已熔断自动重试并关闭 TUN/网关（请看核心日志找原因，手动启动核心可重置）")).await;
                rollback_sysproxy_if_down(&app, false, Some("核心多次崩溃已熔断，系统代理已自动关闭")).await;
            } else if auto_restore_suppressed() {
                // rescue 刚停掉 TUN：抑制标记在有效期内，看门狗不许把 TUN 带回来
                // （原生 TUN 模式下 rescue 停 helper 后本分支否则会整轮重启核心复活 TUN）
                log(&app, "TUN sing-box 已退出：存在自动恢复抑制标记（rescue），不自动重试（手动启动核心后恢复正常）".into()).await;
            } else {
            // 不清偏好：sing-box 异常退出多为瞬时故障，保留偏好并退避重试整轮重启（不限次）
            log(&app, "TUN sing-box 已退出（异常）：保留 TUN 偏好，看门狗将自动重试".into()).await;
            let (attempts, last) = {
                let rt = app.tun_retry.lock().await;
                (rt.attempts, rt.last)
            };
            if tun_retry_due(attempts, last, std::time::Instant::now()) {
                log(&app, format!("TUN 对账重试：原生 TUN 异常退出后自动重启（第 {} 次）", attempts + 1)).await;
                match start_core(&app).await {
                    Ok(()) => {
                        if helper_call(helper::status).await.flatten().unwrap_or(false) {
                            tun_retry_reset(&app).await;
                            log(&app, "TUN 对账重试成功：TUN 已恢复".into()).await;
                        }
                        // Ok 但 TUN 没起来：start_core 内部回滚已记失败原因，下一轮退避再试
                    }
                    Err(e) => {
                        let reason = format!("原生 TUN 整轮重启失败: {e}");
                        tun_retry_note_failure(&app, &reason).await;
                        log(&app, format!("TUN 对账重试失败: {e}")).await;
                    }
                }
            }
            }
        }
        // 核心不在册整轮恢复：核心不在册、TUN/系统代理偏好开、无抑制标记时直接
        // run_restore 整轮恢复（起核心 + TUN 立即重试 + 系统代理），退避沿用 TUN
        // 重试节拍（前 8 次 30 秒、之后 2 分钟、不限次）。补旧守护未写意图时
        // 启动恢复被跳过、TUN 对账重试又因核心未活着永不触发的坑（2.3.5 真机：
        // TUN「待启动」3 分钟核心一直不起）。恢复窗口/在线更新安装中不抢跑。
        {
            let core_present_now = app.core.lock().await.is_some();
            let native_now = *app.tun_native.lock().await;
            let (tun_pref_now, sys_state_now, sys_mode_now) = {
                let st = app.state.lock().await;
                (st.tun_enabled, st.sys_proxy_on, st.sys_proxy_mode.clone())
            };
            let pending_mode = app.sysproxy_restore_mode.lock().await.clone();
            let sys_pref_now = sys_state_now || pending_mode.is_some();
            let sys_mode_now = pending_mode.unwrap_or(sys_mode_now);
            let restoring_now = app.restoring.lock().await.is_some();
            let installing_now = app.selfupdate.lock().await.phase == UpdatePhase::Installing || app.core_update_busy.load(std::sync::atomic::Ordering::SeqCst);
            let core_intent_now = app.core_crash.lock().await.intent;
            if core_absent_watchdog_should_restore(core_present_now, native_now, tun_pref_now, sys_pref_now, core_intent_now, auto_restore_suppressed(), restoring_now, installing_now) {
                let (attempts, last) = {
                    let rt = app.tun_retry.lock().await;
                    (rt.attempts, rt.last)
                };
                if tun_retry_due(attempts, last, std::time::Instant::now()) {
                    let what = match (tun_pref_now, sys_pref_now) {
                        (true, true) => "TUN 与系统代理",
                        (true, false) => "TUN",
                        (false, true) => "系统代理",
                        _ => "核心运行意图",
                    };
                    let begin = format!("看门狗恢复：核心未运行但{what}偏好开着，整轮恢复（第 {} 次）", attempts + 1);
                    match run_restore(&app, sys_pref_now, &sys_mode_now, begin).await {
                        Ok(()) => {
                            let tun_up = helper_call(helper::status).await.flatten().unwrap_or(false);
                            if !tun_pref_now || tun_up {
                                tun_retry_reset(&app).await;
                                log(&app, "看门狗恢复成功：核心已恢复".into()).await;
                            } else {
                                log(&app, "看门狗恢复：核心已恢复，TUN 仍未起来（失败原因已记录，看门狗继续退避重试 TUN）".into()).await;
                            }
                        }
                        Err(e) => {
                            let reason = format!("核心未运行整轮恢复失败: {e}");
                            tun_retry_note_failure(&app, &reason).await;
                            log(&app, format!("看门狗恢复失败: {e}")).await;
                        }
                    }
                }
                continue;
            }
        }
        // TUN 对账重试：偏好开、核心在跑、TUN 却没起来（更新后恢复瞬时失败等）时退避重试：
        // 前 8 次每 30 秒、之后每 2 分钟、不限次（旧版 8 次上限真机实证会放弃恢复）；
        // 链式家族先 TUN-only 补开（不重启核心），连续失败 3 次后升级整轮 start_core 兜底
        // （与手动开启同路径：旧核心的 observatory/DNS 状态可能持续拖垮 TUN-only 探测）。
        // 成功或偏好关（用户手动关 TUN/停核心）时清重试状态，看门狗不擅自重开。
        {
            let tun_pref = app.state.lock().await.tun_enabled;
            let core_alive2 = app.core.lock().await.as_mut().map(|c| c.running()).unwrap_or(false) || *app.tun_native.lock().await;
            // 系统代理待恢复重试：恢复时核心已起但系统代理设置失败（待恢复模式保留），
            // 纯系统代理模式下退避重试设置；TUN 已接管时待恢复证据作废并同步状态为关
            let pending_mode = app.sysproxy_restore_mode.lock().await.clone();
            if helper_running && pending_mode.is_some() {
                *app.sysproxy_restore_mode.lock().await = None;
                let mut st = app.state.lock().await;
                if st.sys_proxy_on {
                    st.sys_proxy_on = false;
                    let _ = save_state(&st);
                }
            } else if sysproxy_watchdog_should_retry(core_alive2, tun_pref, pending_mode.is_some(), helper_running, auto_restore_suppressed()) {
                let (attempts, last) = {
                    let rt = app.tun_retry.lock().await;
                    (rt.attempts, rt.last)
                };
                if tun_retry_due(attempts, last, std::time::Instant::now()) {
                    let mode = pending_mode.as_deref().unwrap_or("global");
                    let ports = app.state.lock().await.ports.clone();
                    log(&app, format!("看门狗恢复：系统代理待恢复，自动重试开启（第 {} 次）", attempts + 1)).await;
                    match set_system_proxy(true, mode, &ports).await {
                        Ok(()) => {
                            let mut st = app.state.lock().await;
                            st.sys_proxy_on = true;
                            st.sys_proxy_mode = mode.to_string();
                            let _ = save_state(&st);
                            drop(st);
                            *app.sysproxy_restore_mode.lock().await = None;
                            tun_retry_reset(&app).await;
                            log(&app, "看门狗恢复成功：系统代理已恢复".into()).await;
                        }
                        Err(e) => {
                            let reason = format!("系统代理恢复失败: {e}");
                            tun_retry_note_failure(&app, &reason).await;
                            log(&app, format!("看门狗恢复失败: {e}")).await;
                        }
                    }
                }
            }
            // 抑制标记存在（rescue/手动停核心）看门狗同样不重试 TUN：
            // 触发条件纯函数不变，标记只作额外闸门，手动启动核心/开 TUN 清标记后恢复正常
            if tun_watchdog_should_retry(tun_pref, core_alive2, helper_running) && !auto_restore_suppressed() {
                let (attempts, last) = {
                    let rt = app.tun_retry.lock().await;
                    (rt.attempts, rt.last)
                };
                if tun_retry_due(attempts, last, std::time::Instant::now()) {
                    if tun_retry_escalate(attempts) {
                        log(&app, format!("TUN 对账重试：TUN-only 已连续失败 {attempts} 次，整轮重启核心兜底（与手动开启同路径）")).await;
                        match start_core(&app).await {
                            Ok(()) => {
                                if helper_call(helper::status).await.flatten().unwrap_or(false) {
                                    tun_retry_reset(&app).await;
                                    log(&app, "TUN 对账重试成功：整轮重启后 TUN 已恢复".into()).await;
                                }
                            }
                            Err(e) => {
                                let reason = format!("整轮重启核心失败: {e}");
                                tun_retry_note_failure(&app, &reason).await;
                                log(&app, format!("TUN 对账重试失败: {e}")).await;
                            }
                        }
                    } else {
                        log(&app, format!("TUN 对账重试：偏好开但 TUN 未运行，自动重试开启（第 {} 次）", attempts + 1)).await;
                        if tun_retry_once(&app, 60).await.is_ok() {
                            tun_retry_reset(&app).await;
                            log(&app, "TUN 对账重试成功：TUN 已恢复".into()).await;
                        }
                    }
                }
            } else if helper_running || !tun_pref {
                tun_retry_reset(&app).await;
            }
        }
        // 唤醒后 TUN 流量复查：TUN 进程活着不等于路由还通（合盖期间网络已换）。
        // 探测不通就停 TUN 交给既有重试分支重建（链式走 TUN-only、原生走整轮）。
        if wake_pending {
            wake_pending = false;
            let tun_pref = app.state.lock().await.tun_enabled;
            if helper_running && tun_pref {
                let probe_url = app.state.lock().await.setting.node_probe_url.clone();
                if hapfq_core::speedtest::probe_tun_traffic(&probe_url, Duration::from_secs(6)).await {
                    log(&app, "唤醒对账：TUN 流量探测通过".into()).await;
                } else {
                    log(&app, "唤醒对账：TUN 流量探测不通，停 TUN 交看门狗重建".into()).await;
                    let _ = helper_call(helper::stop).await;
                    *app.tun_native.lock().await = false;
                    app.gateway.lock().await.active = false;
                    tun_retry_reset(&app).await;
                }
            }
        }
        // 系统代理读回对账（60 秒一轮，唤醒后立即）：偏好开但 OS 设置被系统/
        // 网络切换清掉时自动重开；别家代理占着不抢（读回 External 不动作）。
        if last_sysproxy_check.elapsed() >= Duration::from_secs(60) {
            last_sysproxy_check = std::time::Instant::now();
            let (pref_on, mode, ports) = {
                let st = app.state.lock().await;
                (st.sys_proxy_on, st.sys_proxy_mode.clone(), st.ports.clone())
            };
            let core_alive = app.core.lock().await.as_mut().map(|c| c.running()).unwrap_or(false) || *app.tun_native.lock().await;
            if pref_on && core_alive && !helper_running && !auto_restore_suppressed() {
                let readback = sysproxy_readback_state(&app).await;
                if sysproxy_reconcile_should_reapply(pref_on, core_alive, helper_running, false, readback) {
                    let mode = if mode == "rule" { "rule" } else { "global" };
                    match set_system_proxy(true, mode, &ports).await {
                        Ok(()) => log(&app, "系统代理对账：OS 设置已被清除，自动重新开启".into()).await,
                        Err(e) => log(&app, format!("系统代理对账：重新开启失败: {e}")).await,
                    }
                }
            }
        }
        // 网关对账：偏好开、TUN 在跑、网关却没激活（helper 重启/恢复失败）时重试，
        // 60 秒节流防失败刷屏；helper 说网关已不在时同步记账
        {
            let (pref, active, last_attempt) = {
                let pref = app.state.lock().await.gateway_enabled;
                let rt = app.gateway.lock().await;
                (pref, rt.active, rt.last_attempt)
            };
            let native = *app.tun_native.lock().await;
            let core_alive = app.core.lock().await.as_mut().map(|c| c.running()).unwrap_or(false);
            let tun_running = tun_display_running(helper_running, native, core_alive);
            if pref && tun_running && !active && now_secs() - last_attempt >= 60 {
                gateway_on_tun_up(&app).await;
            } else if active && !tun_running {
                app.gateway.lock().await.active = false;
            } else if active && tun_running && now_secs() - last_attempt >= 60 {
                // 换网/DHCP 后 LAN IP 变化（无休眠事件）：DNS 中继还绑旧 IP，检测到变化重绑
                if let Some(ip) = detect_lan_ipv4().await {
                    let stored = app.gateway.lock().await.lan_ip.clone();
                    if !stored.is_empty() && stored != ip.to_string() {
                        log(&app, format!("网关对账：局域网 IP 已变化（{stored} -> {ip}），重绑网关 DNS")).await;
                        app.gateway.lock().await.active = false;
                        app.gateway.lock().await.last_attempt = 0;
                        gateway_on_tun_up(&app).await;
                    } else {
                        app.gateway.lock().await.last_attempt = now_secs();
                    }
                }
            }
        }
    }
}

/// 启动对账是否应暂缓系统代理回滚：无显式意图且隐式恢复将按偏好恢复时，
/// State.sys_proxy_on 是隐式恢复的唯一证据，回滚会先把它清掉、恢复无从谈起；
/// 暂缓到 restore_after_restart 执行（核心启动失败时 start_core 自带回滚兜底）。
/// 有显式意图时不暂缓：意图快照自带系统代理状态，回滚不丢证据。
async fn startup_sysproxy_rollback_deferred(app: &Shared) -> bool {
    let intent = read_meta("restart-intent.json");
    if intent.get("at").and_then(|v| v.as_i64()).unwrap_or(0) > 0 {
        return false;
    }
    let (tun_pref, sys_pref) = {
        let st = app.state.lock().await;
        (st.tun_enabled, st.sys_proxy_on)
    };
    implicit_restore_decision(tun_pref, sys_pref, auto_restore_suppressed()) == ImplicitRestore::Restore
}

/// 启动对账：清掉上一守护进程留下的孤儿——残留 TUN 停掉、
/// 按配置文件路径杀掉孤儿核心进程、系统代理状态与核心存活对齐
async fn startup_reconcile(app: &Shared) {
    // 对账步 helper 调用带 6s 超时：helper 挂起时对账不再吃满 20s 读超时×2
    if helper_call_timeout(helper::status, 6).await.flatten().unwrap_or(false) {
        match helper_call_timeout(helper::stop, 6).await {
            Some(_) => log(app, "启动对账：已停止残留 TUN".into()).await,
            None => log(app, "启动对账：停残留 TUN 超时（后台线程继续停，对账先行）".into()).await,
        }
    }
    // juicity 链式客户端孤儿：按配置路径模式清（上一守护被 kill -9 时子进程可能残留占链式口）
    {
        let pat = format!("{}/juicity-", data_dir().display());
        #[cfg(target_os = "windows")]
        {
            let script = format!(
                "Get-CimInstance Win32_Process | Where-Object {{ $_.CommandLine -like '*{pat}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}"
            );
            if run_tool(&["powershell", "-NoProfile", "-NonInteractive", "-Command", &script], Duration::from_secs(10)).await.is_ok() {
                log(app, "启动对账：已终止孤儿 juicity 客户端".into()).await;
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            if run_tool(&["pkill", "-f", &pat], Duration::from_secs(5)).await.is_ok() {
                log(app, "启动对账：已终止孤儿 juicity 客户端".into()).await;
            }
        }
    }
    for cfg in ["core.json", "singbox.json"] {
        let path = data_dir().join(cfg).display().to_string();
        #[cfg(target_os = "windows")]
        {
            // Windows 按命令行含配置路径精确匹配（CIM 查询），不误杀其他 xray/sing-box
            let script = format!(
                "Get-CimInstance Win32_Process | Where-Object {{ $_.CommandLine -like '*{path}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}"
            );
            if run_tool(&["powershell", "-NoProfile", "-NonInteractive", "-Command", &script], Duration::from_secs(10)).await.is_ok() {
                log(app, format!("启动对账：已终止孤儿核心进程（{cfg}）")).await;
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            // pkill 找到并杀掉进程时退出码 0（run_tool 把非零退出当错误返回）
            if run_tool(&["pkill", "-f", &path], Duration::from_secs(5)).await.is_ok() {
                log(app, format!("启动对账：已终止孤儿核心进程（{cfg}）")).await;
            }
        }
    }
    if startup_sysproxy_rollback_deferred(app).await {
        log(app, "启动对账：无恢复意图但 TUN/系统代理偏好开，暂缓系统代理回滚，交隐式恢复处理".into()).await;
    } else {
        rollback_sysproxy_if_down(app, true, Some("核心未运行，系统代理已自动关闭")).await;
    }
}

/// 停机信号：Ctrl-C 或 SIGTERM（launchd bootout 发 SIGTERM）
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn subscription_auto_update_loop(app: Shared) {
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let (enabled, interval_secs, due) = {
            let st = app.state.lock().await;
            let enabled = st.setting.subscription_auto_update_mode == "autoUpdate" && st.setting.subscription_auto_update_interval_hour > 0;
            let interval_secs = st.setting.subscription_auto_update_interval_hour * 3600;
            let now = now_secs();
            let due: Vec<String> = if enabled {
                st.subscriptions.iter().filter(|s| now - s.updated_at >= interval_secs).map(|s| s.address.clone()).collect()
            } else {
                Vec::new()
            };
            (enabled, interval_secs, due)
        };
        let _ = (enabled, interval_secs);
        // 失败退避：故障订阅不再每分钟重试一轮多路线抓取（失败时刻记 meta，1 小时内跳过）
        let mut attempts = read_meta("sub-auto-attempt.json");
        for addr in due {
            let last_fail = attempts.get(&addr).and_then(|v| v.as_i64()).unwrap_or(0);
            if now_secs() - last_fail < 3600 {
                continue;
            }
            match update_subscription(&app, &addr).await {
                Ok((n, skipped)) => log(&app, format!("auto-update subscription {addr}: {n} nodes ({} skipped)", hapfq_core::subscription::skipped_total(&skipped))).await,
                Err(e) => {
                    attempts[&addr] = json!(now_secs());
                    write_meta("sub-auto-attempt.json", &attempts);
                    log(&app, format!("auto-update subscription {addr} failed: {e}（1 小时后重试）")).await;
                }
            }
        }
    }
}

// ---------- 规则集订阅（2.5.0） ----------

/// 规则集下载大小上限：超过拒绝并保留旧集（防误填大文件 URL 打爆磁盘/解析）
const RULESET_MAX_BYTES: u64 = 64 * 1024 * 1024;

fn rulesets_dir() -> PathBuf {
    data_dir().join("rulesets")
}

fn ruleset_srs_path(name: &str) -> PathBuf {
    rulesets_dir().join(format!("{name}.srs"))
}

fn ruleset_json_path(name: &str) -> PathBuf {
    rulesets_dir().join(format!("{name}.json"))
}

fn ruleset_txt_path(name: &str) -> PathBuf {
    rulesets_dir().join(format!("{name}.txt"))
}

/// 原子写文件：先写同目录临时文件再改名，读者永远看不到半成品。
fn write_file_atomic(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_file_name(format!(".{}.tmp", path.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default()));
    std::fs::write(&tmp, bytes).map_err(|e| format!("写入失败: {e}"))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("保存失败: {e}"))
}

/// 从 State + 本地文件构建已解析规则集（生成器与连接求值共用）。
/// 文件形态：.srs 集引用 <name>.srs（binary），文本集引用 <name>.json
/// （source 格式，由解析条目生成）；条目从 <name>.json 解析
/// （文本集是生成物、.srs 集是反编译产物）。含 Xray 无法展开的条目时
/// 走部分展开（可展开条目照常生效、跳过条数进 warning 明说）；超展开
/// 上限只展开前 LIMIT 条（跳过条数同样明说）；无可展开条目时
/// entries=None 并在 entries_error 明说（Xray 模式下引用它的规则被跳过，
/// 永不因规则集阻断核心启动）；反编译失败/文件损坏同理明说不阻断。
/// 匹配器按 Xray 展开切片构建，保证连接求值口径与 Xray 实际展开一致。
fn build_resolved_rulesets(st: &State) -> Vec<hapfq_core::ruleset::ResolvedRuleset> {
    use hapfq_core::ruleset::{classify_parsed_entries, expand_limit_warning, parse_source_json, ruleset_tag, xray_expand_dropped, xray_expand_slice, ResolvedRuleset, RulesetFile, RulesetMatcher};
    st.rulesets
        .iter()
        .map(|sub| {
            let srs = ruleset_srs_path(&sub.name);
            let json_p = ruleset_json_path(&sub.name);
            // 返回 (entries, entries_error, unsupported, warning)
            let parse_entries = |json_p: &std::path::Path| -> (Option<Vec<hapfq_core::ruleset::RsEntry>>, String, usize, String) {
                let Ok(text) = std::fs::read_to_string(json_p) else {
                    return (None, "二进制规则集反编译失败（sing-box 未就绪或文件损坏），Xray 模式下引用它的规则不生效；sing-box 家族可正常使用".into(), 0, String::new());
                };
                let Ok(v) = serde_json::from_str::<Value>(&text) else {
                    return (None, "规则集条目文件损坏，请重新更新该规则集".into(), 0, String::new());
                };
                let (entries, unsupported) = parse_source_json(&v);
                let (entries, err, warning) = classify_parsed_entries(entries, unsupported);
                (entries, err, unsupported, warning)
            };
            let (file, entries, entries_error, unsupported, warning) = match sub.format.as_str() {
                "srs" if srs.exists() => {
                    let (entries, err, unsupported, warning) = parse_entries(&json_p);
                    (Some(RulesetFile { path: srs, binary: true }), entries, err, unsupported, warning)
                }
                "text" if json_p.exists() => {
                    let (entries, err, unsupported, warning) = parse_entries(&json_p);
                    (Some(RulesetFile { path: json_p, binary: false }), entries, err, unsupported, warning)
                }
                _ => (None, None, "尚未下载成功".to_string(), 0, String::new()),
            };
            // 超上限跳过条数与警告合并：部分展开 + 超上限两类跳过都明说（与 xray_ruleset_warnings 同口径）
            let xray_dropped = entries.as_ref().map(|e| xray_expand_dropped(e.len())).unwrap_or(0);
            let warning = if xray_dropped > 0 {
                let limit = expand_limit_warning(xray_dropped);
                if warning.is_empty() { limit } else { format!("{warning}；{limit}") }
            } else {
                warning
            };
            // 3.0.5：文本条目达解析上限（200000）时页面明说可能已截断
            let warning = if entries.as_ref().map(|e| e.len() >= hapfq_core::ruleset::MAX_TEXT_RULESET_ENTRIES).unwrap_or(false) {
                let t = "条目已达 200000 上限，超出部分已截断";
                if warning.is_empty() { t.to_string() } else { format!("{warning}；{t}") }
            } else {
                warning
            };
            let matcher = entries.as_ref().map(|e| RulesetMatcher::from_entries(xray_expand_slice(e)));
            ResolvedRuleset { name: sub.name.clone(), tag: ruleset_tag(&sub.name), file, entries, matcher, entries_error, unsupported, xray_dropped, warning }
        })
        .collect()
}

/// 已解析规则集（带缓存）：任一规则集内容变化后缓存键变化自动重建。
async fn resolved_rulesets(app: &Shared) -> std::sync::Arc<Vec<hapfq_core::ruleset::ResolvedRuleset>> {
    let (key, st_snapshot) = {
        let st = app.state.lock().await;
        let key = st.rulesets.iter().map(|r| format!("{}:{}:{}", r.name, r.content_hash, r.format)).collect::<Vec<_>>().join("|");
        (key, st.clone())
    };
    {
        let cache = app.rulesets_cache.lock().await;
        if cache.0 == key {
            return cache.1.clone();
        }
    }
    let built = std::sync::Arc::new(build_resolved_rulesets(&st_snapshot));
    let mut cache = app.rulesets_cache.lock().await;
    *cache = (key, built.clone());
    built
}

/// 生效规则是否引用某规则集（更新后是否需要重载核心的判定）。
fn ruleset_referenced_by_effective(st: &State, name: &str) -> bool {
    let eff = hapfq_core::rules::effective_rules(&st.setting.pac_mode, &st.rules_text);
    hapfq_core::rules::referenced_rulesets(&eff).iter().any(|n| n == name)
}

async fn set_ruleset_error(app: &Shared, name: &str, err: &str) {
    let mut st = app.state.lock().await;
    if let Some(sub) = st.rulesets.iter_mut().find(|r| r.name == name) {
        sub.last_error = err.to_string();
        let _ = save_state(&st);
    }
}

/// .srs 反编译失败分类：Infra=sing-box 未就绪（.srs 本体仍可安装，
/// sing-box 家族照常可用）；Invalid=文件本身坏（拒绝安装、保留旧集）。
enum DecompileErr {
    Infra(String),
    Invalid(String),
}

/// 反编译指定 .srs 文件到 json_out（临时路径）：成功返回 (条目数, 不支持条数)。
async fn decompile_srs_file(app: &Shared, srs_path: &std::path::Path, json_out: &std::path::Path) -> Result<(usize, usize), DecompileErr> {
    let sb = match find_singbox() {
        Some(p) => p,
        None => ensure_singbox(app).await.map_err(|e| DecompileErr::Infra(format!("sing-box 未就绪（{e}），二进制规则集未反编译条目")))?,
    };
    let args: Vec<String> = vec![sb.to_string_lossy().to_string(), "rule-set".into(), "decompile".into(), "-o".into(), json_out.to_string_lossy().to_string(), srs_path.to_string_lossy().to_string()];
    let refs: Vec<&str> = args.iter().map(|a| a.as_str()).collect();
    run_tool(&refs, Duration::from_secs(60)).await.map_err(|e| DecompileErr::Invalid(format!("反编译失败: {e}")))?;
    let text = std::fs::read_to_string(json_out).map_err(|e| DecompileErr::Invalid(format!("反编译产物读取失败: {e}")))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| DecompileErr::Invalid(format!("反编译产物解析失败: {e}")))?;
    let (entries, unsupported) = hapfq_core::ruleset::parse_source_json(&v);
    Ok((entries.len(), unsupported))
}

struct RulesetUpdateOutcome {
    changed: bool,
    format: String,
    entry_count: usize,
    note: String,
}

/// 更新一条规则集：多路线下载（镜像/应用内代理）→ 校验（大小上限、格式、
/// 条目非空）→ 原子替换 → 记录状态。任何一步失败保留旧集并记 last_error。
/// 内容变化且被生效规则引用、核心在跑时自动重载核心（走 start_core
/// 既有路径，TUN/系统代理按既有语义恢复）。
async fn update_ruleset(app: &Shared, name: &str) -> Result<RulesetUpdateOutcome, String> {
    let (url, old_hash) = {
        let st = app.state.lock().await;
        let sub = st.rulesets.iter().find(|r| r.name == name).ok_or_else(|| format!("规则集 {name} 不存在"))?;
        (sub.url.clone(), sub.content_hash.clone())
    };
    let dir = rulesets_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建规则集目录失败: {e}"))?;
    let staging = dir.join(format!(".staging-{name}.bin"));
    let (size, via) = match download_file_opts_via(app, &url, &staging, 300, true).await {
        Ok(v) => v,
        Err(e) => {
            set_ruleset_error(app, name, &e).await;
            return Err(e);
        }
    };
    let fail = |app: &Shared, name: &str, staging: &std::path::Path, e: String| {
        let _ = std::fs::remove_file(staging);
        let app = app.clone();
        let name = name.to_string();
        async move {
            set_ruleset_error(&app, &name, &e).await;
            e
        }
    };
    if size > RULESET_MAX_BYTES {
        let e = fail(app, name, &staging, format!("下载文件 {size} 字节，超过规则集上限 {} MB，已保留旧规则集", RULESET_MAX_BYTES / 1024 / 1024)).await;
        return Err(e);
    }
    let bytes = match std::fs::read(&staging) {
        Ok(b) => b,
        Err(e) => {
            let e = fail(app, name, &staging, format!("读取下载文件失败: {e}")).await;
            return Err(e);
        }
    };
    let hash = hapfq_core::selfupdate::sha256_hex(&bytes);
    // 校验并安装：.srs 走魔数校验 + 反编译；文本走解析（0 条有效即失败）
    let installed: Result<(String, usize, String), String> = if hapfq_core::ruleset::srs_bytes_valid(&bytes) {
        // 先反编译验证再安装：文件坏则拒绝并保留旧集；sing-box 未就绪时
        // 仍安装 .srs 本体（sing-box 家族可用，条目待下次更新反编译）
        let dir2 = rulesets_dir();
        let tmp_srs = dir2.join(format!(".staging-{name}.srs"));
        let tmp_json = dir2.join(format!(".staging-{name}.json"));
        match write_file_atomic(&tmp_srs, &bytes) {
            Ok(()) => match decompile_srs_file(app, &tmp_srs, &tmp_json).await {
                Ok((count, unsupported)) => {
                    let note = if unsupported > 0 && count > 0 {
                        format!("反编译 {count} 条，{}", hapfq_core::ruleset::partial_expand_warning(unsupported))
                    } else if unsupported > 0 {
                        format!("反编译 0 条可展开条目，{}", hapfq_core::ruleset::all_unsupported_error(unsupported))
                    } else {
                        format!("反编译 {count} 条")
                    };
                    match std::fs::rename(&tmp_srs, ruleset_srs_path(name)).and_then(|()| std::fs::rename(&tmp_json, ruleset_json_path(name))) {
                        Ok(()) => Ok(("srs".to_string(), count, note)),
                        Err(e) => Err(format!("保存规则集失败: {e}")),
                    }
                }
                Err(DecompileErr::Infra(note)) => match std::fs::rename(&tmp_srs, ruleset_srs_path(name)) {
                    Ok(()) => {
                        let _ = std::fs::remove_file(ruleset_json_path(name));
                        let _ = std::fs::remove_file(&tmp_json);
                        Ok(("srs".to_string(), 0, note))
                    }
                    Err(e) => Err(format!("保存规则集失败: {e}")),
                },
                Err(DecompileErr::Invalid(e)) => {
                    let _ = std::fs::remove_file(&tmp_srs);
                    let _ = std::fs::remove_file(&tmp_json);
                    Err(format!("二进制规则集校验失败（{e}），已保留旧规则集"))
                }
            },
            Err(e) => Err(e),
        }
    } else {
        let text = String::from_utf8_lossy(&bytes);
        let (entries, stats) = hapfq_core::ruleset::parse_text_ruleset(&text);
        if entries.is_empty() {
            Err(format!("下载内容解析出 0 条有效条目（无效行 {}），已保留旧规则集", stats.invalid_lines))
        } else {
            let src = hapfq_core::ruleset::build_source_json(&entries).to_string();
            match write_file_atomic(&ruleset_txt_path(name), &bytes).and_then(|()| write_file_atomic(&ruleset_json_path(name), src.as_bytes())) {
                Ok(()) => {
                    let _ = std::fs::remove_file(ruleset_srs_path(name));
                    // 3.0.5：条目超上限截断明说（note 进更新响应与日志）
                    let trunc_note = hapfq_core::ruleset::text_ruleset_entries_error(&stats);
                    let note = if trunc_note.is_empty() {
                        format!("有效 {} 行、无效 {} 行", stats.valid_lines, stats.invalid_lines)
                    } else {
                        format!("有效 {} 行、无效 {} 行；{trunc_note}", stats.valid_lines, stats.invalid_lines)
                    };
                    Ok(("text".to_string(), entries.len(), note))
                }
                Err(e) => Err(e),
            }
        }
    };
    let _ = std::fs::remove_file(&staging);
    let (format, entry_count, note) = match installed {
        Ok(v) => v,
        Err(e) => {
            set_ruleset_error(app, name, &e).await;
            return Err(e);
        }
    };
    let changed = hash != old_hash;
    {
        let mut st = app.state.lock().await;
        if let Some(sub) = st.rulesets.iter_mut().find(|r| r.name == name) {
            sub.format = format.clone();
            sub.updated_at = now_secs() as u64;
            sub.entry_count = entry_count;
            sub.last_error = String::new();
            sub.content_hash = hash;
            let _ = save_state(&st);
        }
    }
    log(app, format!("规则集 {name} 更新成功（{format}，{entry_count} 条，来源 {via}）：{note}")).await;
    if changed {
        let referenced = {
            let st = app.state.lock().await;
            ruleset_referenced_by_effective(&st, name)
        };
        if referenced && core_running(app).await {
            match start_core(app).await {
                Ok(()) => log(app, format!("规则集 {name} 内容已变化，核心已重载")).await,
                Err(e) => log(app, format!("规则集 {name} 更新后核心重载失败: {e}（请手动重启核心）")).await,
            }
        }
    }
    Ok(RulesetUpdateOutcome { changed, format, entry_count, note })
}

/// 规则集自动更新：60 秒检查到期（interval_hours>0），失败 1 小时退避
/// （与订阅自动更新同节拍，退避时刻记 meta）。
async fn ruleset_auto_update_loop(app: Shared) {
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let due: Vec<String> = {
            let st = app.state.lock().await;
            let now = now_secs() as u64;
            st.rulesets
                .iter()
                .filter(|r| r.interval_hours > 0 && now.saturating_sub(r.updated_at) >= r.interval_hours as u64 * 3600)
                .map(|r| r.name.clone())
                .collect()
        };
        let mut attempts = read_meta("ruleset-auto-attempt.json");
        for name in due {
            let last_fail = attempts.get(&name).and_then(|v| v.as_i64()).unwrap_or(0);
            if now_secs() - last_fail < 3600 {
                continue;
            }
            match update_ruleset(&app, &name).await {
                Ok(out) => log(&app, format!("规则集自动更新 {name}: {} 条（changed={}）", out.entry_count, out.changed)).await,
                Err(e) => {
                    attempts[&name] = json!(now_secs());
                    write_meta("ruleset-auto-attempt.json", &attempts);
                    log(&app, format!("规则集自动更新 {name} 失败: {e}（1 小时后重试）")).await;
                }
            }
        }
    }
}

// ---------- IP 转发网关模式 ----------

/// 网关运行时状态（守护侧记账；真相以 helper 读回为准，页面读 /api/gateway 时再对账）
#[derive(Default)]
struct GatewayRuntimeState {
    active: bool,
    lan_ip: String,
    last_error: String,
    last_attempt: i64,
}

/// TUN 接口地址段（172.19.0.0/30）：局域网 IP 探测要排除它（TUN 开着时默认路由走 TUN，
/// 朴素探测会把 TUN 地址当成局域网 IP）
fn is_tun_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 172 && o[1] == 19 && o[2] == 0 && o[3] < 4
}

/// 解析 macOS `scutil --nwi`：按接口块收集 IPv4 地址，跳过 utun*（TUN 接口）
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_scutil_nwi(out: &str) -> Vec<std::net::Ipv4Addr> {
    let mut v = Vec::new();
    let mut skip = false;
    for line in out.lines() {
        let t = line.trim();
        if let Some((name, _)) = t.split_once(" : flags") {
            skip = name.trim().starts_with("utun");
            continue;
        }
        if skip {
            continue;
        }
        if let Some(addr) = t.strip_prefix("address    :").or_else(|| t.strip_prefix("address :")) {
            if let Ok(ip) = addr.trim().parse::<std::net::Ipv4Addr>() {
                v.push(ip);
            }
        }
    }
    v
}

/// 解析 macOS `ifconfig`：只收 en* 物理接口（Wi-Fi/有线）的 inet 地址
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_ifconfig_en(out: &str) -> Vec<std::net::Ipv4Addr> {
    let mut v = Vec::new();
    let mut in_en = false;
    for line in out.lines() {
        if !line.starts_with(|c: char| c.is_whitespace()) {
            let name = line.split(':').next().unwrap_or("");
            in_en = name.starts_with("en");
            continue;
        }
        if in_en {
            let t = line.trim_start();
            if let Some(rest) = t.strip_prefix("inet ") {
                if let Some(ip) = rest.split_whitespace().next().and_then(|s| s.parse::<std::net::Ipv4Addr>().ok()) {
                    v.push(ip);
                }
            }
        }
    }
    v
}

/// 解析 Windows Get-NetIPAddress 的 JSON：排除 wintun/sing-box/HapFQ TUN 网卡
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn parse_win_netip_json(out: &str) -> Vec<std::net::Ipv4Addr> {
    let Ok(v) = serde_json::from_str::<Value>(out.trim()) else { return Vec::new() };
    let items: Vec<&Value> = match &v {
        Value::Array(a) => a.iter().collect(),
        Value::Object(_) => vec![&v],
        _ => Vec::new(),
    };
    let mut out_v = Vec::new();
    for it in items {
        let alias = it.get("InterfaceAlias").and_then(|x| x.as_str()).unwrap_or("").to_lowercase();
        if alias.contains("wintun") || alias.contains("singbox") || alias.contains("sing-box") || alias == "hapfq" {
            continue;
        }
        if let Some(ip) = it.get("IPAddress").and_then(|x| x.as_str()).and_then(|s| s.parse::<std::net::Ipv4Addr>().ok()) {
            out_v.push(ip);
        }
    }
    out_v
}

/// 解析 Linux `ip -o -4 addr show scope global`：跳过 tun 接口
#[cfg_attr(any(target_os = "macos", target_os = "windows"), allow(dead_code))]
fn parse_linux_ip_addr(out: &str) -> Vec<std::net::Ipv4Addr> {
    let mut v = Vec::new();
    for line in out.lines() {
        let mut parts = line.split_whitespace();
        let _idx = parts.next();
        let Some(iface) = parts.next() else { continue };
        if iface.starts_with("tun") || iface.starts_with("utun") {
            continue;
        }
        let rest: Vec<&str> = parts.collect();
        if let Some(pos) = rest.iter().position(|s| *s == "inet") {
            if let Some(ip) = rest.get(pos + 1).and_then(|s| s.split('/').next()).and_then(|s| s.parse::<std::net::Ipv4Addr>().ok()) {
                v.push(ip);
            }
        }
    }
    v
}

/// 探测本机局域网 IPv4（物理接口，排除 TUN）：网关地址与 DNS 绑定都用它
async fn detect_lan_ipv4() -> Option<std::net::Ipv4Addr> {
    let mut candidates: Vec<std::net::Ipv4Addr> = Vec::new();
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = run_tool(&["scutil", "--nwi"], Duration::from_secs(5)).await {
            candidates = parse_scutil_nwi(&out);
        }
        if candidates.is_empty() {
            if let Ok(out) = run_tool(&["ifconfig"], Duration::from_secs(5)).await {
                candidates = parse_ifconfig_en(&out);
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        let script = "Get-NetIPAddress -AddressFamily IPv4 | Select-Object IPAddress,InterfaceAlias | ConvertTo-Json -Compress";
        if let Ok(out) = run_tool(&["powershell", "-NoProfile", "-NonInteractive", "-Command", script], Duration::from_secs(10)).await {
            candidates = parse_win_netip_json(&out);
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        if let Ok(out) = run_tool(&["ip", "-o", "-4", "addr", "show", "scope", "global"], Duration::from_secs(5)).await {
            candidates = parse_linux_ip_addr(&out);
        }
    }
    candidates.retain(|ip| !is_tun_ipv4(*ip));
    if let Some(ip) = hapfq_core::gateway::pick_lan_ipv4(&candidates) {
        return Some(ip);
    }
    // 兜底：UDP connect 技巧（TUN 关着时有效；TUN 开着时会拿到 TUN 地址，已在上面排除）
    let sock = std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !is_tun_ipv4(ip) && hapfq_core::gateway::is_usable_lan_ipv4(ip) => Some(ip),
        _ => None,
    }
}

/// 调 helper 开网关并核对读回：转发读回开 + DNS 在跑才算成功，否则明说哪项没成
async fn gateway_apply_on(app: &Shared) -> Result<Value, String> {
    let ip = detect_lan_ipv4().await.ok_or("未检测到本机局域网 IP：请确认已连接 Wi-Fi/网线")?;
    let ip_str = ip.to_string();
    // 3.0.5 M19：网关 DNS 上游随设置（显式设置 → DNS 设置首个纯 IP → 223.5.5.5）
    let upstream = {
        let st = app.state.lock().await;
        hapfq_core::singbox_gen::gateway_dns_upstream_addr(&st.setting)
    };
    let g = helper_call(move || helper::gateway(true, &ip_str, &upstream))
        .await
        .ok_or("TUN 辅助服务无响应")??;
    let forwarding = g.get("forwarding").and_then(|v| v.as_bool());
    let dns = g.get("dnsRunning").and_then(|v| v.as_bool()).unwrap_or(false);
    let active = g.get("active").and_then(|v| v.as_bool()).unwrap_or(false);
    if active && forwarding == Some(true) && dns {
        let mut rt = app.gateway.lock().await;
        rt.active = true;
        rt.lan_ip = ip.to_string();
        rt.last_error.clear();
        rt.last_attempt = now_secs();
        log(app, format!("网关模式已开启：局域网设备把网关与 DNS 填 {ip} 即可经 HapFQ 分流出网")).await;
        Ok(g)
    } else {
        let _ = helper_call(|| helper::gateway(false, "", "")).await;
        Err(format!(
            "网关未完全生效（转发读回={} DNS={}），已回滚",
            match forwarding {
                Some(true) => "开",
                Some(false) => "关",
                None => "无法读取",
            },
            if dns { "运行" } else { "未运行" }
        ))
    }
}

/// TUN 启动成功后按偏好恢复网关（状态机 TunUp）
async fn gateway_on_tun_up(app: &Shared) {
    let (pref, active) = {
        let pref = app.state.lock().await.gateway_enabled;
        let active = app.gateway.lock().await.active;
        (pref, active)
    };
    let (_, _, action) = hapfq_core::gateway::gateway_transition(pref, active, hapfq_core::gateway::GatewayEvent::TunUp);
    if action != hapfq_core::gateway::GatewayAction::Start {
        return;
    }
    {
        let mut rt = app.gateway.lock().await;
        rt.last_attempt = now_secs();
    }
    if let Err(e) = gateway_apply_on(app).await {
        let mut rt = app.gateway.lock().await;
        rt.active = false;
        rt.last_error = e.clone();
        drop(rt);
        log(app, format!("warning: 网关模式恢复失败: {e}（TUN 本身正常，可在设置页重试开网关）")).await;
    }
}

/// 关网关：clear_pref=true 时连偏好一起清（用户关 TUN/停核心/异常清理语义）
async fn gateway_off(app: &Shared, clear_pref: bool) {
    if clear_pref {
        let mut st = app.state.lock().await;
        if st.gateway_enabled {
            st.gateway_enabled = false;
            let _ = save_state(&st);
        }
    }
    let was_active = {
        let mut rt = app.gateway.lock().await;
        let was = rt.active;
        rt.active = false;
        was
    };
    if was_active {
        match helper_call(|| helper::gateway(false, "", "")).await {
            Some(Ok(_)) => log(app, "网关模式已关闭（IP 转发与 DNS 转发已恢复）".into()).await,
            Some(Err(e)) => log(app, format!("warning: 网关关闭未完全恢复: {e}")).await,
            None => log(app, "warning: 网关关闭无响应（辅助服务未运行）".into()).await,
        }
    }
}

async fn get_gateway(AxState(app): AxState<Shared>) -> Response {
    let pref = app.state.lock().await.gateway_enabled;
    let running = core_running(&app).await;
    let helper_running = helper_call(helper::status).await.flatten().unwrap_or(false);
    let native = *app.tun_native.lock().await;
    let core_alive = app.core.lock().await.as_mut().map(|c| c.running()).unwrap_or(false);
    let tun_running = tun_display_running(helper_running, native, core_alive);
    let can = hapfq_core::gateway::gateway_can_enable(running, tun_running);
    // 与 helper 对账：helper 说网关没激活时守护记账同步清掉（helper 重启等场景）
    let helper_gw = helper_call(helper::status_full).await.flatten().and_then(|v| v.get("gateway").cloned());
    let (mut active, mut lan_ip, last_error) = {
        let rt = app.gateway.lock().await;
        (rt.active, rt.lan_ip.clone(), rt.last_error.clone())
    };
    if let Some(hg) = &helper_gw {
        let h_active = hg.get("active").and_then(|v| v.as_bool()).unwrap_or(false);
        if active && !h_active {
            active = false;
            app.gateway.lock().await.active = false;
        }
        if h_active {
            if let Some(ip) = hg.get("lanIp").and_then(|v| v.as_str()) {
                lan_ip = ip.to_string();
            }
        }
    }
    if lan_ip.is_empty() {
        if let Some(ip) = detect_lan_ipv4().await {
            lan_ip = ip.to_string();
        }
    }
    ok(json!({
        "enabled": pref,
        "active": active,
        "forwarding": helper_gw.as_ref().and_then(|g| g.get("forwarding").cloned()).unwrap_or(Value::Null),
        "dnsRunning": helper_gw.as_ref().and_then(|g| g.get("dnsRunning").and_then(|v| v.as_bool())).unwrap_or(false),
        "lanIp": if lan_ip.is_empty() { Value::Null } else { json!(lan_ip) },
        "canEnable": can.is_ok(),
        "reason": can.err().unwrap_or(""),
        "lastError": last_error,
    }))
}

#[derive(Deserialize)]
struct GatewayReq {
    on: bool,
}

async fn post_gateway(AxState(app): AxState<Shared>, Json(req): Json<GatewayReq>) -> Response {
    if !req.on {
        gateway_off(&app, true).await;
        return get_gateway(AxState(app)).await;
    }
    let running = core_running(&app).await;
    let helper_running = helper_call(helper::status).await.flatten().unwrap_or(false);
    let native = *app.tun_native.lock().await;
    let core_alive = app.core.lock().await.as_mut().map(|c| c.running()).unwrap_or(false);
    let tun_running = tun_display_running(helper_running, native, core_alive);
    if let Err(reason) = hapfq_core::gateway::gateway_can_enable(running, tun_running) {
        return fail(reason);
    }
    // 旧 helper 没有 gateway 命令：先查版本，旧版直接提示重装，不撞含糊错误
    let hv = helper_call(helper::version).await.flatten();
    if helper_outdated(true, hv.as_deref(), env!("CARGO_PKG_VERSION")) {
        return fail("TUN 辅助服务是旧版本（不支持网关模式）：先点「重新安装 TUN 辅助服务」更新");
    }
    match gateway_apply_on(&app).await {
        Ok(_) => {
            {
                let mut st = app.state.lock().await;
                st.gateway_enabled = true;
                let _ = save_state(&st);
            }
            get_gateway(AxState(app)).await
        }
        Err(e) => {
            let mut rt = app.gateway.lock().await;
            rt.last_error = e.clone();
            fail(e)
        }
    }
}

// ---------- TUN 透明代理 ----------

/// TUN 辅助服务是否旧于守护版本：已安装但自报版本与守护不一致（旧 helper 无版本字段也算旧）
fn helper_outdated(installed: bool, helper_version: Option<&str>, daemon_version: &str) -> bool {
    installed && helper_version != Some(daemon_version)
}

/// 开 TUN 的系统代理互斥门（纯判定）：系统代理未开直接继续；已开且关闭成功继续；
/// 已开且关闭失败中止——调用方据此不写 tun_enabled、不清自动恢复抑制标记、不重启核心，
/// sys_proxy_on 保持 true，避免 TUN 与系统代理双开（与托盘切换失败即中止一致）。
/// off_error 为 None 表示关闭成功（系统代理未开时不尝试关闭，也传 None）。
fn tun_on_sysproxy_gate(sys_proxy_on: bool, off_error: Option<&str>) -> Result<(), String> {
    if !sys_proxy_on {
        return Ok(());
    }
    match off_error {
        None => Ok(()),
        Some(e) => Err(format!("开 TUN 前关系统代理失败：{e}；TUN 未开启，请检查系统代理设置后重试")),
    }
}

/// TUN 特权 sing-box 副本路径（与 helper 安装落点一致）
fn tun_singbox_copy_path() -> Option<std::path::PathBuf> {
    #[cfg(target_os = "macos")]
    {
        Some(std::path::PathBuf::from("/Library/PrivilegedHelperTools/hapfq-sing-box"))
    }
    #[cfg(target_os = "windows")]
    {
        std::env::var("ProgramData").ok().map(|d| std::path::PathBuf::from(d).join("HapFQ").join("sing-box.exe"))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

/// TUN sing-box 副本是否落后于守护侧 sing-box（3.0.5）：两边
/// 版本都读得到且不一致才算落后；结果缓存 60 秒。
async fn tun_singbox_outdated(app: &Shared) -> bool {
    {
        let cache = app.tun_singbox_cache.lock().await;
        if let Some((at, outdated)) = *cache {
            if now_secs() - at < 60 {
                return outdated;
            }
        }
    }
    let daemon_ver = match find_singbox() {
        Some(p) => binary_version(&p, &["version"], parse_singbox_version).await,
        None => String::new(),
    };
    let copy_ver = match tun_singbox_copy_path() {
        Some(p) if p.exists() => binary_version(&p, &["version"], parse_singbox_version).await,
        _ => String::new(),
    };
    let outdated = !daemon_ver.is_empty() && !copy_ver.is_empty() && daemon_ver != copy_ver;
    *app.tun_singbox_cache.lock().await = Some((now_secs(), outdated));
    outdated
}

async fn get_tun(AxState(app): AxState<Shared>) -> Response {
    let enabled = app.state.lock().await.tun_enabled;
    // helper 三查并行 + 各 3 秒超时（3.0.0-rc.1 D7）：旧实现顺序
    // 无超时调用，helper socket 读超时 20 秒、最坏 60 秒挂住请求，
    // 页面 TUN 状态堆积冒充守护宕机。请求本身永不挂起。
    // installed 三态（rc.2）：调用超时是「未知」不是「未安装」——
    // helper 忙（TUN 启停持锁）时报未安装会误导用户重装；未知时
    // 页面走「TUN 状态读取失败」降级（托盘路径 helper_unknown 同例）
    let (installed_opt, helper_running, helper_version) = tokio::join!(
        async { helper_call_timeout(helper::installed, 3).await },
        async { helper_call_timeout(helper::status, 3).await.flatten().unwrap_or(false) },
        async { helper_call_timeout(helper::version, 3).await.flatten() },
    );
    let installed_unknown = installed_opt.is_none();
    let installed = installed_opt.unwrap_or(false);
    // 链式模式双查：helper 在跑且核心活着才算运行中（核心死了不显示运行中）
    let native = *app.tun_native.lock().await;
    let core_alive = app.core.lock().await.as_mut().map(|c| c.running()).unwrap_or(false);
    let running = tun_display_running(helper_running, native, core_alive);
    let install_step = app.install_step.lock().await.clone();
    // 守护升级只换 bin 里的守护进程，特权目录里的 helper 副本仍是装它时的版本；
    // 不查版本就会新守护配旧 helper 长期混跑，协议一变就静默失效
    let helper_version = if installed { helper_version } else { None };
    let outdated = helper_outdated(installed, helper_version.as_deref(), env!("CARGO_PKG_VERSION"));
    // TUN 运行中其他软件又把系统代理打开时浏览器会双重代理：
    // 把外部代理状态一并报给页面，在 TUN 卡片上直接警告
    let sp = system_proxy_status(&app).await;
    let external_on = sp.get("externalOn").and_then(|v| v.as_bool()).unwrap_or(false);
    let external_server = sp.get("externalServer").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let (gw_active, gw_lan_ip) = {
        let rt = app.gateway.lock().await;
        (rt.active, rt.lan_ip.clone())
    };
    // 自动恢复抑制状态：rescue/手动停核心写了抑制标记且 TUN 未运行时为 true。
    // 页面据此显示「TUN 已停（救援后）」而非「待启动」——抑制期间看门狗不会
    // 自动拉起 TUN，手动开启核心或手动开 TUN（清标记）才恢复。
    let suppressed = tun_suppressed_display(auto_restore_suppressed(), running);
    // TUN 自动恢复重试状态：页面据此显示「恢复重试中（第 N 次）」与最近失败原因，
    // 用户不用再猜为什么 TUN 没回来、还要等多久；抑制时不显示恢复中。
    let retry = {
        let rt = app.tun_retry.lock().await;
        let recovering = tun_recovering_display(enabled, running, rt.attempts, suppressed);
        let next_in = if recovering {
            let interval = tun_retry_interval(rt.attempts);
            rt.last.map(|t| interval.saturating_sub(t.elapsed()).as_secs()).unwrap_or(0)
        } else {
            0
        };
        json!({
            "attempts": rt.attempts,
            "lastError": rt.last_error,
            "lastAt": rt.last_at,
            "nextInSecs": next_in,
            "recovering": recovering,
        })
    };
    // 显示归类单一口径：页面状态栏优先按 displayState 渲染，不再自行拼三态。
    // installed 未知时 displayState=unknown，页面走读取失败降级
    let display_state = if installed_unknown {
        "unknown"
    } else {
        tun_display_state_name(tun_display_state(
            installed,
            running,
            enabled,
            restoring_display(&app).await.is_some(),
            retry.get("recovering").and_then(|v| v.as_bool()).unwrap_or(false),
            suppressed,
        ))
    };
    // TUN sing-box 副本版本落后（3.0.5）：守护升级只换守护侧
    // sing-box，特权副本仍是装它时的版本；落后时页面给一键重装
    let tun_singbox_outdated = if installed { tun_singbox_outdated(&app).await } else { false };
    ok(json!({"enabled": enabled, "installed": installed, "installedUnknown": installed_unknown, "running": running, "suppressed": suppressed, "displayState": display_state, "installStep": install_step,
        "helperVersion": helper_version, "helperOutdated": outdated, "tunSingboxOutdated": tun_singbox_outdated,
        "externalProxyOn": external_on, "externalProxyServer": external_server,
        "gatewayActive": gw_active, "gatewayLanIp": gw_lan_ip, "retry": retry}))
}

#[derive(Deserialize)]
struct TunReq {
    on: bool,
}

/// 开关 TUN（网页 TUN 开关与托盘共用）：语义与原 post_tun 完全一致。
async fn tun_set(app: &Shared, on: bool) -> Result<(), String> {
    let req = TunReq { on };
    if app.selfupdate.lock().await.phase == UpdatePhase::Installing {
        return Err("在线更新安装中，请等新守护起来后再操作".into());
    }
    if req.on && !helper_call(helper::installed).await.unwrap_or(false) {
        return Err("TUN 辅助服务未安装：先点「安装 TUN 辅助服务」".into());
    }
    // 旧版辅助服务不许开 TUN：守护升级后旧 helper 仍在（Windows 上旧任务还没普通用户
    // 运行权限），直接开只会撞上含糊的启动失败；先重新安装更新到当前版本
    if req.on {
        let hv = helper_call(helper::version).await.flatten();
        if helper_outdated(true, hv.as_deref(), env!("CARGO_PKG_VERSION")) {
            return Err("TUN 辅助服务是旧版本：先点「重新安装 TUN 辅助服务」更新，再开 TUN".into());
        }
    }
    // TUN 与系统代理互斥：开 TUN 前先关系统代理，关失败即中止（tun_enabled 不写、
    // 自动恢复抑制标记不清、核心不重启，sys_proxy_on 保持 true），避免双开；
    // 系统代理未开时不尝试关闭。托盘 SysProxy→TUN 切换的 StopSysProxy 步已先关，
    // 到这里 sys_proxy_on 为 false，本门直接放行，切换语义不变。
    if req.on {
        let (sys_on, ports) = {
            let st = app.state.lock().await;
            (st.sys_proxy_on, st.ports.clone())
        };
        let off_error = if sys_on {
            match set_system_proxy(false, "global", &ports).await {
                Ok(()) => None,
                Err(e) => Some(e),
            }
        } else {
            None
        };
        tun_on_sysproxy_gate(sys_on, off_error.as_deref())?;
        if sys_on {
            let mut st = app.state.lock().await;
            st.sys_proxy_on = false;
            let _ = save_state(&st);
            log(&app, "system proxy turned off (TUN on)".into()).await;
        }
    }
    {
        let mut st = app.state.lock().await;
        st.tun_enabled = req.on;
        // 用户关 TUN：网关偏好一并清（网关随 TUN 生命周期，TUN 再开时不擅自恢复网关）
        if !req.on {
            st.gateway_enabled = false;
        }
        if let Err(e) = save_state(&st) {
            return Err(e.to_string());
        }
    }
    if req.on {
        // 手动开 TUN：清自动恢复抑制标记（用户明确要 TUN，守护重启后应按偏好恢复），
        // 系统代理待恢复证据一并作废（TUN 接管全机流量，互斥）
        clear_no_auto_restore();
        *app.sysproxy_restore_mode.lock().await = None;
    }
    if !req.on {
        app.gateway.lock().await.active = false;
        // 用户手动关 TUN：清重试状态，看门狗不擅自重开
        tun_retry_reset(&app).await;
    }
    // 核心运行中则重启应用新模式
    if core_running(&app).await {
        stop_core(&app, false).await;
        start_core(&app).await?;
    }
    Ok(())
}

async fn post_tun(AxState(app): AxState<Shared>, Json(req): Json<TunReq>) -> Response {
    match tun_set(&app, req.on).await {
        Ok(()) => get_tun(AxState(app)).await,
        Err(e) => fail(e),
    }
}

fn build_install_script(exe: &std::path::Path, singbox: &std::path::Path) -> String {
    // 脚本写成文件再以管理员权限执行：把多行脚本塞进 osascript 字符串转义极易出错
    // （早期 bug：\\n 字面量让整段脚本变成一行乱码，什么都没装上）
    format!(
        "#!/bin/sh\nset -e\nexec >>/tmp/hapfq-tun-install.log 2>&1\necho \"== hapfq tun install $(date) ==\"\nmkdir -p /Library/PrivilegedHelperTools\ncp '{exe}' /Library/PrivilegedHelperTools/com.hapfq.helper\ncp '{singbox}' /Library/PrivilegedHelperTools/hapfq-sing-box\nchmod 755 /Library/PrivilegedHelperTools/com.hapfq.helper /Library/PrivilegedHelperTools/hapfq-sing-box\nxattr -dr com.apple.quarantine /Library/PrivilegedHelperTools/hapfq-sing-box /Library/PrivilegedHelperTools/com.hapfq.helper 2>/dev/null || true\n/Library/PrivilegedHelperTools/hapfq-sing-box version >/dev/null 2>&1 && echo \"sing-box version ok\" || echo \"WARN: sing-box version check failed\"\ncat > /Library/LaunchDaemons/com.hapfq.helper.plist <<'PLIST'\n<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n<key>Label</key><string>com.hapfq.helper</string>\n<key>ProgramArguments</key><array><string>/Library/PrivilegedHelperTools/com.hapfq.helper</string><string>tun-helper</string></array>\n<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>\n<key>StandardOutPath</key><string>/var/log/hapfq-helper.log</string>\n<key>StandardErrorPath</key><string>/var/log/hapfq-helper.log</string>\n</dict></plist>\nPLIST\nlaunchctl bootout system/com.hapfq.helper 2>/dev/null || true\nlaunchctl bootstrap system /Library/LaunchDaemons/com.hapfq.helper.plist\nfor i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25; do\n  [ -S /var/run/hapfq-helper.sock ] && break\n  sleep 0.2\ndone\nif [ -S /var/run/hapfq-helper.sock ]; then\n  echo \"INSTALL_OK\"\nelse\n  echo \"INSTALL_FAIL: socket not ready\"\n  tail -20 /var/log/hapfq-helper.log 2>/dev/null || true\n  exit 1\nfi\n",
        exe = exe.display(),
        singbox = singbox.display()
    )
}

fn tail_file(path: &str, max_chars: usize) -> String {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let tail: String = text.chars().rev().take(max_chars).collect::<String>().chars().rev().collect();
    tail.trim().to_string()
}

#[allow(unreachable_code)] // cfg 分支提前 return 后其余平台代码在本平台不可达，属平台门控形态
async fn install_helper(app: &Shared) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        return install_helper_win(app).await;
    }
    if !cfg!(target_os = "macos") {
        return Err("TUN 辅助服务不支持当前系统".into());
    }
    log(app, "TUN install step 1/3: prepare sing-box".into()).await;
    set_install_step(app, "准备 sing-box…").await;
    if find_singbox().is_none() {
        if core_running(app).await {
            log(app, "sing-box missing: download via HapFQ SOCKS first (no extra VPN needed)".into()).await;
        } else {
            log(app, "sing-box missing and core stopped: try system proxy/direct; if download fails, start HapFQ core or keep existing VPN/system proxy on".into()).await;
        }
    }
    let singbox = ensure_singbox(app).await?;
    // 规则集在安装阶段就备好：TUN 开启时不再现下载，分流（国内直连）一开就全
    ensure_rulesets(app).await;
    log(app, "TUN install step 2/3: run admin install script (password dialog)".into()).await;
    set_install_step(app, "等待管理员密码（弹框）…").await;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let script_path = data_dir().join("tun-install-gen.sh");
    std::fs::write(&script_path, build_install_script(&exe, &singbox)).map_err(|e| e.to_string())?;
    let osa = format!("do shell script \"/bin/sh '{}'\" with administrator privileges", script_path.display());
    let admin_result = run_cmd_timeout(&["osascript".into(), "-e".into(), osa], Duration::from_secs(120)).await;
    if let Err(e) = &admin_result {
        // 密码框没弹出来/被取消：改开终端窗口跑 sudo（终端是图形应用，密码提示一定可见）
        log(app, format!("TUN install: admin dialog failed ({e}), falling back to Terminal")).await;
        let term_osa = format!(
            "tell application \"Terminal\" to do script \"sudo /bin/sh '{}'\"",
            script_path.display()
        );
        let _ = run_cmd_timeout(&["osascript".into(), "-e".into(), term_osa, "-e".into(), "tell application \"Terminal\" to activate".into()], Duration::from_secs(30)).await;
        log(app, "TUN install step 3/3: waiting for Terminal sudo install".into()).await;
        set_install_step(app, "已打开终端窗口，请在终端输入密码…").await;
        for _ in 0..180 {
            if helper_call(helper::installed).await.unwrap_or(false) {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let log_tail = tail_file("/tmp/hapfq-tun-install.log", 500);
        return Err(format!("已打开终端窗口，请在终端输入密码完成安装；若终端没出现，检查安装日志: {log_tail}"));
    }
    log(app, "TUN install step 3/3: waiting for helper socket".into()).await;
    set_install_step(app, "等待辅助服务就绪…").await;
    for _ in 0..25 {
        if helper_call(helper::installed).await.unwrap_or(false) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let log_tail = tail_file("/tmp/hapfq-tun-install.log", 500);
    let helper_tail = tail_file("/var/log/hapfq-helper.log", 300);
    Err(format!("辅助服务未响应。安装日志: {log_tail}；helper 日志: {helper_tail}"))
}


/// Windows TUN 安装脚本（纯函数，可测）：以管理员权限运行的 PowerShell。
/// 建 %ProgramData%\HapFQ（Users 可写配置）、复制 sing-box + wintun.dll、
/// 写 helper-version.txt、创建计划任务 HapFQTun（SYSTEM、最高权限、远期触发只手动 /Run）。
/// 任务用 XML 创建：schtasks /TR 的引号与 /SD 日期格式都受区域设置影响（中文 Windows 上
/// /SD 01/01/2099 可能被拒、单引号路径会建出无法启动的任务），XML 的 ISO 日期与
/// Command 元素无此问题；ExecutionTimeLimit PT0S 取消默认 72 小时上限（tun-run 常驻）。
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn build_install_script_win(exe: &std::path::Path, singbox: &std::path::Path, wintun: &std::path::Path) -> String {
    format!(
        "$ErrorActionPreference='Stop'\r\n         try {{ Start-Transcript -Path (Join-Path $env:TEMP 'hapfq-tun-install.log') -Force | Out-Null }} catch {{}}\r\n         function Invoke-NativeTimeout {{ param([string]$File,[string[]]$Arguments,[int]$TimeoutSec=30) $outFile=Join-Path $env:TEMP ('hapfq-native-'+[guid]::NewGuid().ToString('N')+'.log'); try {{ $p=Start-Process -FilePath $File -ArgumentList $Arguments -PassThru -WindowStyle Hidden -RedirectStandardOutput $outFile -RedirectStandardError \"$outFile.err\"; $null=$p.Handle; if(-not $p.WaitForExit($TimeoutSec*1000)){{ try{{$p.Kill()}}catch{{}}; throw \"$File timed out after ${{TimeoutSec}}s\" }}; $p.WaitForExit(); foreach($f in @($outFile,\"$outFile.err\")){{ if(Test-Path $f){{ Get-Content $f -ErrorAction SilentlyContinue | ForEach-Object {{ Write-Host $_ }} }} }}; return $p.ExitCode }} finally {{ Remove-Item $outFile,\"$outFile.err\" -Force -ErrorAction SilentlyContinue }} }}\r\n         $dir = Join-Path $env:ProgramData 'HapFQ'\r\n         New-Item -ItemType Directory -Force -Path $dir | Out-Null\r\n         Copy-Item '{singbox}' (Join-Path $dir 'hapfq-sing-box.exe') -Force\r\n         Copy-Item '{wintun}' (Join-Path $dir 'wintun.dll') -Force\r\n         $code = Invoke-NativeTimeout 'icacls.exe' @('\"'+$dir+'\"','/grant','Users:(OI)(CI)M') 30\r\n         if ($code -ne 0) {{ throw \"icacls failed: $code\" }}\r\n         foreach ($bin in @('hapfq-sing-box.exe','wintun.dll')) {{\r\n           $code = Invoke-NativeTimeout 'icacls.exe' @('\"'+(Join-Path $dir $bin)+'\"','/inheritance:r','/grant','SYSTEM:F','/grant','Administrators:F','/grant','Users:RX') 30\r\n           if ($code -ne 0) {{ throw \"icacls $bin failed: $code\" }}\r\n         }}\r\n         $exeEsc = [System.Security.SecurityElement]::Escape('{exe}')\r\n         $workEsc = [System.Security.SecurityElement]::Escape('{workdir}')\r\n         $xml = \"<?xml version=`\"1.0`\" encoding=`\"UTF-16`\"?>`r`n<Task version=`\"1.2`\" xmlns=`\"http://schemas.microsoft.com/windows/2004/02/mit/task`\">`r`n<RegistrationInfo><Description>HapFQ TUN helper</Description><SecurityDescriptor>D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;AU)</SecurityDescriptor></RegistrationInfo>`r`n<Triggers><TimeTrigger><StartBoundary>2099-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers>`r`n<Principals><Principal id=`\"Author`\"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>`r`n<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowHardTerminate>true</AllowHardTerminate><StartWhenAvailable>false</StartWhenAvailable><RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><Hidden>false</Hidden><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>7</Priority></Settings>`r`n<Actions Context=`\"Author`\"><Exec><Command>$exeEsc</Command><Arguments>tun-run</Arguments><WorkingDirectory>$workEsc</WorkingDirectory></Exec></Actions>`r`n</Task>\"\r\n         Set-Content -Path (Join-Path $dir 'task.xml') -Value $xml -Encoding Unicode\r\n         $code = Invoke-NativeTimeout 'schtasks.exe' @('/Create','/TN','HapFQTun','/XML','\"'+(Join-Path $dir 'task.xml')+'\"','/F') 30\r\n         if ($code -ne 0) {{ throw \"schtasks create failed: $code\" }}\r\n         $uxml = \"<?xml version=`\"1.0`\" encoding=`\"UTF-16`\"?>`r`n<Task version=`\"1.2`\" xmlns=`\"http://schemas.microsoft.com/windows/2004/02/mit/task`\">`r`n<RegistrationInfo><Description>HapFQ self update</Description><SecurityDescriptor>D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;AU)</SecurityDescriptor></RegistrationInfo>`r`n<Triggers><TimeTrigger><StartBoundary>2099-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers>`r`n<Principals><Principal id=`\"Author`\"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>`r`n<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowHardTerminate>true</AllowHardTerminate><StartWhenAvailable>false</StartWhenAvailable><RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><Hidden>false</Hidden><ExecutionTimeLimit>PT2H</ExecutionTimeLimit><Priority>7</Priority></Settings>`r`n<Actions Context=`\"Author`\"><Exec><Command>$exeEsc</Command><Arguments>update-run</Arguments><WorkingDirectory>$workEsc</WorkingDirectory></Exec></Actions>`r`n</Task>\"\r\n         Set-Content -Path (Join-Path $dir 'update-task.xml') -Value $uxml -Encoding Unicode\r\n         $code = Invoke-NativeTimeout 'schtasks.exe' @('/Create','/TN','HapFQUpdate','/XML','\"'+(Join-Path $dir 'update-task.xml')+'\"','/F') 30\r\n         if ($code -ne 0) {{ throw \"schtasks update task create failed: $code\" }}\r\n         try {{\r\n           $owner = $null\r\n           $exp = Get-CimInstance Win32_Process -Filter \"Name='explorer.exe'\" -OperationTimeoutSec 15 | Select-Object -First 1\r\n           if ($exp) {{ $o = Invoke-CimMethod -InputObject $exp -MethodName GetOwner; if ($o.User) {{ $owner = if ($o.Domain) {{ \"$($o.Domain)\\$($o.User)\" }} else {{ $o.User }} }} }}\r\n           if ($owner) {{\r\n             $wEsc = [System.Security.SecurityElement]::Escape((Join-Path $env:SystemRoot 'System32\\wscript.exe'))\r\n             $vEsc = [System.Security.SecurityElement]::Escape((Join-Path '{workdir}' 'run-hidden.vbs'))\r\n             $uEsc = [System.Security.SecurityElement]::Escape($owner)\r\n             $lxml = \"<?xml version=`\"1.0`\" encoding=`\"UTF-16`\"?>`r`n<Task version=`\"1.2`\" xmlns=`\"http://schemas.microsoft.com/windows/2004/02/mit/task`\">`r`n<RegistrationInfo><Description>HapFQ daemon launch in user session</Description><SecurityDescriptor>D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;AU)</SecurityDescriptor></RegistrationInfo>`r`n<Triggers><TimeTrigger><StartBoundary>2099-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers>`r`n<Principals><Principal id=`\"Author`\"><UserId>$uEsc</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>`r`n<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowHardTerminate>true</AllowHardTerminate><StartWhenAvailable>false</StartWhenAvailable><RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><Hidden>false</Hidden><ExecutionTimeLimit>PT1M</ExecutionTimeLimit><Priority>7</Priority></Settings>`r`n<Actions Context=`\"Author`\"><Exec><Command>$wEsc</Command><Arguments>`\"$vEsc`\"</Arguments></Exec></Actions>`r`n</Task>\"\r\n             Set-Content -Path (Join-Path $dir 'launch-task.xml') -Value $lxml -Encoding Unicode\r\n             Invoke-NativeTimeout 'schtasks.exe' @('/Create','/TN','HapFQLaunch','/XML','\"'+(Join-Path $dir 'launch-task.xml')+'\"','/F') 30 | Out-Null\r\n           }}\r\n         }} catch {{ Write-Warning \"HapFQLaunch setup failed: $_\" }}\r\n         Set-Content -Path (Join-Path $dir 'update-task.txt') -Value '{version}' -Encoding ASCII\r\n         Set-Content -Path (Join-Path $dir 'helper-version.txt') -Value '{version}' -Encoding ASCII\r\n         Write-Output 'INSTALL_OK'\r\n",
        exe = exe.display(),
        workdir = exe.parent().map(|p| p.display().to_string()).unwrap_or_default(),
        singbox = singbox.display(),
        wintun = wintun.display(),
        version = env!("CARGO_PKG_VERSION")
    )
}

#[cfg(target_os = "windows")]
async fn install_helper_win(app: &Shared) -> Result<(), String> {
    log(app, "TUN install (win) step 1/3: prepare sing-box + wintun".into()).await;
    set_install_step(app, "准备 sing-box 与 wintun…").await;
    let singbox = ensure_singbox(app).await?;
    ensure_rulesets(app).await;
    let wintun = ensure_wintun(app).await?;
    log(app, "TUN install (win) step 2/3: elevated install script (UAC)".into()).await;
    set_install_step(app, "等待管理员授权（UAC）…").await;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    // 先清版本标记：验证认「标记被本次脚本重写为当前版本」，不清的话 UAC 被取消
    // 也会拿旧标记误判成功（升级机上 sing-box 与标记本就存在）
    helper::win_clear_version_marker();
    let script_path = data_dir().join("tun-install-gen.ps1");
    // PowerShell 5.1 对无 BOM 的 UTF-8 按 ANSI 解码，中文必乱码：脚本必须带 UTF-8 BOM
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend(build_install_script_win(&exe, &singbox, &wintun).as_bytes());
    std::fs::write(&script_path, bytes).map_err(|e| e.to_string())?;
    // Start-Process 后立即缓存 Handle：PS 5.1 不缓存则进程退出后 ExitCode
    // 为 $null，$null -ne 0 误判失败（与 tun-setup.ps1 同坑，3.0.28 真机）；
    // 脚本路径双引号包裹（用户名含空格时 -ArgumentList 不自动加引号）。
    let ps = format!(
        "$p = Start-Process powershell -Verb RunAs -PassThru -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','\"{}\"'; $null = $p.Handle; $p.WaitForExit(); if ($p.ExitCode -ne 0) {{ throw \"elevated script exit $($p.ExitCode)\" }}",
        script_path.display()
    );
    run_cmd_timeout(&["powershell".into(), "-NoProfile".into(), "-Command".into(), ps], Duration::from_secs(180))
        .await
        .map_err(|e| format!("管理员安装失败（UAC 被取消？）: {e}"))?;
    log(app, "TUN install (win) step 3/3: verify task".into()).await;
    set_install_step(app, "验证计划任务…").await;
    // 验证等足 60 秒：UAC 批准慢时脚本完成晚，旧 5 秒窗口会误报失败。
    // 成功判定认版本标记 == 当前版本（标记在任务建好后才写、安装前已清掉），
    // 只看文件存在会在升级机上误判（旧文件一直在）
    for _ in 0..300 {
        let v = helper_call(helper::version).await.flatten();
        if v.as_deref() == Some(env!("CARGO_PKG_VERSION")) && helper_call(helper::installed).await.unwrap_or(false) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let log_tail = std::env::temp_dir().join("hapfq-tun-install.log");
    let tail = tail_file(&log_tail.to_string_lossy(), 500);
    Err(format!("计划任务 HapFQTun 未就绪：请确认 UAC 已批准，或以管理员身份运行安装包修复。提权脚本日志: {tail}"))
}

/// 确保 wintun.dll 就绪：exe 同目录（安装包随附）-> 数据目录 -> 官方包下载（wintun.net）。
#[cfg(target_os = "windows")]
async fn ensure_wintun(app: &Shared) -> Result<PathBuf, String> {
    if let Some(d) = exe_dir() {
        let p = d.join("wintun.dll");
        if p.exists() {
            return Ok(p);
        }
    }
    let target = data_dir().join("wintun.dll");
    if target.exists() {
        return Ok(target);
    }
    let url = "https://www.wintun.net/builds/wintun-0.14.1.zip";
    let zip_path = data_dir().join("wintun-0.14.1.zip");
    download_file(app, url, &zip_path, 300).await?;
    if let Err(e) = verify_file_sha256(&zip_path, WINTUN_SHA256) {
        let _ = std::fs::remove_file(&zip_path);
        return Err(format!("wintun 下载包校验失败: {e}，可手动下载 {url} 解压后把 wintun.dll 放到 {}", target.display()));
    }
    let tmp_dir = data_dir().join(".wintun-dl");
    let _ = std::fs::create_dir_all(&tmp_dir);
    run_tool(&["tar", "-xf", &zip_path.to_string_lossy(), "-C", &tmp_dir.to_string_lossy()], Duration::from_secs(60)).await?;
    let src = tmp_dir.join("wintun").join("bin").join("amd64").join("wintun.dll");
    if !src.exists() {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return Err(format!("wintun 解压后没找到 amd64 wintun.dll，可手动下载 {url} 解压后把 wintun.dll 放到 {}", target.display()));
    }
    std::fs::copy(&src, &target).map_err(|e| format!("wintun 安装失败: {e}"))?;
    // 安装成功清下载残留（zip 与解压目录不常驻数据目录）
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let _ = std::fs::remove_file(&zip_path);
    Ok(target)
}

async fn post_tun_install(AxState(app): AxState<Shared>) -> Response {
    if let Some(r) = installing_gate(&app).await {
        return r;
    }
    // 防重入：安装含下载+弹密码框+写系统目录，并发第二轮直接拒绝
    if app.tun_install_busy.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return fail("TUN 辅助服务正在安装中，请等本轮完成");
    }
    struct TunInstallGuard(Shared);
    impl Drop for TunInstallGuard {
        fn drop(&mut self) {
            self.0.tun_install_busy.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
    let _guard = TunInstallGuard(app.clone());
    let result = install_helper(&app).await;
    set_install_step(&app, "").await;
    match result {
        Ok(()) => {
            log(&app, "TUN helper installed".into()).await;
            get_tun(AxState(app)).await
        }
        Err(e) => {
            log(&app, format!("TUN helper install failed: {e}")).await;
            fail(format!("安装 TUN 辅助服务失败: {e}"))
        }
    }
}

async fn get_logs(AxState(app): AxState<Shared>) -> Response {
    let logs = app.logs.lock().await;
    // 只读尾部（core.log 长跑可达数百 MB，全量读入会卡页面）
    let tail = read_core_log_tail();
    let core_lines: Vec<String> = {
        let all: Vec<&str> = tail.lines().collect();
        all[all.len().saturating_sub(100)..].iter().map(|l| l.to_string()).collect()
    };
    ok(json!({"lines": logs.iter().cloned().collect::<Vec<_>>(), "coreLines": core_lines}))
}

async fn get_share(AxState(app): AxState<Shared>) -> Response {
    let st = app.state.lock().await;
    match st.connected_node() {
        Some(n) => ok(json!({"link": hapfq_core::to_link(&n)})),
        None => ok(json!({"link": ""})),
    }
}

// ---------- 节点分享（链接 + 二维码）----------

#[derive(Deserialize)]
struct LocatorQuery {
    #[serde(default)]
    locator: String,
}

/// locator → 节点（手动 server:N 与订阅 sub:M:N 均可；auto: 组不是单个节点，明确报错）
fn resolve_share_node(st: &State, locator: &str) -> Result<Node, String> {
    if locator.starts_with("auto:") {
        return Err("自动组没有单个分享链接，请分享组内的具体节点".into());
    }
    st.resolve(locator).map_err(|e| e.to_string())
}

async fn get_node_link(AxState(app): AxState<Shared>, Query(q): Query<LocatorQuery>) -> Response {
    let st = app.state.lock().await;
    let node = match resolve_share_node(&st, &q.locator) {
        Ok(n) => n,
        Err(e) => return fail(e),
    };
    match hapfq_core::node_to_link(&node) {
        Some(link) => ok(json!({"link": link, "name": node.name, "protocol": node.protocol.as_str()})),
        None => fail(format!("协议 {} 暂不支持生成分享链接", node.protocol.as_str())),
    }
}

/// 链接 → 二维码 SVG 文本（纯函数，可测）。链接过长超出二维码容量时报错。
fn qr_svg(text: &str) -> Result<String, String> {
    let code = qrcode::QrCode::new(text.as_bytes()).map_err(|e| format!("生成二维码失败（链接可能过长）: {e}"))?;
    Ok(code
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(240, 240)
        .quiet_zone(true)
        .build())
}

async fn get_node_qr(AxState(app): AxState<Shared>, Query(q): Query<LocatorQuery>) -> Response {
    let st = app.state.lock().await;
    let node = match resolve_share_node(&st, &q.locator) {
        Ok(n) => n,
        Err(e) => return fail(e),
    };
    let Some(link) = hapfq_core::node_to_link(&node) else {
        return fail(format!("协议 {} 暂不支持生成分享链接", node.protocol.as_str()));
    };
    match qr_svg(&link) {
        Ok(svg) => ok(json!({"svg": svg, "link": link, "name": node.name})),
        Err(e) => fail(e),
    }
}

#[derive(Deserialize)]
struct ImportQrBody {
    /// 图片字节的 base64（可带 data:image/...;base64, 前缀）
    image: String,
}

/// 图片字节 → 二维码文本（纯函数，可测）。支持 PNG/JPEG。
fn decode_qr_image(bytes: &[u8]) -> Result<String, String> {
    let img = image::load_from_memory(bytes).map_err(|e| format!("图片解码失败（只支持 PNG/JPEG）: {e}"))?;
    let gray = img.to_luma8();
    let mut prepared = rqrr::PreparedImage::prepare(gray);
    let grids = prepared.detect_grids();
    if grids.is_empty() {
        return Err("图片里没有检测到二维码".into());
    }
    let mut last_err = String::new();
    for grid in &grids {
        match grid.decode() {
            Ok((_, content)) => {
                let content = content.trim().to_string();
                if !content.is_empty() {
                    return Ok(content);
                }
            }
            Err(e) => last_err = format!("{e:?}"),
        }
    }
    Err(format!("二维码解码失败: {last_err}"))
}

async fn post_import_qr(AxState(app): AxState<Shared>, Json(b): Json<ImportQrBody>) -> Response {
    use base64::Engine as _;
    let b64 = b.image.trim().split(",").last().unwrap_or("").trim();
    let bytes = match base64::engine::general_purpose::STANDARD.decode(b64) {
        Ok(v) => v,
        Err(e) => return fail(format!("图片 base64 解码失败: {e}")),
    };
    if bytes.len() > 8 * 1024 * 1024 {
        return fail("图片过大（上限 8MB）");
    }
    let text = match decode_qr_image(&bytes) {
        Ok(t) => t,
        Err(e) => return fail(e),
    };
    log(&app, format!("qr import decoded: {} chars", text.len())).await;
    // 二维码内容可能是节点链接或订阅 URL，走与文本导入完全相同的逻辑
    do_import(&app, &text, "").await
}

// ---------- 系统代理（macOS networksetup）----------
/// 构造 networksetup 命令序列（纯函数，可测）。
/// mode="global"：socks 指向 socks 口并开启，web/secureweb 关闭（全机走全局代理）；
/// mode="rule"：web/secureweb 指向规则口并开启，socks 关闭（全机走规则分流）；
/// on=false：三者全关。端口取 state.ports，不写死。
fn sysproxy_commands(services: &[String], ports: &Ports, on: bool, mode: &str) -> Vec<Vec<String>> {
    let ns = |args: Vec<String>| -> Vec<String> { std::iter::once("networksetup".to_string()).chain(args).collect() };
    let mut cmds = Vec::new();
    for svc in services {
        if !on {
            cmds.push(ns(vec!["-setsocksfirewallproxystate".into(), svc.clone(), "off".into()]));
            cmds.push(ns(vec!["-setwebproxystate".into(), svc.clone(), "off".into()]));
            cmds.push(ns(vec!["-setsecurewebproxystate".into(), svc.clone(), "off".into()]));
        } else if mode == "rule" {
            let rule = ports.http_with_pac.to_string();
            cmds.push(ns(vec!["-setwebproxy".into(), svc.clone(), "127.0.0.1".into(), rule.clone()]));
            cmds.push(ns(vec!["-setwebproxystate".into(), svc.clone(), "on".into()]));
            cmds.push(ns(vec!["-setsecurewebproxy".into(), svc.clone(), "127.0.0.1".into(), rule]));
            cmds.push(ns(vec!["-setsecurewebproxystate".into(), svc.clone(), "on".into()]));
            cmds.push(ns(vec!["-setsocksfirewallproxystate".into(), svc.clone(), "off".into()]));
        } else {
            cmds.push(ns(vec!["-setsocksfirewallproxy".into(), svc.clone(), "127.0.0.1".into(), ports.socks5.to_string()]));
            cmds.push(ns(vec!["-setsocksfirewallproxystate".into(), svc.clone(), "on".into()]));
            cmds.push(ns(vec!["-setwebproxystate".into(), svc.clone(), "off".into()]));
            cmds.push(ns(vec!["-setsecurewebproxystate".into(), svc.clone(), "off".into()]));
        }
    }
    cmds
}

// ---------- 系统代理（Windows 注册表）----------
/// Windows 系统代理注册表键（WinINet 按用户设置）
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const WIN_INET_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
/// 本地/内网绕过列表（ProxyOverride）
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const WIN_PROXY_OVERRIDE: &str = "<local>;localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*";

/// 构造 Windows 系统代理命令序列（纯函数，可测）：reg add 写注册表 + PowerShell 广播
/// WinINet 设置变更（InternetSetOption 39/37），让已打开的浏览器立即生效。
/// mode="rule"：ProxyServer=http=规则口;https=规则口；mode="global"：socks= socks 口；
/// on=false：ProxyEnable=0（保留 ProxyServer 值，与系统设置关代理一致）。
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn win_sysproxy_commands(ports: &Ports, on: bool, mode: &str) -> Vec<Vec<String>> {
    let reg = |args: Vec<String>| -> Vec<String> { std::iter::once("reg".to_string()).chain(args).collect() };
    let mut cmds = Vec::new();
    if on {
        let server = if mode == "rule" {
            format!("http=127.0.0.1:{};https=127.0.0.1:{}", ports.http_with_pac, ports.http_with_pac)
        } else {
            format!("socks=127.0.0.1:{}", ports.socks5)
        };
        cmds.push(reg(vec!["add".into(), WIN_INET_KEY.into(), "/v".into(), "ProxyServer".into(), "/t".into(), "REG_SZ".into(), "/d".into(), server, "/f".into()]));
        cmds.push(reg(vec!["add".into(), WIN_INET_KEY.into(), "/v".into(), "ProxyOverride".into(), "/t".into(), "REG_SZ".into(), "/d".into(), WIN_PROXY_OVERRIDE.into(), "/f".into()]));
        cmds.push(reg(vec!["add".into(), WIN_INET_KEY.into(), "/v".into(), "ProxyEnable".into(), "/t".into(), "REG_DWORD".into(), "/d".into(), "1".into(), "/f".into()]));
    } else {
        cmds.push(reg(vec!["add".into(), WIN_INET_KEY.into(), "/v".into(), "ProxyEnable".into(), "/t".into(), "REG_DWORD".into(), "/d".into(), "0".into(), "/f".into()]));
    }
    cmds.push(win_wininet_refresh_command());
    cmds
}

/// WinINet 刷新命令（纯函数）：广播设置变更，浏览器无需重启即生效
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn win_wininet_refresh_command() -> Vec<String> {
    let script = "Add-Type -Namespace WinINet -Name Native -MemberDefinition '[DllImport(\"wininet.dll\")] public static extern bool InternetSetOption(IntPtr h, int o, IntPtr b, int l);'; [WinINet.Native]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0) | Out-Null; [WinINet.Native]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0) | Out-Null";
    vec!["powershell".into(), "-NoProfile".into(), "-NonInteractive".into(), "-Command".into(), script.into()]
}

/// 解析 `reg query ... /v ProxyEnable` 与 `/v ProxyServer` 输出（纯函数，可测）。
/// 返回 (是否启用, ProxyServer 原值)。端口必须精确等于 HapFQ 的才算 HapFQ 开启，
/// 别软件写的本机代理（如 127.0.0.1:3067）归 external。
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn parse_win_proxy(enable_out: &str, server_out: &str) -> (bool, String) {
    let enabled = enable_out.lines().any(|l| {
        let l = l.trim();
        l.starts_with("ProxyEnable") && (l.ends_with("0x1") || l.ends_with("1"))
    });
    let server = server_out
        .lines()
        .find_map(|l| {
            let l = l.trim();
            l.strip_prefix("ProxyServer").map(|rest| {
                rest.trim().strip_prefix("REG_SZ").map(|v| v.trim().to_string()).unwrap_or_else(|| rest.trim().to_string())
            })
        })
        .unwrap_or_default();
    (enabled, server)
}

/// 由 ProxyServer 值判定 HapFQ 模式（纯函数）：rule/global/None（非 HapFQ 或未启用）
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn win_proxy_mode(enabled: bool, server: &str, ports: &Ports) -> Option<&'static str> {
    if !enabled {
        return None;
    }
    let s = server.replace(' ', "");
    if s == format!("http=127.0.0.1:{};https=127.0.0.1:{}", ports.http_with_pac, ports.http_with_pac) {
        Some("rule")
    } else if s == format!("socks=127.0.0.1:{}", ports.socks5) {
        Some("global")
    } else {
        None
    }
}

async fn run_cmd(args: &[String]) -> Result<String, String> {
    run_cmd_timeout(args, Duration::from_secs(10)).await
}

async fn run_cmd_timeout(args: &[String], timeout: Duration) -> Result<String, String> {
    // 无超时会挂死：osascript 管理员密码框没人点时 output() 永远等下去，
    // 曾经让「停止核心」请求永不返回、页面毫无反馈
    let mut cmd = tokio::process::Command::new(&args[0]);
    cmd.kill_on_drop(true).args(&args[1..]);
    hapfq_core::no_window_tokio(&mut cmd);
    let out = tokio::time::timeout(timeout, cmd.output())
        .await
        .map_err(|_| format!("命令超时（{} 秒未完成）: {}", timeout.as_secs(), args[0]))?
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let out_s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if err.is_empty() { out_s } else { err };
        let code = out.status.code().map(|c| c.to_string()).unwrap_or_else(|| "被信号终止".into());
        Err(format!("{} 执行失败（退出码 {code}）：{}", args[0], detail.chars().take(300).collect::<String>()))
    }
}

/// 列出全部网络服务（跳过首行说明与 * 开头的禁用服务）
async fn list_network_services() -> Result<Vec<String>, String> {
    let out = run_cmd(&["networksetup".into(), "-listallnetworkservices".into()]).await?;
    Ok(out
        .lines()
        .skip(1)
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty() && !l.starts_with('*'))
        .collect())
}

/// 系统代理写操作全局串行锁（3.0.5）：set_system_proxy 是无 app
/// 的自由函数，全部调用点（开关/端口变更/恢复/看门狗/回滚）经
/// 此锁串行，OS 设置不被并发写成交错混合态
fn sysproxy_write_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[allow(unreachable_code)] // cfg 分支提前 return 后其余平台代码在本平台不可达，属平台门控形态
async fn set_system_proxy(on: bool, mode: &str, ports: &Ports) -> Result<(), String> {
    let _write_guard = sysproxy_write_lock().lock().await;
    #[cfg(target_os = "windows")]
    {
        for cmd in win_sysproxy_commands(ports, on, mode) {
            run_cmd(&cmd).await.map_err(|e| format!("写 Windows 系统代理失败: {e}"))?;
        }
        return Ok(());
    }
    if !cfg!(target_os = "macos") {
        return Err(format!("系统代理开关不支持当前系统（{}）", std::env::consts::OS));
    }
    let services = list_network_services().await?;
    if services.is_empty() {
        return Err("找不到可用的网络服务（Wi-Fi/以太网）".into());
    }
    let cmds = sysproxy_commands(&services, ports, on, mode);
    for cmd in &cmds {
        if let Err(e) = run_cmd(cmd).await {
            // 直接执行可能需要管理员权限：退到 osascript 弹 macOS 密码框（密码只进系统对话框，不经聊天）
            let joined = cmds.iter().map(|c| c.iter().map(|a| format!("'{a}'")).collect::<Vec<_>>().join(" ")).collect::<Vec<_>>().join(" && ");
            let script = format!("do shell script \"{joined}\" with administrator privileges");
            return run_cmd_timeout(&["osascript".into(), "-e".into(), script], Duration::from_secs(120)).await.map(|_| ()).map_err(|e2| {
                format!("networksetup 执行失败: {e}；管理员方式也失败: {e2}。可改用包内 system-proxy.sh 以 sudo 运行，或手动在系统设置里填写代理")
            });
        }
    }
    Ok(())
}

#[allow(unreachable_code, unused_variables)] // 同上；state_on 仅非 Windows 分支使用
async fn system_proxy_status(app: &Shared) -> Value {
    let (state_on, state_mode) = {
        let st = app.state.lock().await;
        (st.sys_proxy_on, if st.sys_proxy_mode.is_empty() { "global".to_string() } else { st.sys_proxy_mode.clone() })
    };
    #[cfg(target_os = "windows")]
    {
        let ports = app.state.lock().await.ports.clone();
        let enable_out = run_cmd(&["reg".into(), "query".into(), WIN_INET_KEY.into(), "/v".into(), "ProxyEnable".into()]).await.unwrap_or_default();
        let server_out = run_cmd(&["reg".into(), "query".into(), WIN_INET_KEY.into(), "/v".into(), "ProxyServer".into()]).await.unwrap_or_default();
        let (enabled, server) = parse_win_proxy(&enable_out, &server_out);
        return match win_proxy_mode(enabled, &server, &ports) {
            Some(m) => json!({"supported": true, "on": true, "enabled": true, "mode": m, "externalOn": false, "externalServer": ""}),
            None => json!({"supported": true, "on": false, "enabled": false, "mode": state_mode,
                "externalOn": enabled && !server.is_empty(), "externalServer": if enabled { server } else { String::new() }}),
        };
    }
    if !cfg!(target_os = "macos") {
        return json!({"supported": false, "on": state_on, "enabled": state_on, "mode": state_mode});
    }
    // 实读第一个服务的 socks/web 状态推导当前模式，读不到时回退到 State 记录
    let services = list_network_services().await.unwrap_or_default();
    if let Some(svc) = services.first() {
        let ports = app.state.lock().await.ports.clone();
        // 端口必须精确等于 HapFQ 的，别的软件写的本机代理不算 HapFQ 开启
        let parse_enabled = |out: &str, expected_port: u16| -> bool {
            let get = |k: &str| out.lines().find_map(|l| l.strip_prefix(k).map(|v| v.trim().to_string())).unwrap_or_default();
            get("Enabled:") == "Yes" && get("Server:") == "127.0.0.1" && get("Port:") == expected_port.to_string()
        };
        let socks = run_cmd(&["networksetup".into(), "-getsocksfirewallproxy".into(), svc.clone()]).await.unwrap_or_default();
        let web = run_cmd(&["networksetup".into(), "-getwebproxy".into(), svc.clone()]).await.unwrap_or_default();
        let (on, mode) = if parse_enabled(&socks, ports.socks5) {
            (true, "global")
        } else if parse_enabled(&web, ports.http_with_pac) {
            (true, "rule")
        } else {
            (false, state_mode.as_str())
        };
        return json!({"supported": true, "on": on, "enabled": on, "mode": mode, "service": svc, "services": services});
    }
    json!({"supported": true, "on": state_on, "enabled": state_on, "mode": state_mode, "services": services})
}

async fn get_sysproxy(AxState(app): AxState<Shared>) -> Response {
    ok(system_proxy_status(&app).await)
}

/// 系统代理 OS 读回三态：Ours=HapFQ 的设置在位；Off=系统代理关着；
/// External=别家代理占着（不抢）；Unknown=读不到（不动作）。
/// Linux 无系统代理读回实现，Ours/External 只在 macOS/Windows 构造。
#[cfg_attr(not(any(target_os = "windows", target_os = "macos")), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SysproxyReadback {
    Ours,
    Off,
    External,
    Unknown,
}

async fn sysproxy_readback_state(app: &Shared) -> SysproxyReadback {
    #[cfg(target_os = "windows")]
    {
        let ports = app.state.lock().await.ports.clone();
        let enable_out = run_cmd(&["reg".into(), "query".into(), WIN_INET_KEY.into(), "/v".into(), "ProxyEnable".into()]).await.unwrap_or_default();
        let server_out = run_cmd(&["reg".into(), "query".into(), WIN_INET_KEY.into(), "/v".into(), "ProxyServer".into()]).await.unwrap_or_default();
        if enable_out.is_empty() && server_out.is_empty() {
            return SysproxyReadback::Unknown;
        }
        let (enabled, server) = parse_win_proxy(&enable_out, &server_out);
        if win_proxy_mode(enabled, &server, &ports).is_some() {
            return SysproxyReadback::Ours;
        }
        if enabled && !server.is_empty() {
            return SysproxyReadback::External;
        }
        SysproxyReadback::Off
    }
    #[cfg(target_os = "macos")]
    {
        let services = list_network_services().await.unwrap_or_default();
        let Some(svc) = services.first() else { return SysproxyReadback::Unknown };
        let ports = app.state.lock().await.ports.clone();
        let field = |out: &str, k: &str| out.lines().find_map(|l| l.strip_prefix(k).map(|v| v.trim().to_string())).unwrap_or_default();
        let ours = |out: &str, expected_port: u16| field(out, "Enabled:") == "Yes" && field(out, "Server:") == "127.0.0.1" && field(out, "Port:") == expected_port.to_string();
        let socks = run_cmd(&["networksetup".into(), "-getsocksfirewallproxy".into(), svc.clone()]).await.unwrap_or_default();
        let web = run_cmd(&["networksetup".into(), "-getwebproxy".into(), svc.clone()]).await.unwrap_or_default();
        if socks.is_empty() && web.is_empty() {
            return SysproxyReadback::Unknown;
        }
        if ours(&socks, ports.socks5) || ours(&web, ports.http_with_pac) {
            return SysproxyReadback::Ours;
        }
        if field(&socks, "Enabled:") == "Yes" || field(&web, "Enabled:") == "Yes" {
            return SysproxyReadback::External;
        }
        SysproxyReadback::Off
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = app;
        SysproxyReadback::Unknown
    }
}

/// 系统代理对账判定（纯函数）：偏好开、核心活、TUN 没接管、无抑制、OS 读回
/// 为 Off（被系统/网络切换清掉）时重新开启；别家代理占着不抢，读不到不动。
fn sysproxy_reconcile_should_reapply(pref_on: bool, core_alive: bool, tun_running: bool, suppressed: bool, readback: SysproxyReadback) -> bool {
    pref_on && core_alive && !tun_running && !suppressed && readback == SysproxyReadback::Off
}

/// 休眠唤醒判定（纯函数）：墙钟跳变显著超过单调时钟流逝即判定刚唤醒
/// （单调时钟在休眠期不走，墙钟照走；阈值 30 秒容忍 NTP 校时小步进）。
fn wake_detected(wall_delta_secs: i64, mono_delta_secs: u64) -> bool {
    wall_delta_secs > mono_delta_secs as i64 + 30
}

#[derive(Deserialize)]
struct SysproxyBody {
    #[serde(default)]
    on: Option<bool>,
    /// 兼容旧版 UI 的 {enabled} 形状
    #[serde(default)]
    enabled: Option<bool>,
    /// "global" | "rule"，缺省用 State 里记住的模式
    #[serde(default)]
    mode: String,
}

/// 在线更新安装窗口门：安装中新守护将按意图回写偏好，窗口内的偏好类操作会被覆盖吞掉，
/// 统一拒绝并明说（核心启停已有同门，这里补 TUN/连接/系统代理/端口/设置）。
async fn installing_gate(app: &Shared) -> Option<Response> {
    if app.selfupdate.lock().await.phase == UpdatePhase::Installing {
        Some(fail("在线更新安装中，请等新守护起来后再操作"))
    } else {
        None
    }
}

/// 开关系统代理（网页与托盘共用）：语义与原 apply_system_proxy 完全一致，成功返回状态 JSON。
async fn apply_system_proxy_inner(app: &Shared, on: bool, mode: &str) -> Result<Value, String> {
    if app.selfupdate.lock().await.phase == UpdatePhase::Installing {
        return Err("在线更新安装中，请等新守护起来后再操作".into());
    }
    // 系统代理操作全程串行：双标签页并发开关会把 OS 设置写成交错混合态
    let _sp = app.sysproxy_op_lock.lock().await;
    if !cfg!(any(target_os = "macos", target_os = "windows")) {
        return Err(format!("系统代理开关不支持当前系统（{}）", std::env::consts::OS));
    }
    if on && !core_running(app).await {
        return Err("先启动核心再开系统代理，否则全机流量会指向未运行的代理端口而断网".into());
    }
    // TUN 与系统代理互斥（双向）：TUN 已捕获全机流量，再开系统代理只会多一层重复分流。
    // 守卫分偏好判定（2.6.8）：偏好开着且 TUN 运行 = 真在用，立即拒绝（页面语义不变）；
    // 偏好已关但 helper 仍报运行 = TUN 正在停止（helper 侧进程退出异步，tun_set(false)
    // 重启核心后即返回），轮询等真停再开——旧守卫见运行即拒，托盘 TUN→系统代理
    // 一键切换在退出途中被误拒回滚。等待只持 sysproxy_op_lock（串行化系统代理操作），
    // 读偏好用短锁、helper 调用不嵌套 state 长锁，状态查询不受阻。
    if on {
        use hapfq_core::tray::{sysproxy_tun_guard, SysproxyTunGuard, SYSPROXY_TUN_STOP_POLL_MS, SYSPROXY_TUN_STOP_TIMEOUT_MS};
        let started = std::time::Instant::now();
        let mut waited = false;
        loop {
            let helper_running = helper_call(helper::status).await.flatten().unwrap_or(false);
            let tun_pref_on = app.state.lock().await.tun_enabled;
            let elapsed_ms = started.elapsed().as_millis() as u64;
            match sysproxy_tun_guard(tun_pref_on, helper_running, elapsed_ms, SYSPROXY_TUN_STOP_TIMEOUT_MS) {
                SysproxyTunGuard::Proceed => {
                    if waited {
                        log(app, format!("开系统代理：TUN 已停止（等了 {elapsed_ms}ms），继续开启")).await;
                    }
                    break;
                }
                SysproxyTunGuard::Wait => {
                    if !waited {
                        waited = true;
                        log(app, "开系统代理：TUN 偏好已关但进程仍在退出，等待其真停".into()).await;
                    }
                    tokio::time::sleep(Duration::from_millis(SYSPROXY_TUN_STOP_POLL_MS)).await;
                }
                SysproxyTunGuard::RefuseActive => {
                    return Err("TUN 运行中，无需开系统代理（全机流量已由 TUN 捕获）；如需用系统代理，先关闭 TUN".into());
                }
                SysproxyTunGuard::RefuseTimeout => {
                    log(app, format!("开系统代理：等待 TUN 停止超时（{elapsed_ms}ms 后 TUN 仍在运行），拒绝开启")).await;
                    return Err("TUN 停止超时（等待 10 秒后 TUN 仍在运行），系统代理未开启；请稍后重试，或在页面检查 TUN 状态".into());
                }
            }
        }
    }
    let mode = if mode == "rule" { "rule" } else { "global" };
    let ports = app.state.lock().await.ports.clone();
    match set_system_proxy(on, mode, &ports).await {
        Ok(()) => {
            // set 期间核心被停：立即回滚关代理，不留指向死端口的黑洞
            if on && !core_running(app).await {
                let rolled = set_system_proxy(false, mode, &ports).await;
                let mut st = app.state.lock().await;
                st.sys_proxy_on = false;
                let _ = save_state(&st);
                return Err(match rolled {
                    Ok(()) => "开启期间核心已停止，系统代理已回滚关闭".into(),
                    Err(e) => format!("开启期间核心已停止，系统代理回滚关闭失败（{e}），请在系统设置里手动关闭代理"),
                });
            }
            {
                let mut st = app.state.lock().await;
                st.sys_proxy_on = on;
                if on {
                    st.sys_proxy_mode = mode.to_string();
                }
                let _ = save_state(&st);
            }
            // 用户手动改系统代理：待恢复证据作废，以本次操作为准
            *app.sysproxy_restore_mode.lock().await = None;
            log(app, format!("system proxy {} ({mode})", if on { "enabled" } else { "disabled" })).await;
            Ok(system_proxy_status(app).await)
        }
        Err(e) => Err(e),
    }
}

async fn apply_system_proxy(app: &Shared, on: bool, mode: &str) -> Response {
    match apply_system_proxy_inner(app, on, mode).await {
        Ok(v) => ok(v),
        Err(e) => fail(e),
    }
}

async fn post_sysproxy(AxState(app): AxState<Shared>, Json(b): Json<SysproxyBody>) -> Response {
    let on = b.on.or(b.enabled).unwrap_or(false);
    let mode = if b.mode.is_empty() {
        let m = app.state.lock().await.sys_proxy_mode.clone();
        if m.is_empty() { "global".to_string() } else { m }
    } else {
        b.mode.clone()
    };
    apply_system_proxy(&app, on, &mode).await
}

async fn put_sysproxy(AxState(app): AxState<Shared>, Json(b): Json<SysproxyBody>) -> Response {
    post_sysproxy(AxState(app), Json(b)).await
}

// ---------- 托盘快捷控制（2.6.0） ----------
// 守护按设置开关看护托盘子进程（同二进制 `hapfq tray`）；托盘经 /api/tray/*
// 专用接口操作（回环 + tray-token 双门，与网页登录会话独立，注销全部会话不踢托盘）。

fn tray_supported() -> bool {
    cfg!(any(target_os = "macos", target_os = "windows"))
}

fn tray_token_path() -> PathBuf {
    data_dir().join("tray-token")
}

fn tray_pid_path() -> PathBuf {
    data_dir().join("tray.pid")
}

/// 生成托盘 token 并落盘（600）：守护每次启动轮换，托盘进程读文件取 token，
/// 401 时重读文件自适应轮换。守护内存只存 SHA-256。
async fn ensure_tray_token(app: &Shared) {
    if !app.tray_token_hash.lock().await.is_empty() && tray_token_path().exists() {
        return;
    }
    let token = random_hex(32);
    let path = tray_token_path();
    if std::fs::write(&path, &token).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        *app.tray_token_hash.lock().await = sha256_hex(&token);
    }
}

/// 进程是否存活（托盘单实例/陈旧进程清理用）：unix 用 kill(pid,0) 等价命令，
/// Windows 用 tasklist 按 PID 过滤。查不到一律按已死处理。
fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        std::process::Command::new("kill").args(["-0", &pid.to_string()]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status().map(|s| s.success()).unwrap_or(false)
    }
    #[cfg(windows)]
    {
        let mut cmd = std::process::Command::new("tasklist");
        cmd.args(["/FI", &format!("PID eq {pid}"), "/NH"]);
        hapfq_core::no_window(&mut cmd);
        cmd.output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains(&pid.to_string()))
            .unwrap_or(false)
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

fn kill_pid(pid: u32) {
    #[cfg(unix)]
    {
        let _ = std::process::Command::new("kill").args(["-TERM", &pid.to_string()]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
    }
    #[cfg(windows)]
    {
        let mut cmd = std::process::Command::new("taskkill");
        cmd.args(["/PID", &pid.to_string(), "/F"]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
        hapfq_core::no_window(&mut cmd);
        let _ = cmd.status();
    }
}

/// 清理陈旧托盘进程：pidfile 里的 pid 还活着但不是本守护的孩子（上个守护崩溃
/// 留下的孤儿），先终止它再拉自己的，保证桌面只有一个托盘图标且 token 不串。
async fn kill_stale_tray(app: &Shared) {
    let Ok(text) = std::fs::read_to_string(tray_pid_path()) else { return };
    let Ok(pid) = text.trim().parse::<u32>() else { return };
    let own = app.tray_child.lock().await.as_ref().and_then(|c| c.id());
    if Some(pid) != own && pid_alive(pid) {
        log(app, format!("清理陈旧托盘进程 pid={pid}（上个守护遗留）")).await;
        kill_pid(pid);
    }
}

async fn spawn_tray(app: &Shared) -> std::io::Result<tokio::process::Child> {
    ensure_tray_token(app).await;
    let exe = std::env::current_exe()?;
    let port = app.bind_addr.rsplit(':').next().unwrap_or("1949").to_string();
    let mut cmd = tokio::process::Command::new(&exe);
    cmd.arg("tray")
        .env("HAPFQ_TRAY_ADDR", format!("127.0.0.1:{port}"))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        // 隐藏控制台窗口：托盘进程不该在桌面留黑框
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd.spawn()
}

async fn kill_tray(app: &Shared) {
    let taken_child = app.tray_child.lock().await.take();
        if let Some(mut child) = taken_child {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
}

/// 托盘看护循环：设置开→确保子进程在跑（异常退出退避重拉），关→终止；
/// 守护停机标志立起后终止并退出（停机路径另有显式 kill_tray 兜底）。
async fn tray_supervisor_loop(app: Shared) {
    if !tray_supported() {
        return;
    }
    kill_stale_tray(&app).await;
    let mut failures: u32 = 0;
    let mut stable_since: Option<std::time::Instant> = None;
    loop {
        if app.shutting_down.load(std::sync::atomic::Ordering::SeqCst) {
            kill_tray(&app).await;
            return;
        }
        let enabled = app.state.lock().await.setting.tray_enabled;
        if !enabled {
            kill_tray(&app).await;
            failures = 0;
            stable_since = None;
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        }
        // 子进程存活检查
        let exited = {
            let mut g = app.tray_child.lock().await;
            match g.as_mut() {
                None => true,
                Some(child) => match child.try_wait() {
                    Ok(Some(status)) => {
                        log(&app, format!("托盘进程退出（{status}），将按退避重拉")).await;
                        *g = None;
                        true
                    }
                    Ok(None) => false,
                    Err(_) => {
                        *g = None;
                        true
                    }
                },
            }
        };
        if exited {
            if stable_since.map(|t| t.elapsed() > Duration::from_secs(60)).unwrap_or(false) {
                failures = 0;
            }
            let delay = hapfq_core::tray::tray_respawn_delay_secs(failures);
            if delay > 0 {
                tokio::time::sleep(Duration::from_secs(delay)).await;
                if app.shutting_down.load(std::sync::atomic::Ordering::SeqCst) {
                    kill_tray(&app).await;
                    return;
                }
                if !app.state.lock().await.setting.tray_enabled {
                    continue;
                }
            }
            match spawn_tray(&app).await {
                Ok(child) => {
                    log(&app, "托盘进程已启动（菜单栏/系统托盘快捷控制）".into()).await;
                    *app.tray_child.lock().await = Some(child);
                    // 托盘崩溃重拉后恢复窗口（3.0.0-rc.1）：窗口随旧托盘
                    // 进程一起没了，可见证据还在就置恢复待办；守护冷启
                    // 首拉时可见证据为 false（接管恢复走意图路径），不误弹
                    let visible = app.window_visible.load(std::sync::atomic::Ordering::SeqCst);
                    if visible {
                        pend_window_restore(&app, true).await;
                    }
                    failures += 1;
                    stable_since = Some(std::time::Instant::now());
                }
                Err(e) => {
                    log(&app, format!("托盘进程启动失败: {e}")).await;
                    failures += 1;
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// 当前出口信息（托盘状态行用）：自动组走出口推断，单节点即自身；延迟取已存测速。
async fn tray_exit_info(app: &Shared, st: &State, running: bool) -> Option<hapfq_core::tray::TrayExit> {
    if !running {
        return None;
    }
    let loc = st.connected.as_deref()?;
    let delay_of = |st: &State, l: &str| {
        hapfq_core::tray::parse_latency_ms(
            st.http_latencies.get(l).map(|v| v.as_str()).unwrap_or(""),
            st.latencies.get(l).map(|v| v.as_str()).unwrap_or(""),
        )
    };
    if loc.starts_with("auto:") {
        let exit_id = auto_current_identity(app, st).await?;
        for l in st.all_locators() {
            if st.identity_at(&l).as_deref() == Some(exit_id.as_str()) {
                let node = st.resolve(&l).ok()?;
                return Some(hapfq_core::tray::TrayExit { name: node.name, delay_ms: delay_of(st, &l) });
            }
        }
        None
    } else {
        let node = st.resolve(loc).ok()?;
        Some(hapfq_core::tray::TrayExit { name: node.name, delay_ms: delay_of(st, loc) })
    }
}

async fn tray_status_value(app: &Shared) -> Value {
    // TUN 运行证据与页面 get_tun 同源同判据：原生与链式两种模式都问
    // helper status（链式下 sing-box TUN 在 helper、Xray 核心在守护，
    // 双查缺一不可）。2.6.2 真机缺陷：链式分支未查 helper、helper_running
    // 恒 false，托盘 TUN 永远判未运行并误显示「恢复中」，页面却早已
    // 「TUN 运行中」。helper status 只调一次且带 3 秒超时（无超时时
    // helper 卡住可拖 40 秒，托盘 5 秒读超时必脱节）：
    // - 观测到运行值：更新观测缓存，按观测落定；
    // - 调用失败（helper 无响应/未安装）：清缓存，installed=false；
    // - 观测超时：用窗内最近一次成功观测落定 + busy=true，不误报已停。
    let native = *app.tun_native.lock().await;
    let core_alive = app.core.lock().await.as_mut().map(|c| c.running()).unwrap_or(false);
    let (helper_running, helper_unknown, helper_installed) = match helper_call_timeout(helper::status, 3).await {
        Some(Some(b)) => {
            *app.tun_helper_cache.lock().await = Some((b, now_secs()));
            (b, false, true)
        }
        Some(None) => {
            *app.tun_helper_cache.lock().await = None;
            (false, false, false)
        }
        None => {
            let last = *app.tun_helper_cache.lock().await;
            (helper_running_effective(None, last, now_secs()), true, true)
        }
    };
    // 核心判定与页面同源：原生模式核心在 helper（观测值即核心运行证据），
    // 链式/纯核心看 CoreManager
    let running = if native { helper_running } else { core_alive };
    let tun_running = tun_display_running(helper_running, native, core_alive);
    let (tun_enabled, state_sys_on, state_sys_mode, connected) = {
        let st = app.state.lock().await;
        let connected = st.connected.as_ref().map(|l| {
            let label = st.auto_label(l).unwrap_or_else(|| st.resolve(l).map(|n| n.name).unwrap_or_else(|_| l.clone()));
            hapfq_core::tray::TrayConnected { locator: l.clone(), label }
        });
        (st.tun_enabled, st.sys_proxy_on, if st.sys_proxy_mode.is_empty() { "global".to_string() } else { st.sys_proxy_mode.clone() }, connected)
    };
    // 系统代理改 OS 实读（2.6.4，与页面 /api/sysproxy 同源）：外部改动
    // （系统设置里手动关、别家软件改写）托盘与页面一致反映；OS 读不到
    // 时降级回状态记录并留痕。5 秒缓存防 2 秒轮询起子进程风暴。
    let (sys_on, sys_mode) = {
        let now = now_secs();
        let cached = app.tray_sysproxy_cache.lock().await.clone();
        match cached {
            Some((ts, on, mode, _)) if now - ts < 5 => (on, mode),
            _ => {
                let sp = system_proxy_status(app).await;
                let supported = sp.get("supported").and_then(|v| v.as_bool()).unwrap_or(false);
                // macOS 无网络服务列表 = OS 读不到（system_proxy_status 已回退状态记录）
                let no_services = sp.get("services").and_then(|v| v.as_array()).map(|a| a.is_empty()).unwrap_or(false);
                let os = if supported && !no_services {
                    let on = sp.get("on").and_then(|v| v.as_bool()).unwrap_or(false);
                    let mode = sp.get("mode").and_then(|v| v.as_str()).unwrap_or("global");
                    Some((on, mode))
                } else {
                    None
                };
                let (on, mode, from_os) = hapfq_core::tray::sysproxy_pick(os, state_sys_on, &state_sys_mode);
                let was_from_os = cached.map(|(_, _, _, f)| f).unwrap_or(true);
                if !from_os && was_from_os {
                    log(app, "托盘快照系统代理 OS 实读失败，降级回状态记录".into()).await;
                }
                *app.tray_sysproxy_cache.lock().await = Some((now, on, mode.clone(), from_os));
                (on, mode)
            }
        }
    };
    let exit = {
        // 快照出锁再算出口（3.0.32）：托盘 2 秒轮询不与页面请求互堵
        let snapshot = app.state.lock().await.clone();
        tray_exit_info(app, &snapshot, running).await
    };
    let (up_rate, down_rate) = {
        let t = app.traffic.lock().await;
        (t.up_rate, t.down_rate)
    };
    let installing = app.selfupdate.lock().await.phase == UpdatePhase::Installing;
    let busy = installing || *app.starting.lock().await > 0 || helper_unknown || app.mode_switch_busy.load(std::sync::atomic::Ordering::SeqCst);
    // TUN 归类与页面 displayState 同判据（TunState::classify 与
    // tun_display_state 逐项对齐，单测锁定）：运行证据优先落定运行中，
    // 恢复中只在恢复动作真实进行中出现，恢复完成/证据齐备即落定
    let tun_suppressed = tun_suppressed_display(auto_restore_suppressed(), tun_running);
    let tun_recovering = {
        let rt = app.tun_retry.lock().await;
        tun_recovering_display(tun_enabled, tun_running, rt.attempts, tun_suppressed)
    };
    let restoring_disp = restoring_display(app).await.is_some();
    let status = hapfq_core::tray::TrayStatus {
        version: VERSION.to_string(),
        core_running: running,
        tun_state: hapfq_core::tray::TunState::classify(helper_installed, tun_running, tun_enabled, restoring_disp, tun_recovering, tun_suppressed),
        tun_enabled,
        sys_proxy_on: sys_on,
        sys_proxy_mode: sys_mode,
        connected,
        exit,
        up_rate,
        down_rate,
        busy,
        restoring: restoring_disp,
        // 待办只由 GET /api/tray/status 取走（见 get_tray_status），
        // 动作接口返回的快照不消费待办
        show_window: false,
        open_mode: hapfq_core::tray::normalized_page_open_mode(&app.state.lock().await.setting.page_open_mode).to_string(),
        hide_window: false,
        open_browser: false,
        restore_window: false,
    };
    serde_json::to_value(&status).unwrap_or_else(|_| json!({}))
}

async fn get_tray_status(AxState(app): AxState<Shared>) -> Response {
    let mut v = tray_status_value(&app).await;
    // 取走显示窗口待办（取后清零）：托盘轮询拿到即显示 webview 窗口。
    // 过期待办直接丢弃（alpha.3 D4）：托盘启动超过时效时桌面入口
    // 已回退浏览器，迟到消费会双开；退出托盘时 post_tray_quit 也清。
    let pending = app.show_window_pending.swap(false, std::sync::atomic::Ordering::SeqCst);
    let fresh = pending && hapfq_core::tray::show_window_fresh(app.window_req_at.load(std::sync::atomic::Ordering::SeqCst), now_ms());
    if pending && !fresh {
        log(&app, "显示窗口待办已过期，丢弃（桌面入口已回退浏览器）".into()).await;
    }
    // 接管恢复待办（3.0.0-rc.1）：无时效（托盘启动时机不定），
    // 取走即显示；与 show 待办同轮只显示一次（托盘侧 show 幂等）。
    // 交付按当前打开方式判定（rc.4，判定见 RestorePending）：
    // 浏览器模式下恢复待办只交付隐藏（接管不得复活应用窗口、
    // 也不无故开浏览器标签），切回应用模式后恢复照常显示
    let restore = app.restore_window_pending.swap(false, std::sync::atomic::Ordering::SeqCst);
    let hide = app.hide_window_pending.swap(false, std::sync::atomic::Ordering::SeqCst);
    let open_browser = app.open_browser_pending.swap(false, std::sync::atomic::Ordering::SeqCst);
    let open_mode = v.get("openMode").and_then(|x| x.as_str()).unwrap_or("window").to_string();
    let presence = if app.window_visible.load(std::sync::atomic::Ordering::SeqCst) {
        hapfq_core::tray::WindowPresence::Visible
    } else {
        hapfq_core::tray::WindowPresence::Hidden
    };
    let mut restore_action = if restore {
        hapfq_core::tray::window_visibility_action(&open_mode, presence, hapfq_core::tray::WindowTrigger::RestorePending)
    } else {
        hapfq_core::tray::WindowAction::None
    };
    // 3.0.5 UI#5：恢复待办重投——待办被取走后 10 秒内托盘没 ack、
    // 窗口也没可见（托盘取走待办后恰好崩溃/重拉），最多重投 2 次
    {
        use std::sync::atomic::Ordering::SeqCst;
        let sent_at = app.restore_sent_at_ms.load(SeqCst);
        if app.window_visible.load(SeqCst) {
            app.restore_sent_at_ms.store(0, SeqCst);
            app.restore_redeliveries.store(0, SeqCst);
        } else if restore_action == hapfq_core::tray::WindowAction::Show {
            app.restore_sent_at_ms.store(now_ms(), SeqCst);
        } else if sent_at > 0 {
            let acked = app.window_ack_at.load(SeqCst) >= sent_at;
            let redeliveries = app.restore_redeliveries.load(SeqCst);
            if hapfq_core::tray::restore_redelivery_due(sent_at, now_ms(), acked, redeliveries) {
                let action = hapfq_core::tray::window_visibility_action(&open_mode, presence, hapfq_core::tray::WindowTrigger::RestorePending);
                if action == hapfq_core::tray::WindowAction::Show {
                    restore_action = action;
                    app.restore_redeliveries.store(redeliveries + 1, SeqCst);
                    app.restore_sent_at_ms.store(now_ms(), SeqCst);
                    log(&app, format!("接管恢复：窗口未确认显示，重投恢复待办（第 {} 次）", redeliveries + 1)).await;
                } else {
                    app.restore_sent_at_ms.store(0, SeqCst);
                }
            }
        }
    }
    if restore_action == hapfq_core::tray::WindowAction::Show {
        log(&app, "接管恢复：重新显示应用窗口".into()).await;
    } else if restore {
        log(&app, "接管恢复：打开方式为浏览器，应用窗口保持隐藏".into()).await;
    }
    if let Some(obj) = v.as_object_mut() {
        obj.insert("showWindow".into(), json!(fresh || restore_action == hapfq_core::tray::WindowAction::Show));
        obj.insert("hideWindow".into(), json!(hide || restore_action == hapfq_core::tray::WindowAction::HideOnly));
        obj.insert("openBrowser".into(), json!(open_browser));
        // 本轮显示来自接管恢复时标 restoreWindow（3.0.1）：托盘
        // 带前日志来源据此标 restore，与桌面入口/.app 的 app 区分
        obj.insert("restoreWindow".into(), json!(restore_action == hapfq_core::tray::WindowAction::Show));
    }
    ok(v)
}

/// 显示应用窗口请求（3.0.0-alpha）：置待办标记并顺带打开托盘开关
/// （托盘不在时看护循环拉起后轮询取走待办）；托盘菜单与桌面入口共用。
async fn post_tray_show_window(AxState(app): AxState<Shared>) -> Response {
    {
        let mut st = app.state.lock().await;
        if !st.setting.tray_enabled {
            st.setting.tray_enabled = true;
            let _ = save_state(&st);
        }
    }
    let at = now_ms();
    app.window_req_at.store(at, std::sync::atomic::Ordering::SeqCst);
    app.show_window_pending.store(true, std::sync::atomic::Ordering::SeqCst);
    ok(json!({"requestedAt": at}))
}

/// 隐藏应用窗口请求（3.0.0-rc.4）：桌面入口浏览器路径置位——
/// 浏览器模式打开页面、或等窗口确认超时回退浏览器时，应用
/// 窗口不得与浏览器页面双开。同时清 show 待办并回确认失败
/// （浏览器已由桌面入口打开，托盘不必再开），托盘下轮轮询
/// 取走隐藏待办隐藏窗口（落盘几何+上报显隐）。
async fn post_tray_hide_window(AxState(app): AxState<Shared>) -> Response {
    app.show_window_pending.store(false, std::sync::atomic::Ordering::SeqCst);
    app.window_ack_shown.store(false, std::sync::atomic::Ordering::SeqCst);
    app.window_ack_at.store(now_ms(), std::sync::atomic::Ordering::SeqCst);
    // 3.0.5 M22：桌面入口已回退浏览器（窗口确认超时）——置回退
    // 状态放行浏览器页面，窗口成功显示后清除；否则浏览器打开
    // 的正是互斥提示页，用户被锁在提示页与超时之间
    set_window_fallback(&app, true);
    app.restore_sent_at_ms.store(0, std::sync::atomic::Ordering::SeqCst);
    app.restore_redeliveries.store(0, std::sync::atomic::Ordering::SeqCst);
    pend_window_hide(&app, false);
    log(&app, "隐藏应用窗口待办已置（桌面入口浏览器路径，浏览器页面已放行）".into()).await;
    ok(json!({"hidePending": true}))
}

#[derive(Deserialize)]
struct WindowAckBody {
    shown: bool,
    /// 创建失败原因（托盘侧原始错误）：守护日志留痕，页面明示
    /// 文案按平台归类（见 window_create_failure_notice）
    #[serde(default)]
    reason: String,
}

/// 托盘窗口确认回执：窗口已显示或创建失败（已回退浏览器）后回报，
/// 桌面入口凭确认时刻判定是否还需自己开浏览器。创建失败时经核心
/// 通知通道向页面明示原因（3.0.0-rc.1，Windows 缺 WebView2 时
/// 说明出路），并清除接管恢复待办（已回退浏览器，不再重试弹窗）。
async fn post_tray_window_ack(AxState(app): AxState<Shared>, Json(b): Json<WindowAckBody>) -> Response {
    app.window_ack_shown.store(b.shown, std::sync::atomic::Ordering::SeqCst);
    app.window_ack_at.store(now_ms(), std::sync::atomic::Ordering::SeqCst);
    if b.shown {
        // 窗口成功显示：回退状态清除，互斥恢复（3.0.3）；恢复待办
        // 重投跟踪一并清（3.0.5 UI#5）
        set_window_fallback(&app, false);
        app.restore_sent_at_ms.store(0, std::sync::atomic::Ordering::SeqCst);
        app.restore_redeliveries.store(0, std::sync::atomic::Ordering::SeqCst);
    }
    if !b.shown {
        app.window_visible.store(false, std::sync::atomic::Ordering::SeqCst);
        app.restore_window_pending.store(false, std::sync::atomic::Ordering::SeqCst);
        app.restore_sent_at_ms.store(0, std::sync::atomic::Ordering::SeqCst);
        app.restore_redeliveries.store(0, std::sync::atomic::Ordering::SeqCst);
        write_window_visible_meta(false);
        if b.reason.trim() == "open-mode=browser" {
            // 浏览器模式在途待办（rc.2）：托盘已改开浏览器，不是
            // 创建失败——只留痕，不弹失败通知
            log(&app, "打开方式为浏览器：显示窗口待办已改开浏览器".into()).await;
        } else if b.reason.trim() == "loading-page-browser" {
            // 3.0.5 M22：窗口加载页上用户主动选浏览器打开——置回退
            // 放行浏览器页面，只留痕不弹失败通知
            set_window_fallback(&app, true);
            log(&app, "应用窗口加载页选择浏览器打开，浏览器页面已放行".into()).await;
        } else {
            let reason = if b.reason.trim().is_empty() { "（托盘未带原因）".to_string() } else { b.reason.clone() };
            // 回退状态置位：互斥期间浏览器放行，窗口成功显示后清除（3.0.3）
            set_window_fallback(&app, true);
            log(&app, format!("应用窗口创建失败，已回退浏览器：{reason}")).await;
            set_core_notice(&app, hapfq_core::tray::window_create_failure_notice(cfg!(target_os = "windows")), "err").await;
        }
    }
    ok(json!({"ackAt": app.window_ack_at.load(std::sync::atomic::Ordering::SeqCst)}))
}

#[derive(Deserialize)]
struct WindowVisibilityBody {
    visible: bool,
}

/// 应用窗口显隐上报（3.0.0-rc.1）：托盘每次显示/隐藏/销毁窗口后
/// 上报，守护内存 + 落盘双写；写恢复意图时快照此值，更新/重启
/// 接管后据此自动恢复显示窗口。
async fn post_tray_window_visibility(AxState(app): AxState<Shared>, Json(b): Json<WindowVisibilityBody>) -> Response {
    app.window_visible.store(b.visible, std::sync::atomic::Ordering::SeqCst);
    if b.visible {
        // 窗口已在显示：恢复待办使命完成，清掉防重复弹窗；回退状态一并清除（3.0.3）
        app.restore_window_pending.store(false, std::sync::atomic::Ordering::SeqCst);
        app.restore_sent_at_ms.store(0, std::sync::atomic::Ordering::SeqCst);
        app.restore_redeliveries.store(0, std::sync::atomic::Ordering::SeqCst);
        set_window_fallback(&app, false);
    }
    write_window_visible_meta(b.visible);
    ok(json!({"visible": b.visible}))
}

/// 窗口可见状态落盘（守护崩溃后隐式恢复的证据；原子写同 write_meta）
fn write_window_visible_meta(visible: bool) {
    write_meta("window-visible.json", &json!({"visible": visible, "at": now_secs()}));
}

/// 置隐藏应用窗口待办（3.0.0-rc.4）：托盘下轮状态轮询取走后
/// 隐藏窗口（落盘几何+上报显隐）。置位同步清恢复待办并把
/// 显隐证据写为不可见——浏览器模式下更新接管凭证据判定，
/// 证据先落对，接管窗口期内也不会把应用窗口复活；托盘实际
/// 隐藏后再上报一次不可见刷新证据时刻。open_browser=true
/// 时托盘隐藏后另开浏览器标签（设置切换落点）。
fn pend_window_hide(app: &Shared, open_browser: bool) {
    app.hide_window_pending.store(true, std::sync::atomic::Ordering::SeqCst);
    if open_browser {
        app.open_browser_pending.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    app.restore_window_pending.store(false, std::sync::atomic::Ordering::SeqCst);
    app.window_visible.store(false, std::sync::atomic::Ordering::SeqCst);
    write_window_visible_meta(false);
}

/// 读窗口可见证据：visible 且 30 分钟内（与恢复意图同 TTL，
/// 过期证据不擅自弹窗）
fn read_window_visible_meta() -> bool {
    let v = read_meta("window-visible.json");
    let visible = v.get("visible").and_then(|x| x.as_bool()).unwrap_or(false);
    let at = v.get("at").and_then(|x| x.as_i64()).unwrap_or(0);
    visible && at > 0 && !intent_expired(at, now_secs())
}

/// 置接管恢复窗口待办（3.0.0-rc.1）：判定见
/// hapfq_core::tray::window_restore_should_pend；置位后托盘下轮
/// 状态轮询取走并显示窗口。返回是否置位（供日志）。
async fn pend_window_restore(app: &Shared, intent_window_visible: bool) -> bool {
    let (tray_enabled, open_mode) = {
        let st = app.state.lock().await;
        (st.setting.tray_enabled, st.setting.page_open_mode.clone())
    };
    let show_pending = app.show_window_pending.load(std::sync::atomic::Ordering::SeqCst);
    if hapfq_core::tray::window_restore_should_pend(intent_window_visible, tray_enabled, &open_mode, show_pending) {
        app.restore_window_pending.store(true, std::sync::atomic::Ordering::SeqCst);
        // 新一轮恢复待办：重投计数清零（3.0.5 UI#5）
        app.restore_sent_at_ms.store(0, std::sync::atomic::Ordering::SeqCst);
        app.restore_redeliveries.store(0, std::sync::atomic::Ordering::SeqCst);
        log(app, "接管恢复：更新/重启前应用窗口开着，托盘起来后自动重新显示".into()).await;
        true
    } else {
        false
    }
}

/// 窗口待办/确认状态（桌面入口轮询用）
async fn get_tray_window_state(AxState(app): AxState<Shared>) -> Response {
    ok(json!({
        "requestedAt": app.window_req_at.load(std::sync::atomic::Ordering::SeqCst),
        "ackAt": app.window_ack_at.load(std::sync::atomic::Ordering::SeqCst),
        "ackShown": app.window_ack_shown.load(std::sync::atomic::Ordering::SeqCst),
        "windowVisible": app.window_visible.load(std::sync::atomic::Ordering::SeqCst),
        "restorePending": app.restore_window_pending.load(std::sync::atomic::Ordering::SeqCst),
        "hidePending": app.hide_window_pending.load(std::sync::atomic::Ordering::SeqCst),
        "openBrowserPending": app.open_browser_pending.load(std::sync::atomic::Ordering::SeqCst),
    }))
}

/// 页面顶栏「托盘已关闭 · 点击恢复」入口（3.0.0-rc.1）：会话鉴权
/// （托盘接口是 tray-token 双门，页面 token 进不去，故走独立路径）。
/// 恢复托盘开关；打开方式为应用窗口时顺带置显示窗口待办，托盘
/// 起来后窗口与图标一起回来；浏览器模式只恢复托盘。
async fn post_page_restore_tray(AxState(app): AxState<Shared>) -> Response {
    let open_mode = {
        let mut st = app.state.lock().await;
        st.setting.tray_enabled = true;
        let _ = save_state(&st);
        st.setting.page_open_mode.clone()
    };
    let uses_window = hapfq_core::tray::open_entry_uses_window(&open_mode);
    if uses_window {
        // 无 TTL 恢复待办（rc.2）：托盘 spawn 连续失败退避可达
        // 16–30 秒，show 待办 12 秒过期会让托盘回来但窗口不弹；
        // restore 待办无时效、托盘首轮轮询消费，与接管恢复同路
        app.restore_window_pending.store(true, std::sync::atomic::Ordering::SeqCst);
        app.restore_sent_at_ms.store(0, std::sync::atomic::Ordering::SeqCst);
        app.restore_redeliveries.store(0, std::sync::atomic::Ordering::SeqCst);
    } else {
        // 浏览器模式（rc.4）：托盘回来后确保应用窗口隐藏，
        // 不与当前浏览器页面双开（托盘关闭期间窗口本不存在，
        // 隐藏待办是兜底确保，证据同步写不可见）
        pend_window_hide(&app, false);
    }
    log(&app, "托盘已重新打开（页面恢复提示请求）".into()).await;
    ok(json!({"trayEnabled": true, "openMode": hapfq_core::tray::normalized_page_open_mode(&open_mode)}))
}

#[derive(Deserialize)]
struct TrayToggleBody {
    on: bool,
}

async fn post_tray_core(AxState(app): AxState<Shared>, Json(b): Json<TrayToggleBody>) -> Response {
    let r = if b.on { core_start(&app).await } else { core_stop(&app).await };
    match r {
        Ok(()) => ok(tray_status_value(&app).await),
        Err(e) => {
            // 3.0.5 M9：托盘动作失败留痕（托盘侧只看状态快照，
            // 守护日志 + 页面通知是用户能看到失败原因的通道）
            log(&app, format!("托盘{}核心失败: {e}", if b.on { "启动" } else { "停止" })).await;
            set_core_notice(&app, &format!("托盘{}核心失败：{e}", if b.on { "启动" } else { "停止" }), "error").await;
            fail(e)
        }
    }
}

async fn post_tray_tun(AxState(app): AxState<Shared>, Json(b): Json<TrayToggleBody>) -> Response {
    match tun_set(&app, b.on).await {
        Ok(()) => ok(tray_status_value(&app).await),
        Err(e) => fail(e),
    }
}

#[derive(Deserialize)]
struct TraySysproxyBody {
    on: bool,
    #[serde(default)]
    mode: String,
}

async fn post_tray_sysproxy(AxState(app): AxState<Shared>, Json(b): Json<TraySysproxyBody>) -> Response {
    let mode = if b.mode.is_empty() {
        let m = app.state.lock().await.sys_proxy_mode.clone();
        if m.is_empty() { "global".to_string() } else { m }
    } else {
        b.mode.clone()
    };
    match apply_system_proxy_inner(&app, b.on, &mode).await {
        Ok(_) => ok(tray_status_value(&app).await),
        Err(e) => fail(e),
    }
}

/// 托盘模式一键切换（2.6.5）：TUN 与系统代理单选，点另一项即切换，
/// 守护内部按步序停旧模式、启新模式；新模式启动失败回滚原模式，
/// 回滚也失败则明确报降级（核心直连）并经 core_notice 通知页面，
/// 不许两边都关了还显示正常。点当前模式无动作。
async fn tray_mode_switch(app: &Shared, target: hapfq_core::tray::TrayMode) -> Result<(), String> {
    use hapfq_core::tray::{current_mode, mode_switch_rollback_steps, mode_switch_steps, SwitchStep, TrayMode, TrayStatus};
    if app.selfupdate.lock().await.phase == UpdatePhase::Installing {
        return Err("在线更新安装中，请等新守护起来后再操作".into());
    }
    let _op = app.mode_op_lock.lock().await;
    app.mode_switch_busy.store(true, std::sync::atomic::Ordering::SeqCst);
    struct BusyReset<'a>(&'a Shared);
    impl Drop for BusyReset<'_> {
        fn drop(&mut self) {
            self.0.mode_switch_busy.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
    let _busy = BusyReset(app);
    // 当前模式与托盘勾选同源：直接用托盘快照判定（OS 实读 + TUN 双查）
    let st: TrayStatus = serde_json::from_value(tray_status_value(app).await).map_err(|e| e.to_string())?;
    if !st.core_running {
        return Err("核心未运行，先开核心再切换模式".into());
    }
    let current = current_mode(&st);
    let steps = mode_switch_steps(current, target);
    if steps.is_empty() {
        return Ok(()); // 点当前已生效模式：无动作
    }
    // 切 TUN 前预检 helper：未安装直接拒绝，不先关系统代理留直连窗口
    if target == TrayMode::Tun && !helper_call(helper::installed).await.unwrap_or(false) {
        return Err("TUN 辅助服务未安装：先在页面点「安装 TUN 辅助服务」".into());
    }
    let sys_mode = {
        let m = app.state.lock().await.sys_proxy_mode.clone();
        if m.is_empty() { "global".to_string() } else { m }
    };
    let run_step = |step: SwitchStep| {
        let app = app.clone();
        let sys_mode = sys_mode.clone();
        async move {
            match step {
                SwitchStep::StopTun => tun_set(&app, false).await,
                SwitchStep::StartTun => tun_set(&app, true).await,
                SwitchStep::StopSysProxy => apply_system_proxy_inner(&app, false, &sys_mode).await.map(|_| ()),
                SwitchStep::StartSysProxy => apply_system_proxy_inner(&app, true, &sys_mode).await.map(|_| ()),
            }
        }
    };
    let from_label = current.map(|m| m.label()).unwrap_or("直连");
    let mut failure: Option<String> = None;
    for step in &steps {
        if let Err(e) = run_step(*step).await {
            failure = Some(e);
            break;
        }
    }
    // 快照系统代理缓存失效：切换后托盘下一轮立即读新实况
    *app.tray_sysproxy_cache.lock().await = None;
    match failure {
        None => {
            log(app, format!("托盘模式切换：{from_label} → {}", target.label())).await;
            Ok(())
        }
        Some(e) => {
            let rollback = mode_switch_rollback_steps(current, target);
            let mut rollback_err: Option<String> = None;
            for step in &rollback {
                if let Err(re) = run_step(*step).await {
                    rollback_err = Some(re);
                    break;
                }
            }
            *app.tray_sysproxy_cache.lock().await = None;
            match rollback_err {
                None if !rollback.is_empty() => {
                    log(app, format!("托盘模式切换失败已回滚：{from_label} → {} 失败（{e}），已恢复{from_label}", target.label())).await;
                    set_core_notice(app, &format!("切换到{}失败，已恢复{from_label}", target.label()), "err").await;
                    Err(format!("切换到{}失败，已恢复{from_label}：{e}", target.label()))
                }
                None => {
                    log(app, format!("托盘模式切换失败：{from_label} → {}（{e}）", target.label())).await;
                    Err(format!("切换到{}失败：{e}", target.label()))
                }
                Some(re) => {
                    log(app, format!("托盘模式切换失败且回滚失败：{from_label} → {}（{e}）；恢复{from_label}失败（{re}），核心直连运行", target.label())).await;
                    set_core_notice(app, &format!("模式切换失败，核心直连运行，请在页面检查 TUN/系统代理"), "err").await;
                    Err(format!("切换到{}失败且恢复{from_label}失败，核心直连运行，请在页面检查：{e}；{re}", target.label()))
                }
            }
        }
    }
}

#[derive(Deserialize)]
struct TrayModeBody {
    mode: hapfq_core::tray::TrayMode,
}

async fn post_tray_mode(AxState(app): AxState<Shared>, Json(b): Json<TrayModeBody>) -> Response {
    match tray_mode_switch(&app, b.mode).await {
        Ok(()) => ok(tray_status_value(&app).await),
        Err(e) => fail(e),
    }
}

async fn get_tray_nodes(AxState(app): AxState<Shared>) -> Response {
    let st = app.state.lock().await.clone();
    let exit_id = auto_current_identity(&app, &st).await;
    let list = st.tray_node_list(exit_id.as_deref(), 10);
    ok(serde_json::to_value(&list).unwrap_or_else(|_| json!({"autos": [], "nodes": []})))
}

async fn post_tray_connect(AxState(app): AxState<Shared>, Json(w): Json<LocatorBody>) -> Response {
    match connect_locator(&app, &w.locator).await {
        Ok(()) => ok(tray_status_value(&app).await),
        Err(e) => fail(e),
    }
}

async fn post_tray_restart(AxState(app): AxState<Shared>) -> Response {
    match daemon_restart(&app).await {
        Ok(()) => ok(json!({"restarting": true})),
        Err(e) => fail(e),
    }
}

/// 退出托盘 = 关设置开关（守护看护循环随即终止托盘进程；托盘自身也会退出）。
/// 同时清显示窗口待办（alpha.3 D4）：待办未消费时退出托盘，恢复
/// 托盘后不能凭旧待办无故弹窗。
async fn post_tray_quit(AxState(app): AxState<Shared>) -> Response {
    app.show_window_pending.store(false, std::sync::atomic::Ordering::SeqCst);
    app.hide_window_pending.store(false, std::sync::atomic::Ordering::SeqCst);
    app.open_browser_pending.store(false, std::sync::atomic::Ordering::SeqCst);
    // 退出托盘即关窗口：恢复待办与可见证据一并清，恢复托盘后不无故弹窗
    app.restore_window_pending.store(false, std::sync::atomic::Ordering::SeqCst);
    app.window_visible.store(false, std::sync::atomic::Ordering::SeqCst);
    write_window_visible_meta(false);
    {
        let mut st = app.state.lock().await;
        st.setting.tray_enabled = false;
        let _ = save_state(&st);
    }
    log(&app, "托盘已退出（设置开关已关，可在设置页重新打开）".into()).await;
    ok(json!({"trayEnabled": false}))
}

/// 重新打开托盘（`hapfq open` 桌面入口用）：置开设置开关，看护循环随即拉起托盘进程。
/// 退出托盘后点桌面图标应能把托盘带回来，而不是只在设置页才能恢复。
async fn post_tray_enable(AxState(app): AxState<Shared>) -> Response {
    {
        let mut st = app.state.lock().await;
        st.setting.tray_enabled = true;
        let _ = save_state(&st);
    }
    log(&app, "托盘已重新打开（桌面入口请求）".into()).await;
    ok(json!({"trayEnabled": true}))
}

/// 图标静态响应（2.6.6）：免登录（登录页也要有图标），ETag 按内容哈希，
/// 版本变更换图后浏览器凭 ETag 重新校验即刷新，不靠清缓存。
fn favicon_response(headers: &axum::http::HeaderMap, bytes: &'static [u8], content_type: &'static str) -> Response {
    let etag = format!("\"{}\"", sha256_hex_bytes(bytes));
    if headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()) == Some(etag.as_str()) {
        return ([(header::ETAG, etag), (header::CACHE_CONTROL, "public, max-age=3600".to_string())], StatusCode::NOT_MODIFIED).into_response();
    }
    (
        [
            (header::CONTENT_TYPE, content_type.to_string()),
            (header::ETAG, etag),
            (header::CACHE_CONTROL, "public, max-age=3600".to_string()),
        ],
        bytes,
    )
        .into_response()
}

async fn get_favicon_ico(headers: axum::http::HeaderMap) -> Response {
    favicon_response(&headers, FAVICON_ICO, "image/x-icon")
}

async fn get_favicon_png(headers: axum::http::HeaderMap) -> Response {
    favicon_response(&headers, FAVICON_PNG, "image/png")
}

async fn get_apple_touch_icon(headers: axum::http::HeaderMap) -> Response {
    favicon_response(&headers, APPLE_TOUCH_ICON_PNG, "image/png")
}

fn router(app: Shared) -> Router {
    Router::new()
        .route("/", get(|| async { ([(axum::http::header::CACHE_CONTROL, "no-store")], Html(UI)) }))
        .route("/favicon.ico", get(get_favicon_ico))
        .route("/favicon.png", get(get_favicon_png))
        .route("/apple-touch-icon.png", get(get_apple_touch_icon))
        .route("/apple-touch-icon-precomposed.png", get(get_apple_touch_icon))
        .route("/api/version", get(get_version))
        .route("/api/account", get(get_account).post(post_account))
        .route("/api/account/password", post(post_change_password))
        .route("/api/login", post(post_login))
        .route("/api/logout-all", post(post_logout_all))
        .route("/api/sessions", get(get_sessions))
        .route("/api/sessions/revoke", post(post_revoke_session))
        .route("/api/state", get(get_state))
        .route("/api/nodes", axum::routing::delete(delete_nodes))
        .route("/api/nodes/cleanup-timeout", post(post_cleanup_timeout))
        .route("/api/unlock/check", post(post_unlock_check))
        .route("/api/rename", axum::routing::put(put_rename))
        .route("/api/groups", axum::routing::post(post_groups))
        .route("/api/nodes/import", post(post_import))
        .route("/api/nodes/link", get(get_node_link))
        .route("/api/nodes/qr", get(get_node_qr))
        .route("/api/nodes/import-qr", post(post_import_qr).layer(axum::extract::DefaultBodyLimit::max(12 * 1024 * 1024)))
        .route("/api/connect", post(post_connect).delete(delete_connect))
        .route("/api/core", post(post_core).delete(delete_core))
        .route("/api/latency", get(get_latency))
        .route("/api/page-mode/browser", post(post_page_mode_browser))
        .route("/api/page-mode/window", post(post_page_mode_window))
        .route("/api/settings", get(get_settings).put(put_settings))
        .route("/api/ports", get(get_ports).put(put_ports))
        .route("/api/rules", get(get_rules).put(put_rules))
        .route("/api/process-rules", axum::routing::put(put_process_rules))
        .route("/api/rulesets", get(get_rulesets).post(post_ruleset).put(put_ruleset).delete(delete_ruleset))
        .route("/api/rulesets/update", post(post_ruleset_update))
        .route("/api/processes", get(get_processes))
        .route("/api/nodes/dialer", axum::routing::put(put_node_dialer))
        .route("/api/rules/preset", axum::routing::put(put_rules_preset))
        .route("/api/rules/reset-default", axum::routing::post(post_rules_reset_default))
        .route("/api/rules/gfwlist/update", post(post_gfwlist_update))
        .route("/api/geo/update", post(post_geo_update))
        .route("/api/geo/update/status", get(get_geo_update_status))
        .route("/api/core/updates", get(get_core_updates))
        .route("/api/core/update", post(post_core_update))
        .route("/api/outbounds", get(get_outbounds))
        .route("/api/outbound", post(post_outbound).put(put_outbound).delete(delete_outbound))
        .route("/api/subscriptions", axum::routing::put(put_subscription))
        .route("/api/subscriptions/dedupe", post(post_subscription_dedupe))
        .route("/api/subscriptions/filter", axum::routing::put(put_subscription_filter))
        .route("/api/subscriptions/update-all", post(post_update_all_subscriptions))
        .route("/api/sysproxy", get(get_sysproxy).post(post_sysproxy).put(put_sysproxy))
        .route("/api/tun", get(get_tun).post(post_tun))
        .route("/api/tun/install", post(post_tun_install))
        .route("/api/logs", get(get_logs))
        .route("/api/share", get(get_share))
        .route("/api/traffic", get(get_traffic))
        .route("/api/traffic/history", get(get_traffic_history))
        .route("/api/connections", get(get_connections))
        .route("/api/gateway", get(get_gateway).post(post_gateway))
        .route("/api/backup", get(get_backup))
        .route("/api/backup/restore", post(post_backup_restore))
        .route("/api/speedtest/status", get(get_speedtest_status))
        .route("/api/update/status", get(get_update_status))
        .route("/api/update/check", post(post_update_check))
        .route("/api/update/download", post(post_update_download))
        .route("/api/update/cancel", post(post_update_cancel))
        .route("/api/update/install", post(post_update_install))
        .route("/api/update/open-installer", post(post_update_open_installer))
        .route("/api/net", get(get_net))
        .route("/api/net/mirror", axum::routing::put(put_net_mirror))
        .route("/api/net/mirror-test", post(post_net_mirror_test))
        .route("/api/net/route-mode", axum::routing::put(put_net_route_mode))
        .route("/api/net/auto-update", axum::routing::put(put_net_auto_update))
        .route("/api/diagnostics", get(get_diagnostics))
        .route("/api/rescue/entry", get(get_rescue_entry))
        .route("/api/daemon/restart", post(post_daemon_restart))
        // 托盘专用接口（2.6.0）：鉴权在 auth_mw 的 tray 分支（回环 + tray-token）
        .route("/api/tray/status", get(get_tray_status))
        .route("/api/tray/nodes", get(get_tray_nodes))
        .route("/api/tray/core", post(post_tray_core))
        .route("/api/tray/tun", post(post_tray_tun))
        .route("/api/tray/sysproxy", post(post_tray_sysproxy))
        .route("/api/tray/mode", post(post_tray_mode))
        .route("/api/tray/connect", post(post_tray_connect))
        .route("/api/tray/daemon/restart", post(post_tray_restart))
        .route("/api/tray/quit", post(post_tray_quit))
        .route("/api/tray/enable", post(post_tray_enable))
        .route("/api/tray/show-window", post(post_tray_show_window))
        .route("/api/tray/hide-window", post(post_tray_hide_window))
        .route("/api/tray/window-ack", post(post_tray_window_ack))
        .route("/api/tray/window-visibility", post(post_tray_window_visibility))
        .route("/api/tray/window-state", get(get_tray_window_state))
        // 页面会话鉴权的托盘恢复入口（3.0.0-rc.1）：与托盘 token 接口分开
        .route("/api/page/restore-tray", post(post_page_restore_tray))
        .layer(middleware::from_fn_with_state(app.clone(), auth_mw))
        // 不设 CORS 放行：UI 是同源相对请求不需要 CORS；跨源页面读不到响应
        .with_state(app)
}


/// 紧急恢复（`hapfq rescue`）：页面打不开时命令行一键停 TUN、停核心、关系统代理，恢复直连。
/// 每步都验证后再报结果，不无条件打 ✓。
fn rescue() {
    #[cfg(target_os = "windows")]
    {
        rescue_win();
    }
    #[cfg(not(target_os = "windows"))]
    rescue_unix();
}

/// Windows 紧急恢复：停 TUN 任务与 sing-box、停核心、注册表关代理、curl.exe 自检。
#[cfg(target_os = "windows")]
fn rescue_win() {
    fn tasklist_has(image: &str) -> bool {
        let mut cmd = std::process::Command::new("tasklist");
        cmd.args(["/FI", &format!("IMAGENAME eq {image}"), "/NH"]);
        hapfq_core::no_window(&mut cmd);
        cmd.output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains(image))
            .unwrap_or(false)
    }
    fn taskkill(image: &str) {
        let mut cmd = std::process::Command::new("taskkill");
        cmd.args(["/IM", image, "/T", "/F"]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
        hapfq_core::no_window(&mut cmd);
        let _ = cmd.status();
    }
    println!("HapFQ 紧急恢复：停 TUN / 停核心 / 关系统代理");
    // 先写自动恢复抑制标记并删恢复意图：rescue 拉起守护后绝不能自动把 TUN 带回来
    suppress_auto_restore_in(&data_dir(), "rescue 紧急恢复");
    println!("✓ 已写自动恢复抑制标记（守护重启后不自动恢复核心/TUN，手动启动核心后自动清除）");
    // 1) TUN：helper stop（写停止标志 + 结束任务 + 终止 sing-box），复查进程
    let _ = helper::stop();
    std::thread::sleep(std::time::Duration::from_millis(800));
    if tasklist_has("hapfq-sing-box.exe") {
        println!("· TUN sing-box 仍在运行（可能需要管理员权限终止）…");
        taskkill("hapfq-sing-box.exe");
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    if tasklist_has("hapfq-sing-box.exe") {
        println!("✗ TUN sing-box 仍在：请以管理员身份运行本命令，或手动 taskkill /IM hapfq-sing-box.exe /F");
    } else {
        println!("✓ TUN 已停（进程复查通过）");
    }
    // 2) 核心进程（xray.exe / sing-box.exe；hapfq-sing-box.exe 已在上一步处理）
    taskkill("xray.exe");
    taskkill("sing-box.exe");
    std::thread::sleep(std::time::Duration::from_millis(300));
    if tasklist_has("xray.exe") || tasklist_has("sing-box.exe") {
        println!("✗ 核心进程仍在：请手动 taskkill /IM xray.exe /F");
    } else {
        println!("✓ 核心进程已清理（复查通过）");
    }
    // 3) 系统代理：注册表关闭后读回确认
    let ports = Ports::default();
    for cmd in win_sysproxy_commands(&ports, false, "rule") {
        let _ = std::process::Command::new(&cmd[0]).args(&cmd[1..]).status();
    }
    let mut reg_cmd = std::process::Command::new("reg");
    reg_cmd.args(["query", WIN_INET_KEY, "/v", "ProxyEnable"]);
    hapfq_core::no_window(&mut reg_cmd);
    let enable_out = reg_cmd.output().map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
    let (still_on, _) = parse_win_proxy(&enable_out, "");
    if still_on {
        println!("✗ 系统代理仍开启：请在 Windows 设置→网络和 Internet→代理 里手动关闭");
    } else {
        println!("✓ 系统代理已关（注册表读回确认）");
    }
    // 4) 连通自检
    std::thread::sleep(std::time::Duration::from_secs(2));
    let code = std::process::Command::new("curl.exe").args(["-s", "--ssl-revoke-best-effort", "--max-time", "5", "https://www.baidu.com", "-o", "NUL", "-w", "%{http_code}"]).output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    if code == "200" {
        println!("✓ 直连自检：百度 200，网络已恢复");
    } else {
        println!("✗ 直连自检未通（百度返回 {code}）：检查网线/Wi-Fi，或重启电脑后再试");
    }
    // 5) 确守护在跑并打开页面
    let ui_port = hapfq_core::state::read_ui_port();
    let ver_url = format!("http://127.0.0.1:{ui_port}/api/version");
    let ver = | | std::process::Command::new("curl.exe").args(["-s", "--max-time", "2", &ver_url]).output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
    if !ver().contains("\"version\"") {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let _ = std::process::Command::new("wscript.exe").arg(dir.join("run-hidden.vbs")).spawn();
            }
        }
        for _ in 0..20 {
            std::thread::sleep(std::time::Duration::from_millis(500));
            if ver().contains("\"version\"") { break; }
        }
    }
    if ver().contains("\"version\"") {
        println!("✓ 守护已运行，正在打开页面…");
        let mut cmd = std::process::Command::new("cmd");
        cmd.args(["/C", "start", "", &format!("http://127.0.0.1:{ui_port}")]);
        hapfq_core::no_window(&mut cmd);
        let _ = cmd.status();
    } else {
        println!("✗ 守护仍未起来：请双击 HapFQ 快捷方式，或重装安装包");
    }
    // 快捷方式启动时窗口一闪而过看不到结果：停住等回车（HAPFQ_NO_PAUSE=1 跳过）
    if std::env::var("HAPFQ_NO_PAUSE").is_err() {
        println!("按回车关闭窗口…");
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
    }
}

#[cfg(not(target_os = "windows"))]
/// rescue 用数据目录：sudo 运行时 HOME 漂移（root 的 HOME 是 /var/root），
/// 抑制标记必须写进真实用户的 ~/.hapfq，否则守护读不到标记会把 TUN 带回来。
/// euid=0 且 SUDO_USER 为普通用户时取 /Users/<SUDO_USER>/.hapfq（macOS）。
fn rescue_data_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        let euid = std::process::Command::new("/usr/bin/id").arg("-u").output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
        if euid == "0" {
            if let Ok(u) = std::env::var("SUDO_USER") {
                if !u.is_empty() && u != "root" {
                    return PathBuf::from(format!("/Users/{u}/.hapfq"));
                }
            }
        }
    }
    data_dir()
}

/// 解析 `scutil --proxy` 输出：HTTP/HTTPS/SOCKS 三个 Enable 是否全关。
/// 返回 Some(true)=全关，Some(false)=仍有开启，None=解析不出（无 Enable 行）。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_scutil_proxy_all_off(out: &str) -> Option<bool> {
    let mut seen = false;
    let mut all_off = true;
    for line in out.lines() {
        let t = line.trim();
        for key in ["HTTPEnable", "HTTPSEnable", "SOCKSEnable"] {
            if t.starts_with(key) {
                seen = true;
                if t.ends_with(": 1") || t.ends_with(":1") {
                    all_off = false;
                }
            }
        }
    }
    if seen { Some(all_off) } else { None }
}

/// 解析 `netstat -rn -f inet` 输出里的 TUN 路由残留：utun 接口上的
/// 0.0.0.0/1、128.0.0.0/1（sing-box auto_route 的两条半网路由）与
/// 172.19.0.0/30（TUN 接口段）。返回残留的 (目的网段, 接口) 列表。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_route_residue(out: &str) -> Vec<(String, String)> {
    let mut residue = Vec::new();
    for line in out.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let dest = cols[0];
        let iface = cols[cols.len() - 1];
        if !iface.starts_with("utun") {
            continue;
        }
        let normalized = match dest {
            "0/1" | "0.0.0.0/1" => Some("0.0.0.0/1"),
            "128.0.0.0/1" => Some("128.0.0.0/1"),
            "172.19.0/30" | "172.19.0.0/30" => Some("172.19.0.0/30"),
            _ => None,
        };
        if let Some(net) = normalized {
            residue.push((net.to_string(), iface.to_string()));
        }
    }
    residue
}

/// 从 /api/version 响应里取版本号（rescue 打印用）。
#[cfg_attr(target_os = "windows", allow(dead_code))] // Windows 重启拉起走 PowerShell 探活，不用此解析
fn parse_version_field(resp: &str) -> Option<String> {
    let v: Value = serde_json::from_str(resp).ok()?;
    v.get("data")?.get("version")?.as_str().map(|s| s.to_string())
}

#[cfg(not(target_os = "windows"))]
fn rescue_unix() {
    // macOS 用绝对路径调系统命令：rescue 不依赖 PATH（终端 PATH 被改坏/
    // 极简环境下也能跑）；Linux 保持裸名（VM e2e 与开发环境）。
    fn bin(name: &str) -> String {
        #[cfg(target_os = "macos")]
        {
            match name {
                "pgrep" | "pkill" => format!("/usr/bin/{name}"),
                "sudo" | "curl" | "open" | "id" => format!("/usr/bin/{name}"),
                "networksetup" | "scutil" | "netstat" => format!("/usr/sbin/{name}"),
                "launchctl" => "/bin/launchctl".to_string(),
                "route" => "/sbin/route".to_string(),
                _ => name.to_string(),
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            name.to_string()
        }
    }
    fn run(bin_name: &str, args: &[&str]) -> std::process::Output {
        use std::os::unix::process::ExitStatusExt;
        std::process::Command::new(bin(bin_name)).args(args).output().unwrap_or_else(|_| std::process::Output { status: std::process::ExitStatus::from_raw(1), stdout: Vec::new(), stderr: Vec::new() })
    }
    fn pgrep(pat: &str) -> bool {
        std::process::Command::new(bin("pgrep")).args(["-f", pat]).stdout(std::process::Stdio::null()).status().map(|s| s.success()).unwrap_or(false)
    }
    /// 杀进程并复查真退出：TERM → 等 2 秒 → KILL 升级 → 复查。
    /// sudo=true 时经 sudo 执行（root 的 TUN sing-box）。返回是否已干净。
    fn kill_and_verify(pat: &str, sudo: bool) -> bool {
        let kill = |sig: &str| {
            if sudo {
                let _ = std::process::Command::new(bin("sudo")).args([bin("pkill").as_str(), sig, "-f", pat]).status();
            } else {
                let _ = std::process::Command::new(bin("pkill")).args([sig, "-f", pat]).status();
            }
        };
        if !pgrep(pat) {
            return true;
        }
        kill("-TERM");
        for _ in 0..10 {
            std::thread::sleep(std::time::Duration::from_millis(200));
            if !pgrep(pat) {
                return true;
            }
        }
        kill("-KILL");
        for _ in 0..10 {
            std::thread::sleep(std::time::Duration::from_millis(200));
            if !pgrep(pat) {
                return true;
            }
        }
        !pgrep(pat)
    }
    let dir = rescue_data_dir();
    println!("HapFQ 紧急恢复：停 TUN / 停核心 / 关系统代理 / 拉起守护");
    // 先写自动恢复抑制标记并删恢复意图：rescue 拉起守护后绝不能自动把 TUN 带回来
    suppress_auto_restore_in(&dir, "rescue 紧急恢复");
    println!("✓ 已写自动恢复抑制标记（守护重启后不自动恢复核心/TUN，手动启动核心后自动清除）");
    // 1) TUN：先经 helper 正规停（分报结果）；进程还在则 sudo 终止并复查；
    // 进程干净后再查路由残留（sing-box 被强杀时路由可能没恢复）
    match helper::stop() {
        Ok(()) => println!("· helper 已应答 TUN 停止"),
        Err(e) => println!("· helper 停止 TUN 未成功（{e}），走进程终止兜底"),
    }
    std::thread::sleep(std::time::Duration::from_millis(500));
    if pgrep("hapfq-sing-box") {
        println!("· TUN sing-box 仍在运行（helper 可能已死），用 sudo 终止…");
        if kill_and_verify("hapfq-sing-box", true) {
            println!("✓ TUN 已停（进程复查通过）");
        } else {
            println!("✗ TUN sing-box 仍在：请手动执行 sudo pkill -9 -f hapfq-sing-box");
        }
    } else {
        println!("✓ TUN 已停（进程复查通过）");
    }
    #[cfg(target_os = "macos")]
    {
        let out = run("netstat", &["-rn", "-f", "inet"]);
        let residue = parse_route_residue(&String::from_utf8_lossy(&out.stdout));
        if residue.is_empty() {
            println!("✓ TUN 路由无残留（netstat 复查通过）");
        } else {
            println!("· 发现 TUN 路由残留：{}，尝试删除…", residue.iter().map(|(n, i)| format!("{n} via {i}")).collect::<Vec<_>>().join("、"));
            for (net, _iface) in &residue {
                let _ = std::process::Command::new(bin("sudo")).args([bin("route").as_str(), "-n", "delete", "-net", net]).status();
            }
            std::thread::sleep(std::time::Duration::from_millis(300));
            let out2 = run("netstat", &["-rn", "-f", "inet"]);
            let residue2 = parse_route_residue(&String::from_utf8_lossy(&out2.stdout));
            if residue2.is_empty() {
                println!("✓ TUN 路由残留已清除（复查通过）");
            } else {
                println!("✗ TUN 路由仍有残留（{}）：请手动执行 sudo route -n delete -net <网段>，或重启 Mac", residue2.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>().join("、"));
            }
        }
    }
    // 2) 核心进程：xray / sing-box / juicity-client / 跨家族 provider 核心
    //（provider 与主核心同为 .hapfq 下的 xray/sing-box 二进制，路径模式覆盖）
    let mut cores_clean = true;
    for pat in [".hapfq/xray", ".hapfq/sing-box", "juicity-client"] {
        if !kill_and_verify(pat, false) {
            cores_clean = false;
            println!("✗ 核心进程仍在（{pat}）：请手动 pkill -9 -f {pat}");
        }
    }
    if cores_clean {
        println!("✓ 核心进程已清理（复查通过）");
    }
    // 3) 系统代理：写后 scutil 读回确认（HTTP/HTTPS/SOCKS 全关）；仍开重试一次
    #[cfg(target_os = "macos")]
    {
        let services: Vec<String> = {
            let out = run("networksetup", &["-listallnetworkservices"]);
            String::from_utf8_lossy(&out.stdout).lines().skip(1).map(|l| l.trim().trim_start_matches('*').trim().to_string()).filter(|l| !l.is_empty()).collect()
        };
        let ports = Ports::default();
        let close_all = |services: &[String]| {
            for cmd in sysproxy_commands(services, &ports, false, "rule") {
                let _ = std::process::Command::new(bin("networksetup")).args(&cmd[1..]).status();
            }
        };
        close_all(&services);
        let readback = || -> Option<bool> {
            let out = run("scutil", &["--proxy"]);
            parse_scutil_proxy_all_off(&String::from_utf8_lossy(&out.stdout))
        };
        match readback() {
            Some(true) => println!("✓ 系统代理已关（scutil 读回确认，{} 个网络服务）", services.len()),
            _ => {
                close_all(&services);
                match readback() {
                    Some(true) => println!("✓ 系统代理已关（重试后 scutil 读回确认）"),
                    _ => println!("✗ 系统代理仍开启（可能需要管理员权限）：请在系统设置「网络 → 代理」手动关闭，或 sudo 运行本命令"),
                }
            }
        }
    }
    // 4) 确守护在跑：探活带 --noproxy '*'（环境代理变量不污染本机探测）；
    // plist 缺失先明说；bootstrap 报错打印真实 stderr 再 kickstart 兜底
    let ui_port = hapfq_core::state::read_ui_port();
    let ver_url = format!("http://127.0.0.1:{ui_port}/api/version");
    let ver = || -> String {
        let out = run("curl", &["-s", "--noproxy", "*", "--max-time", "2", &ver_url]);
        String::from_utf8_lossy(&out.stdout).to_string()
    };
    #[cfg(target_os = "macos")]
    if parse_version_field(&ver()).is_none() {
        let plist = "/Library/LaunchAgents/com.hapfq.plist";
        let uid = String::from_utf8_lossy(&run("id", &["-u"]).stdout).trim().to_string();
        if !std::path::Path::new(plist).exists() {
            println!("✗ 守护启动项不存在（{plist}）：请重新运行 HapFQ 安装包");
        } else {
            let out = run("launchctl", &["bootstrap", &format!("gui/{uid}"), plist]);
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                println!("· bootstrap 未成功（{err}），改用 kickstart 强制重启守护…");
                let kout = run("launchctl", &["kickstart", "-k", &format!("gui/{uid}/com.hapfq")]);
                if !kout.status.success() {
                    let kerr = String::from_utf8_lossy(&kout.stderr).trim().to_string();
                    println!("· kickstart 也未成功（{kerr}）");
                }
            }
            for _ in 0..20 {
                std::thread::sleep(std::time::Duration::from_millis(500));
                if parse_version_field(&ver()).is_some() {
                    break;
                }
            }
            if parse_version_field(&ver()).is_none() {
                let kout = run("launchctl", &["kickstart", "-k", &format!("gui/{uid}/com.hapfq")]);
                if !kout.status.success() {
                    let kerr = String::from_utf8_lossy(&kout.stderr).trim().to_string();
                    println!("· kickstart 未成功（{kerr}）");
                }
                for _ in 0..20 {
                    std::thread::sleep(std::time::Duration::from_millis(500));
                    if parse_version_field(&ver()).is_some() {
                        break;
                    }
                }
            }
        }
    }
    let v = ver();
    match parse_version_field(&v) {
        Some(version) => {
            println!("✓ 守护已运行（v{version}），正在打开页面…");
            #[cfg(target_os = "macos")]
            {
                let out = run("open", &[&format!("http://127.0.0.1:{ui_port}")]);
                if !out.status.success() {
                    println!("· 页面自动打开失败，请手动在浏览器打开 http://127.0.0.1:{ui_port}");
                }
            }
        }
        None => {
            println!("✗ 守护仍未起来：请执行 launchctl bootstrap gui/$(id -u) /Library/LaunchAgents/com.hapfq.plist 后再试；守护日志在 ~/.hapfq/daemon.log；仍不行请重装安装包");
        }
    }
    // 5) 最终复查：守护拉起后核心/TUN 不得被带回（抑制标记在，正常不会；
    // 万一被带回当场再杀并明说）
    std::thread::sleep(std::time::Duration::from_secs(2));
    let mut brought_back = false;
    for pat in ["hapfq-sing-box", ".hapfq/xray", ".hapfq/sing-box", "juicity-client"] {
        if pgrep(pat) {
            brought_back = true;
            println!("· 复查发现 {pat} 又在运行，再次终止…");
            let sudo = pat == "hapfq-sing-box";
            let _ = kill_and_verify(pat, sudo);
        }
    }
    if !brought_back {
        println!("✓ 最终复查通过（核心/TUN 未被带回）");
    }
    // 6) 连通自检（只报告不阻断：TUN 断网状态下恢复本身不依赖外网）
    let baidu = || -> String {
        let out = run("curl", &["-s", "--noproxy", "*", "--max-time", "5", "https://www.baidu.com", "-o", "/dev/null", "-w", "%{http_code}"]);
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let mut code = baidu();
    if code != "200" {
        std::thread::sleep(std::time::Duration::from_secs(2));
        code = baidu();
    }
    if code == "200" {
        println!("✓ 直连自检：百度 200，网络已恢复");
    } else {
        println!("✗ 直连自检未通（百度返回 {code}）：恢复动作已完成但外网仍不通，检查 Wi-Fi/网线，或重启 Mac 后再试");
    }
    println!("恢复完成。需要代理时打开页面手动启动核心（TUN 不会自动回来）。");
}

/// `hapfq open` 的动作判定（纯函数）：守护探活成功→恢复托盘+开页面；
/// 探活失败→拉起守护、等探活成功后开页面。桌面图标此前只拉守护，
/// 守护已在跑时新进程 bind 失败静默退出，退出托盘后点图标托盘回不来。
#[derive(Debug, PartialEq)]
enum OpenPlan {
    DaemonUp,
    DaemonDown,
}

fn open_plan(version_resp: Option<&str>) -> OpenPlan {
    match version_resp {
        Some(r) if r.contains("\"version\"") => OpenPlan::DaemonUp,
        _ => OpenPlan::DaemonDown,
    }
}

/// 极简本机 HTTP 请求（open 子命令探活/恢复托盘用，不进 tokio runtime）。
fn local_http(port: u16, method: &str, path: &str, tray_token: Option<&str>) -> Option<String> {
    use std::io::{Read, Write};
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(800)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    if let Some(t) = tray_token {
        req.push_str(&format!("x-hapfq-tray-token: {t}\r\n"));
    }
    if method == "POST" {
        req.push_str("Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}");
    } else {
        req.push_str("\r\n");
    }
    stream.write_all(req.as_bytes()).ok()?;
    let mut buf = String::new();
    let _ = stream.read_to_string(&mut buf);
    Some(buf)
}

/// 浏览器打开防抖（3.0.0-rc.6）：与托盘共用
/// ~/.hapfq/open-page-last.json 同一判定
/// （hapfq_core::tray::open_page_debounced）——桌面入口
/// 连点/.app 连开不重复堆标签；允许时先写时刻再开。
/// 被防抖时 daemon.log 记一行 open-page debounced。
fn open_page_debounce_allows() -> bool {
    let path = data_dir().join("open-page-last.json");
    let last = std::fs::read_to_string(&path).ok().and_then(|raw| json_u64_field(&raw, "at")).unwrap_or(0);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
    if hapfq_core::tray::open_page_debounced(last, now) {
        append_daemon_log("open-page debounced");
        return false;
    }
    let _ = std::fs::write(&path, format!("{{\"at\":{now}}}"));
    true
}

fn open_browser(url: &str) {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        // 不经 cmd /C start（alpha.3 D6）：含 & 的 URL 会被 cmd 截断；
        // rundll32 以 URL 为单个参数传递，不走 shell 解析
        let _ = std::process::Command::new("rundll32.exe").args(["url.dll,FileProtocolHandler", url]).creation_flags(0x0800_0000).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
}

/// 从 local_http 原始响应里取 JSON 数字字段（open 子命令无 serde 上下文时的极简解析）
fn json_u64_field(raw: &str, field: &str) -> Option<u64> {
    let key = format!("\"{field}\":");
    let start = raw.find(&key)? + key.len();
    let digits: String = raw[start..].chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

fn json_bool_field(raw: &str, field: &str) -> Option<bool> {
    let key = format!("\"{field}\":");
    let start = raw.find(&key)? + key.len();
    if raw[start..].starts_with("true") {
        Some(true)
    } else if raw[start..].starts_with("false") {
        Some(false)
    } else {
        None
    }
}

/// 桌面入口（`hapfq open`）：守护在跑→恢复托盘并显示应用窗口；守护没跑→
/// 拉起守护、等探活成功后显示窗口。3.0.0-alpha 起窗口优先：置 show_window
/// 待办并等托盘确认（窗口已显示/创建失败），确认失败或超时回退浏览器，
/// 桌面图标永不落空。Windows 桌面/开始菜单图标走此命令，
/// 登录自启仍走 run-hidden.vbs（只拉守护、不开页面）。
fn open_page_cmd() {
    let state = load_state();
    let (addr, _, _) = resolve_bind_addr(std::env::var("HAPFQ_ADDR").ok().as_deref(), state.setting.allow_lan_ui, state.ports.ui_port);
    let port: u16 = addr.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(hapfq_core::setting::DEFAULT_UI_PORT);
    let probe = local_http(port, "GET", "/api/version", None);
    if open_plan(probe.as_deref()) == OpenPlan::DaemonDown {
        if let Ok(exe) = std::env::current_exe() {
            #[cfg(target_os = "windows")]
            {
                // 只用 CREATE_NO_WINDOW（守护带隐藏控制台，子进程继承它不弹窗）；
                // 禁用 DETACHED_PROCESS：无控制台的守护会让 xray/curl 等子进程
                // 各自新开可见黑窗，周期性拉起形成关不掉的弹窗风暴（2026-12-20 真机）
                let mut cmd = std::process::Command::new(&exe);
                hapfq_core::no_window(&mut cmd);
                let _ = cmd.spawn();
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = std::process::Command::new(&exe).spawn();
            }
        }
        for _ in 0..30 {
            std::thread::sleep(Duration::from_millis(500));
            let probe = local_http(port, "GET", "/api/version", None);
            if open_plan(probe.as_deref()) == OpenPlan::DaemonUp {
                break;
            }
        }
    }
    // 打开方式（3.0.0-rc.1）：浏览器模式回到 2.6.x 行为——恢复托盘
    // 后直接开浏览器，不置窗口待办（托盘菜单与恢复 pill 同判定）。
    // rc.4：同时置隐藏窗口待办，原来开着的应用窗口由托盘隐藏
    // （落盘几何+上报显隐），不与浏览器页面双开
    let token = std::fs::read_to_string(tray_token_path()).map(|s| s.trim().to_string()).unwrap_or_default();
    if !hapfq_core::tray::open_entry_uses_window(&state.setting.page_open_mode) {
        if !token.is_empty() {
            let _ = local_http(port, "POST", "/api/tray/enable", Some(&token));
            let _ = local_http(port, "POST", "/api/tray/hide-window", Some(&token));
        }
        if open_page_debounce_allows() {
            open_browser(&format!("http://127.0.0.1:{port}/"));
        }
        return;
    }
    // 显示应用窗口：置待办（接口顺带恢复托盘开关，退出托盘后点图标托盘
    // 与窗口一起回来），等托盘确认；守护仍不可达/接口失败直接回退浏览器
    let mut shown = false;
    if !token.is_empty() {
        if let Some(resp) = local_http(port, "POST", "/api/tray/show-window", Some(&token)) {
            if let Some(requested_at) = json_u64_field(&resp, "requestedAt") {
                let started = std::time::Instant::now();
                loop {
                    let waited = started.elapsed().as_millis() as u64;
                    let (ack_at, ack_shown) = local_http(port, "GET", "/api/tray/window-state", Some(&token))
                        .map(|r| (json_u64_field(&r, "ackAt").unwrap_or(0), json_bool_field(&r, "ackShown").unwrap_or(false)))
                        .unwrap_or((0, false));
                    // 等确认预算 10 秒：窗口 ack 的可见兜底在 8 秒触发、
                    // tick 交付约再晚 150ms，预算须盖住 8.15 秒（3.0.5），
                    // 否则桌面入口抢先开浏览器与迟到的窗口双开
                    match hapfq_core::tray::open_ack_decision(ack_at, ack_shown, requested_at, waited, 10000) {
                        hapfq_core::tray::OpenAckDecision::Shown => {
                            shown = true;
                            break;
                        }
                        // 托盘创建失败时已回退开浏览器（alpha.3 D3）：
                        // 这里视为已处理，桌面入口不能再开第二个标签
                        hapfq_core::tray::OpenAckDecision::TrayFallback => {
                            shown = true;
                            break;
                        }
                        hapfq_core::tray::OpenAckDecision::Timeout => break,
                        hapfq_core::tray::OpenAckDecision::Wait => std::thread::sleep(Duration::from_millis(200)),
                    }
                }
            }
        }
    }
    if !shown {
        // 等确认超时回退浏览器（rc.4）：先置隐藏窗口待办清掉
        // 在途 show 待办——托盘迟到消费 show 待办显示窗口会与
        // 这里开的浏览器双开；窗口已迟到显示的也由隐藏待办收起
        if !token.is_empty() {
            let _ = local_http(port, "POST", "/api/tray/hide-window", Some(&token));
        }
        if open_page_debounce_allows() {
            open_browser(&format!("http://127.0.0.1:{port}/"));
        }
    }
}

/// 是否为 Windows 资源管理器双击启动：有控制台、控制台窗口可见、
/// 且控制台进程列表里只有本进程（双击时系统为本进程新建控制台）。
/// 非 Windows 恒为 false（macOS 走 .app 入口，终端运行照旧）。
#[cfg(target_os = "windows")]
fn double_click_launch() -> bool {
    use windows_sys::Win32::System::Console::{GetConsoleProcessList, GetConsoleWindow};
    use windows_sys::Win32::UI::WindowsAndMessaging::IsWindowVisible;
    unsafe {
        let hwnd = GetConsoleWindow();
        if hwnd == 0 || IsWindowVisible(hwnd) == 0 {
            return false;
        }
        let mut pids = [0u32; 4];
        GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32) == 1
    }
}

#[cfg(not(target_os = "windows"))]
fn double_click_launch() -> bool {
    false
}

fn main() {
    // panic 先落盘再走默认输出：崩溃证据进 ~/.hapfq/daemon.log，不只活在 /tmp
    install_panic_hook();
    // 托盘子命令走同步事件循环（tao 要求主线程跑事件循环），不进 tokio runtime
    if std::env::args().nth(1).as_deref() == Some("tray") {
        tray_client::run();
        return;
    }
    // 桌面入口子命令：守护在跑则恢复托盘并打开页面，没跑则拉起守护再打开页面
    if std::env::args().nth(1).as_deref() == Some("open") {
        open_page_cmd();
        return;
    }
    // Windows 双击 exe（便携包/安装目录直接双击）：控制台是为本进程新建
    // 且可见、控制台里只有自己——按桌面入口处理，拉起守护并打开页面后
    // 本进程退出、黑框随之关闭，不再留一个不知所以的 CMD 窗口（关掉它
    // 还会把守护一起带走）。终端里手动运行（控制台与 shell 共享）、
    // run-hidden.vbs 隐藏启动（控制台不可见）、计划任务（无控制台）
    // 都不命中，照旧前台跑守护。
    if std::env::args().len() == 1 && double_click_launch() {
        println!("正在打开 HapFQ…");
        open_page_cmd();
        return;
    }
    tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("tokio runtime").block_on(daemon_main());
}

/// 探测某监听地址上是否已有 HapFQ 守护在应答（3.0.5）：GET
/// /api/version 回 JSON 且含 version 字段才算。bind 失败时用它
/// 区分「自家守护已在跑」与「别的程序占口」。
async fn hapfq_present_on(addr: &str) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Ok(sa) = addr.parse::<SocketAddr>() else { return false };
    let probe_addr = if sa.ip().is_unspecified() {
        SocketAddr::new(IpAddr::from([127, 0, 0, 1]), sa.port())
    } else {
        sa
    };
    let fut = async {
        let mut s = tokio::net::TcpStream::connect(probe_addr).await.ok()?;
        s.write_all(b"GET /api/version HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n").await.ok()?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            match s.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() > 8192 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let text = String::from_utf8_lossy(&buf);
        let body = text.split("\r\n\r\n").nth(1).unwrap_or("");
        let v: Value = serde_json::from_str(body.trim()).ok()?;
        v.get("data").and_then(|d| d.get("version")).and_then(|x| x.as_str()).map(|_| true)
    };
    tokio::time::timeout(Duration::from_millis(1500), fut).await.ok().flatten().unwrap_or(false)
}

/// 组装守护共享状态（daemon_main 与回归测试共用同一构造，避免测试与生产分叉）。
fn build_app(initial_state: State, local_addr: String, env_override: bool) -> Shared {
    Arc::new(App {
    state: Mutex::new(initial_state),
    core: Mutex::new(None),
    juicity: Mutex::new(Vec::new()),
    logs: Mutex::new(VecDeque::new()),
    tun_native: Mutex::new(false),
    tun_retry: Mutex::new(TunRetryState::default()),
    sysproxy_restore_mode: Mutex::new(None),
    core_notice: Mutex::new(CoreNotice::default()),
    install_step: Mutex::new(String::new()),
    starting: Mutex::new(0),
    restoring: Mutex::new(None),
    restore_gen: std::sync::atomic::AtomicU64::new(0),
    restore_op_lock: Mutex::new(()),
    tun_helper_cache: Mutex::new(None),
    tray_sysproxy_cache: Mutex::new(None),
    core_op_lock: Mutex::new(()),
    sysproxy_op_lock: Mutex::new(()),
    mode_op_lock: Mutex::new(()),
    mode_switch_busy: std::sync::atomic::AtomicBool::new(false),
    show_window_pending: std::sync::atomic::AtomicBool::new(false),
    window_req_at: std::sync::atomic::AtomicU64::new(0),
    window_ack_at: std::sync::atomic::AtomicU64::new(0),
    window_ack_shown: std::sync::atomic::AtomicBool::new(false),
    window_visible: std::sync::atomic::AtomicBool::new(false),
    window_fallback: std::sync::atomic::AtomicBool::new(false),
    restore_window_pending: std::sync::atomic::AtomicBool::new(false),
    restore_sent_at_ms: std::sync::atomic::AtomicU64::new(0),
    restore_redeliveries: std::sync::atomic::AtomicU32::new(0),
    tun_singbox_cache: Mutex::new(None),
    hide_window_pending: std::sync::atomic::AtomicBool::new(false),
    open_browser_pending: std::sync::atomic::AtomicBool::new(false),
    shutting_down: std::sync::atomic::AtomicBool::new(false),
    core_update_busy: std::sync::atomic::AtomicBool::new(false),
    sub_inflight: Mutex::new(std::collections::HashSet::new()),
    tun_install_busy: std::sync::atomic::AtomicBool::new(false),
    core_crash: Mutex::new(CoreCrashState::default()),
    traffic: Mutex::new(TrafficState::load()),
    hist: Mutex::new(HistState::default()),
    gateway: Mutex::new(GatewayRuntimeState::default()),
    conn_prev: Mutex::new(None),
    tun_bytes_cache: Mutex::new(hapfq_core::traffic::TunBytesCache::default()),
    tun_match_log_at: Mutex::new(0),
    bind_addr: local_addr.clone(),
    boot_id: format!("{}-{}", now_secs(), random_hex(8)),
    env_override,
    singbox_lock: Mutex::new(()),
    login_attempts: Mutex::new(HashMap::new()),
    tray_token_hash: Mutex::new(String::new()),
    tray_child: Mutex::new(None),
    speedtest: Mutex::new(SpeedtestStatus::from_meta()),
    unlock_busy: std::sync::atomic::AtomicBool::new(false),
    update_check: Mutex::new({
        let meta = read_meta("update-check.json");
        // 兼容旧 meta（只有 checkedAt）：成功时间回退到 checkedAt，尝试时间回退到成功时间
        let last_success = meta.get("lastSuccess").and_then(|v| v.as_i64()).or_else(|| meta.get("checkedAt").and_then(|v| v.as_i64())).unwrap_or(0);
        let last_attempt = meta.get("lastAttempt").and_then(|v| v.as_i64()).unwrap_or(last_success);
        UpdateCheckState {
            latest: meta.get("latest").and_then(|v| v.as_str()).map(|s| s.to_string()),
            checked_at: last_success,
            checking: false,
            last_error: String::new(),
            last_attempt_at: last_attempt,
            last_success_at: last_success,
            asset: meta.get("asset").and_then(|a| {
                Some(ReleaseAsset {
                    name: a.get("name")?.as_str()?.to_string(),
                    size: a.get("size").and_then(|v| v.as_u64()).unwrap_or(0),
                    url: a.get("url")?.as_str()?.to_string(),
                    digest: a.get("digest").and_then(|v| v.as_str()).map(|s| s.to_string()),
                })
            }),
        }
    }),
    selfupdate: Mutex::new(SelfUpdateState::from_meta()),
    geo_update: Mutex::new(GeoUpdateStatus::default()),
    rescue_entry: Mutex::new(RescueEntryState::default()),
    chain_providers: Mutex::new(Vec::new()),
    rulesets_cache: Mutex::new((String::new(), std::sync::Arc::new(Vec::new()))),
    route_probe: Mutex::new(RouteProbeCache::default()),
    selfupdate_cancel: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    })
}

async fn daemon_main() {
    if std::env::args().nth(1).as_deref() == Some("rescue") {
        rescue();
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("tun-run") {
        #[cfg(target_os = "windows")]
        {
            if let Err(e) = helper::run_tun_run() {
                eprintln!("tun-run failed: {e}");
                std::process::exit(1);
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            eprintln!("tun-run 仅 Windows 使用（计划任务 HapFQTun 调用）");
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("update-run") {
        #[cfg(target_os = "windows")]
        {
            if let Err(e) = helper::run_update_run() {
                eprintln!("update-run failed: {e}");
                std::process::exit(1);
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            eprintln!("update-run 仅 Windows 使用（计划任务 HapFQUpdate 调用）");
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("tun-helper") {
        if let Err(e) = helper::run_helper() {
            eprintln!("tun-helper failed: {e}");
            std::process::exit(1);
        }
        return;
    }
    // 打印当前页面端口（3.0.5 M4）：安装脚本/托盘等外部探活方
    // 凭它拿设置口，不再各读各的文件猜
    if std::env::args().nth(1).as_deref() == Some("ui-port") {
        println!("{}", hapfq_core::state::read_ui_port());
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("tun-watchdog") {
        let a: Vec<String> = std::env::args().collect();
        if a.len() >= 4 {
            helper::run_watchdog(&a[2], &a[3]);
        }
        return;
    }
    let mut initial_state = load_state();
    // 3.0.25 一次性端口强制重置（bind 之前）：存档四口无条件回
    // 1949 系，只做一次；新口被占则跳过、按原口启动下次重试。
    // env_override 判定与 resolve_bind_addr 同口径（合法 SocketAddr
    // 且端口非 0），覆盖时页面口保留存档值、只重置三口。
    let env_addr = std::env::var("HAPFQ_ADDR").ok();
    let env_override_pre = env_addr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|a| a.parse::<SocketAddr>().ok())
        .map(|sa| sa.port() != 0)
        .unwrap_or(false);
    maybe_force_reset_ports_3025(&mut initial_state, env_override_pre);
    let (mut addr, env_override, bind_err) = resolve_bind_addr(env_addr.as_deref(), initial_state.setting.allow_lan_ui, initial_state.ports.ui_port);
    // 先 bind 成功再做任何有副作用的事（启动对账会停残留 TUN/杀孤儿核心/关系统代理）：
    // bind 失败（端口被占等）直接退出，不误伤正在运行的另一守护实例与其核心
    let mut port_fallback_note: Option<String> = None;
    let listener = match tokio::net::TcpListener::bind(&addr).await {
        Ok(l) => {
            // 新页面口 bind 成功：迁移完成，清标记（3.0.5 M6）
            if !env_override {
                if let Some((_, to)) = read_port_migrate_marker() {
                    if addr.parse::<SocketAddr>().map(|a| a.port()).unwrap_or(0) == to {
                        clear_port_migrate_marker();
                    }
                }
            }
            l
        }
        Err(e) => {
            // 3.0.5 M6：改页面口迁移的新口被占（预检后被抢）→ 回退旧口
            // 并回滚存储口，守护照常起来，页面明说，不再起不来只能手改 DB
            let bind_port = addr.parse::<SocketAddr>().map(|a| a.port()).unwrap_or(0);
            let fallback = if env_override { None } else { port_bind_fallback(read_port_migrate_marker(), bind_port) };
            let mut recovered: Option<tokio::net::TcpListener> = None;
            if let Some(from) = fallback {
                let fb_addr = addr.parse::<SocketAddr>().map(|mut sa| {
                    sa.set_port(from);
                    sa.to_string()
                }).unwrap_or_else(|_| format!("127.0.0.1:{from}"));
                if let Ok(l) = tokio::net::TcpListener::bind(&fb_addr).await {
                    initial_state.ports.ui_port = from;
                    // 标记来自 3.0.25 强制重置时清完成标记：下次启动
                    // 整组重试，不留半迁移态
                    if read_port_migrate_marker_reset3025() {
                        initial_state.ports_reset_3025 = false;
                    }
                    let _ = save_state(&initial_state);
                    clear_port_migrate_marker();
                    port_fallback_note = Some(format!("新页面端口 {bind_port} 被其他程序占用，已回退到原端口 {from} 并恢复原设置；请换一个空闲端口再改"));
                    append_daemon_log(&format!("[{}] hapfq 守护监听 {addr} 失败: {e}；已回退原页面端口 {from} 继续运行", chrono_like()));
                    addr = fb_addr;
                    recovered = Some(l);
                }
            }
            match recovered {
                Some(l) => l,
                None => {
                    // 3.0.5：端口上已是 HapFQ 守护在应答（双守护/服务重拉）→
                    // 睡 300 秒以成功码退出，防服务管理器秒级重拉风暴；
                    // 别的程序占口仍立即失败退出明说
                    if hapfq_present_on(&addr).await {
                        eprintln!("hapfq 守护监听 {addr} 失败: {e}；该端口已有 HapFQ 守护在运行，本实例退出（未做任何改动）");
                        append_daemon_log(&format!("[{}] hapfq 守护监听 {addr} 失败: {e}；已有守护在运行，本实例休眠后退出", chrono_like()));
                        tokio::time::sleep(Duration::from_secs(300)).await;
                        std::process::exit(0);
                    }
                    eprintln!("hapfq 守护监听 {addr} 失败: {e}。请先停掉占用该端口的程序后重试（守护未做任何改动，已退出）");
                    // bind 失败证据同步落盘：只进 /tmp 的话重启即失，装包失败无据可查
                    append_daemon_log(&format!("[{}] hapfq 守护监听 {addr} 失败: {e}（未做任何改动，已退出）", chrono_like()));
                    std::process::exit(1);
                }
            }
        }
    };
    let local_addr = listener.local_addr().map(|a| a.to_string()).unwrap_or_else(|_| addr.clone());
    // 启动清扫上次中断的下载临时文件（.dl-tmp 与 .geo-dl 目录；sing-box 续传分段保留）
    {
        let d = data_dir();
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if name.ends_with(".dl-tmp") || name.ends_with(".tmp-hapfq") || name == ".xray-new" || name == ".gfwlist-dl.txt" {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
        if let Ok(rd) = std::fs::read_dir(d.join("rules")) {
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().ends_with(".dl-tmp") {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
        let _ = std::fs::remove_dir_all(d.join(".geo-dl"));
        let _ = std::fs::remove_dir_all(d.join(".core-dl"));
        // sing-box 续传分段过期清扫：7 天未更新视为放弃下载，删掉释放磁盘
        let seg_dir = d.join(".singbox-dl").join("segs");
        if let Ok(md) = std::fs::metadata(&seg_dir) {
            let stale = md.modified().map(|t| t.elapsed().map(|e| e.as_secs() > 7 * 86400).unwrap_or(false)).unwrap_or(false);
            if stale {
                let _ = std::fs::remove_dir_all(d.join(".singbox-dl"));
            }
        }
    }
    // 0.2 迁移：旧版默认「不自动更新 + 间隔 0」视为未配置，启用自动更新（24h）
    if initial_state.setting.subscription_auto_update_interval_hour == 0 {
        initial_state.setting.subscription_auto_update_mode = "autoUpdate".into();
        initial_state.setting.subscription_auto_update_interval_hour = 24;
        let _ = save_state(&initial_state);
    }
    let cleaned = initial_state.clean_bogus_subscription_nodes();
    if cleaned > 0 {
        let _ = save_state(&initial_state);
        println!("cleaned {cleaned} bogus node(s) left by the old import bug");
    }
    let app = build_app(initial_state, local_addr.clone(), env_override);
    if let Some(e) = bind_err {
        eprintln!("hapfq: {e}，已回退默认监听 {addr}");
        log(&app, format!("{e}，已回退默认监听 {addr}（HAPFQ_ADDR 未生效）")).await;
    }
    // 窗口回退状态恢复（3.0.5 M22）：回退期间守护重启不丢放行
    if read_meta("window-fallback.json").get("fallback").and_then(|v| v.as_bool()).unwrap_or(false) {
        app.window_fallback.store(true, std::sync::atomic::Ordering::SeqCst);
        log(&app, "应用窗口回退状态已恢复（浏览器页面放行中，托盘重新拉起窗口后自动解除）".into()).await;
    }
    // 页面口迁移回退明示（3.0.5 M6）：日志 + 页面通知双通道
    if let Some(note) = port_fallback_note {
        log(&app, note.clone()).await;
        set_core_notice(&app, &note, "error").await;
    }
    // 安装目录 VERSION 自检（3.0.5）：混装（旧守护配新包文件）时
    // VERSION 文件与守护版本对不上，日志明说，不静默混跑
    if let Some(exe) = std::env::current_exe().ok() {
        if let Some(dir) = exe.parent() {
            if let Ok(v) = std::fs::read_to_string(dir.join("VERSION")) {
                let v = v.trim();
                if !v.is_empty() && v != VERSION {
                    log(&app, format!("warning: 安装目录 VERSION 文件为 {v}，守护版本为 {VERSION}，可能混装了两个版本；请重新安装当前版本安装包")).await;
                }
            }
        }
    }
    log(&app, format!("hapfq {VERSION} listening on {local_addr}, data {}", data_dir().display())).await;
    println!("hapfq {VERSION} listening on http://{local_addr}  data={}", data_dir().display());
    spawn_supervised("订阅自动更新", app.clone(), subscription_auto_update_loop);
    spawn_supervised("规则集自动更新", app.clone(), ruleset_auto_update_loop);
    spawn_supervised("GFWList 自动更新", app.clone(), gfwlist_auto_update_loop);
    spawn_supervised("核心看门狗", app.clone(), core_watchdog_loop);
    spawn_supervised("流量统计", app.clone(), traffic_loop);
    spawn_supervised("定时测速", app.clone(), auto_speedtest_loop);
    spawn_supervised("版本检查", app.clone(), app_update_loop);
    // 托盘 token 先落盘（接口鉴权与平台无关；看护循环在 Linux 不拉进程，但接口仍须可用）
    ensure_tray_token(&app).await;
    // 托盘看护（2.6.0）：按设置开关拉起/终止托盘子进程（Linux 内部直接返回）
    spawn_supervised("托盘看护", app.clone(), tray_supervisor_loop);
    // serve 先行、对账后台化（安装链硬化）：旧顺序对账在 serve 之前同步跑，
    // 对账慢（helper stop/pkill 数十秒量级）时端口连得上、HTTP 不应答，
    // 安装校验与用户看到的都是假死。对账持 core_op_lock 执行：对账的 pkill
    // 按配置路径清孤儿核心，持锁期间手动启停核心排队等待，不会误杀新起的核心；
    // 恢复入口自检与重启恢复在对账之后同一后台任务里顺序执行，语义不变。
    tokio::spawn({
        let app2 = app.clone();
        async move {
            {
                let _op = app2.core_op_lock.lock().await;
                startup_reconcile(&app2).await;
            }
            // 桌面紧急恢复入口自检：在线更新时 root installer 写桌面会被 TCC 拒绝，守护（用户会话）补写
            let re = rescue_entry_status(&app2).await;
            log(&app2, format!("桌面紧急恢复入口自检: {}", re["status"].as_str().unwrap_or("?"))).await;
            restore_after_restart(&app2).await;
        }
    });
    tokio::select! {
        r = axum::serve(listener, router(app.clone()).into_make_service_with_connect_info::<SocketAddr>()) => {
            // 3.0.5 M10：serve 失败不再 expect 崩溃留孤儿——走同一套
            // 优雅清理（写意图、停核心/TUN、关系统代理、杀托盘）再退出
            match r {
                Ok(()) => graceful_cleanup(&app, "HTTP 服务结束").await,
                Err(e) => graceful_cleanup(&app, &format!("HTTP 服务失败（{e}）")).await,
            }
        }
        _ = shutdown_signal() => {
            graceful_cleanup(&app, "收到停机信号").await;
        }
    }
}

/// 优雅停机清理（停机信号与 serve 失败共用，3.0.5 M10）：写恢复
/// 意图、停核心/TUN、关系统代理、杀托盘。必须保留 TUN/网关偏好
/// （stop_core(false)）：在线更新时 postinstall bootout 本守护，
/// 清偏好会让新守护起不了 TUN（2026-12-17 真机根因）。偏好只由
/// 用户手动关 TUN/停核心清除。
async fn graceful_cleanup(app: &Shared, reason: &str) {
    // 先立停机标志让看门狗退出：停机窗口内看门狗复活核心/TUN 会留孤儿黑洞
    app.shutting_down.store(true, std::sync::atomic::Ordering::SeqCst);
    log(app, format!("{reason}，优雅停机：停核心、停 TUN、关系统代理（保留 TUN 偏好）")).await;
    // 停机前写恢复意图：手动 .pkg 安装时 postinstall bootout 本守护走 SIGTERM，
    // 不写意图的话新守护无从恢复、核心永不自启（2026-12-17 23:09 真机事故）。
    // 核心没在跑时意图里 coreRunning=false，新守护读到直接丢弃，无副作用。
    let (was_running, was_tun, was_sys, was_mode) = write_restart_intent(app).await;
    if was_running {
        log(app, format!("停机：已写入恢复意图（核心运行中 TUN={was_tun} 系统代理={was_sys} {was_mode}），新守护将自动恢复")).await;
    }
    stop_core(app, false).await;
    turn_off_sysproxy_now(app).await;
    // 托盘随守护停机终止（看护循环见停机标志也会退，这里显式杀兜底）
    kill_tray(app).await;
    log(app, "hapfq 已停机".into()).await;
}

#[cfg(test)]
mod tests {
    use super::is_subscription_url;
    use super::{balancer_has_live_exit, curl_proxy_args, helper_running_effective, intent_expired, restoring_display_within_cap, rotate_daemon_log, routes_for_url, should_cleanup_dead_core, sysproxy_needs_rollback, sysproxy_restore_decision, tun_display_running, tun_display_state, tun_recovering_display, tun_retry_due, tun_retry_escalate, tun_retry_interval, tun_suppressed_display, tun_watchdog_should_retry, StallWatch, SysproxyRestore, TunDisplayState, ROUTE_DIRECT_ID, ROUTE_PROXY_ID};

    /// 2.6.6 favicon：源图圆角外全透明（深色标签栏不露白角），
    /// ICO 含 16/32/48 多尺寸且每尺寸四角 alpha=0；apple-touch 按苹果规范
    /// 不透明底（图标底色铺满，不露白角）。
    #[test]
    fn favicon_assets_transparent_corners() {
        fn png_corners_alpha(bytes: &[u8]) -> (u32, u32, [u8; 4]) {
            let img = image::load_from_memory(bytes).expect("PNG 应可解码").to_rgba8();
            let (w, h) = img.dimensions();
            (w, h, [img.get_pixel(0, 0)[3], img.get_pixel(w - 1, 0)[3], img.get_pixel(0, h - 1)[3], img.get_pixel(w - 1, h - 1)[3]])
        }
        let (w, h, corners) = png_corners_alpha(super::FAVICON_PNG);
        assert_eq!((w, h), (64, 64));
        assert_eq!(corners, [0, 0, 0, 0], "favicon.png 四角必须全透明");
        // ICO：解析目录，每条 PNG 尺寸四角 alpha=0，且含 16/32/48
        let ico = super::FAVICON_ICO;
        assert_eq!(&ico[0..4], &[0, 0, 1, 0], "ICO 魔数");
        let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
        let mut sizes = Vec::new();
        for i in 0..count {
            let e = 6 + i * 16;
            let size = u32::from_le_bytes([ico[e + 8], ico[e + 9], ico[e + 10], ico[e + 11]]) as usize;
            let off = u32::from_le_bytes([ico[e + 12], ico[e + 13], ico[e + 14], ico[e + 15]]) as usize;
            let (w, _h, corners) = png_corners_alpha(&ico[off..off + size]);
            assert_eq!(corners, [0, 0, 0, 0], "ICO {w}px 四角必须全透明");
            sizes.push(w);
        }
        for need in [16, 32, 48] {
            assert!(sizes.contains(&need), "ICO 应含 {need}px，实际 {sizes:?}");
        }
        // apple-touch：180 不透明，角部为图标底色（深蓝，非白）
        let img = image::load_from_memory(super::APPLE_TOUCH_ICON_PNG).expect("apple PNG 应可解码").to_rgba8();
        assert_eq!(img.dimensions(), (180, 180));
        for (x, y) in [(0, 0), (179, 0), (0, 179), (179, 179)] {
            let px = img.get_pixel(x, y);
            assert_eq!(px[3], 255, "apple-touch 角部须不透明");
            assert!(px[0] < 80 && px[1] < 80 && px[2] < 160, "apple-touch 角部应为图标底色而非白底：{px:?}");
        }
    }

    /// 2.6.6 favicon：静态路由免登录、响应头正确、ETag 命中回 304；
    /// 页面 link 指向静态路由且不再内嵌 data-URI 图标（Safari 兼容）。
    #[test]
    fn favicon_public_and_response_headers() {
        for p in ["/favicon.ico", "/favicon.png", "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png"] {
            assert!(super::is_public_path(p), "{p} 应免登录");
        }
        assert!(!super::is_public_path("/api/state"));
        let empty = axum::http::HeaderMap::new();
        let resp = super::favicon_response(&empty, super::FAVICON_PNG, "image/png");
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        assert_eq!(resp.headers().get(axum::http::header::CONTENT_TYPE).unwrap(), "image/png");
        let etag = resp.headers().get(axum::http::header::ETAG).unwrap().to_str().unwrap().to_string();
        let mut h = axum::http::HeaderMap::new();
        h.insert(axum::http::header::IF_NONE_MATCH, etag.parse().unwrap());
        let resp304 = super::favicon_response(&h, super::FAVICON_PNG, "image/png");
        assert_eq!(resp304.status(), axum::http::StatusCode::NOT_MODIFIED);
        let resp_ico = super::favicon_response(&empty, super::FAVICON_ICO, "image/x-icon");
        assert_eq!(resp_ico.headers().get(axum::http::header::CONTENT_TYPE).unwrap(), "image/x-icon");
        assert!(super::UI.contains("href=\"/favicon.ico\""), "页面应链接 /favicon.ico");
        assert!(super::UI.contains("rel=\"apple-touch-icon\""), "页面应链接 apple-touch-icon");
        assert!(!super::UI.contains("data:image"), "页面不应再内嵌 data-URI 图标");
    }

    /// 审计 M2 回归：执行时按当下出口重算保护集——dryRun 后出口切换到
    /// 某个 http-timeout 候选，执行也不误删它；推断出口陈旧（不在候选集）
    /// 时保护排名第一，候选不被删空（审计 L4）。
    #[test]
    fn cleanup_protected_set_recomputes_exit() {
        use hapfq_core::node::{Node, Protocol};
        use hapfq_core::state::{State, Subscription};
        let mk = |name: &str, addr: &str| Node { name: name.into(), protocol: Protocol::Vless, address: addr.into(), port: 443, credential: "u1".into(), network: "ws".into(), ..Default::default() };
        let mut st = State::new();
        st.subscriptions.push(Subscription {
            address: "https://example.com/sub".into(),
            servers: vec![mk("死A", "a.com"), mk("出口B", "b.com"), mk("活C", "c.com")],
            ..Default::default()
        });
        // A、B 真测速超时（清理候选），B 的 TCP 还通（仍是自动组候选）；C 活
        st.http_latencies.insert("sub:1:1".into(), "timeout".into());
        st.http_latencies.insert("sub:1:2".into(), "timeout".into());
        st.latencies.insert("sub:1:2".into(), "50ms".into());
        st.http_latencies.insert("sub:1:3".into(), "10ms".into());
        st.connected = Some("auto:sub:1".into());
        let id_b = st.subscriptions[0].servers[1].identity_key();
        // 窗口内出口切换到 B：执行时以 B 为出口重算保护集
        let protected = super::cleanup_protected_set(&st, Some(&id_b), None);
        assert!(protected.contains(&id_b), "切换后的出口 B 必须受保护");
        let (removed, prot) = st.apply_timeout_cleanup(&protected);
        assert_eq!(removed, 1, "只删 A");
        assert_eq!(prot, 1);
        let names: Vec<&str> = st.subscriptions[0].servers.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, vec!["出口B", "活C"], "出口 B 保留");
        // 推断出口陈旧（身份不在候选集）：保护候选排名第一，不删空
        let mut st2 = State::new();
        st2.subscriptions.push(Subscription {
            address: "https://example.com/sub".into(),
            servers: vec![mk("死A", "a.com"), mk("死B", "b.com")],
            ..Default::default()
        });
        st2.http_latencies.insert("sub:1:1".into(), "timeout".into());
        st2.http_latencies.insert("sub:1:2".into(), "timeout".into());
        st2.latencies.insert("sub:1:1".into(), "30ms".into());
        st2.latencies.insert("sub:1:2".into(), "40ms".into());
        st2.connected = Some("auto:sub:1".into());
        let protected = super::cleanup_protected_set(&st2, Some("stale-identity"), None);
        let first_id = st2.auto_candidates("auto:sub:1")[0].1.identity_key();
        assert!(protected.contains(&first_id), "出口陈旧时保护排名第一");
        let (removed, _) = st2.apply_timeout_cleanup(&protected);
        assert_eq!(removed, 1);
        assert_eq!(st2.subscriptions[0].servers.len(), 1, "候选不被删空");
        // 单节点连接在窗口内切到待删节点：identity_at 当下判定保护
        let mut st3 = State::new();
        st3.subscriptions.push(Subscription {
            address: "https://example.com/sub".into(),
            servers: vec![mk("死A", "a.com"), mk("连接B", "b.com")],
            ..Default::default()
        });
        st3.http_latencies.insert("sub:1:1".into(), "timeout".into());
        st3.http_latencies.insert("sub:1:2".into(), "timeout".into());
        st3.connected = Some("sub:1:2".into());
        let protected = super::cleanup_protected_set(&st3, None, None);
        let (removed, _) = st3.apply_timeout_cleanup(&protected);
        assert_eq!(removed, 1);
        assert_eq!(st3.connected.as_deref(), Some("sub:1:1"), "连接节点保留并重映射，不置空");
    }

    #[test]
    fn rescue_entry_classify_and_content() {
        assert_eq!(super::rescue_entry_classify(false, false, false), "missing");
        assert_eq!(super::rescue_entry_classify(true, false, true), "outdated");
        assert_eq!(super::rescue_entry_classify(true, true, false), "outdated");
        assert_eq!(super::rescue_entry_classify(true, true, true), "ok");
        assert!(super::rescue_entry_content_ok(super::RESCUE_ENTRY_CONTENT));
        // CRLF 换行与缺末尾换行视为同内容（postinstall heredoc 与守护写入同文案）
        assert!(super::rescue_entry_content_ok(&super::RESCUE_ENTRY_CONTENT.replace('\n', "\r\n")));
        assert!(super::rescue_entry_content_ok(super::RESCUE_ENTRY_CONTENT.trim_end()));
        // 3.0.5 前的旧两行内容判过期（自愈换新内容）
        assert!(!super::rescue_entry_content_ok("#!/bin/zsh\n/usr/local/hapfq/hapfq rescue\n"));
        assert!(!super::rescue_entry_content_ok(&format!("{}rm -rf /\n", super::RESCUE_ENTRY_CONTENT)));
        assert!(!super::rescue_entry_content_ok(""));
        let p = super::rescue_entry_desktop_path("/Users/x");
        assert!(p.ends_with("Desktop/HapFQ紧急恢复.command"), "{p:?}");
    }

    #[test]
    fn rescue_entry_matches_postinstall_heredoc() {
        // postinstall 写保底入口、守护自检按 RESCUE_ENTRY_CONTENT 判定：
        // 两边文案必须逐字节一致，否则守护会把 postinstall 写的入口判过期反复重写
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/macos/scripts/postinstall");
        let script = std::fs::read_to_string(&path).expect("须能读 postinstall");
        let start = script.find("<<'RESCUE'\n").expect("postinstall 须有 RESCUE heredoc") + "<<'RESCUE'\n".len();
        let end = script[start..].find("\nRESCUE\n").expect("heredoc 须有结束标记") + start + 1;
        assert_eq!(&script[start..end], super::RESCUE_ENTRY_CONTENT, "postinstall heredoc 与守护常量须逐字节一致");
    }

    #[test]
    fn rescue_entry_heal_writes_and_fixes() {
        let dir = std::env::temp_dir().join(format!("hapfq-rescue-test-{}-{}", std::process::id(), super::now_secs()));
        let desktop = dir.join("Desktop").join(super::RESCUE_ENTRY_NAME);
        // 缺失 → 自愈写入（Desktop 目录不存在也一并建好）
        let (s, e) = super::check_rescue_entry_at(&desktop);
        assert_eq!(s, "healed", "{e}");
        assert_eq!(std::fs::read_to_string(&desktop).unwrap(), super::RESCUE_ENTRY_CONTENT);
        #[cfg(unix)]
        assert!(super::rescue_entry_is_executable(&desktop));
        // 内容正确 → ok，不再改写
        assert_eq!(super::check_rescue_entry_at(&desktop).0, "ok");
        // 内容被改 → 自愈回正
        std::fs::write(&desktop, "tampered").unwrap();
        assert_eq!(super::check_rescue_entry_at(&desktop).0, "healed");
        assert_eq!(std::fs::read_to_string(&desktop).unwrap(), super::RESCUE_ENTRY_CONTENT);
        // 删掉 → 再次自愈
        std::fs::remove_file(&desktop).unwrap();
        assert_eq!(super::check_rescue_entry_at(&desktop).0, "healed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rescue_parsers() {
        // scutil --proxy：全关 / 有开启 / 无 Enable 行
        let off = "<dictionary> {\n  HTTPEnable : 0\n  HTTPSEnable : 0\n  SOCKSEnable : 0\n}";
        assert_eq!(super::parse_scutil_proxy_all_off(off), Some(true));
        let on = "<dictionary> {\n  HTTPEnable : 0\n  HTTPSEnable : 0\n  SOCKSEnable : 1\n  SOCKSProxy : 127.0.0.1\n}";
        assert_eq!(super::parse_scutil_proxy_all_off(on), Some(false));
        assert_eq!(super::parse_scutil_proxy_all_off(""), None);
        // netstat 路由残留：utun 上的半网路由与 TUN 段；en0 上的不算
        let routes = "Routing tables\nInternet:\nDestination        Gateway            Flags        Netif Expire\ndefault            192.168.1.1        UGScg          en0\n0/1                172.19.0.1         UGSc           utun4\n128.0.0.0/1        172.19.0.1         UGSc           utun4\n172.19.0/30        link#20            UCS            utun4\n10/8               192.168.1.1        UGSc           en0\n";
        let r = super::parse_route_residue(routes);
        assert_eq!(r, vec![("0.0.0.0/1".to_string(), "utun4".to_string()), ("128.0.0.0/1".to_string(), "utun4".to_string()), ("172.19.0.0/30".to_string(), "utun4".to_string())]);
        let clean = "default            192.168.1.1        UGScg          en0\n";
        assert!(super::parse_route_residue(clean).is_empty());
        // 版本字段
        assert_eq!(super::parse_version_field("{\"ok\":true,\"data\":{\"version\":\"2.5.0\"}}").as_deref(), Some("2.5.0"));
        assert_eq!(super::parse_version_field(""), None);
        assert_eq!(super::parse_version_field("not json"), None);
    }

    #[test]
    fn geo_status_json_shape() {
        let mut st = super::GeoUpdateStatus::default();
        let v = super::geo_status_json(&st);
        assert_eq!(v["phase"], "idle");
        assert_eq!(v["running"], false);
        st.running = true;
        st.phase = "downloading".into();
        st.files = vec![super::GeoFileProgress { name: "geoip.dat".into(), status: "downloading".into(), size: 0, error: "直连: 超时; SOCKS: 拒绝".into(), via: "gh-proxy".into(), downloaded: 5_000_000, total: 16_644_992 }];
        let v = super::geo_status_json(&st);
        assert_eq!(v["files"][0]["name"], "geoip.dat");
        assert_eq!(v["files"][0]["status"], "downloading");
        assert_eq!(v["files"][0]["downloaded"], 5_000_000);
        assert_eq!(v["files"][0]["total"], 16_644_992);
        assert_eq!(v["files"][0]["via"], "gh-proxy");
        assert!(v["files"][0]["error"].as_str().unwrap().contains("直连"));
        // 未设测试覆盖时 Geo 地址走官方
        assert_eq!(super::geo_job_url("geoip.dat", "https://example.com/geoip.dat"), "https://example.com/geoip.dat");
    }

    #[test]
    fn resume_action_matrix() {
        use super::ResumeAction::*;
        // 无已下部分 -> 新下
        assert_eq!(super::resume_action(0, None, false, Some(100)), Fresh);
        // 同候选续传（总大小已知/未知都续）
        assert_eq!(super::resume_action(50, Some(100), true, Some(100)), Resume);
        assert_eq!(super::resume_action(50, None, true, None), Resume);
        // 跨候选同总大小 -> 续（同构建）
        assert_eq!(super::resume_action(50, Some(100), false, Some(100)), Resume);
        // 跨候选总大小不同 -> 丢弃（不同构建防混拼）
        assert_eq!(super::resume_action(50, Some(90), false, Some(100)), Discard);
        // 跨候选总大小未知 -> 丢弃（保守）
        assert_eq!(super::resume_action(50, None, false, Some(100)), Discard);
        assert_eq!(super::resume_action(50, Some(100), false, None), Discard);
        // 已下满：同候选或同总大小 -> 完成；来源不明 -> 丢弃
        assert_eq!(super::resume_action(100, Some(100), false, Some(100)), Complete);
        assert_eq!(super::resume_action(100, None, true, Some(100)), Complete);
        assert_eq!(super::resume_action(100, Some(90), false, Some(100)), Discard);
    }

    #[test]
    fn stall_watch_grace_and_stall() {
        let mut w = super::StallWatch::new(0, 0);
        // 宽限期（15s）内无数据不判死
        assert!(!w.observe(10_000, 0));
        assert!(!w.observe(14_999, 0));
        // 过宽限且 10s 无增长 -> 判死
        assert!(w.observe(16_000, 0));
        // 有增长则重置停滞计时
        let mut w2 = super::StallWatch::new(0, 1000);
        assert!(!w2.observe(20_000, 2000));
        assert!(!w2.observe(29_000, 2000));
        assert!(w2.observe(31_000, 2000));
        // 持续增长永不判死
        let mut w3 = super::StallWatch::new(0, 0);
        for i in 1..30u64 {
            assert!(!w3.observe(i * 5_000, i * 1000));
        }
    }

    #[test]
    fn parse_last_content_length_cases() {
        let h = "HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 16644992\r\nAccept-Ranges: bytes\r\n";
        assert_eq!(super::parse_last_content_length(h), Some(16_644_992));
        assert_eq!(super::parse_last_content_length("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"), None);
        assert_eq!(super::parse_last_content_length(""), None);
        assert_eq!(super::parse_last_content_length("Content-Length: abc\n"), None);
    }

    #[test]
    fn geo_jsdelivr_only_dat() {
        assert_eq!(super::geo_jsdelivr_url("geoip.dat").as_deref(), Some("https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat"));
        assert!(super::geo_jsdelivr_url("geosite.dat").is_some());
        assert!(super::geo_jsdelivr_url("geosite-cn.srs").is_none());
        assert!(super::geo_jsdelivr_url("geoip-cn.srs").is_none());
    }

    #[test]
    fn scutil_proxy_parse_prefers_socks() {
        let out = "<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 7890\n  HTTPProxy : 127.0.0.1\n  SOCKSEnable : 1\n  SOCKSPort : 7891\n  SOCKSProxy : 127.0.0.1\n}";
        assert_eq!(super::parse_scutil_proxy(out).as_deref(), Some("socks5h://127.0.0.1:7891"));
        let http_only = "HTTPSEnable : 1\nHTTPSPort : 8080\nHTTPSProxy : proxy.local\nSOCKSEnable : 0";
        assert_eq!(super::parse_scutil_proxy(http_only).as_deref(), Some("http://proxy.local:8080"));
        assert_eq!(super::parse_scutil_proxy("HTTPEnable : 0\nSOCKSEnable : 0"), None);
        let ports = hapfq_core::setting::Ports::default();
        assert!(super::is_hapfq_proxy_url("socks5h://127.0.0.1:19490", &ports));
        assert!(!super::is_hapfq_proxy_url("socks5h://127.0.0.1:7891", &ports));
    }

    #[test]
    fn port_free_detects_occupied() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let taken = listener.local_addr().unwrap().port();
        assert!(!super::port_free(taken));
        drop(listener);
        assert!(super::port_free(taken));
    }

    #[test]
    fn env_proxy_url_normalization() {
        assert_eq!(super::normalize_proxy_url("http://127.0.0.1:3067").as_deref(), Some("http://127.0.0.1:3067"));
        assert_eq!(super::normalize_proxy_url("127.0.0.1:3067").as_deref(), Some("http://127.0.0.1:3067"));
        assert_eq!(super::normalize_proxy_url("socks5h://127.0.0.1:1080").as_deref(), Some("socks5h://127.0.0.1:1080"));
        assert_eq!(super::normalize_proxy_url("  "), None);
        assert_eq!(super::normalize_proxy_url(""), None);
    }

    #[test]
    fn argon2_and_legacy_password_verify() {
        use hapfq_core::state::Account;
        // Argon2id 新账号：正确密码过、错误密码拒、无需升级
        let acc = Account { username: "u".into(), salt: String::new(), hash_hex: String::new(), hash_phc: super::argon2_hash("pw123456") };
        assert!(acc.hash_phc.starts_with("$argon2id$"));
        assert_eq!(super::verify_password(&acc, "pw123456"), (true, false));
        assert_eq!(super::verify_password(&acc, "wrong"), (false, false));
        // 旧 SHA-256 账号：正确密码过且标记升级，错误密码拒
        let legacy = Account { username: "u".into(), salt: "abcd".into(), hash_hex: super::legacy_hash_password("abcd", "pw123456"), hash_phc: String::new() };
        assert_eq!(super::verify_password(&legacy, "pw123456"), (true, true));
        assert_eq!(super::verify_password(&legacy, "wrong"), (false, false));
    }

    #[test]
    fn watchdog_and_rollback_decisions() {
        // 核心在册已死且不在启动中 -> 清理；启动中不误杀；没核心不清理
        assert!(should_cleanup_dead_core(true, false, false));
        assert!(!should_cleanup_dead_core(true, false, true));
        assert!(!should_cleanup_dead_core(true, true, false));
        assert!(!should_cleanup_dead_core(false, false, false));
        // 系统代理开着且核心不在跑 -> 回滚
        assert!(sysproxy_needs_rollback(true, false));
        assert!(!sysproxy_needs_rollback(true, true));
        assert!(!sysproxy_needs_rollback(false, false));
        // 系统代理待恢复处置：无证据等待；TUN 接管或 TUN 偏好开作废证据（实际恢复
        // 模式是 TUN）；核心在跑且未抑制立即恢复；核心未跑或被抑制（rescue 后）等待
        assert_eq!(sysproxy_restore_decision(false, true, false, false, false), SysproxyRestore::Wait);
        assert_eq!(sysproxy_restore_decision(true, true, true, false, false), SysproxyRestore::ClearPending);
        assert_eq!(sysproxy_restore_decision(true, false, true, false, false), SysproxyRestore::ClearPending, "TUN 接管优先于核心状态");
        assert_eq!(sysproxy_restore_decision(true, true, false, true, false), SysproxyRestore::ClearPending, "TUN 偏好开：实际恢复 TUN，系统代理证据作废");
        assert_eq!(sysproxy_restore_decision(true, false, false, true, false), SysproxyRestore::ClearPending, "TUN 偏好开且未运行：证据同样作废，不误报将恢复系统代理");
        assert_eq!(sysproxy_restore_decision(true, true, false, false, false), SysproxyRestore::Restore);
        assert_eq!(sysproxy_restore_decision(true, false, false, false, false), SysproxyRestore::Wait);
        assert_eq!(sysproxy_restore_decision(true, true, false, false, true), SysproxyRestore::Wait, "抑制期间不擅自恢复");
        // 待恢复证据生成门：TUN 偏好开或抑制态不生成；纯系统代理模式正常生成
        assert!(!super::sysproxy_pending_should_preserve(true, false), "TUN 偏好开不生成系统代理证据");
        assert!(!super::sysproxy_pending_should_preserve(false, true), "rescue 抑制态不生成将恢复证据");
        assert!(super::sysproxy_pending_should_preserve(false, false));
        // 页面提示门：提示必须与实际将恢复的模式一致
        assert!(super::sysproxy_pending_display(true, false, false), "纯系统代理待恢复：提示将恢复");
        assert!(!super::sysproxy_pending_display(true, true, false), "TUN 模式：不提示系统代理将恢复");
        assert!(!super::sysproxy_pending_display(true, false, true), "rescue 抑制态：不提示将开启");
        assert!(!super::sysproxy_pending_display(false, false, false));
        // TUN 显示运行中：helper 在跑且（原生或核心活着）
        assert!(tun_display_running(true, true, false));
        assert!(tun_display_running(true, false, true));
        assert!(!tun_display_running(true, false, false));
        assert!(!tun_display_running(false, true, true));
        // helper 版本判定：同版不旧；旧版、无版本字段（旧 helper）都算旧；未安装不算旧
        assert!(!super::helper_outdated(true, Some("1.5.0"), "1.5.0"));
        assert!(super::helper_outdated(true, Some("1.4.0"), "1.5.0"));
        assert!(super::helper_outdated(true, None, "1.5.0"));
        assert!(!super::helper_outdated(false, None, "1.5.0"));
        // 开 TUN 系统代理互斥门：未开直接放行；已开且关成功放行；已开且关失败中止并报可操作文案
        assert!(super::tun_on_sysproxy_gate(false, None).is_ok());
        assert!(super::tun_on_sysproxy_gate(true, None).is_ok());
        let err = super::tun_on_sysproxy_gate(true, Some("networksetup 失败")).unwrap_err();
        assert_eq!(err, "开 TUN 前关系统代理失败：networksetup 失败；TUN 未开启，请检查系统代理设置后重试");
    }

    #[test]
    fn tun_retry_backoff_and_escalation() {
        // 退避：前 8 次失败后 30 秒，之后 2 分钟不限次（旧版 8 次上限会放弃恢复）
        assert_eq!(tun_retry_interval(0), std::time::Duration::from_secs(30));
        assert_eq!(tun_retry_interval(7), std::time::Duration::from_secs(30));
        assert_eq!(tun_retry_interval(8), std::time::Duration::from_secs(120));
        assert_eq!(tun_retry_interval(100), std::time::Duration::from_secs(120));
        // 到期判定：无上次记录立即重试；30 秒档未满不重试、满了重试；2 分钟档同理
        let base = std::time::Instant::now();
        assert!(tun_retry_due(0, None, base));
        assert!(!tun_retry_due(1, Some(base), base + std::time::Duration::from_secs(29)));
        assert!(tun_retry_due(1, Some(base), base + std::time::Duration::from_secs(30)));
        assert!(!tun_retry_due(9, Some(base), base + std::time::Duration::from_secs(119)));
        assert!(tun_retry_due(9, Some(base), base + std::time::Duration::from_secs(120)));
        // 整轮兜底：连续失败 3 次后下一次升级整轮 start_core（与手动开启同路径）
        assert!(!tun_retry_escalate(0));
        assert!(!tun_retry_escalate(2));
        assert!(tun_retry_escalate(3));
        assert!(!tun_retry_escalate(4));
        assert!(tun_retry_escalate(6));
        assert!(tun_retry_escalate(9));
    }

    #[test]
    fn tun_suppressed_display_classification() {
        // suppressed 判定：标记存在且未运行
        assert!(tun_suppressed_display(true, false), "rescue 后：标记在、未运行 → suppressed");
        assert!(!tun_suppressed_display(true, true), "运行中不算 suppressed");
        assert!(!tun_suppressed_display(false, false), "无标记不算 suppressed");
        // recovering：抑制时恒 false（看门狗被标记拦住，不会重试）
        assert!(tun_recovering_display(true, false, 2, false));
        assert!(!tun_recovering_display(true, false, 2, true), "抑制时不显示恢复重试中");
        assert!(!tun_recovering_display(true, false, 0, false));
        assert!(!tun_recovering_display(false, false, 2, false));
        assert!(!tun_recovering_display(true, true, 2, false));
        // 显示归类：rescue 后（偏好开、未运行、抑制）→ 已停（救援后），不再是待启动
        assert_eq!(tun_display_state(true, false, true, false, false, true), TunDisplayState::Suppressed);
        assert_eq!(tun_display_state(true, false, true, false, false, false), TunDisplayState::PendingStart);
        assert_eq!(tun_display_state(true, true, true, false, false, true), TunDisplayState::Running, "运行中优先于抑制");
        assert_eq!(tun_display_state(true, false, true, true, false, true), TunDisplayState::Suppressed, "抑制优先于恢复中");
        assert_eq!(tun_display_state(true, false, true, true, false, false), TunDisplayState::Restoring);
        assert_eq!(tun_display_state(true, false, true, false, true, false), TunDisplayState::Recovering);
        assert_eq!(tun_display_state(true, false, false, false, false, true), TunDisplayState::Off, "手动停核心清偏好后显示已关闭");
        assert_eq!(tun_display_state(false, false, true, false, false, true), TunDisplayState::NotInstalled);
        // 手动开 TUN 清标记后：suppressed=false，回到待启动/运行中正常显示
        assert_eq!(tun_display_state(true, false, true, false, false, tun_suppressed_display(false, false)), TunDisplayState::PendingStart);
        // 接口字符串与页面映射同口径
        assert_eq!(super::tun_display_state_name(TunDisplayState::Suppressed), "suppressed");
        assert_eq!(super::tun_display_state_name(TunDisplayState::PendingStart), "pendingStart");
        assert_eq!(super::tun_display_state_name(TunDisplayState::Running), "running");
    }

    #[test]
    fn tray_tun_classify_matches_page_display() {
        // 托盘 TUN 归类与页面 displayState 全组合对齐（2.6.2 真机缺陷：
        // 页面 TUN 运行中、托盘久停恢复中）。任一组合两边不一致即失败。
        use hapfq_core::tray::TunState;
        for installed in [false, true] {
            for running in [false, true] {
                for enabled in [false, true] {
                    for restoring in [false, true] {
                        for recovering in [false, true] {
                            for suppressed in [false, true] {
                                let page = tun_display_state(installed, running, enabled, restoring, recovering, suppressed);
                                let tray = TunState::classify(installed, running, enabled, restoring, recovering, suppressed);
                                let expect = match page {
                                    TunDisplayState::NotInstalled | TunDisplayState::Off => TunState::Off,
                                    TunDisplayState::Running => TunState::Running,
                                    TunDisplayState::Suppressed => TunState::Suppressed,
                                    TunDisplayState::Restoring => TunState::Restoring,
                                    TunDisplayState::Recovering => TunState::Recovering,
                                    TunDisplayState::PendingStart => TunState::PendingStart,
                                };
                                assert_eq!(tray, expect, "组合 installed={installed} running={running} enabled={enabled} restoring={restoring} recovering={recovering} suppressed={suppressed}");
                            }
                        }
                    }
                }
            }
        }
        // 真机场景复现：链式模式 TUN 已真运行（helper 在跑+核心活）、偏好开、
        // 无恢复动作——托盘必须运行中，不得恢复中
        assert!(tun_display_running(true, false, true), "链式双查：helper 在跑且核心活");
        assert_eq!(TunState::classify(true, tun_display_running(true, false, true), true, false, false, false), TunState::Running);
        assert!(!tun_display_running(true, false, false), "链式核心死了不算运行中");
        assert!(tun_display_running(true, true, false), "原生模式 helper 在跑即运行中");
    }

    #[test]
    fn helper_observe_settles_without_false_restoring() {
        // 本轮观测到即用观测值（真值优先于缓存）
        assert!(helper_running_effective(Some(true), Some((false, 100)), 100));
        assert!(!helper_running_effective(Some(false), Some((true, 100)), 100));
        // 观测超时：窗内最近成功观测兜底，不把运行中抖成待启动
        assert!(helper_running_effective(None, Some((true, 100)), 110));
        assert!(!helper_running_effective(None, Some((false, 100)), 110));
        // 超窗/从未观测到：按未运行（归类落待启动，不误判恢复中——
        // 恢复中需 restoring/recovering 证据，见 classify 单测）
        assert!(!helper_running_effective(None, Some((true, 100)), 100 + 16));
        assert!(!helper_running_effective(None, None, 100));
        // 恢复中显示兜底上限：上限内显示恢复中，超限落定不再显示
        assert!(restoring_display_within_cap(0));
        assert!(restoring_display_within_cap(599));
        assert!(!restoring_display_within_cap(600));
        assert!(!restoring_display_within_cap(3600));
    }

    #[test]
    fn tun_watchdog_manual_off_never_reopens() {
        // 触发条件：偏好开 + 核心活 + TUN 没跑
        assert!(tun_watchdog_should_retry(true, true, false));
        // 用户手动关 TUN/停核心会清偏好 -> 恒不重试，看门狗不擅自重开
        assert!(!tun_watchdog_should_retry(false, true, false));
        assert!(!tun_watchdog_should_retry(false, false, false));
        // 核心没活着不重试（核心死亡清理会清偏好）；TUN 已在跑不重试
        assert!(!tun_watchdog_should_retry(true, false, false));
        assert!(!tun_watchdog_should_retry(true, true, true));
    }

    #[test]
    fn restart_intent_ttl_30min() {
        assert!(!intent_expired(1000, 1000 + 600));
        assert!(!intent_expired(1000, 1000 + 1800));
        assert!(intent_expired(1000, 1000 + 1801));
    }

    /// 3.0.5 M6：页面口迁移 bind 回退判定——只有「有标记且要 bind
    /// 的正是新口」才回退旧口，其余一律不回退（不擅自换口）
    #[test]
    fn port_bind_fallback_only_on_migrate_target() {
        assert_eq!(super::port_bind_fallback(Some((8899, 1949)), 1949), Some(8899));
        assert_eq!(super::port_bind_fallback(Some((8899, 1949)), 8899), None);
        assert_eq!(super::port_bind_fallback(Some((8899, 1949)), 8080), None);
        assert_eq!(super::port_bind_fallback(None, 1949), None);
        assert_eq!(super::port_bind_fallback(Some((1949, 1949)), 1949), None);
    }

    #[test]
    fn ports_reset_3025_decision_covers_done_defaults_blocked_and_reset() {
        use super::{ports_reset_3025_decision, PortsReset3025};
        use hapfq_core::setting::Ports;
        let custom = Ports { socks5: 11080, http: 11081, http_with_pac: 11082, api: 0, ui_port: 8899 };
        // 已完成：永不再重置（用户之后改口不被覆盖）
        assert_eq!(ports_reset_3025_decision(true, &custom, false, |_| true), PortsReset3025::Done);
        // 已是 1949 系：只补标记，不预检（自家核心占着也不挡）
        assert_eq!(ports_reset_3025_decision(false, &Ports::default(), false, |_| false), PortsReset3025::AlreadyDefaults);
        // 新口全空闲：整组重置，自定义也覆盖
        match ports_reset_3025_decision(false, &custom, false, |_| true) {
            PortsReset3025::Reset(t) => assert!(t.is_factory_defaults()),
            other => panic!("应为 Reset，实际 {other:?}"),
        }
        // 任一新口被占：整组不重置（下次启动重试）
        assert_eq!(ports_reset_3025_decision(false, &custom, false, |p| p != 19490), PortsReset3025::Blocked(19490));
        assert_eq!(ports_reset_3025_decision(false, &custom, false, |p| p != 1949), PortsReset3025::Blocked(1949));
        // 目标口与现存档值相同不预检：只剩页面口要换时三口被占也不挡
        let three_done = Ports { ui_port: 8899, ..Ports::default() };
        match ports_reset_3025_decision(false, &three_done, false, |p| p == 1949) {
            PortsReset3025::Reset(t) => assert!(t.is_factory_defaults()),
            other => panic!("应为 Reset，实际 {other:?}"),
        }
        // env_override：页面口保留，只重置三口；页面口被占不挡
        match ports_reset_3025_decision(false, &custom, true, |p| p != 1949) {
            PortsReset3025::Reset(t) => assert_eq!((t.ui_port, t.socks5), (8899, 19490)),
            other => panic!("应为 Reset，实际 {other:?}"),
        }
    }

    /// 3.0.5：常量时间比较与订阅重定向私网判定
    #[test]
    fn stall_watch_switches_route_only_after_grace_and_stall() {
        // 停滞换路判定：启动 15 秒宽限内不判死；宽限后 10 秒无新增判死；
        // 有新增字节刷新计时（3.0.5 M15/下载路线共用）
        let mut w = StallWatch::new(0, 0);
        assert!(!w.observe(5_000, 0), "宽限内无数据不判死");
        assert!(!w.observe(14_000, 0), "宽限内不判死");
        assert!(w.observe(16_000, 0), "过宽限且自启动起停滞超 10 秒判死");
        let mut w = StallWatch::new(0, 100);
        assert!(!w.observe(20_000, 500), "有新增字节刷新停滞计时");
        assert!(!w.observe(29_000, 500), "停滞 9 秒未判死");
        assert!(w.observe(31_000, 500), "停滞超 10 秒判死换路线");
        assert!(!w.observe(32_000, 900), "恢复增长后不再判死");
    }

    #[test]
    fn routes_for_url_maps_ids_to_executable_routes() {
        let url = "https://github.com/SagerNet/sing-box/releases/download/v1.14.9/sing-box.tar.gz";
        let ranked = vec![ROUTE_PROXY_ID.to_string(), "https://m1.com/".to_string(), ROUTE_DIRECT_ID.to_string()];
        let proxy_args = curl_proxy_args(Some("socks5h://127.0.0.1:19490"));
        let routes = routes_for_url(url, &ranked, Some(&proxy_args), true);
        assert_eq!(routes.len(), 3);
        // 代理路线：官方 URL + 代理参数，展示名固定
        assert_eq!(routes[0].label, "代理 → GitHub 官方");
        assert_eq!(routes[0].url, url);
        assert_eq!(routes[0].extra, proxy_args);
        // 镜像路线：改写 URL + 直连参数
        assert_eq!(routes[1].url, format!("https://m1.com/{url}"));
        assert_eq!(routes[1].extra, curl_proxy_args(None));
        // 直连路线：官方 URL + 直连参数
        assert_eq!(routes[2].label, "官方直连");
        assert_eq!(routes[2].url, url);
        // 核心未运行（proxy_args=None）：代理路线剔除
        let routes = routes_for_url(url, &ranked, None, true);
        assert_eq!(routes.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), vec!["https://m1.com/", ROUTE_DIRECT_ID]);
        // use_mirror=false（无 digest/内容校验回退）：镜像路线剔除，只剩官方路线
        let routes = routes_for_url(url, &ranked, Some(&proxy_args), false);
        assert_eq!(routes.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), vec![ROUTE_PROXY_ID, ROUTE_DIRECT_ID]);
        // 不可镜像 URL：镜像路线自动跳过
        let routes = routes_for_url("https://example.com/rules.txt", &ranked, Some(&proxy_args), true);
        assert_eq!(routes.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), vec![ROUTE_PROXY_ID, ROUTE_DIRECT_ID]);
        // 空排序兜底一条官方直连
        let routes = routes_for_url(url, &[], None, true);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].id, ROUTE_DIRECT_ID);
    }

    #[test]
    fn ct_eq_and_private_host() {
        assert!(super::ct_eq_bytes(b"abc", b"abc"));
        assert!(!super::ct_eq_bytes(b"abc", b"abd"));
        assert!(!super::ct_eq_bytes(b"abc", b"ab"));
        assert!(super::ct_eq_bytes(b"", b""));
        let u = |s: &str| reqwest::Url::parse(s).unwrap();
        assert!(super::url_host_is_private(&u("http://127.0.0.1:8080/x")));
        assert!(super::url_host_is_private(&u("http://192.168.1.1/x")));
        assert!(super::url_host_is_private(&u("http://10.0.0.5/x")));
        assert!(super::url_host_is_private(&u("http://[::1]/x")));
        assert!(super::url_host_is_private(&u("http://localhost/x")));
        assert!(!super::url_host_is_private(&u("https://example.com/x")));
        assert!(!super::url_host_is_private(&u("https://8.8.8.8/x")));
    }

    #[test]
    fn restart_intent_snapshot_fields() {
        // SIGTERM 停机/在线更新/守护重启三处共用的意图快照：字段与恢复读取端对齐
        let v = super::restart_intent_json(true, true, false, true, "rule", true, 12345);
        assert_eq!(v["coreRunning"], true);
        assert_eq!(v["tunEnabled"], true);
        assert_eq!(v["gatewayEnabled"], false);
        assert_eq!(v["sysProxyOn"], true);
        assert_eq!(v["sysProxyMode"], "rule");
        assert_eq!(v["windowVisible"], true);
        assert_eq!(v["at"], 12345);
        let v2 = super::restart_intent_json(false, false, false, false, "global", false, 1);
        assert_eq!(v2["coreRunning"], false);
    }

    #[test]
    fn restore_window_stop_preserves_pref() {
        // 恢复窗口内停核心保留 TUN/网关偏好；恢复完成后的手动停核心仍清偏好
        assert!(!super::stop_clear_pref_during_restore(true));
        assert!(super::stop_clear_pref_during_restore(false));
    }

    #[test]
    fn core_restart_preserves_tun_pref() {
        // 核心运行中再次启动 = 重启保留偏好（TUN 随核心重启恢复）；未运行时 = 普通启动
        assert_eq!(super::core_start_action(true), super::CoreStartAction::RestartPreservePrefs);
        assert_eq!(super::core_start_action(false), super::CoreStartAction::Start);
    }

    #[test]
    fn implicit_restore_decision_matrix() {
        use super::ImplicitRestore::*;
        // 两偏好都关：冷启动不恢复（标记无/有都不恢复）
        assert_eq!(super::implicit_restore_decision(false, false, false), SkipNoPref);
        assert_eq!(super::implicit_restore_decision(false, false, true), SkipNoPref);
        // TUN 开 + 无标记：隐式恢复（旧守护未写意图/强杀场景）
        assert_eq!(super::implicit_restore_decision(true, false, false), Restore);
        // 系统代理开 + TUN 关 + 无标记：同样隐式恢复（系统代理开着必然伴随核心曾运行）
        assert_eq!(super::implicit_restore_decision(false, true, false), Restore);
        assert_eq!(super::implicit_restore_decision(true, true, false), Restore);
        // 任一偏好开 + 标记存在：抑制（rescue/手动停核心，标记存在即抑制不看时间）
        assert_eq!(super::implicit_restore_decision(true, false, true), SkipSuppressed);
        assert_eq!(super::implicit_restore_decision(false, true, true), SkipSuppressed);
        assert_eq!(super::implicit_restore_decision(true, true, true), SkipSuppressed);
    }

    #[test]
    fn implicit_restart_intent_construction() {
        // TUN 开：意图 coreRunning=true、TUN 与网关随偏好、系统代理关
        let v = super::implicit_restart_intent(true, true, false, "global", true, 777).unwrap();
        assert_eq!(v["coreRunning"], true);
        assert_eq!(v["tunEnabled"], true);
        assert_eq!(v["gatewayEnabled"], true);
        assert_eq!(v["sysProxyOn"], false);
        assert_eq!(v["windowVisible"], true);
        assert_eq!(v["at"], 777);
        // 纯系统代理：网关不随（网关只随 TUN），模式原样带回
        let v = super::implicit_restart_intent(false, true, true, "rule", false, 778).unwrap();
        assert_eq!(v["tunEnabled"], false);
        assert_eq!(v["gatewayEnabled"], false);
        assert_eq!(v["sysProxyOn"], true);
        assert_eq!(v["sysProxyMode"], "rule");
        // 两者都开：TUN 优先归一（意图不带系统代理，实际恢复模式是 TUN）；空模式归一 global
        let v = super::implicit_restart_intent(true, false, true, "", false, 779).unwrap();
        assert_eq!(v["tunEnabled"], true);
        assert_eq!(v["sysProxyOn"], false, "TUN 与系统代理互斥：TUN 开时意图不带系统代理");
        assert_eq!(v["sysProxyMode"], "global");
        // 两者都关：无隐式意图
        assert!(super::implicit_restart_intent(false, false, false, "global", true, 780).is_none());
        assert!(super::implicit_restart_intent(false, true, false, "global", false, 780).is_none());
    }

    #[test]
    fn wake_detection_and_sysproxy_reconcile() {
        // 正常 5 秒节拍：不误报唤醒
        assert!(!super::wake_detected(5, 5));
        assert!(!super::wake_detected(6, 5));
        // 合盖 10 分钟：墙钟走 600、单调只走 5
        assert!(super::wake_detected(600, 5));
        // NTP 小步进校时（墙钟多走 20 秒）：不误报
        assert!(!super::wake_detected(25, 5));
        // 墙钟回拨：不误报
        assert!(!super::wake_detected(-3600, 5));
        use super::SysproxyReadback::*;
        // 偏好开+核心活+TUN 未接管+OS 已清 → 重开
        assert!(super::sysproxy_reconcile_should_reapply(true, true, false, false, Off));
        // 别家代理占着不抢；读不到不动；在位不动
        assert!(!super::sysproxy_reconcile_should_reapply(true, true, false, false, External));
        assert!(!super::sysproxy_reconcile_should_reapply(true, true, false, false, Unknown));
        assert!(!super::sysproxy_reconcile_should_reapply(true, true, false, false, Ours));
        // 偏好关/核心死/TUN 接管/抑制标记：都不重开
        assert!(!super::sysproxy_reconcile_should_reapply(false, true, false, false, Off));
        assert!(!super::sysproxy_reconcile_should_reapply(true, false, false, false, Off));
        assert!(!super::sysproxy_reconcile_should_reapply(true, true, true, false, Off));
        assert!(!super::sysproxy_reconcile_should_reapply(true, true, false, true, Off));
    }

    #[test]
    fn subscription_private_host_detection() {
        for u in [
            "http://127.0.0.1:8080/sub",
            "http://localhost/sub",
            "https://nas.local/sub",
            "http://192.168.1.5/sub",
            "http://10.0.0.2/sub",
            "http://172.16.0.1/sub",
            "http://169.254.1.1/sub",
            "http://100.64.0.1/sub",
            "http://[::1]/sub",
            "http://[fe80::1]/sub",
            "http://[fd00::1]/sub",
            "http://user:pass@192.168.0.9:8080/sub?x=1",
        ] {
            assert!(super::subscription_host_is_private(u), "{u} 应判私网");
        }
        for u in [
            "https://example.com/sub",
            "https://8.8.8.8/sub",
            "https://172.32.0.1/sub",
            "https://100.128.0.1/sub",
            "https://[2606:4700:4700::1111]/sub",
            "https://sub.example.co/sub",
        ] {
            assert!(!super::subscription_host_is_private(u), "{u} 不应判私网");
        }
    }

    #[test]
    fn pinned_sha256_tables_cover_all_platforms() {
        // sing-box 钉值表必须覆盖 SINGBOX_TAG 的全部平台资产（升级 TAG 时同步更新）
        let ver = super::SINGBOX_TAG.trim_start_matches('v');
        for platform in ["darwin-arm64", "darwin-amd64", "linux-amd64", "linux-arm64"] {
            let asset = format!("sing-box-{ver}-{platform}.tar.gz");
            let h = super::pinned_sha256(super::SINGBOX_SHA256, &asset).unwrap_or_else(|| panic!("sing-box 钉值表缺 {asset}"));
            assert_eq!(h.len(), 64, "{asset} 哈希长度应为 64");
            assert!(h.chars().all(|c| c.is_ascii_hexdigit()), "{asset} 哈希应为十六进制");
        }
        let win = format!("sing-box-{ver}-windows-amd64.zip");
        assert!(super::pinned_sha256(super::SINGBOX_SHA256, &win).is_some(), "sing-box 钉值表缺 {win}");
        // juicity 钉值表覆盖全部平台
        for platform in ["macos-arm64", "macos-x86_64", "linux-x86_64", "linux-arm64", "windows-x86_64"] {
            let asset = format!("juicity-{platform}.zip");
            let h = super::pinned_sha256(super::JUICITY_SHA256, &asset).unwrap_or_else(|| panic!("juicity 钉值表缺 {asset}"));
            assert_eq!(h.len(), 64);
        }
        assert_eq!(super::WINTUN_SHA256.len(), 64);
        // 表内资产名与版本一致：TAG 升级后旧表会让本测试失败，强制同步
        assert!(super::SINGBOX_SHA256.iter().all(|(n, _)| n.contains(ver)), "sing-box 钉值表资产名应含当前版本 {ver}");
        // verify_file_sha256 行为：一致放行、不一致拒绝
        let dir = std::env::temp_dir().join(format!("hapfq-sha-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let f = dir.join("probe.bin");
        std::fs::write(&f, b"abc").unwrap();
        assert!(super::verify_file_sha256(&f, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad").is_ok());
        assert!(super::verify_file_sha256(&f, "0000000000000000000000000000000000000000000000000000000000000000").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn crash_breaker_window_and_stable_reset() {
        use std::time::{Duration, Instant};
        let t0 = Instant::now();
        let mut deaths = std::collections::VecDeque::new();
        // 窗口内 5 次崩溃 → 熔断
        for i in 0..5 {
            let n = super::crash_record_death(&mut deaths, t0 + Duration::from_secs(i * 30));
            assert_eq!(n, (i + 1) as usize);
        }
        assert!(super::crash_breaker_tripped(5));
        assert!(!super::crash_breaker_tripped(4));
        // 窗口外的旧崩溃被清掉：最后一次崩溃 10 分钟后再崩只剩 1 次
        let n = super::crash_record_death(&mut deaths, t0 + Duration::from_secs(721));
        assert_eq!(n, 1);
        assert!(!super::crash_breaker_tripped(n));
        // 稳定运行满 5 分钟 → 历史过期可清零
        assert!(super::crash_history_expired(Some(t0), t0 + Duration::from_secs(300)));
        assert!(!super::crash_history_expired(Some(t0), t0 + Duration::from_secs(299)));
        assert!(!super::crash_history_expired(None, t0));
    }

    #[test]
    fn core_absent_watchdog_decisions() {
        // 核心不在册 + TUN 偏好开：整轮恢复（补 TUN 对账重试 core_alive 门控的坑）
        assert!(super::core_absent_watchdog_should_restore(false, false, true, false, false, false, false, false));
        // 纯系统代理偏好开：同样整轮恢复
        assert!(super::core_absent_watchdog_should_restore(false, false, false, true, false, false, false, false));
        // 纯核心模式崩溃（只有运行意图）：同样整轮恢复
        assert!(super::core_absent_watchdog_should_restore(false, false, false, false, true, false, false, false));
        // 偏好与意图都关（手动停核心已清）：不擅自重开
        assert!(!super::core_absent_watchdog_should_restore(false, false, false, false, false, false, false, false));
        // 抑制标记（rescue/手动停核心）：不恢复
        assert!(!super::core_absent_watchdog_should_restore(false, false, true, false, false, true, false, false));
        // 恢复窗口 / 在线更新安装中：不抢跑
        assert!(!super::core_absent_watchdog_should_restore(false, false, true, false, false, false, true, false));
        assert!(!super::core_absent_watchdog_should_restore(false, false, true, false, false, false, false, true));
        // 核心在册（活着或已死走死亡清理）/ 原生 TUN 在跑：不走不在册分支
        assert!(!super::core_absent_watchdog_should_restore(true, false, true, false, false, false, false, false));
        assert!(!super::core_absent_watchdog_should_restore(false, true, true, false, false, false, false, false));
        // 系统代理待恢复重试：核心活 + 纯系统代理模式 + 有待恢复模式
        assert!(super::sysproxy_watchdog_should_retry(true, false, true, false, false));
        assert!(!super::sysproxy_watchdog_should_retry(true, true, true, false, false));
        assert!(!super::sysproxy_watchdog_should_retry(false, false, true, false, false));
        assert!(!super::sysproxy_watchdog_should_retry(true, false, false, false, false));
        assert!(!super::sysproxy_watchdog_should_retry(true, false, true, true, false));
        assert!(!super::sysproxy_watchdog_should_retry(true, false, true, false, true));
    }

    #[test]
    fn rescue_sysproxy_hint_matches_actual_restore_mode() {
        // 组合 1：TUN 开 + 系统代理关，rescue（抑制标记在、TUN 未运行）：
        // 不生成系统代理待恢复证据、不提示将恢复；TUN 显示已停（救援后）
        assert!(!super::sysproxy_pending_should_preserve(true, true));
        assert!(!super::sysproxy_pending_display(true, true, true), "TUN 模式 rescue 后不得提示系统代理将开启");
        assert!(tun_suppressed_display(true, false), "TUN 显示已停（救援后）");
        assert_eq!(sysproxy_restore_decision(true, true, false, true, true), SysproxyRestore::ClearPending, "残留证据在 TUN 偏好下作废");
        // 组合 2：系统代理开 + TUN 关，rescue：抑制态不提示将开启，恢复判定等待
        assert!(!super::sysproxy_pending_should_preserve(false, true));
        assert!(!super::sysproxy_pending_display(true, false, true), "rescue 抑制态不提示将开启");
        assert_eq!(sysproxy_restore_decision(true, true, false, false, true), SysproxyRestore::Wait);
        // 组合 3：两者都关 rescue：无快照、无证据、无提示
        assert!(super::manual_stop_restore_prefs(false, false, false, "global").is_none());
        assert!(!super::sysproxy_pending_display(false, false, true));
        // 对照：纯系统代理模式核心异常退出（非 rescue）：证据生成、提示将恢复、核心恢复后立即恢复
        assert!(super::sysproxy_pending_should_preserve(false, false));
        assert!(super::sysproxy_pending_display(true, false, false));
        assert_eq!(sysproxy_restore_decision(true, true, false, false, false), SysproxyRestore::Restore);
    }

    #[test]
    fn manual_stop_snapshot_and_marker_roundtrip() {
        // 快照判定：TUN 或系统代理开着才留；网关只随 TUN；空模式归一 global
        let snap = super::manual_stop_restore_prefs(true, true, false, "").unwrap();
        assert!(snap.tun_enabled && snap.gateway_enabled && !snap.sys_proxy_on);
        assert_eq!(snap.sys_proxy_mode, "global");
        let snap = super::manual_stop_restore_prefs(false, true, true, "rule").unwrap();
        assert!(!snap.tun_enabled && !snap.gateway_enabled && snap.sys_proxy_on);
        assert_eq!(snap.sys_proxy_mode, "rule");
        // TUN 与系统代理同开（陈旧状态）：快照 TUN 优先，不带系统代理
        let snap = super::manual_stop_restore_prefs(true, false, true, "rule").unwrap();
        assert!(snap.tun_enabled && !snap.sys_proxy_on, "TUN 开时快照不带系统代理，手动启动不误报将开启系统代理");
        assert!(super::manual_stop_restore_prefs(false, false, false, "global").is_none());
        assert!(super::manual_stop_restore_prefs(false, true, false, "global").is_none());

        let dir = std::env::temp_dir().join(format!("hapfq-nar-test-{}-{}", std::process::id(), super::now_secs()));
        let _ = std::fs::remove_dir_all(&dir);
        // 无标记：None
        assert_eq!(super::read_no_auto_restore_in(&dir), None);
        // 手动停核心标记：快照字段完整往返
        let marker = super::NoAutoRestoreMarker {
            at: 4242,
            reason: "手动停核心".to_string(),
            restore_on_manual_start: true,
            prefs: super::RestorePrefsSnapshot { tun_enabled: true, gateway_enabled: false, sys_proxy_on: true, sys_proxy_mode: "rule".to_string() },
        };
        super::write_no_auto_restore_in(&dir, &marker);
        assert_eq!(super::read_no_auto_restore_in(&dir), Some(marker));
        // rescue 标记：不带手动启动快照
        let rescue = super::NoAutoRestoreMarker {
            at: 4243,
            reason: "rescue 紧急恢复".to_string(),
            restore_on_manual_start: false,
            prefs: super::RestorePrefsSnapshot { tun_enabled: false, gateway_enabled: false, sys_proxy_on: false, sys_proxy_mode: "global".to_string() },
        };
        super::write_no_auto_restore_in(&dir, &rescue);
        assert_eq!(super::read_no_auto_restore_in(&dir), Some(rescue));
        // 旧版标记（只有 at/reason）：按 rescue 语义兼容（不带快照）
        std::fs::write(super::no_auto_restore_path_in(&dir), r#"{"at":99,"reason":"rescue 紧急恢复"}"#).unwrap();
        let old = super::read_no_auto_restore_in(&dir).unwrap();
        assert_eq!(old.at, 99);
        assert!(!old.restore_on_manual_start);
        assert!(!old.prefs.any());
        // 内容损坏：标记仍存在（存在即抑制，坏内容不放行自动恢复）
        std::fs::write(super::no_auto_restore_path_in(&dir), "not json").unwrap();
        let bad = super::read_no_auto_restore_in(&dir).unwrap();
        assert_eq!(bad.at, 0);
        assert!(!bad.restore_on_manual_start);
        // 清除：第一次 true（此前存在），第二次 false（已无）
        assert!(super::clear_no_auto_restore_in(&dir));
        assert!(!super::clear_no_auto_restore_in(&dir));
        assert_eq!(super::read_no_auto_restore_in(&dir), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn balancer_live_exit_parse() {
        // observatory 有活出口（alive true 深层嵌套也认）
        assert!(balancer_has_live_exit(r#"{"balancer":{"tag":"proxy","outbounds":[{"tag":"proxy-1","alive":false},{"tag":"proxy-2","alive":true}]}}"#));
        // selected 非空也算有活出口
        assert!(balancer_has_live_exit(r#"{"balancer":{"tag":"proxy","selected":["proxy-3"]}}"#));
        // 全死 / selected 空 / 垃圾输入 -> 无活出口
        assert!(!balancer_has_live_exit(r#"{"balancer":{"tag":"proxy","outbounds":[{"tag":"proxy-1","alive":false}]}}"#));
        assert!(!balancer_has_live_exit(r#"{"balancer":{"tag":"proxy","selected":[]}}"#));
        assert!(!balancer_has_live_exit("not json"));
        assert!(!balancer_has_live_exit(""));
    }

    #[test]
    fn panic_log_line_format_and_truncation() {
        // 载荷与位置都进落盘行
        let line = super::panic_log_line("boom", Some("main.rs:1:2"), "frame0\nframe1");
        assert!(line.contains("PANIC: boom"));
        assert!(line.contains("main.rs:1:2"));
        assert!(line.contains("frame0 | frame1"));
        // 无位置时不留空括号
        let line2 = super::panic_log_line("x", None, "f");
        assert!(!line2.contains("（）"));
        // backtrace 超 24 行截断（短行时行数封顶先触发）
        let many_bt = (0..100).map(|i| format!("frame{i}")).collect::<Vec<_>>().join("\n");
        let line3 = super::panic_log_line("z", None, &many_bt);
        assert!(line3.contains("frame23"));
        assert!(!line3.contains("frame24"));
        // 单行超长时总长封顶（长行不撑爆 daemon.log）
        let line4 = super::panic_log_line("z", None, &"y".repeat(10000));
        assert!(line4.chars().count() < 3200);
        assert!(line4.ends_with('…'));
    }

    #[test]
    fn daemon_log_rotation() {
        let dir = std::env::temp_dir().join(format!("hapfq-logtest-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("daemon.log");
        std::fs::write(&path, "x".repeat(100)).unwrap();
        // 未超上限不轮转
        assert!(!rotate_daemon_log(&path, 200));
        assert!(path.exists());
        // 超上限：改名 .1，原文件消失
        assert!(rotate_daemon_log(&path, 50));
        assert!(!path.exists());
        assert!(dir.join("daemon.log.1").exists());
        // 再次超限轮转覆盖旧 .1
        std::fs::write(&path, "y".repeat(100)).unwrap();
        assert!(rotate_daemon_log(&path, 50));
        assert_eq!(std::fs::read_to_string(dir.join("daemon.log.1")).unwrap(), "y".repeat(100));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mirror_candidates_ordering() {
        // 无镜像：只有官方一个候选
        let c = super::mirror_candidates("https://github.com/a/b/releases/download/v1/x.zip", &[]);
        assert_eq!(c, vec![("https://github.com/a/b/releases/download/v1/x.zip".to_string(), None)]);
        // 多镜像：按排序逐个在前、官方回退在后
        let ranked = vec!["https://fast.com/".to_string(), "https://gh-proxy.com/".to_string()];
        let c = super::mirror_candidates("https://github.com/a/b/releases/download/v1/x.zip", &ranked);
        assert_eq!(c.len(), 3);
        assert_eq!(c[0], ("https://fast.com/https://github.com/a/b/releases/download/v1/x.zip".to_string(), Some("https://fast.com/".to_string())));
        assert_eq!(c[1].1.as_deref(), Some("https://gh-proxy.com/"));
        assert_eq!(c[2].1, None);
        // API 与非 GitHub 不产生镜像候选
        let c = super::mirror_candidates("https://api.github.com/repos/a/b/releases/latest", &ranked);
        assert_eq!(c.len(), 1);
        let c = super::mirror_candidates("https://example.com/sub", &ranked);
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn win_install_script_shape() {
        let script = super::build_install_script_win(
            std::path::Path::new(r"C:\Program Files\HapFQ\hapfq.exe"),
            std::path::Path::new(r"C:\Users\7\.hapfq\sing-box.exe"),
            std::path::Path::new(r"C:\Program Files\HapFQ\wintun.dll"),
        );
        assert!(script.contains("'schtasks.exe' @('/Create','/TN','HapFQTun','/XML'"), "必须用 XML 创建计划任务: {script}");
        assert!(script.contains("S-1-5-18") && script.contains("HighestAvailable"), "任务须 SYSTEM 最高权限");
        assert!(script.contains("2099-01-01T00:00:00") && script.contains("PT0S"), "远期触发 + 无执行时限");
        assert!(!script.contains("/SD "), "不允许区域相关日期格式 /SD");
        assert!(!script.contains("'{exe}'") && !script.contains("/TR"), "不允许 /TR 单引号路径");
        assert!(script.contains("tun-run"), "任务须运行 tun-run 子命令");
        // 二进制 ACL 收紧：SYSTEM 任务执行的 sing-box/wintun 不许普通用户改写
        // （目录整体 Users:M 时可替换 exe 本体 = SYSTEM 代码执行）
        assert!(script.contains("/inheritance:r") && script.contains("'Users:RX'"), "二进制须收紧 ACL: {script}");
        assert!(script.contains("hapfq-sing-box.exe") && script.contains("wintun.dll"), "ACL 须覆盖 sing-box 与 wintun");
        let copy_at = script.find("Copy-Item").expect("须复制二进制");
        let acl_at = script.find("/inheritance:r").expect("须收紧 ACL");
        assert!(acl_at > copy_at, "ACL 收紧须在复制之后");
        // 在线更新任务：同 SD 模式建 HapFQUpdate，标记在任务建好后才写
        assert!(script.contains("'HapFQUpdate','/XML'"), "须创建在线更新任务");
        assert!(script.contains("update-run"), "更新任务须运行 update-run 子命令");
        assert!(script.contains("schtasks update task create failed"), "更新任务创建失败必须抛错");
        let upd_create_at = script.find("'HapFQUpdate','/XML'").expect("须有更新任务创建");
        let upd_marker_at = script.find("update-task.txt").expect("须写更新任务标记");
        assert!(upd_marker_at > upd_create_at, "更新任务标记须在任务创建之后写");
        // 用户会话拉起任务：SYSTEM 身份拉起的守护数据目录错位，须经交互用户任务拉起；
        // 交互用户取 explorer.exe 属主（安装脚本可能以 SYSTEM 运行，GetCurrent 不可信）
        assert!(script.contains("'HapFQLaunch','/XML'"), "须创建用户会话拉起任务");
        assert!(script.contains("InteractiveToken") && script.contains("LeastPrivilege"), "拉起任务须交互用户最低权限");
        assert!(script.contains("explorer.exe"), "交互用户须取 explorer.exe 属主");
        assert!(script.contains("run-hidden.vbs"), "拉起任务须运行 run-hidden.vbs");
        assert!(script.contains("hapfq-sing-box.exe") && script.contains("wintun.dll"), "须复制 sing-box 与 wintun");
        // 安全描述符：SYSTEM 建的任务默认拒绝普通用户查询/运行，须给 Authenticated Users 读+执行
        assert!(script.contains("<SecurityDescriptor>D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;AU)</SecurityDescriptor>"), "任务须带普通用户可运行的安全描述符");
        // 原生命令失败不抛错：schtasks/icacls 走 Invoke-NativeTimeout 并查退出码，
        // 否则建任务失败也报 INSTALL_OK；单命令超时防卡死吃满外层 180s（3.0.32）
        assert!(script.contains("function Invoke-NativeTimeout") && script.contains("$null=$p.Handle"), "生成脚本须带超时包装并缓存 Handle");
        assert!(!script.contains("schtasks /Create") && !script.contains("icacls $dir"), "不许裸跑 schtasks/icacls");
        assert!(script.contains("schtasks create failed"), "schtasks 失败必须抛错");
        assert!(script.contains("icacls failed"), "icacls 失败必须抛错");
        // 版本标记必须在任务建好后才写：安装验证认标记，写早了建任务失败也会误判成功
        let create_at = script.find("'schtasks.exe'").expect("须有 schtasks /Create");
        let version_at = script.find("helper-version.txt").expect("须写版本标记");
        assert!(version_at > create_at, "版本标记须在任务创建之后写");
        assert!(script.contains("INSTALL_OK"));
        assert!(!script.contains("{{") && !script.contains("}}"), "不允许 format 花括号残留");
    }

    #[test]
    fn win_restarter_script_quotes_vbs_path() {
        // Start-Process -ArgumentList 不给带空格参数加引号：run-hidden.vbs 路径
        // 必须显式加引号，否则 wscript 只收到 C:\Program 并弹「没有文件扩展名」
        // （2026-12-20 真机：托盘守护重启后守护回不来）。
        let s = crate::win_restarter_script(1949, None, "C:\\Program Files\\HapFQ", "C:\\Program Files\\HapFQ\\hapfq.exe");
        assert!(s.contains("-ArgumentList ('\"' + $vbs + '\"')"), "vbs 路径须加引号: {s}");
        assert!(!s.contains("-ArgumentList $vbs"), "不许未加引号的 -ArgumentList $vbs: {s}");
        assert!(s.contains("$ports=@(1949)") && s.contains("127.0.0.1:$p/api/version"), "探活须按实际端口");
        // 双口探活（M6 回退口）：两口都在探活列表
        let s2 = crate::win_restarter_script(1950, Some(1949), "C:\\HapFQ", "C:\\HapFQ\\hapfq.exe");
        assert!(s2.contains("$ports=@(1950,1949)"), "回退口须进探活列表: {s2}");
        assert!(!s.contains("{{") && !s.contains("}}"), "不允许 format 花括号残留");
    }

    #[test]
    fn iss_prepare_to_install_aborts_on_residual() {
        // 守护残留未清就覆盖 exe 会撞文件占用、静默回滚无声失败（2026-12-20 真机）：
        // PrepareToInstall 必须在残留非零时中止安装并明示，且每轮杀进程留 Log。
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packaging/windows/hapfq.iss");
        let iss = std::fs::read_to_string(&path).expect("须能读 hapfq.iss");
        assert!(iss.contains("Residual <> 0"), "须有残留非零判定");
        assert!(iss.contains("安装中止以免文件占用损坏"), "残留时须中止安装并明示原因");
        assert!(iss.contains("kill round"), "每轮杀进程须留 Log 证据");
    }

    #[test]
    fn iss_no_bare_msgbox_and_ps_timeouts() {
        // [Code] 段 MsgBox 不受 /SUPPRESSMSGBOXES 抑制：在线更新 setup 以
        // SYSTEM 在会话 0 运行，弹框无人点挂死占 AppId 互斥锁，后续更新
        // 全部退出码 1（2026-12-23 真机）。提示必须 SuppressibleMsgBox；
        // PrepareToInstall/CurStepChanged 的 PowerShell 调用必须包超时；
        // ports.txt/系统代理须按交互用户 SID 解析（SYSTEM 下 USERPROFILE/HKCU 错位）。
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packaging/windows/hapfq.iss");
        let iss = std::fs::read_to_string(&path).expect("须能读 hapfq.iss");
        assert_eq!(
            iss.matches("MsgBox(").count(),
            iss.matches("SuppressibleMsgBox(").count(),
            "iss 不得有裸 MsgBox，须全部 SuppressibleMsgBox"
        );
        assert!(iss.contains("function ExecPsTimeout"), "PowerShell 调用须包超时");
        // PS 5.1：Start-Process -PassThru 不预缓存 Handle，进程退出后 ExitCode
        // 为 $null——tun-setup 误判 icacls 失败（3.0.28 真机）、iss wrapper 会把
        // 内层失败误报成功。两处都必须 $null=$p.Handle 钉住句柄。
        assert!(iss.contains("$null=$p.Handle"), "ExecPsTimeout 须预缓存进程 Handle");
        let tun_setup = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../packaging/windows/tun-setup.ps1"),
        )
        .expect("须能读 tun-setup.ps1");
        assert!(
            tun_setup.contains("$null = $p.Handle"),
            "Invoke-NativeTimeout 须预缓存进程 Handle，否则 ExitCode 为空误判失败"
        );
        assert!(iss.contains("HKEY_USERS"), "系统代理须按交互用户 SID 读 HKU");
        assert!(iss.contains("GetOwnerSid"), "交互用户须取 explorer 属主 SID");
        // 核心更新卡不得再有手动「检查更新」按钮（进页自动查，用户确认多余）
        assert!(!super::UI.contains("loadCoreUpdates(true)"), "核心更新手动检查按钮须删除");
        assert!(super::UI.contains("loadCoreUpdates()"), "核心更新自动检查路径须保留");
    }

    #[test]
    fn iss_core_pipeline_dirs_single_quoted() {
        // CoreProcessPipeline 嵌在 powershell -Command "..." 里执行：$dirs 路径若用
        // 双引号会被命令行解析剥掉，含空格路径裸露致解析失败、退出码 1 被误判为
        // 核心残留而中止安装。路径必须单引号（与 $names 同口径）。
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packaging/windows/hapfq.iss");
        let iss = std::fs::read_to_string(&path).expect("须能读 hapfq.iss");
        assert!(iss.contains("$dirs=@(''"), "$dirs 路径须单引号");
        assert!(!iss.contains("$dirs=@(\""), "$dirs 路径不得双引号（会被 -Command 外层引号剥掉）");
    }

    #[test]
    fn iss_code_begin_end_balanced() {
        // hapfq.iss [Code] 段 begin/end 必须配平：2.6.9 发布构建曾因 CurStepChanged
        // 多一个 end; 在 ISCC 编译步失败（period expected），本地与 VM 均无 ISCC 可验，
        // 以词级配平计数兜底（剥字符串与 // 注释后数 begin/end 整词）。
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packaging/windows/hapfq.iss");
        let iss = std::fs::read_to_string(&path).expect("须能读 hapfq.iss");
        let code = iss.split("[Code]").nth(1).expect("须有 [Code] 段");
        let mut cleaned = String::new();
        let mut chars = code.chars().peekable();
        let mut in_str = false;
        while let Some(c) = chars.next() {
            if in_str {
                if c == '\'' {
                    if chars.peek() == Some(&'\'') {
                        chars.next();
                    } else {
                        in_str = false;
                    }
                }
            } else if c == '\'' {
                in_str = true;
            } else if c == '/' && chars.peek() == Some(&'/') {
                for c2 in chars.by_ref() {
                    if c2 == '\n' {
                        cleaned.push('\n');
                        break;
                    }
                }
            } else {
                cleaned.push(c);
            }
        }
        let mut begins = 0usize;
        let mut ends = 0usize;
        for word in cleaned.split(|c: char| !c.is_ascii_alphabetic()) {
            if word.eq_ignore_ascii_case("begin") {
                begins += 1;
            } else if word.eq_ignore_ascii_case("end") {
                ends += 1;
            }
        }
        assert!(begins > 0, "[Code] 段应有 begin");
        assert_eq!(begins, ends, "hapfq.iss [Code] begin/end 须配平: begin={begins} end={ends}");
    }

    #[test]
    fn open_plan_decides_by_version_probe() {
        // 守护探活成功→恢复托盘+开页面；探活失败/无响应→先拉守护
        assert_eq!(super::open_plan(Some("HTTP/1.1 200 OK\r\n\r\n{\"version\":\"2.6.11\"}")), super::OpenPlan::DaemonUp);
        assert_eq!(super::open_plan(Some("HTTP/1.1 403 Forbidden\r\n\r\n{}")), super::OpenPlan::DaemonDown);
        assert_eq!(super::open_plan(None), super::OpenPlan::DaemonDown);
    }

    #[test]
    fn page_notice_whitelist_and_notice_page() {
        // 互斥白名单：提示页流程最小接口放行，业务接口拒绝
        for p in ["/api/version", "/api/account", "/api/login", "/api/page-mode/browser", "/api/page-mode/window", "/favicon.ico"] {
            assert!(super::page_notice_whitelisted(p), "{p} 须放行");
        }
        for p in ["/api/state", "/api/settings", "/api/ports", "/api/core", "/api/tray/status"] {
            assert!(!super::page_notice_whitelisted(p), "{p} 不得放行");
        }
        // 提示页：文案 + 登录后切换（不绕过鉴权：切换接口带 Bearer）
        assert!(super::NOTICE_HTML.contains("当前为应用窗口模式"));
        assert!(super::NOTICE_HTML.contains("/api/page-mode/browser"));
        assert!(super::NOTICE_HTML.contains("Bearer "));
        assert!(super::NOTICE_HTML.contains("/api/login"));
        // 死路修复（3.0.4）：切换回 401 须清本地 token 并恢复登录表单
        // （showLoginForm 重建输入框+按钮并重新绑定登录/注册路径）
        assert!(super::NOTICE_HTML.contains("r.status===401"), "切换须识别 401");
        assert!(super::NOTICE_HTML.contains("localStorage.removeItem('hapfq_token')"), "401 须清 token");
        assert!(super::NOTICE_HTML.contains("showLoginForm('登录已失效"), "401 须恢复登录表单并明示失效");
        assert!(super::NOTICE_HTML.contains("注册并切换到浏览器模式"), "恢复的表单须含首次注册路径");
        // 反向提示页（3.0.4 对称互斥）：浏览器模式文案 + 切回窗口接口 + 同款 401 恢复
        assert!(super::BROWSER_NOTICE_HTML.contains("当前为浏览器模式"));
        assert!(super::BROWSER_NOTICE_HTML.contains("/api/page-mode/window"));
        assert!(super::BROWSER_NOTICE_HTML.contains("Bearer "));
        assert!(super::BROWSER_NOTICE_HTML.contains("r.status===401"));
        assert!(super::BROWSER_NOTICE_HTML.contains("localStorage.removeItem('hapfq_token')"));
        // 设置页页面口字段与保存带 uiPort
        assert!(super::UI.contains("id=\"portUi\""));
        assert!(super::UI.contains("uiPort"));
    }

    #[test]
    fn rules_card_has_reset_default() {
        // 分流规则卡「重置默认」按钮（真机需求 2026-12-21）：与保存并生效同行、
        // 先弹自定义确认框（confirmDialog，非原生 confirm）、走 reset-default 接口
        let card = super::UI.split("分流规则</h3>").nth(1).expect("须有分流规则卡");
        let save_at = card.find("saveRules").expect("卡内须有保存按钮");
        let reset_at = card.find("resetRulesDefault").expect("卡内须有重置默认按钮");
        assert!(save_at < reset_at, "重置默认须排在保存并生效之后");
        assert!(super::UI.contains("confirmDialog({key:'rules-reset-default'"), "重置须先弹自定义确认框");
        assert!(super::UI.contains("api('rules/reset-default'"), "重置须走 reset-default 接口");
        assert!(!super::UI.contains("confirm('"), "不得用原生 confirm");
    }

    #[test]
    fn lan_card_save_before_restart() {
        // 局域网访问卡按钮顺序与操作顺序一致（真机反馈 2026-12-19 红框）：
        // 先「保存并生效」后「立即重启守护」，保存按钮在卡片内排在重启按钮之前
        let card = super::UI.split("局域网访问管理页面").nth(1).expect("须有局域网访问卡");
        let save_at = card.find("saveAdvSettings").expect("卡内须有保存按钮");
        let restart_at = card.find("restartDaemon").expect("卡内须有重启按钮");
        assert!(save_at < restart_at, "保存并生效须排在立即重启守护之前");
    }

    #[test]
    fn modal_stacking_and_close_x() {
        // 真机反馈 2026-12-19：①确认弹窗须盖在选择器模态之上（注销确认曾躲在管理会话页下）
        // ——dlgShade 层级须高于 pickShade；②选择器模态用右上角 × 关闭（不再有底部取消钮）；
        // ③头像菜单不再有「注销全部会话」入口（只保留在管理会话弹窗内）
        assert!(super::UI.contains("#dlgShade{position:fixed;inset:0;background:rgba(15,23,42,.45);z-index:140"), "确认弹窗层级须为 140（高于 pickShade 130）");
        assert!(super::UI.contains("dlgclose"), "选择器模态须有右上角 × 关闭钮");
        assert!(!super::UI.contains("onclick=\"logoutAll()\""), "头像菜单不得再有注销全部会话入口");
    }

    #[test]
    fn iss_desktop_shortcut_opens_page() {
        // Windows 桌面/开始菜单 HapFQ 图标须走 open-hidden.vbs（hapfq open：
        // 守护在跑恢复托盘+开页面），登录自启仍走 run-hidden.vbs（只拉守护）
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packaging/windows/hapfq.iss");
        let iss = std::fs::read_to_string(&path).expect("须能读 hapfq.iss");
        // 3.0.3：「打开 HapFQ 页面」快捷方式也改走 open-hidden.vbs（页面口可设置，URL 快捷方式会指错口）
        assert_eq!(iss.matches("open-hidden.vbs").count(), 4, "open-hidden.vbs 须在 [Files] 1 处 + [Icons] 3 处");
        assert!(!iss.contains("http://127.0.0.1:1949"), "iss 不得再写死旧页面口 URL");
        assert!(iss.contains("run-hidden.vbs"), "登录自启仍须保留 run-hidden.vbs");
        // CI 须把新 vbs 拷进 ISCC 目录与便携包 stage，漏拷则 ISCC 报缺文件
        let yml_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.github/workflows/release.yml");
        let yml = std::fs::read_to_string(&yml_path).expect("须能读 release.yml");
        assert_eq!(yml.matches("open-hidden.vbs").count(), 2, "release.yml 须两处拷贝 open-hidden.vbs");
    }

    #[test]
    fn install_script_has_real_newlines() {
        let script = super::build_install_script(std::path::Path::new("/tmp/hapfq"), std::path::Path::new("/tmp/sing-box"));
        assert!(script.contains("\nmkdir -p /Library/PrivilegedHelperTools\n"), "脚本必须含真实换行");
        assert!(!script.contains("\\\\n"), "不允许 \\n 字面量残留");
        assert!(script.contains("<<'PLIST'"));
        assert!(script.contains("launchctl bootstrap system /Library/LaunchDaemons/com.hapfq.helper.plist"));
        assert!(script.contains("INSTALL_OK"));
        assert!(script.contains("xattr -dr com.apple.quarantine"), "安装脚本必须清除隔离标记防 Gatekeeper 拦截");
        assert!(script.starts_with("#!/bin/sh\n"));
    }


    #[test]
    fn win_sysproxy_commands_shape() {
        let ports = hapfq_core::setting::Ports::default();
        // rule：ProxyServer=http=规则口;https=规则口 + ProxyOverride + ProxyEnable=1 + WinINet 刷新
        let rule = super::win_sysproxy_commands(&ports, true, "rule");
        assert_eq!(rule.len(), 4);
        assert_eq!(rule[0][0], "reg");
        assert!(rule[0].contains(&"http=127.0.0.1:19492;https=127.0.0.1:19492".to_string()));
        assert!(rule[1].contains(&"ProxyOverride".to_string()));
        assert!(rule[2].contains(&"ProxyEnable".to_string()) && rule[2].contains(&"1".to_string()));
        assert_eq!(rule[3][0], "powershell");
        assert!(rule[3].iter().any(|a| a.contains("InternetSetOption")));
        // global：socks=默认 SOCKS 口
        let global = super::win_sysproxy_commands(&ports, true, "global");
        assert!(global[0].contains(&"socks=127.0.0.1:19490".to_string()));
        // off：只关 ProxyEnable + 刷新
        let off = super::win_sysproxy_commands(&ports, false, "rule");
        assert_eq!(off.len(), 2);
        assert!(off[0].contains(&"ProxyEnable".to_string()) && off[0].contains(&"0".to_string()));
        // 端口取 state.ports
        let custom = hapfq_core::setting::Ports { socks5: 21070, http: 21071, http_with_pac: 21072, api: 0, ui_port: 1949 };
        let c = super::win_sysproxy_commands(&custom, true, "global");
        assert!(c[0].contains(&"socks=127.0.0.1:21070".to_string()));
    }

    #[test]
    fn win_proxy_parse_and_mode() {
        let ports = hapfq_core::setting::Ports::default();
        let en = "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\r\n    ProxyEnable    REG_DWORD    0x1\r\n";
        let sv = "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\r\n    ProxyServer    REG_SZ    http=127.0.0.1:19492;https=127.0.0.1:19492\r\n";
        let (enabled, server) = super::parse_win_proxy(en, sv);
        assert!(enabled);
        assert_eq!(server, "http=127.0.0.1:19492;https=127.0.0.1:19492");
        assert_eq!(super::win_proxy_mode(enabled, &server, &ports), Some("rule"));
        // 别软件的代理（3067）不算 HapFQ
        assert_eq!(super::win_proxy_mode(true, "127.0.0.1:3067", &ports), None);
        // 未启用一律 None
        assert_eq!(super::win_proxy_mode(false, "socks=127.0.0.1:19490", &ports), None);
        assert_eq!(super::win_proxy_mode(true, "socks=127.0.0.1:19490", &ports), Some("global"));
    }

    #[test]
    fn sysproxy_commands_shape() {
        let ports = hapfq_core::setting::Ports::default();
        let services = vec!["Wi-Fi".to_string(), "Ethernet".to_string()];
        // global：socks 指向默认 SOCKS 口并 on，web/secureweb off；每个服务 4 条
        let on = super::sysproxy_commands(&services, &ports, true, "global");
        assert_eq!(on.len(), 8);
        assert_eq!(on[0], vec!["networksetup", "-setsocksfirewallproxy", "Wi-Fi", "127.0.0.1", "19490"]);
        assert_eq!(on[4][2], "Ethernet");
        // rule：web/secureweb 指向规则口并 on，socks off；每个服务 5 条
        let rule = super::sysproxy_commands(&services, &ports, true, "rule");
        assert_eq!(rule.len(), 10);
        assert_eq!(rule[0], vec!["networksetup", "-setwebproxy", "Wi-Fi", "127.0.0.1", "19492"]);
        assert_eq!(rule[2][1], "-setsecurewebproxy");
        assert_eq!(rule[4], vec!["networksetup", "-setsocksfirewallproxystate", "Wi-Fi", "off"]);
        // off：三者全 off
        let off = super::sysproxy_commands(&services, &ports, false, "global");
        assert_eq!(off.len(), 6);
        assert!(off.iter().all(|c| c[3] == "off"));
        // 端口取 state.ports，不写死
        let custom = hapfq_core::setting::Ports { socks5: 21070, http: 21071, http_with_pac: 21072, api: 0, ui_port: 1949 };
        let c = super::sysproxy_commands(&services[..1], &custom, true, "rule");
        assert_eq!(c[0][4], "21072");
    }

    #[test]
    fn subscription_url_classification() {
        assert!(is_subscription_url("https://airport.example.com/api/v1/client/subscribe?token=abc"));
        assert!(is_subscription_url("https://sub.example.com/link/xyz"));
        assert!(!is_subscription_url("http://user:pass@1.2.3.4:8080#proxy"));
        assert!(!is_subscription_url("http://1.2.3.4:8080"));
        assert!(!is_subscription_url("vless://u1@example.com:443#HK"));
    }

    #[test]
    fn subscription_attempts_ordering() {
        let sys = Some("http://127.0.0.1:7890".to_string());
        let env = Some("http://127.0.0.1:3067".to_string());
        fn labels(v: &[(String, Option<String>)]) -> Vec<&str> {
            v.iter().map(|(l, _)| l.as_str()).collect()
        }
        // proxy 模式 + 核心运行中：HapFQ SOCKS 第一，直连兜底
        let a = super::subscription_attempts("proxy", true, 19490, sys.clone(), env.clone());
        assert_eq!(labels(&a), ["HapFQ SOCKS", "系统代理", "环境代理", "直连"]);
        assert_eq!(a[0].1.as_deref(), Some("socks5h://127.0.0.1:19490"));
        assert_eq!(a[3].1, None);
        // proxy 模式 + 核心未运行：没有 SOCKS 可走
        let a = super::subscription_attempts("proxy", false, 19490, sys.clone(), env.clone());
        assert_eq!(labels(&a), ["系统代理", "环境代理", "直连"]);
        // direct 模式：直连第一，且核心运行中也不走 HapFQ SOCKS
        let a = super::subscription_attempts("direct", true, 19490, sys.clone(), env.clone());
        assert_eq!(labels(&a), ["直连", "系统代理", "环境代理"]);
        assert_eq!(a[0].1, None);
        assert!(a.iter().all(|(_, u)| u.as_deref() != Some("socks5h://127.0.0.1:19490")));
        // 系统代理与环境代理同址时去重
        let a = super::subscription_attempts("proxy", false, 19490, sys.clone(), sys.clone());
        assert_eq!(labels(&a), ["系统代理", "直连"]);
    }

    #[test]
    fn prepare_subscription_nodes_dedupe_filter_and_zero_guard() {
        let mk = |name: &str, addr: &str| super::Node {
            name: name.into(), protocol: super::Protocol::Vless, address: addr.into(), port: 443,
            credential: "u1".into(), network: "ws".into(), ..Default::default()
        };
        let nodes = vec![mk("日本-01", "a.com"), mk("日本-01副本", "a.com"), mk("香港-02", "b.com")];
        // 去重 + 过滤计数
        let (out, deduped, filtered) = super::prepare_subscription_nodes(nodes.clone(), "日本", "").unwrap();
        assert_eq!((out.len(), deduped, filtered), (1, 1, 1));
        assert_eq!(out[0].name, "日本-01");
        // 无过滤：只去重
        let (out, deduped, filtered) = super::prepare_subscription_nodes(nodes.clone(), "", "").unwrap();
        assert_eq!((out.len(), deduped, filtered), (2, 1, 0));
        // 过滤为 0 -> 报错（调用方保留旧列表）
        let e = super::prepare_subscription_nodes(nodes, "火星", "").unwrap_err();
        assert!(e.contains("过滤后节点数为 0"), "{e}");
        assert!(e.contains("已保留旧节点列表"), "{e}");
    }

    #[test]
    fn rename_manual_node_and_subscription() {
        let mut st = super::State::default();
        st.servers.push(super::Node { name: "old".into(), ..Default::default() });
        st.subscriptions.push(super::Subscription {
            address: "https://airport.example.com/sub".into(),
            remarks: "机场".into(),
            servers: vec![super::Node { name: "HK-01".into(), ..Default::default() }],
            status: String::new(),
            info: String::new(),
            auto_select: false,
            updated_at: 0,
            ..Default::default()
        });
        // 手动节点改名
        super::rename_in_state(&mut st, "server:1", None, " 新名 ").unwrap();
        assert_eq!(st.servers[0].name, "新名");
        // 订阅改 remarks（subscriptionId 与 locator sub:M 两条路）
        super::rename_in_state(&mut st, "", Some(1), "我的机场").unwrap();
        assert_eq!(st.subscriptions[0].remarks, "我的机场");
        super::rename_in_state(&mut st, "sub:1", None, "机场2").unwrap();
        assert_eq!(st.subscriptions[0].remarks, "机场2");
        // 订阅节点拒绝改名
        let e = super::rename_in_state(&mut st, "sub:1:1", None, "x").unwrap_err();
        assert!(e.contains("订阅节点不能改名"), "{e}");
        assert_eq!(st.subscriptions[0].servers[0].name, "HK-01");
        // 空名、越界、坏 locator 拒绝
        assert!(super::rename_in_state(&mut st, "server:1", None, "  ").is_err());
        assert!(super::rename_in_state(&mut st, "server:9", None, "x").is_err());
        assert!(super::rename_in_state(&mut st, "", Some(9), "x").is_err());
        assert!(super::rename_in_state(&mut st, "auto:manual", None, "x").is_err());
    }

    #[test]
    fn gfwlist_parse_extracts_and_skips() {
        let text = "[AutoProxy 0.2.9]\n! Checksum: abc\n||google.com^\n||*.youtube.com^\n|http://example.org/path\n.icloud.com\n@@||allowed.example.com^\n/regex.*/\n||google.com^\nplain-domain\n||bad_domain!.com^\n||sub.twitter.com:443^\n";
        let p = super::parse_gfwlist(text);
        assert_eq!(p.domains, ["example.org", "google.com", "icloud.com", "sub.twitter.com", "youtube.com"]);
        assert_eq!(p.skipped_whitelist, 1);
        assert!(p.skipped_other >= 2);
        let rules = super::gfwlist_rules_text(&p.domains);
        assert!(rules.contains("suffix:google.com -> proxy"));
        assert!(rules.contains("default -> direct"));
        super::parse_rules(&rules).unwrap();
    }

    #[test]
    fn preset_state_transitions() {
        let mut st = super::State::default();
        // 切 blacklist：文本含 geolocation-!cn，模式记录为 blacklist
        let text = super::apply_preset(&mut st, "blacklist").unwrap();
        assert!(text.contains("geolocation-!cn"));
        assert_eq!(st.setting.pac_mode, "blacklist");
        assert_eq!(st.rules_text, text);
        // 切 global
        super::apply_preset(&mut st, "global").unwrap();
        assert_eq!(st.setting.pac_mode, "global");
        assert!(st.rules_text.contains("default -> proxy"));
        // 未知模式拒绝且不改状态
        assert!(super::apply_preset(&mut st, "bogus").is_err());
        assert_eq!(st.setting.pac_mode, "global");
        // 手动保存规则的语义（put_rules 同款迁移）：pac_mode 转 rules
        st.rules_text = "default -> direct\n".into();
        st.setting.pac_mode = "rules".into();
        assert_eq!(st.setting.pac_mode, "rules");
    }

    #[test]
    fn custom_rules_roundtrip_through_presets() {
        // 自定义规则切预设再切回，原文必须完好（put_rules 保存时同步 custom_rules_text）
        let custom = "# 我的规则\nsuffix:example.com -> direct\ndefault -> proxy\n";
        let mut st = super::State::default();
        st.setting.pac_mode = "rules".into();
        st.rules_text = custom.into();
        st.custom_rules_text = custom.into();
        super::apply_preset(&mut st, "blacklist").unwrap();
        assert_eq!(st.custom_rules_text, custom, "切到 blacklist 后自定义已保存");
        assert_ne!(st.rules_text, custom);
        let back = super::apply_preset(&mut st, "rules").unwrap();
        assert_eq!(back, custom);
        assert_eq!(st.rules_text, custom);
        assert_eq!(st.setting.pac_mode, "rules");
        // 再往返一轮仍完好
        super::apply_preset(&mut st, "whitelist").unwrap();
        super::apply_preset(&mut st, "rules").unwrap();
        assert_eq!(st.rules_text, custom);
    }

    #[test]
    fn custom_rules_seed_when_never_saved() {
        // 从未保存过自定义：切 rules 以当前文本为种子，之后往返不丢
        let mut st = super::State::default();
        super::apply_preset(&mut st, "blacklist").unwrap();
        let seed = st.rules_text.clone();
        assert!(st.custom_rules_text.is_empty());
        let back = super::apply_preset(&mut st, "rules").unwrap();
        assert_eq!(back, seed);
        assert_eq!(st.custom_rules_text, seed);
        super::apply_preset(&mut st, "global").unwrap();
        super::apply_preset(&mut st, "rules").unwrap();
        assert_eq!(st.rules_text, seed);
    }

    #[test]
    fn reset_rules_default_restores_current_mode_preset() {
        // 预设模式：改乱文本后重置恢复该模式自己的出厂预设，模式不变、自定义存档不动
        let mut st = super::State::default();
        st.custom_rules_text = "# 我的自定义\ndefault -> proxy\n".into();
        for mode in ["whitelist", "blacklist", "global"] {
            super::apply_preset(&mut st, mode).unwrap();
            st.rules_text = "default -> block\n".into();
            let text = super::reset_rules_default(&mut st, None).unwrap();
            assert_eq!(st.setting.pac_mode, mode, "{mode} 重置后模式不变");
            assert_eq!(text, super::preset_rules(mode).unwrap());
            assert_eq!(st.rules_text, text);
            assert_eq!(st.custom_rules_text, "# 我的自定义\ndefault -> proxy\n", "{mode} 重置不动自定义存档");
        }
        // gfwlist：有缓存清单用清单文本，无缓存用预设兜底
        super::apply_preset(&mut st, "gfwlist").unwrap();
        st.rules_text = "default -> block\n".into();
        let cached = super::gfwlist_rules_text(&["example.com".to_string()]);
        let text = super::reset_rules_default(&mut st, Some(cached.clone())).unwrap();
        assert_eq!(st.setting.pac_mode, "gfwlist");
        assert_eq!(text, cached);
        let text = super::reset_rules_default(&mut st, None).unwrap();
        assert_eq!(text, super::preset_rules("gfwlist").unwrap());
        // 自定义：回出厂初始（白名单预设 + whitelist），存档清空，
        // 再点「自定义」以默认文本为种子，不带回改乱的旧规则
        st.setting.pac_mode = "rules".into();
        st.rules_text = "default -> block\n".into();
        st.custom_rules_text = "default -> block\n".into();
        let text = super::reset_rules_default(&mut st, None).unwrap();
        assert_eq!(st.setting.pac_mode, "whitelist");
        assert_eq!(text, super::preset_rules("whitelist").unwrap());
        assert!(st.custom_rules_text.is_empty());
        let back = super::apply_preset(&mut st, "rules").unwrap();
        assert_eq!(back, text, "重置后切自定义应以默认文本为种子");
    }

    #[test]
    fn preserve_custom_only_in_custom_mode() {
        let mut st = super::State { custom_rules_text: "旧自定义\n".into(), rules_text: "新文本\n".into(), ..Default::default() };
        // 非自定义模式：不覆盖已有自定义存档
        st.setting.pac_mode = "whitelist".into();
        super::preserve_custom(&mut st);
        assert_eq!(st.custom_rules_text, "旧自定义\n");
        // 自定义模式：保存当前文本
        st.setting.pac_mode = "rules".into();
        super::preserve_custom(&mut st);
        assert_eq!(st.custom_rules_text, "新文本\n");
    }

    #[test]
    fn backup_and_restore_file() {
        let dir = std::env::temp_dir().join(format!("hapfq-bak-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("geoip.dat");
        // dest 不存在：备份返回 None
        assert!(super::backup_file(&dest).is_none());
        std::fs::write(&dest, b"old").unwrap();
        let bak = super::backup_file(&dest).expect("dest 存在时应有备份");
        assert_eq!(bak, dir.join("geoip.dat.bak"));
        assert_eq!(std::fs::read(&bak).unwrap(), b"old");
        // 改 dest 后回滚：内容还原
        std::fs::write(&dest, b"new").unwrap();
        assert!(super::restore_backup(&dest, Some(&bak)));
        assert_eq!(std::fs::read(&dest).unwrap(), b"old");
        // 无备份回滚（更新前 dest 不存在）：删 dest
        std::fs::write(&dest, b"new2").unwrap();
        assert!(super::restore_backup(&dest, None));
        assert!(!dest.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn core_version_parsing() {
        assert_eq!(super::parse_xray_version("Xray 26.11.9 (Xray, Penetrates Everything.) Custom\nA unified platform").as_deref(), Some("26.11.9"));
        assert_eq!(super::parse_singbox_version("sing-box version 1.14.9\n\nEnvironment: go1.25").as_deref(), Some("1.14.9"));
        assert!(super::parse_xray_version("").is_none());
    }

    #[test]
    fn xray_stats_parsing() {
        // statsquery 真实形状：value 为字符串；三入站求和，api 入站不计
        let text = r#"{"stat":[
            {"name":"inbound>>>socks>>>traffic>>>uplink","value":"1000"},
            {"name":"inbound>>>socks>>>traffic>>>downlink","value":"5000"},
            {"name":"inbound>>>http>>>traffic>>>uplink","value":200},
            {"name":"inbound>>>rule-http>>>traffic>>>downlink","value":"300"},
            {"name":"inbound>>>api>>>traffic>>>uplink","value":"99999"},
            {"name":"outbound>>>proxy>>>traffic>>>uplink","value":"1100"},
            {"name":"outbound>>>direct>>>traffic>>>downlink","value":"400"}
        ]}"#;
        assert_eq!(super::parse_xray_stats(text), Some((1200, 5300)));
        // 无入站条目时退回 proxy/proxy-* 出站求和（auto 组）
        let text2 = r#"{"stat":[
            {"name":"outbound>>>proxy-1>>>traffic>>>uplink","value":"10"},
            {"name":"outbound>>>proxy-2>>>traffic>>>uplink","value":"20"},
            {"name":"outbound>>>proxy-1>>>traffic>>>downlink","value":"30"},
            {"name":"outbound>>>direct>>>traffic>>>uplink","value":"999"}
        ]}"#;
        assert_eq!(super::parse_xray_stats(text2), Some((30, 30)));
        // 空/坏数据记 None 不报错
        assert_eq!(super::parse_xray_stats("{}"), None);
        assert_eq!(super::parse_xray_stats("not json"), None);
        assert_eq!(super::parse_xray_stats(r#"{"stat":[]}"#), None);
    }

    #[test]
    fn clash_connections_parsing() {
        let v = serde_json::json!({"downloadTotal": 2048, "uploadTotal": 1024, "connections": []});
        assert_eq!(super::parse_clash_connections(&v), Some((1024, 2048)));
        assert_eq!(super::parse_clash_connections(&serde_json::json!({})), None);
    }

    #[test]
    fn traffic_delta_and_reset() {
        let mut t = super::TrafficState {
            source: Some(super::TrafficSource::Xray),
            xray_path: None,
            api_port: 20173,
            session_up: 0,
            session_down: 0,
            prev_up: None,
            prev_down: None,
            prev_at: None,
            up_rate: 0,
            down_rate: 0,
            total_up: 100,
            total_down: 200,
            samples_since_save: 0,
        };
        t.apply_sample(1000, 2000); // 无基线时首采样只立基线
        assert_eq!((t.session_up, t.session_down), (0, 0));
        t.apply_sample(1500, 2600);
        assert_eq!((t.session_up, t.session_down), (500, 600));
        // traffic_set_source 把基线置 0：首采样全额计入
        t.prev_up = Some(0);
        t.prev_down = Some(0);
        t.prev_at = Some(std::time::Instant::now());
        t.apply_sample(50, 80);
        assert_eq!((t.session_up, t.session_down), (550, 680));
        // 伪采样（计数回退/全零）被忽略，不重复累加
        t.apply_sample(0, 0);
        t.apply_sample(30, 80);
        assert_eq!((t.session_up, t.session_down), (550, 680));
        t.apply_sample(100, 300); // 核心重启计数器归零：按新计数续加
        assert_eq!((t.session_up, t.session_down), (600, 900));
        t.merge_and_clear();
        assert_eq!((t.total_up, t.total_down), (700, 1100));
        assert_eq!((t.session_up, t.session_down), (0, 0));
        assert!(t.source.is_none());
    }

    #[test]
    fn xray_outbound_stats_parse() {
        let text = r#"{"stat":[
            {"name":"inbound>>>socks>>>traffic>>>uplink","value":"1000"},
            {"name":"outbound>>>proxy-1>>>traffic>>>uplink","value":"10"},
            {"name":"outbound>>>proxy-1>>>traffic>>>downlink","value":30},
            {"name":"outbound>>>direct>>>traffic>>>downlink","value":"999"},
            {"name":"outbound>>>proxy-2>>>traffic>>>uplink","value":"20"}
        ]}"#;
        let out = super::parse_xray_outbound_stats(text);
        assert_eq!(out.len(), 3);
        assert!(out.contains(&("proxy-1".to_string(), 10, 30)));
        assert!(out.contains(&("proxy-2".to_string(), 20, 0)));
        assert!(out.contains(&("direct".to_string(), 0, 999)));
        assert!(super::parse_xray_outbound_stats("not json").is_empty());
    }

    #[test]
    fn node_tags_mapping() {
        let n1 = hapfq_core::Node { name: "节点甲".into(), protocol: hapfq_core::Protocol::Vless, address: "a.example.com".into(), port: 443, ..Default::default() };
        let n2 = hapfq_core::Node { name: "节点乙".into(), protocol: hapfq_core::Protocol::Juicity, address: "b.example.com".into(), port: 443, ..Default::default() };
        let tags = super::build_node_tags(&[("server:0".into(), n1.clone()), ("server:1".into(), n2.clone())], true);
        assert_eq!(tags[0].0, "proxy-1");
        assert_eq!(tags[0].2, "节点甲");
        assert_eq!(tags[1].0, "proxy-2");
        assert_eq!(tags[1].2, "节点乙");
        let tags = super::build_node_tags(&[("server:0".into(), n1)], false);
        assert_eq!(tags[0].0, "proxy");
        assert!(tags.iter().any(|(t, _, _)| t == "direct"));
    }

    #[test]
    fn lan_ip_parsers() {
        // scutil --nwi：跳过 utun 块
        let out = "Network information\n\nIPv4 network interface information\n     en0 : flags      : 0x5 (IPv4,DNS)\n           address    : 192.168.1.5\n           reach      : 0x00000002 (Reachable)\n     utun4 : flags      : 0x5 (IPv4,DNS)\n           address    : 172.19.0.1\n";
        assert_eq!(super::parse_scutil_nwi(out), vec!["192.168.1.5".parse::<std::net::Ipv4Addr>().unwrap()]);
        // ifconfig：只收 en*
        let out = "lo0: flags=8049<UP,LOOPBACK> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\nen0: flags=8863<UP,BROADCAST> mtu 1500\n\tinet 192.168.1.5 netmask 0xffffff00 broadcast 192.168.1.255\nutun4: flags=8051<UP,POINTOPOINT> mtu 9000\n\tinet 172.19.0.1 --> 172.19.0.2 netmask 0xfffffffc\n";
        assert_eq!(super::parse_ifconfig_en(out), vec!["192.168.1.5".parse::<std::net::Ipv4Addr>().unwrap()]);
        // Windows JSON：排除 HapFQ/wintun 网卡
        let out = r#"[{"IPAddress":"192.168.1.5","InterfaceAlias":"Ethernet"},{"IPAddress":"172.19.0.1","InterfaceAlias":"HapFQ"},{"IPAddress":"10.0.0.2","InterfaceAlias":"singbox-tun"}]"#;
        assert_eq!(super::parse_win_netip_json(out), vec!["192.168.1.5".parse::<std::net::Ipv4Addr>().unwrap()]);
        // Linux ip addr：跳过 tun
        let out = "2: eth0    inet 172.17.0.2/16 brd 172.17.255.255 scope global eth0\n3: tun0    inet 172.19.0.1/30 scope global tun0\n";
        assert_eq!(super::parse_linux_ip_addr(out), vec!["172.17.0.2".parse::<std::net::Ipv4Addr>().unwrap()]);
        // TUN 段识别
        assert!(super::is_tun_ipv4("172.19.0.1".parse().unwrap()));
        assert!(!super::is_tun_ipv4("172.19.0.5".parse().unwrap()));
        assert!(!super::is_tun_ipv4("192.168.1.5".parse().unwrap()));
    }

    #[test]
    fn backup_export_excludes_account_and_restore_validates() {
        let mut st = hapfq_core::state::State::new();
        st.account = Some(hapfq_core::state::Account {
            username: "u".into(),
            salt: "s".into(),
            hash_hex: "deadbeef".into(),
            hash_phc: "$argon2id$secret".into(),
        });
        st.token_hashes.insert("tokhash".into(), "u".into());
        let node = hapfq_core::parse_link("vless://uuid-1@example.com:443?security=tls#HK-01").unwrap();
        st.servers.push(node);
        st.connected = Some("server:1".into());
        let backup = super::build_backup(&st);
        let text = backup.to_string();
        assert!(!text.contains("hash_phc") && !text.contains("argon2id") && !text.contains("tokhash") && !text.contains("deadbeef"), "备份不得含账号/哈希/token: {text}");
        assert_eq!(backup["version"], 1);
        assert_eq!(backup["nodes"].as_array().unwrap().len(), 1);
        // 合法备份可校验并应用：改名后恢复，名字回来；账号与 token 保留
        let data = super::validate_backup(&backup).unwrap();
        st.servers[0].name = "改过名".into();
        // 本机专属字段：备份里 core_path 为空、allow_lan_ui=false，本机改过后恢复不应被覆盖
        st.setting.core_path = "/opt/local/xray".into();
        st.setting.allow_lan_ui = true;
        let (n, s) = super::apply_backup(&mut st, data);
        assert_eq!((n, s), (1, 0));
        assert_eq!(st.servers[0].name, "HK-01");
        assert_eq!(st.connected.as_deref(), Some("server:1"));
        assert!(st.account.is_some() && st.token_hashes.contains_key("tokhash"));
        assert_eq!(st.setting.core_path, "/opt/local/xray", "core_path 是本机字段，不随备份恢复");
        assert!(st.setting.allow_lan_ui, "allow_lan_ui 是本机安全决策，不随备份恢复");
        // 坏数据整体拒绝
        assert!(super::validate_backup(&serde_json::json!({"version": 2})).is_err());
        let mut bad = backup.clone();
        bad["nodes"] = serde_json::json!([{"bogus": true}]);
        assert!(super::validate_backup(&bad).is_err());
        let mut bad2 = backup.clone();
        bad2["rulesText"] = serde_json::json!("这不是规则");
        assert!(super::validate_backup(&bad2).is_err());
        let mut bad3 = backup.clone();
        bad3["ports"] = serde_json::json!({"socks5": "abc"});
        assert!(super::validate_backup(&bad3).is_err());
    }

    #[test]
    fn yyyymmdd_conversion() {
        assert_eq!(super::yyyymmdd(0), "19700101");
        assert_eq!(super::yyyymmdd(1797338721), "20261215");
    }

    #[test]
    fn qr_svg_and_image_decode_roundtrip() {
        let link = "vless://uuid-1@example.com:443?type=ws&security=tls&sni=example.com&path=%2Fws#HK-01";
        // SVG 生成非空且是 svg 文档
        let svg = super::qr_svg(link).unwrap();
        assert!(svg.contains("<svg"), "svg 应含 <svg 标签");
        assert!(svg.len() > 200);
        // 把二维码渲染成 PNG 字节，再走 decode_qr_image 解回原文（导入链路的解码半程）
        let code = qrcode::QrCode::new(link.as_bytes()).unwrap();
        let colors = code.to_colors();
        let modules = (colors.len() as f64).sqrt() as u32;
        let scale = 8u32;
        let quiet = 4u32;
        let size = (modules + quiet * 2) * scale;
        let mut img = image::GrayImage::from_pixel(size, size, image::Luma([255u8]));
        for y in 0..modules {
            for x in 0..modules {
                if colors[(y * modules + x) as usize] == qrcode::Color::Dark {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            img.put_pixel((x + quiet) * scale + dx, (y + quiet) * scale + dy, image::Luma([0u8]));
                        }
                    }
                }
            }
        }
        let mut png: Vec<u8> = Vec::new();
        use image::ImageEncoder as _;
        image::codecs::png::PngEncoder::new(&mut png)
            .write_image(&img, size, size, image::ExtendedColorType::L8)
            .unwrap();
        let decoded = super::decode_qr_image(&png).unwrap();
        assert_eq!(decoded, link);
        // 非图片字节明确报错
        assert!(super::decode_qr_image(b"not an image").is_err());
    }

    #[test]
    fn resolve_share_node_rejects_auto() {
        let st = hapfq_core::state::State::new();
        assert!(super::resolve_share_node(&st, "auto:sub:1").is_err());
        assert!(super::resolve_share_node(&st, "server:1").is_err());
    }

    #[test]
    fn bind_addr_selection() {
        // 默认只监听本机；开局域网开关绑 0.0.0.0；环境变量优先且空串不算覆盖
        assert_eq!(super::resolve_bind_addr(None, false, 1949).0, "127.0.0.1:1949");
        assert_eq!(super::resolve_bind_addr(None, true, 1949).0, "0.0.0.0:1949");
        assert_eq!(super::resolve_bind_addr(Some("127.0.0.1:9999"), true, 1949).0, "127.0.0.1:9999");
        assert_eq!(super::resolve_bind_addr(Some("  "), false, 1949).0, "127.0.0.1:1949");
        // HAPFQ_ADDR 不合法（无法解析/端口 0）：回退存档页面口并报错误，不 panic
        let (a, ov, err) = super::resolve_bind_addr(Some("not-an-addr"), true, 1949);
        assert_eq!(a, "127.0.0.1:1949");
        assert!(!ov);
        assert!(err.is_some());
        let (a, ov, err) = super::resolve_bind_addr(Some("127.0.0.1:0"), false, 1949);
        assert_eq!(a, "127.0.0.1:1949");
        assert!(!ov);
        assert!(err.is_some());
        let (a, ov, err) = super::resolve_bind_addr(Some("0.0.0.0:9999"), false, 1949);
        assert_eq!(a, "0.0.0.0:9999");
        assert!(ov);
        assert!(err.is_none());
        let (a, ov, _) = super::resolve_bind_addr(None, true, 1949);
        assert_eq!(a, "0.0.0.0:1949");
        assert!(!ov);
        assert!(!super::bind_is_lan("127.0.0.1:1949"));
        assert!(super::bind_is_lan("0.0.0.0:1949"));
        assert!(super::bind_is_lan("192.168.1.5:1949"));
    }

    #[test]
    fn registration_only_from_loopback() {
        use std::net::IpAddr;
        assert!(super::registration_allowed("127.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(super::registration_allowed("::1".parse::<IpAddr>().unwrap()));
        assert!(super::registration_allowed("::ffff:127.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(!super::registration_allowed("192.168.1.20".parse::<IpAddr>().unwrap()));
        assert!(!super::registration_allowed("10.0.0.5".parse::<IpAddr>().unwrap()));
        assert!(!super::registration_allowed("8.8.8.8".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn speedtest_and_update_due() {
        assert!(!super::speedtest_due(0, 0, 1_000_000));
        assert!(super::speedtest_due(6, 0, 1_000_000));
        assert!(!super::speedtest_due(6, 1_000_000, 1_000_000 + 3600));
        assert!(super::speedtest_due(6, 1_000_000, 1_000_000 + 6 * 3600));
        assert!(super::update_check_due(0, 0, 100, 24 * 3600));
        assert!(!super::update_check_due(1000, 1000, 1000 + 3600, 24 * 3600));
        assert!(super::update_check_due(1000, 1000, 1000 + 24 * 3600, 24 * 3600));
        // 失败退避：成功已过期但 1 小时内刚尝试过 -> 不到期；尝试也过期 -> 到期
        assert!(!super::update_check_due(0, 1000, 1000 + 600, 24 * 3600));
        assert!(super::update_check_due(0, 1000, 1000 + 3600, 24 * 3600));
        // 时钟回拨（时间戳在未来）-> 到期，不冻结
        assert!(super::update_check_due(5000, 5000, 1000, 24 * 3600));
        // 自动升级开启时成功间隔 1 小时：1 小时后到期
        assert!(super::update_check_due(1000, 1000, 1000 + 3600, 3600));
        assert!(!super::update_check_due(1000, 1000, 1000 + 1800, 3600));
    }

    #[test]
    fn version_compare_semver() {
        assert!(super::version_newer("v1.8.0", "1.7.3"));
        assert!(super::version_newer("1.8.0", "v1.7.3"));
        assert!(!super::version_newer("v1.7.3", "1.7.3"));
        assert!(!super::version_newer("v1.7.2", "1.7.3"));
        assert!(super::version_newer("v1.10.0", "1.9.9"));
        // 预发布：正式版大于同号预发布；预发布逐段比较
        assert!(super::version_newer("v1.8.0", "1.8.0-beta.1"));
        assert!(!super::version_newer("v1.8.0-beta.1", "1.8.0"));
        assert!(super::version_newer("v1.8.0-beta.2", "1.8.0-beta.1"));
        assert!(super::version_newer("v1.8.0-rc.1", "1.8.0-beta.9"));
        // 构建元数据忽略；非法版本不判新
        assert!(!super::version_newer("v1.7.3+build5", "1.7.3"));
        assert!(!super::version_newer("not-a-version", "1.7.3"));
        assert!(!super::version_newer("v1.8.0", "junk"));
        // 大写 V 前缀同样剥离
        assert!(super::version_newer("V1.8.1", "1.8.0"));
    }

    #[test]
    fn redact_sensitive_covers_credentials() {
        let log = concat!(
            "subscription fetch via proxy: https://panel.example.com/api/sub?token=SECRETTOKEN123&x=1\n",
            "imported vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.2.3.4:443?security=tls#node\n",
            "{\"password\":\"hunter2\",\"token\":\"abc123\",\"uuid\":\"b831381d-6324-4d53-ad4f-8cda48b30811\"}\n",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload\n",
            "node SG-01 connected, latency 120ms\n",
        );
        let out = super::redact_sensitive(log);
        for secret in ["SECRETTOKEN123", "b831381d-6324-4d53-ad4f-8cda48b30811", "hunter2", "abc123", "eyJhbGciOiJIUzI1NiJ9"] {
            assert!(!out.contains(secret), "泄漏: {secret}\n{out}");
        }
        // 非敏感内容保留
        assert!(out.contains("node SG-01 connected, latency 120ms"));
        assert!(out.contains("panel.example.com"));
    }

    #[test]
    fn redact_audit_cases() {
        // 路径型订阅 token：已知订阅地址整串抹除
        let addrs = vec!["https://panel.example.com/SECRETTOKEN123/sub".to_string()];
        let out = super::redact_sensitive_with("fetch https://panel.example.com/SECRETTOKEN123/sub ok", &addrs);
        assert!(!out.contains("SECRETTOKEN123"), "{out}");
        // URL userinfo 抹除、主机保留
        let out = super::redact_sensitive("GET https://user:p4ssw0rd@panel.example.com/sub?code=ABC123&sign=SIG456&x=1");
        assert!(!out.contains("p4ssw0rd") && !out.contains("ABC123") && !out.contains("SIG456"), "{out}");
        assert!(out.contains("panel.example.com"), "{out}");
        // juicity 链接整段抹除（大小写不敏感 scheme）
        let out = super::redact_sensitive("node JUICITY://uuid:pw@ju.example.com:8443#n1 and juicity://uuid:pw@ju.example.com:8443");
        assert!(!out.contains("ju.example.com"), "{out}");
        // private_key / secretKey 后缀形态 / cookie
        let out = super::redact_sensitive("{\"private_key\":\"PRIVKEY1\",\"secretKey\":\"SK2\",\"cookie\":\"CK3\"} pre_shared_key=PSK4 shortid=SID5");
        for secret in ["PRIVKEY1", "SK2", "CK3", "PSK4", "SID5"] {
            assert!(!out.contains(secret), "泄漏 {secret}: {out}");
        }
        // 引号包裹的带空格密码抹到配对引号
        let out = super::redact_sensitive("{\"password\":\"my pass phrase\",\"name\":\"keepme\"}");
        assert!(!out.contains("my pass phrase") && !out.contains("pass phrase"), "{out}");
        assert!(out.contains("keepme"), "{out}");
        // İ 字符：ASCII 字节扫描不 panic 且正确脱敏
        let out = super::redact_sensitive("İSTANBUL node password=hunter2 done");
        assert!(!out.contains("hunter2"), "{out}");
        assert!(out.contains("İSTANBUL"), "{out}");
        // accepted 行：目标域名与来源 IP 掩码，出站标签与端口保留
        let out = super::redact_core_line("[Info] proxy/socks: TCP 192.168.1.20:54321 accepted tcp:secret.example.com:443 [proxy]");
        assert!(!out.contains("secret.example.com") && !out.contains("192.168.1.20"), "{out}");
        assert!(out.contains("[proxy]") && out.contains(":443"), "{out}");
        // 非 accepted 行只掩私网 IP，公网 IP 保留
        let out = super::redact_core_line("[Info] sniffing: tunneling request to tcp:visit.example.org:443");
        assert!(!out.contains("visit.example.org"), "{out}");
        assert!(out.contains(":443"), "{out}");
        let out = super::redact_core_line("[Warning] observatory: dial tcp node.airport.example.com:443: i/o timeout");
        assert!(!out.contains("airport.example.com"), "{out}");
        let out = super::redact_core_line("accepted tcp:[240e:960:1234::1]:443 [proxy]");
        assert!(!out.contains("240e:960"), "{out}");
        // dial 行含节点地址，敏感行全掩 IP；普通行只掩私网
        let out = super::redact_core_line("dial 8.8.8.8:53 via 10.0.0.5 ok");
        assert!(!out.contains("8.8.8.8") && !out.contains("10.0.0.5"), "{out}");
        let out = super::redact_core_line("dns upstream 8.8.8.8 via 10.0.0.5 ok");
        assert!(out.contains("8.8.8.8") && !out.contains("10.0.0.5"), "{out}");
        // sing-box connection to 行掩域名保留标签
        let out = super::redact_core_line("INFO outbound/vless[proxy]: outbound connection to hidden.example.com:443");
        assert!(!out.contains("hidden.example.com") && out.contains("[proxy]"), "{out}");
    }

    #[test]
    fn host_whitelist_blocks_rebinding() {
        use axum::http::{header, HeaderMap, HeaderValue};
        let mk = |h: &str| {
            let mut m = HeaderMap::new();
            m.insert(header::HOST, HeaderValue::from_str(h).unwrap());
            m
        };
        assert!(super::host_allowed(&mk("127.0.0.1:1949"), "127.0.0.1:1949"));
        assert!(super::host_allowed(&mk("localhost:1949"), "127.0.0.1:1949"));
        assert!(super::host_allowed(&mk("[::1]:1949"), "127.0.0.1:1949"));
        assert!(super::host_allowed(&mk("192.168.1.5:1949"), "0.0.0.0:1949"));
        assert!(!super::host_allowed(&mk("192.168.1.5:1949"), "127.0.0.1:1949"));
        assert!(super::host_allowed(&mk("192.168.1.5:1949"), "192.168.1.5:1949"));
        assert!(!super::host_allowed(&mk("evil.example.com:1949"), "127.0.0.1:1949"));
        assert!(!super::host_allowed(&mk("evil.example.com"), "127.0.0.1:1949"));
    }

    #[test]
    fn login_lockout_and_origin_check() {
        use std::collections::HashMap;
        use std::net::IpAddr;
        let ip: IpAddr = "192.168.1.9".parse().unwrap();
        let mut map: super::LoginAttempts = HashMap::new();
        for _ in 0..4 {
            assert!(super::register_login_failure(&mut map, ip, 1000).is_none());
        }
        assert_eq!(super::register_login_failure(&mut map, ip, 1000), Some(60));
        assert_eq!(super::login_locked_remaining(&map, ip, 1030), Some(30));
        assert_eq!(super::login_locked_remaining(&map, ip, 1061), None);
        // 剪枝：锁定过期且 1 小时无失败的条目被删；锁定中的保留
        let ip2: IpAddr = "192.168.1.10".parse().unwrap();
        map.insert(ip2, (9, 2000, 1000));
        super::prune_login_attempts(&mut map, 1500);
        assert!(map.contains_key(&ip2), "锁定中的条目应保留");
        assert!(map.contains_key(&ip), "最近 1 小时内失败过的条目应保留");
        super::prune_login_attempts(&mut map, 5000);
        assert!(!map.contains_key(&ip), "过期且久未失败的条目应被剪枝");
        assert!(!map.contains_key(&ip2), "锁定过期且久未失败的条目应被剪枝");
        // token 淘汰绝不淘汰刚签发的
        let mut tokens: HashMap<String, String> = (0..25).map(|i| (format!("tok{i}"), "u".to_string())).collect();
        let mut order: Vec<String> = (0..25).map(|i| format!("tok{i}")).collect();
        super::evict_old_tokens(&mut tokens, &mut order, "tok7", 20);
        assert_eq!(tokens.len(), 20);
        assert!(tokens.contains_key("tok7"), "刚签发的 token 不能被淘汰");
        assert!(!tokens.contains_key("tok0"), "应淘汰最旧的 tok0");
        // Origin/Host 一致性
        let mut h = axum::http::HeaderMap::new();
        h.insert(axum::http::header::HOST, "127.0.0.1:1949".parse().unwrap());
        assert!(super::origin_host_ok(&h)); // 无 Origin 放行
        h.insert(axum::http::header::ORIGIN, "http://127.0.0.1:1949".parse().unwrap());
        assert!(super::origin_host_ok(&h));
        h.insert(axum::http::header::ORIGIN, "http://evil.example.com".parse().unwrap());
        assert!(!super::origin_host_ok(&h));
        h.insert(axum::http::header::ORIGIN, "null".parse().unwrap());
        assert!(!super::origin_host_ok(&h));
    }

    /// 3.0.5 真机死锁回归：routes_value 曾持 state 锁跨 await 调
    /// proxy_route_args（内部再锁 state）自死锁，页面一打开更新页
    /// /api/net 就把 state 锁死、全站接口挂起、安装健康检查误报失败。
    /// 本测试要求 routes_value 在时限内返回，且其后 state 锁仍可用。
    #[tokio::test]
    async fn routes_value_no_state_deadlock() {
        let app = super::build_app(hapfq_core::state::State::new(), "127.0.0.1:0".to_string(), false);
        let v = tokio::time::timeout(std::time::Duration::from_secs(5), super::routes_value(&app))
            .await
            .expect("routes_value 应在 5 秒内返回（state 自死锁回归）");
        assert!(v.get("routes").is_some(), "routes_value 应返回 routes");
        let mode = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            app.state.lock().await.setting.normalized_download_route_mode()
        })
        .await
        .expect("routes_value 返回后 state 锁应可用");
        assert_eq!(mode, "auto");
    }

    #[tokio::test]
    async fn wait_restart_ready_waits_for_starting_to_settle() {
        let app = super::build_app(hapfq_core::state::State::new(), "127.0.0.1:0".to_string(), false);
        *app.starting.lock().await = 1;
        let app2 = app.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            *app2.starting.lock().await = 0;
        });
        super::wait_restart_ready(&app, std::time::Duration::from_secs(5))
            .await
            .expect("starting 收尾后应放行重启");
        *app.starting.lock().await = 1;
        let err = super::wait_restart_ready(&app, std::time::Duration::from_millis(300))
            .await
            .expect_err("starting 不收尾应超时报错");
        assert!(err.contains("核心正在启动中"), "超时文案应指明核心启动中: {err}");
    }
}
