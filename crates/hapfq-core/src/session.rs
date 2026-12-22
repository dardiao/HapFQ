//! 登录会话元数据与会话管理（2.6.4）：登录时记录 UA/IP/时间，
//! 供「管理会话」列出各设备会话并单个注销。
//! 鉴权真相仍是 State.token_hashes（token SHA-256 -> 用户名）；
//! 本模块只维护与之平行的元数据表 session_meta（键同为 token 哈希），
//! 对外会话 ID 即 token 哈希本身（不可逆推 token、不可猜测）。

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// 单个登录会话的元数据（键 = token SHA-256 hex）
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SessionMeta {
    pub username: String,
    /// 登录来源 IP（局域网访问记局域网 IP）
    #[serde(default)]
    pub ip: String,
    /// 登录时 User-Agent 原文（展示时解析）
    #[serde(default)]
    pub ua: String,
    /// 登录来源面（3.0.4）：window=应用窗口 / browser=浏览器；
    /// 空 = 3.0.4 前旧会话（展示时按 UA 标记回退判定）
    #[serde(default)]
    pub surface: String,
    /// 登录时间 unix 秒；0 = 2.6.4 前的旧会话（未知）
    #[serde(default)]
    pub created_at: i64,
    /// 最近活跃 unix 秒（鉴权请求节流更新）
    #[serde(default)]
    pub last_seen: i64,
}

/// UA 解析结果（展示用）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UaInfo {
    /// macOS / Windows / Linux / iOS / Android / 其他 / 未知设备
    pub os: String,
    /// 电脑 / 手机 / 平板 / 其他
    pub device: String,
    /// Safari / Chrome / Edge / Firefox / 应用窗口 / 其他浏览器 / 未知
    pub browser: String,
}

/// 解析 User-Agent：只做展示级粗分，不追求完备。
/// 空 UA（旧会话）-> 未知设备。
pub fn parse_ua(ua: &str) -> UaInfo {
    let u = ua.trim();
    if u.is_empty() {
        return UaInfo { os: "未知设备".into(), device: "其他".into(), browser: "未知".into() };
    }
    let lower = u.to_ascii_lowercase();
    // 系统与设备：先判移动端（iPhone/iPad 的 UA 也含 Mac OS X 字样）
    let (os, device) = if lower.contains("iphone") {
        ("iOS", "手机")
    } else if lower.contains("ipad") {
        ("iOS", "平板")
    } else if lower.contains("android") {
        if lower.contains("mobile") { ("Android", "手机") } else { ("Android", "平板") }
    } else if lower.contains("windows") {
        ("Windows", "电脑")
    } else if lower.contains("macintosh") || lower.contains("mac os x") {
        ("macOS", "电脑")
    } else if lower.contains("linux") {
        ("Linux", "电脑")
    } else {
        ("其他", "其他")
    };
    // 浏览器：应用窗口标记最先判（3.0.4）——应用窗口 UA 形如
    // 系统 webview UA + HapFQAppWindow/1 后缀（见 tray::APP_WINDOW_UA_MARKER），
    // 若按 Safari/Chrome 归类，会话列表会把应用窗口误标成浏览器
    let browser = if lower.contains("hapfqappwindow/") {
        "应用窗口"
    } else if lower.contains("edg/") || lower.contains("edga/") || lower.contains("edgios/") {
        "Edge"
    } else if lower.contains("opr/") || lower.contains("opera") {
        "Opera"
    } else if lower.contains("firefox/") || lower.contains("fxios/") {
        "Firefox"
    } else if lower.contains("crios/") || lower.contains("chrome/") {
        "Chrome"
    } else if lower.contains("safari/") {
        "Safari"
    } else {
        "其他浏览器"
    };
    UaInfo { os: os.into(), device: device.into(), browser: browser.into() }
}

/// 登录来源面判定（3.0.4 纯函数）：应用窗口标记（UA 专属标记或
/// X-HapFQ-Surface: window 头）任一命中为 window，否则 browser。
/// 与严格互斥的 has_app_marker 同口径，避免两处判定漂移。
pub fn session_surface(user_agent: Option<&str>, surface_header: Option<&str>) -> &'static str {
    if crate::tray::has_app_marker(user_agent, surface_header) {
        "window"
    } else {
        "browser"
    }
}

/// 会话来源展示标签（3.0.4 纯函数）：应用窗口会话显示「应用窗口」，
/// 不再落到未知/其他浏览器。surface 为空（旧会话）时按 UA 标记回退。
pub fn session_source_label(surface: &str, ua: &str) -> UaInfo {
    if surface == "window" || ua.contains(crate::tray::APP_WINDOW_UA_MARKER) {
        return UaInfo { os: "本机".into(), device: "电脑".into(), browser: "应用窗口".into() };
    }
    parse_ua(ua)
}

/// 登录成功时登记会话元数据（含来源面，3.0.4）
pub fn record_login(meta: &mut HashMap<String, SessionMeta>, hash: &str, username: &str, ip: &str, ua: &str, surface: &str, now: i64) {
    meta.insert(
        hash.to_string(),
        SessionMeta { username: username.into(), ip: ip.into(), ua: ua.into(), surface: surface.into(), created_at: now, last_seen: now },
    );
}

/// 鉴权请求时更新最近活跃：节流（距上次不足 throttle_secs 不写，避免写放大）。
/// 旧会话（无元数据）首次请求回填当前 UA/IP（created_at 保持 0=未知）。
/// 返回是否有变更（调用方据此决定是否落盘）。
pub fn touch_session(
    meta: &mut HashMap<String, SessionMeta>,
    hash: &str,
    username: &str,
    ip: &str,
    ua: &str,
    surface: &str,
    now: i64,
    throttle_secs: i64,
) -> bool {
    match meta.get_mut(hash) {
        Some(m) => {
            // 旧会话 surface 为空时顺带回填（3.0.4），不单独触发落盘节流外写入
            let backfill = m.surface.is_empty() && !surface.is_empty();
            if now - m.last_seen >= throttle_secs {
                m.last_seen = now;
                if m.ip != ip {
                    m.ip = ip.into();
                }
                if backfill {
                    m.surface = surface.into();
                }
                true
            } else if backfill {
                m.surface = surface.into();
                true
            } else {
                false
            }
        }
        None => {
            meta.insert(
                hash.to_string(),
                SessionMeta { username: username.into(), ip: ip.into(), ua: ua.into(), surface: surface.into(), created_at: 0, last_seen: now },
            );
            true
        }
    }
}

/// 会话是否过期（3.0.5 纯函数）：两道期限任一命中即过期。
/// - ttl_days <= 0：永不过期（恒 false，闲置期限也不生效）；
/// - 绝对过期：基准 = created_at（>0 时）否则 last_seen；基准 >0 且
///   now - 基准 > ttl_days 天 → 过期；
/// - 闲置过期：last_seen >0 且 now - last_seen > 7 天 → 过期；
/// - 基准与 last_seen 皆 0（旧会话无时间信息）：不过期。
pub fn session_expired(meta: &SessionMeta, now: i64, ttl_days: i64) -> bool {
    if ttl_days <= 0 {
        return false;
    }
    let base = if meta.created_at > 0 { meta.created_at } else { meta.last_seen };
    if base > 0 && now - base > ttl_days * 86400 {
        return true;
    }
    if meta.last_seen > 0 && now - meta.last_seen > 7 * 86400 {
        return true;
    }
    false
}

/// 清理元数据中已不在 token 表里的残留（淘汰/注销后调用）
pub fn prune_session_meta(meta: &mut HashMap<String, SessionMeta>, token_hashes: &HashMap<String, String>) {
    meta.retain(|k, _| token_hashes.contains_key(k));
}

/// 会话列表视图（对外，不含 token 原文；id 为 token 哈希）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionView {
    pub id: String,
    pub os: String,
    pub device: String,
    pub browser: String,
    /// 来源面：window=应用窗口 / browser=浏览器（旧会话按 UA 回退）
    pub surface: String,
    pub ip: String,
    pub created_at: i64,
    pub last_seen: i64,
    pub current: bool,
}

/// 列出某账号的全部会话：当前会话置顶，其余按最近活跃倒序。
/// 无元数据的旧会话以「未知设备」呈现（IP 空、时间 0）。
pub fn list_sessions(
    token_hashes: &HashMap<String, String>,
    meta: &HashMap<String, SessionMeta>,
    username: &str,
    current_hash: &str,
) -> Vec<SessionView> {
    let mut out: Vec<SessionView> = token_hashes
        .iter()
        .filter(|(_, u)| u.as_str() == username)
        .map(|(hash, _)| {
            let m = meta.get(hash);
            let raw_ua = m.map(|m| m.ua.as_str()).unwrap_or("");
            let stored_surface = m.map(|m| m.surface.as_str()).unwrap_or("");
            let ua = session_source_label(stored_surface, raw_ua);
            let surface = if ua.browser == "应用窗口" { "window".to_string() } else { "browser".to_string() };
            SessionView {
                id: hash.clone(),
                os: ua.os,
                device: ua.device,
                browser: ua.browser,
                surface,
                ip: m.map(|m| m.ip.clone()).unwrap_or_default(),
                created_at: m.map(|m| m.created_at).unwrap_or(0),
                last_seen: m.map(|m| m.last_seen).unwrap_or(0),
                current: hash == current_hash,
            }
        })
        .collect();
    out.sort_by(|a, b| b.current.cmp(&a.current).then(b.last_seen.cmp(&a.last_seen)).then(a.id.cmp(&b.id)));
    out
}

/// 注销单个会话：只能注销自己账号的会话（越权/不存在返回 false）。
/// 成功时同步清理 token 表、签发顺序与元数据。
pub fn revoke_session(
    token_hashes: &mut HashMap<String, String>,
    token_order: &mut Vec<String>,
    meta: &mut HashMap<String, SessionMeta>,
    id: &str,
    username: &str,
) -> bool {
    match token_hashes.get(id) {
        Some(u) if u == username => {}
        _ => return false,
    }
    token_hashes.remove(id);
    token_order.retain(|k| k != id);
    meta.remove(id);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ua_parse_samples() {
        // macOS Safari
        let m = parse_ua("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15");
        assert_eq!((m.os.as_str(), m.device.as_str(), m.browser.as_str()), ("macOS", "电脑", "Safari"));
        // Windows Edge（含 Chrome 字样须判 Edge）
        let w = parse_ua("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.0.0");
        assert_eq!((w.os.as_str(), w.device.as_str(), w.browser.as_str()), ("Windows", "电脑", "Edge"));
        // iPhone Safari（含 Mac OS X 字样须先判 iOS）
        let i = parse_ua("Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1");
        assert_eq!((i.os.as_str(), i.device.as_str(), i.browser.as_str()), ("iOS", "手机", "Safari"));
        // Android Chrome
        let a = parse_ua("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36");
        assert_eq!((a.os.as_str(), a.device.as_str(), a.browser.as_str()), ("Android", "手机", "Chrome"));
        // 空 UA -> 未知设备
        assert_eq!(parse_ua("").os, "未知设备");
        // 应用窗口（3.0.4）：带 HapFQAppWindow/1 标记的 UA 标「应用窗口」，
        // 系统仍按 UA 本体判（WKWebView 含 Macintosh、WebView2 含 Windows），
        // 不得误标 Safari/Chrome；兜底 UA（无系统字样）系统为其他、浏览器仍应用窗口
        let aw = parse_ua("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) HapFQAppWindow/1");
        assert_eq!((aw.os.as_str(), aw.browser.as_str()), ("macOS", "应用窗口"));
        let aw_win = parse_ua("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 HapFQAppWindow/1");
        assert_eq!((aw_win.os.as_str(), aw_win.browser.as_str()), ("Windows", "应用窗口"));
        assert_eq!(parse_ua(crate::tray::APP_WINDOW_USER_AGENT).browser, "应用窗口");
    }

    #[test]
    fn app_window_session_labelled_in_list() {
        // 应用窗口登录的会话在管理会话列表里显示「应用窗口」，不再是未知/浏览器
        let mut tokens = HashMap::new();
        tokens.insert("hash-app".to_string(), "u".to_string());
        let mut meta = HashMap::new();
        record_login(&mut meta, "hash-app", "u", "127.0.0.1", crate::tray::APP_WINDOW_USER_AGENT, "window", 3000);
        let list = list_sessions(&tokens, &meta, "u", "hash-app");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].browser, "应用窗口");
        assert!(list[0].current);
    }

    fn fixture() -> (HashMap<String, String>, Vec<String>, HashMap<String, SessionMeta>) {
        let mut tokens = HashMap::new();
        tokens.insert("hash-mac".to_string(), "u".to_string());
        tokens.insert("hash-phone".to_string(), "u".to_string());
        tokens.insert("hash-other".to_string(), "other".to_string());
        let order = vec!["hash-mac".into(), "hash-phone".into(), "hash-other".into()];
        let mut meta = HashMap::new();
        record_login(&mut meta, "hash-mac", "u", "127.0.0.1", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15", "browser", 1000);
        record_login(&mut meta, "hash-phone", "u", "192.168.1.9", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1", "browser", 2000);
        (tokens, order, meta)
    }

    #[test]
    fn list_marks_current_and_scopes_user() {
        let (tokens, _order, meta) = fixture();
        let list = list_sessions(&tokens, &meta, "u", "hash-mac");
        assert_eq!(list.len(), 2, "只列自己的会话");
        assert!(list[0].current && list[0].id == "hash-mac", "当前会话置顶");
        assert_eq!(list[0].os, "macOS");
        assert_eq!(list[1].os, "iOS");
        assert_eq!(list[1].ip, "192.168.1.9");
    }

    #[test]
    fn list_legacy_session_unknown_device() {
        let (tokens, _order, _meta) = fixture();
        let list = list_sessions(&tokens, &HashMap::new(), "u", "hash-mac");
        assert_eq!(list.len(), 2);
        assert!(list.iter().all(|s| s.os == "未知设备" && s.created_at == 0));
    }

    #[test]
    fn revoke_single_and_reject_foreign() {
        let (mut tokens, mut order, mut meta) = fixture();
        // 越权：注销他人会话拒绝且不动表
        assert!(!revoke_session(&mut tokens, &mut order, &mut meta, "hash-other", "u"));
        assert!(tokens.contains_key("hash-other"));
        // 不存在拒绝
        assert!(!revoke_session(&mut tokens, &mut order, &mut meta, "nope", "u"));
        // 注销自己的手机会话：三表同步清理，本机会话不受影响
        assert!(revoke_session(&mut tokens, &mut order, &mut meta, "hash-phone", "u"));
        assert!(!tokens.contains_key("hash-phone") && !meta.contains_key("hash-phone") && !order.iter().any(|k| k == "hash-phone"));
        assert!(tokens.contains_key("hash-mac"));
    }

    #[test]
    fn surface_and_source_label() {
        // 来源面判定：UA 标记 / surface 头任一命中为应用窗口
        assert_eq!(session_surface(Some(crate::tray::APP_WINDOW_USER_AGENT), None), "window");
        assert_eq!(session_surface(Some("Mozilla/5.0"), Some("window")), "window");
        assert_eq!(session_surface(Some("Mozilla/5.0"), None), "browser");
        assert_eq!(session_surface(None, Some("browser")), "browser");
        // 应用窗口会话标签：surface 记录优先，旧会话（空）按 UA 标记回退
        let w = session_source_label("window", crate::tray::APP_WINDOW_USER_AGENT);
        assert_eq!((w.os.as_str(), w.device.as_str(), w.browser.as_str()), ("本机", "电脑", "应用窗口"));
        let legacy = session_source_label("", crate::tray::APP_WINDOW_USER_AGENT);
        assert_eq!(legacy.browser, "应用窗口");
        // 浏览器会话保持原 UA 解析
        let b = session_source_label("browser", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15");
        assert_eq!(b.browser, "Safari");
        // 列表层：应用窗口会话 browser=应用窗口、surface=window
        let mut tokens = HashMap::new();
        tokens.insert("hash-win".to_string(), "u".to_string());
        let mut meta = HashMap::new();
        record_login(&mut meta, "hash-win", "u", "127.0.0.1", crate::tray::APP_WINDOW_USER_AGENT, "window", 3000);
        let list = list_sessions(&tokens, &meta, "u", "hash-win");
        assert_eq!(list[0].browser, "应用窗口");
        assert_eq!(list[0].surface, "window");
    }

    #[test]
    fn session_expired_branches() {
        let day = 86400i64;
        let now = 100 * day;
        let mk = |created_at: i64, last_seen: i64| SessionMeta { created_at, last_seen, ..Default::default() };
        // ttl<=0 永不过期（绝对与闲置都不生效）
        assert!(!session_expired(&mk(now - 1000 * day, now - 1000 * day), now, 0));
        assert!(!session_expired(&mk(now - 1000 * day, now - 1000 * day), now, -1));
        // 绝对过期：created_at 基准超过 ttl（即使最近活跃也过期）
        assert!(session_expired(&mk(now - 31 * day, now - day), now, 30));
        assert!(!session_expired(&mk(now - 30 * day, now - day), now, 30), "恰满 30 天未超过");
        assert!(session_expired(&mk(now - 30 * day - 1, now), now, 30));
        // 闲置过期：last_seen 超过 7 天（绝对期限未到也过期）
        assert!(session_expired(&mk(now - 10 * day, now - 8 * day), now, 30));
        assert!(!session_expired(&mk(now - 10 * day, now - 7 * day), now, 30), "恰满 7 天未超过");
        assert!(session_expired(&mk(now - 10 * day, now - 7 * day - 1), now, 30));
        // created_at=0（旧会话回填）：绝对基准回退 last_seen
        assert!(session_expired(&mk(0, now - 31 * day), now, 30));
        assert!(!session_expired(&mk(0, now - day), now, 30));
        // 基准与 last_seen 皆 0：无时间信息，不过期
        assert!(!session_expired(&mk(0, 0), now, 30));
        // 活跃会话不过期
        assert!(!session_expired(&mk(now - day, now - 60), now, 30));
    }

    #[test]
    fn touch_throttles_and_backfills() {
        let mut meta = HashMap::new();
        // 旧会话首次请求回填（created_at=0）
        assert!(touch_session(&mut meta, "h", "u", "127.0.0.1", "UA", "browser", 1000, 300));
        assert_eq!(meta["h"].created_at, 0);
        // 节流窗内不写
        assert!(!touch_session(&mut meta, "h", "u", "127.0.0.1", "UA", "browser", 1100, 300));
        assert_eq!(meta["h"].last_seen, 1000);
        // 过窗更新活跃与 IP
        assert!(touch_session(&mut meta, "h", "u", "192.168.1.2", "UA", "browser", 1300, 300));
        assert_eq!(meta["h"].last_seen, 1300);
        assert_eq!(meta["h"].ip, "192.168.1.2");
    }
}
