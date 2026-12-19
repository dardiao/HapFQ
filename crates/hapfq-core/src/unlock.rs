//! 流媒体解锁检测：Netflix / Disney+ / ChatGPT / YouTube Premium。
//!
//! 判定端点（业界通行做法，2026-12-18 在 VM 直连实测过响应形态）：
//! - Netflix：GET https://www.netflix.com/title/70143836 —— 200 完整解锁
//!   （地区取页面 `"country":"XX"`）、404 仅自制剧、403 未解锁。
//! - Disney+：GET https://www.disneyplus.com/ —— 最终 URL 含 unavailable
//!   为未解锁；页面配置含 `"region":"xx"` 为可用地区。
//! - ChatGPT：GET https://api.openai.com/v1/models —— 401 可用、403 地区
//!   不支持；地区取 https://chatgpt.com/cdn-cgi/trace 的 loc=XX。
//! - YouTube Premium：GET https://www.youtube.com/premium —— 页面含
//!   「not available」类文案为未开通；地区取 `"gl":"XX"`。
//!
//! 请求失败/超时一律记 error（检测失败），绝不误判成未解锁。
//! 判定解析是纯函数（parse_*），单测用固定响应夹具覆盖。

use serde::{Deserialize, Serialize};
use std::time::Duration;

/// 单项服务的解锁状态：ok 可用 / partial 部分（如 Netflix 仅自制剧）/
/// blocked 未解锁 / error 检测失败（网络或核心问题，不代表未解锁）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceUnlock {
    pub state: String,
    /// 地区代码（大写两字母，如 US/JP/HK），未知为空
    #[serde(default)]
    pub region: String,
    /// 给人看的说明（如「仅自制剧」「地区不支持」）
    #[serde(default)]
    pub detail: String,
}

impl ServiceUnlock {
    pub fn error(detail: impl Into<String>) -> Self {
        Self { state: "error".into(), region: String::new(), detail: detail.into() }
    }
    fn ok(region: &str) -> Self {
        Self { state: "ok".into(), region: region.to_string(), detail: String::new() }
    }
    fn blocked(detail: &str, region: &str) -> Self {
        Self { state: "blocked".into(), region: region.to_string(), detail: detail.into() }
    }
}

/// 四项解锁检测结果（按节点 identity_key 缓存于 State）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlockResult {
    /// 检测时间（unix 秒）
    pub checked_at: i64,
    pub netflix: ServiceUnlock,
    pub disney: ServiceUnlock,
    pub chatgpt: ServiceUnlock,
    pub youtube: ServiceUnlock,
}

impl UnlockResult {
    pub fn to_json(&self) -> serde_json::Value {
        let s = |v: &ServiceUnlock| serde_json::json!({"state": v.state, "region": v.region, "detail": v.detail});
        serde_json::json!({
            "checkedAt": self.checked_at,
            "netflix": s(&self.netflix),
            "disney": s(&self.disney),
            "chatgpt": s(&self.chatgpt),
            "youtube": s(&self.youtube),
        })
    }
    /// 一行摘要（toast 用）：如「Netflix ✓ US · Disney+ ✓ US · ChatGPT ✓ US · YouTube ✓ US」
    pub fn summary(&self) -> String {
        let one = |name: &str, v: &ServiceUnlock| -> String {
            let mark = match v.state.as_str() {
                "ok" => "✓",
                "partial" => "△",
                "blocked" => "✗",
                _ => "?",
            };
            if v.region.is_empty() {
                format!("{name} {mark}")
            } else {
                format!("{name} {mark} {}", v.region)
            }
        };
        format!(
            "{} · {} · {} · {}",
            one("Netflix", &self.netflix),
            one("Disney+", &self.disney),
            one("ChatGPT", &self.chatgpt),
            one("YouTube", &self.youtube)
        )
    }
}

/// 在文本中找 `"key":"XX"` 形态的地区码（取两个字母并大写；
/// Disney 的 region 值是小写 "us"，Netflix/YouTube 是大写）。
fn find_region_code(body: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let mut from = 0;
    while let Some(pos) = body[from..].find(&pat) {
        let start = from + pos + pat.len();
        let code: String = body[start..].chars().take(2).collect();
        if code.len() == 2 && code.chars().all(|c| c.is_ascii_alphabetic()) {
            return Some(code.to_ascii_uppercase());
        }
        from = start;
    }
    None
}

/// Netflix 判定：200 完整解锁、404 仅自制剧、403 未解锁。
pub fn parse_netflix(status: u16, body: &str) -> ServiceUnlock {
    match status {
        200 => ServiceUnlock::ok(&find_region_code(body, "country").unwrap_or_default()),
        404 => ServiceUnlock { state: "partial".into(), region: String::new(), detail: "仅自制剧".into() },
        403 => ServiceUnlock::blocked("未解锁", ""),
        _ => ServiceUnlock::error(format!("Netflix 返回 HTTP {status}")),
    }
}

/// Disney+ 判定：最终 URL 含 unavailable 为未解锁；页面 `"region":"xx"`
/// 为可用地区（页面 JS 里有 "unavailable" 字样，不能按正文判）。
pub fn parse_disney(final_url: &str, status: u16, body: &str) -> ServiceUnlock {
    if final_url.to_ascii_lowercase().contains("unavailable") {
        return ServiceUnlock::blocked("该地区未开通", "");
    }
    if status != 200 {
        return ServiceUnlock::error(format!("Disney+ 返回 HTTP {status}"));
    }
    if let Some(region) = find_region_code(body, "region") {
        return ServiceUnlock::ok(&region);
    }
    if let Some(region) = find_region_code(body, "location") {
        return ServiceUnlock::ok(&region);
    }
    // 200 且未跳转 unavailable：可用但地区未知
    ServiceUnlock::ok("")
}

/// ChatGPT 判定：models 接口 401 可用、403 地区不支持；地区取 trace 的 loc。
pub fn parse_chatgpt(models_status: Option<u16>, trace_body: Option<&str>) -> ServiceUnlock {
    let region = trace_body
        .and_then(|t| t.lines().find_map(|l| l.trim().strip_prefix("loc=")))
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| s.len() == 2 && s.chars().all(|c| c.is_ascii_uppercase()))
        .unwrap_or_default();
    match models_status {
        Some(401) => ServiceUnlock::ok(&region),
        Some(403) => ServiceUnlock::blocked("地区不支持", &region),
        Some(s) => ServiceUnlock::error(format!("ChatGPT 接口返回 HTTP {s}")),
        None => ServiceUnlock::error("ChatGPT 接口请求失败"),
    }
}

/// YouTube Premium 判定：先查未开通文案，再取 `"gl":"XX"` 地区。
pub fn parse_youtube(status: u16, body: &str) -> ServiceUnlock {
    if status != 200 {
        return ServiceUnlock::error(format!("YouTube 返回 HTTP {status}"));
    }
    let lower = body.to_ascii_lowercase();
    let region = find_region_code(body, "gl").unwrap_or_default();
    let blocked_markers = [
        "not available in your country",
        "isn't available in your country",
        "premium is not available",
        "not available in your region",
    ];
    if blocked_markers.iter().any(|m| lower.contains(m)) {
        return ServiceUnlock::blocked("该地区未开通 Premium", &region);
    }
    if !region.is_empty() {
        return ServiceUnlock::ok(&region);
    }
    ServiceUnlock::error("YouTube 页面未解析到地区")
}

const UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
/// 单请求正文读取上限（地区标记都在页面前部，4MB 足够且防爆内存）
const BODY_CAP: usize = 4 * 1024 * 1024;

fn build_client(socks_port: Option<u16>, timeout: Duration) -> Result<reqwest::Client, String> {
    let mut b = reqwest::Client::builder()
        .user_agent(UA)
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(8))
        .no_proxy();
    if let Some(port) = socks_port {
        let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}")).map_err(|e| e.to_string())?;
        b = b.proxy(proxy);
    }
    b.build().map_err(|e| e.to_string())
}

/// 发请求并读正文（截断到 BODY_CAP）：返回 (状态码, 最终 URL, 正文)。
async fn fetch_capped(client: &reqwest::Client, url: &str) -> Result<(u16, String, String), String> {
    let mut resp = client
        .get(url)
        .header("Accept-Language", "en-US,en;q=0.9")
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                "请求超时".to_string()
            } else {
                // 带上来源链：区分连不上代理口 / TLS 失败 / 连接被重置，方便定位
                let mut chain = e.to_string();
                let mut src = std::error::Error::source(&e);
                while let Some(s) = src {
                    chain.push_str(&format!(" <- {s}"));
                    src = s.source();
                }
                format!("请求失败: {chain}")
            }
        })?;
    let status = resp.status().as_u16();
    let final_url = resp.url().to_string();
    let mut body: Vec<u8> = Vec::new();
    while body.len() < BODY_CAP {
        match resp.chunk().await {
            Ok(Some(chunk)) => body.extend_from_slice(&chunk),
            _ => break,
        }
    }
    Ok((status, final_url, String::from_utf8_lossy(&body).into_owned()))
}

async fn check_netflix(client: &reqwest::Client) -> ServiceUnlock {
    match fetch_capped(client, "https://www.netflix.com/title/70143836").await {
        Ok((status, _, body)) => parse_netflix(status, &body),
        Err(e) => ServiceUnlock::error(e),
    }
}

async fn check_disney(client: &reqwest::Client) -> ServiceUnlock {
    match fetch_capped(client, "https://www.disneyplus.com/").await {
        Ok((status, url, body)) => parse_disney(&url, status, &body),
        Err(e) => ServiceUnlock::error(e),
    }
}

async fn check_chatgpt(client: &reqwest::Client) -> ServiceUnlock {
    let models = fetch_capped(client, "https://api.openai.com/v1/models").await;
    let trace = fetch_capped(client, "https://chatgpt.com/cdn-cgi/trace").await.ok().map(|(_, _, b)| b);
    match models {
        Ok((s, _, _)) => parse_chatgpt(Some(s), trace.as_deref()),
        Err(e) => ServiceUnlock::error(format!("ChatGPT 接口请求失败: {e}")),
    }
}

async fn check_youtube(client: &reqwest::Client) -> ServiceUnlock {
    match fetch_capped(client, "https://www.youtube.com/premium").await {
        Ok((status, _, body)) => parse_youtube(status, &body),
        Err(e) => ServiceUnlock::error(e),
    }
}

/// 经指定 SOCKS 口（None = 直连）并行检测四项；单请求超时 timeout，
/// 四项并行故总时长约等于最慢一项。checked_at 由调用方时间填充。
pub async fn check_unlock(socks_port: Option<u16>, timeout: Duration, now: i64) -> Result<UnlockResult, String> {
    let client = build_client(socks_port, timeout)?;
    let (netflix, disney, chatgpt, youtube) = tokio::join!(
        check_netflix(&client),
        check_disney(&client),
        check_chatgpt(&client),
        check_youtube(&client)
    );
    Ok(UnlockResult { checked_at: now, netflix, disney, chatgpt, youtube })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netflix_fixtures() {
        let body = r#"{"country":"US","x":1}"#;
        let r = parse_netflix(200, body);
        assert_eq!((r.state.as_str(), r.region.as_str()), ("ok", "US"));
        assert_eq!(parse_netflix(404, "").state, "partial");
        assert_eq!(parse_netflix(403, "").state, "blocked");
        assert_eq!(parse_netflix(500, "").state, "error");
        // 200 但无地区标记：可用、地区未知
        let r = parse_netflix(200, "<html></html>");
        assert_eq!((r.state.as_str(), r.region.as_str()), ("ok", ""));
    }

    #[test]
    fn disney_fixtures() {
        let body = r#"{"location":"US","pageId":"welcome","region":"us"}"#;
        // region 值是小写时 find_region_code 要求大写：回退 location 大写
        let r = parse_disney("https://www.disneyplus.com/welcome", 200, body);
        assert_eq!((r.state.as_str(), r.region.as_str()), ("ok", "US"));
        let r = parse_disney("https://www.disneyplus.com/unavailable", 200, body);
        assert_eq!(r.state, "blocked");
        assert_eq!(parse_disney("https://www.disneyplus.com/", 503, "").state, "error");
        // 200 无地区标记：可用地区未知（正文里有 unavailable 字样也不误判）
        let r = parse_disney("https://www.disneyplus.com/", 200, "some unavailable js text");
        assert_eq!(r.state, "ok");
    }

    #[test]
    fn chatgpt_fixtures() {
        let trace = "fl=1\nh=chatgpt.com\nloc=JP\n";
        let r = parse_chatgpt(Some(401), Some(trace));
        assert_eq!((r.state.as_str(), r.region.as_str()), ("ok", "JP"));
        let r = parse_chatgpt(Some(403), Some("loc=CN\n"));
        assert_eq!((r.state.as_str(), r.region.as_str()), ("blocked", "CN"));
        assert_eq!(parse_chatgpt(None, None).state, "error");
        assert_eq!(parse_chatgpt(Some(200), None).state, "error");
    }

    #[test]
    fn youtube_fixtures() {
        let body = r#"{"INNERTUBE_CONTEXT":{"gl":"US","hl":"en"}}"#;
        let r = parse_youtube(200, body);
        assert_eq!((r.state.as_str(), r.region.as_str()), ("ok", "US"));
        let blocked = r#"{"gl":"CN"} YouTube Premium is not available in your country"#;
        let r = parse_youtube(200, blocked);
        assert_eq!((r.state.as_str(), r.region.as_str()), ("blocked", "CN"));
        assert_eq!(parse_youtube(200, "<html>no markers</html>").state, "error");
        assert_eq!(parse_youtube(302, "").state, "error");
    }

    #[test]
    fn summary_shape() {
        let r = UnlockResult {
            checked_at: 1,
            netflix: ServiceUnlock::ok("US"),
            disney: ServiceUnlock::blocked("x", ""),
            chatgpt: ServiceUnlock::ok("JP"),
            youtube: ServiceUnlock::error("x"),
        };
        assert_eq!(r.summary(), "Netflix ✓ US · Disney+ ✗ · ChatGPT ✓ JP · YouTube ?");
    }
}
