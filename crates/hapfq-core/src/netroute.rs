//! 守护自身请求的网络路线纯逻辑：GitHub 加速镜像改写、应用内代理
//! （自动/直连/手动）路线选择、代理 URL 拼装与 curl 参数。
//! 守护进程（hapfq-server）负责实际请求，这里只放可单测的判定。

/// 可走镜像加速的 GitHub 下载主机：文件下载走 github.com（Release 资产）
/// 与 raw.githubusercontent.com（规则集/GFWList 原始文件）。
/// api.github.com 是 API 检查，镜像一般只加速文件下载，不改写。
const MIRRORABLE_HOSTS: [&str; 2] = ["github.com", "raw.githubusercontent.com"];

/// URL 的主机名（小写，剥端口与用户信息）；解析不出返回空串。
fn url_host(url: &str) -> String {
    let Some((_, rest)) = url.split_once("://") else { return String::new() };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or("");
    // IPv6 字面量 [::1]:8080
    let host = if let Some(end) = authority.find(']') {
        &authority[..=end]
    } else {
        authority.split(':').next().unwrap_or("")
    };
    host.trim_matches(['[', ']']).to_ascii_lowercase()
}

/// 该 URL 是否属于可镜像的 GitHub 文件下载（仅 https 的 github.com /
/// raw.githubusercontent.com；api.github.com 与其他站点不算）。
pub fn is_mirrorable_github_url(url: &str) -> bool {
    url.starts_with("https://") && MIRRORABLE_HOSTS.contains(&url_host(url).as_str())
}

/// 校验并归一化镜像前缀：空串合法（直连官方）；非空须是 http(s) URL 且
/// 不含空白。归一化为以单个 '/' 结尾，改写时直接拼原 URL。
pub fn validate_github_mirror(mirror: &str) -> Result<String, String> {
    let m = mirror.trim();
    if m.is_empty() {
        return Ok(String::new());
    }
    if m.chars().any(char::is_whitespace) {
        return Err("GitHub 加速镜像地址不能含空格".into());
    }
    if !(m.starts_with("https://") || m.starts_with("http://")) {
        return Err("GitHub 加速镜像地址须以 https:// 或 http:// 开头，如 https://gh-proxy.com/".into());
    }
    if url_host(m).is_empty() {
        return Err("GitHub 加速镜像地址不合法：缺少主机名".into());
    }
    Ok(format!("{}/", m.trim_end_matches('/')))
}

/// 把 GitHub 文件下载 URL 改写为镜像地址：镜像前缀 + 原 URL。
/// 镜像为空、非 GitHub 文件下载（API 检查、订阅链接等）一律原样返回。
pub fn apply_github_mirror(url: &str, mirror: &str) -> String {
    if mirror.is_empty() || !is_mirrorable_github_url(url) {
        return url.to_string();
    }
    format!("{}{}", mirror.trim_end_matches('/'), "/") + url
}

/// 拆分多镜像输入：分号（; 与 ；）、逗号（, 与 ，）、换行都算分隔符，
/// 逐项 trim、跳空项、逐个校验并归一（单个 '/' 结尾），重复项只留首次。
/// 任一项非法返回 Err 并指出是第几个、原文是什么（保存时直接报给页面）。
/// 旧版单镜像字符串就是一项，天然兼容。
pub fn parse_github_mirrors(raw: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    let mut idx = 0usize;
    for part in raw.split([';', '；', ',', '，', '\n', '\r']) {
        let item = part.trim();
        if item.is_empty() {
            continue;
        }
        idx += 1;
        let normalized = validate_github_mirror(item)
            .map_err(|e| format!("第 {idx} 个镜像「{item}」不合法：{e}"))?;
        if !out.contains(&normalized) {
            out.push(normalized);
        }
        if out.len() > 16 {
            return Err("镜像最多 16 个".into());
        }
    }
    Ok(out)
}

/// 多镜像存储归一：解析后以 ';' 连接（Setting.github_mirror 的落盘格式）。
/// 空输入（或全是分隔符）归一为空串 = 直连官方。
pub fn normalize_github_mirrors(raw: &str) -> Result<String, String> {
    Ok(parse_github_mirrors(raw)?.join(";"))
}

/// 一个镜像的测速结果：ms = 首字节/全程耗时（毫秒），kbps = 实测吞吐（KB/s）。
/// None = 测速失败/超时（判不可用，排序排最后）。
#[derive(Clone, Debug, PartialEq)]
pub struct MirrorProbe {
    pub mirror: String,
    pub ms: Option<u64>,
    pub kbps: Option<u64>,
}

/// 按测速结果给镜像排序（纯函数，下载候选顺序用）：
/// 可用镜像按吞吐高→低（吞吐相同比耗时低→高）；未测速的保持输入顺序排中间；
/// 测速失败的排最后（保持输入顺序）。probes 里没有的镜像视为未测速。
pub fn rank_mirrors(mirrors: &[String], probes: &[MirrorProbe]) -> Vec<String> {
    let mut scored: Vec<(usize, &String)> = mirrors.iter().enumerate().collect();
    scored.sort_by(|(ia, a), (ib, b)| {
        let pa = probes.iter().find(|p| &p.mirror == *a);
        let pb = probes.iter().find(|p| &p.mirror == *b);
        let bucket = |p: Option<&MirrorProbe>| match p {
            Some(p) if p.ms.is_some() => 0u8, // 可用
            Some(_) => 2u8,                    // 测速失败
            None => 1u8,                       // 未测速
        };
        let (ba, bb) = (bucket(pa), bucket(pb));
        if ba != bb {
            return ba.cmp(&bb);
        }
        if ba == 0 {
            let (pa, pb) = (pa.unwrap(), pb.unwrap());
            // 吞吐高优先（None 吞吐按 0），再比耗时低
            let ka = pa.kbps.unwrap_or(0);
            let kb = pb.kbps.unwrap_or(0);
            if ka != kb {
                return kb.cmp(&ka);
            }
            let ma = pa.ms.unwrap_or(u64::MAX);
            let mb = pb.ms.unwrap_or(u64::MAX);
            if ma != mb {
                return ma.cmp(&mb);
            }
        }
        ia.cmp(ib)
    });
    scored.into_iter().map(|(_, m)| m.clone()).collect()
}

/// 下载路线模式（3.0.5）：auto（默认，镜像+代理+直连一起测速排序）|
/// mirror（优先镜像）| proxy（优先代理）| direct（仅官方直连）。
pub fn validate_download_route_mode(mode: &str) -> Result<(), String> {
    match mode {
        "auto" | "mirror" | "proxy" | "direct" => Ok(()),
        _ => Err("下载路线应为自动 / 优先镜像 / 优先代理 / 仅官方直连".into()),
    }
}

/// 代理路线 id（经当前核心本地 SOCKS 入口访问 GitHub 官方地址）。
pub const ROUTE_PROXY_ID: &str = "proxy";
/// 官方直连路线 id。
pub const ROUTE_DIRECT_ID: &str = "direct";

/// 路线种类：镜像（id 为镜像前缀）| 代理 | 官方直连。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteKind {
    Mirror,
    Proxy,
    Direct,
}

/// 一条下载路线的测速结果：ms/kbps 语义与 MirrorProbe 一致，
/// None = 测速失败/不可用（排序垫底；代理路线核心未运行时根本不入列）。
#[derive(Clone, Debug, PartialEq)]
pub struct RouteProbe {
    pub id: String,
    pub kind: RouteKind,
    pub ms: Option<u64>,
    pub kbps: Option<u64>,
}

/// 路线展示名：代理/直连用固定文案，镜像用其前缀本身。
pub fn route_display_label(id: &str) -> String {
    match id {
        ROUTE_PROXY_ID => "代理 → GitHub 官方".to_string(),
        ROUTE_DIRECT_ID => "官方直连".to_string(),
        other => other.to_string(),
    }
}

/// 下载路线排序（纯函数）：给定模式、各镜像 id、测速结果与核心是否运行，
/// 返回下载尝试顺序的路线 id 列表。
/// - direct 模式：只有官方直连（镜像与代理都不参与）；
/// - 核心未运行时代理路线剔除（不入列、不报错）；
/// - auto：全部路线按测速排（可用按吞吐高→低、耗时低→高，未测速居中、
///   测速失败垫底），同档保持默认序（镜像输入序 → 代理 → 直连）；
/// - mirror：镜像组先行（组内按测速排），再代理、再直连；
/// - proxy：代理先行，再镜像组（组内按测速排）、再直连；
/// - 未知模式按 auto 处理（运行期兜底，保存时已校验）。
pub fn rank_download_routes(mode: &str, mirror_ids: &[String], probes: &[RouteProbe], core_on: bool) -> Vec<String> {
    if mode == "direct" {
        return vec![ROUTE_DIRECT_ID.to_string()];
    }
    // 候选：(默认序, id, kind)
    let mut cands: Vec<(usize, String, RouteKind)> = mirror_ids
        .iter()
        .enumerate()
        .map(|(i, m)| (i, m.clone(), RouteKind::Mirror))
        .collect();
    let n = cands.len();
    if core_on {
        cands.push((n, ROUTE_PROXY_ID.to_string(), RouteKind::Proxy));
    }
    cands.push((n + 1, ROUTE_DIRECT_ID.to_string(), RouteKind::Direct));
    let group = |kind: RouteKind| -> u8 {
        match (mode, kind) {
            ("mirror", RouteKind::Mirror) => 0,
            ("mirror", RouteKind::Proxy) => 1,
            ("mirror", RouteKind::Direct) => 2,
            ("proxy", RouteKind::Proxy) => 0,
            ("proxy", RouteKind::Mirror) => 1,
            ("proxy", RouteKind::Direct) => 2,
            _ => 0, // auto：不分组，纯测速排
        }
    };
    let probe_of = |id: &str| probes.iter().find(|p| p.id == id);
    let bucket = |p: Option<&RouteProbe>| match p {
        Some(p) if p.ms.is_some() => 0u8,
        Some(_) => 2u8,
        None => 1u8,
    };
    cands.sort_by(|(ia, a, ka), (ib, b, kb)| {
        let (ga, gb) = (group(*ka), group(*kb));
        if ga != gb {
            return ga.cmp(&gb);
        }
        let (pa, pb) = (probe_of(a), probe_of(b));
        let (ba, bb) = (bucket(pa), bucket(pb));
        if ba != bb {
            return ba.cmp(&bb);
        }
        if ba == 0 {
            let (pa, pb) = (pa.unwrap(), pb.unwrap());
            let (ka2, kb2) = (pa.kbps.unwrap_or(0), pb.kbps.unwrap_or(0));
            if ka2 != kb2 {
                return kb2.cmp(&ka2);
            }
            let (ma, mb) = (pa.ms.unwrap_or(u64::MAX), pb.ms.unwrap_or(u64::MAX));
            if ma != mb {
                return ma.cmp(&mb);
            }
        }
        ia.cmp(ib)
    });
    cands.into_iter().map(|(_, id, _)| id).collect()
}

/// 多镜像下载候选：可镜像的 GitHub 文件下载按排序逐个给镜像候选、最后官方兜底；
/// 不可镜像（API/订阅等）只有官方一个。返回 (URL, 镜像名)，官方的镜像名为 None。
pub fn mirror_candidates_multi(url: &str, ranked_mirrors: &[String]) -> Vec<(String, Option<String>)> {
    if ranked_mirrors.is_empty() || !is_mirrorable_github_url(url) {
        return vec![(url.to_string(), None)];
    }
    let mut out: Vec<(String, Option<String>)> = ranked_mirrors
        .iter()
        .map(|m| (apply_github_mirror(url, m), Some(m.clone())))
        .collect();
    out.push((url.to_string(), None));
    out
}

/// 百分号编码（RFC 3986 unreserved 之外全编码），用于代理 URL 里的账号密码。
fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// 校验应用内代理设置。mode: auto | none | manual；manual 时再校验
/// kind（socks5 | http）、地址非空、端口 1–65535。
pub fn validate_app_proxy(mode: &str, kind: &str, host: &str, port: u16) -> Result<(), String> {
    match mode {
        "auto" | "none" => Ok(()),
        "manual" => {
            if !matches!(kind, "socks5" | "http") {
                return Err("应用内代理类型应为 SOCKS5 或 HTTP".into());
            }
            let host = host.trim();
            if host.is_empty() {
                return Err("应用内代理地址不能为空".into());
            }
            if host.chars().any(char::is_whitespace) || host.contains("://") || host.contains('/') {
                return Err("应用内代理地址只填主机名或 IP，不要带协议与路径".into());
            }
            if port == 0 {
                return Err("应用内代理端口须在 1–65535 之间".into());
            }
            Ok(())
        }
        _ => Err("应用内代理模式应为自动 / 不使用代理 / 手动设置".into()),
    }
}

/// 手动代理 URL（curl --proxy / reqwest Proxy::all 共用）：
/// socks5 用 socks5h（域名在代理端解析，与 HapFQ 核心路线一致）。
/// 账号密码百分号编码后拼入；只填用户名时不拼密码段。
pub fn manual_proxy_url(kind: &str, host: &str, port: u16, username: &str, password: &str) -> Result<String, String> {
    validate_app_proxy("manual", kind, host, port)?;
    let scheme = if kind == "socks5" { "socks5h" } else { "http" };
    let host = host.trim();
    // IPv6 字面量补方括号
    let host_part = if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.to_string() };
    let user = username.trim();
    if user.is_empty() {
        Ok(format!("{scheme}://{host_part}:{port}"))
    } else if password.is_empty() {
        Ok(format!("{scheme}://{}@{host_part}:{port}", percent_encode(user)))
    } else {
        Ok(format!("{scheme}://{}:{}@{host_part}:{port}", percent_encode(user), percent_encode(password)))
    }
}

/// 一条路线的 curl 代理参数（参数数组传参，不拼 shell 字符串，防注入）。
/// None（直连）显式 --noproxy *：curl 默认会读环境变量代理，
/// 不显式关掉的话「直连」会悄悄走环境代理、名不副实。
/// Some（走代理）附带 --noproxy "" 清空绕过名单：环境 no_proxy 若含目标主机，
/// curl 会绕过显式 --proxy 静默直连，路线选择就失效了。
pub fn curl_proxy_args(proxy_url: Option<&str>) -> Vec<String> {
    match proxy_url {
        Some(u) => vec!["--proxy".into(), u.to_string(), "--noproxy".into(), String::new()],
        None => vec!["--noproxy".into(), "*".into()],
    }
}

/// 守护自身请求的路线列表（纯函数）：返回 (路线名, 代理 URL)，None = 直连。
/// - manual：手动代理优先，失败回退直连（手动代理挂了不能让更新彻底没路）；
/// - none：始终直连；
/// - auto：维持现有多路线。direct_first=false（下载）：核心 SOCKS → 系统代理
///   → 环境代理 → 直连；direct_first=true（订阅直连优先）：直连 → 系统代理
///   → 环境代理（不走核心，与既有订阅 direct 语义一致）。
///
/// 同一代理 URL 只出现一次。
pub fn route_attempts(
    mode: &str,
    manual_url: Option<String>,
    core_on: bool,
    socks_port: u16,
    sys_proxy: Option<String>,
    env_proxy: Option<String>,
    direct_first: bool,
) -> Vec<(String, Option<String>)> {
    let mut out: Vec<(String, Option<String>)> = Vec::new();
    let mut push = |label: &str, url: Option<String>| {
        if let Some(u) = &url {
            if out.iter().any(|(_, x)| x.as_deref() == Some(u.as_str())) {
                return;
            }
        }
        out.push((label.to_string(), url));
    };
    match mode {
        "manual" => {
            if let Some(u) = manual_url {
                push("手动代理", Some(u));
            }
            push("直连", None);
        }
        "none" => push("直连", None),
        _ => {
            if direct_first {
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
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mirror_rewrite_rules() {
        let m = "https://gh-proxy.com/";
        // Release 资产与 raw 文件走镜像
        assert_eq!(
            apply_github_mirror("https://github.com/dardiao/HapFQ/releases/download/v2.2.0/a.pkg", m),
            "https://gh-proxy.com/https://github.com/dardiao/HapFQ/releases/download/v2.2.0/a.pkg"
        );
        assert_eq!(
            apply_github_mirror("https://raw.githubusercontent.com/gfwlist/gfwlist/master/gfwlist.txt", m),
            "https://gh-proxy.com/https://raw.githubusercontent.com/gfwlist/gfwlist/master/gfwlist.txt"
        );
        // 前缀不带斜杠也规范拼接（只补一个斜杠）
        assert_eq!(apply_github_mirror("https://github.com/a/b", "https://gh-proxy.com"), "https://gh-proxy.com/https://github.com/a/b");
        assert_eq!(apply_github_mirror("https://github.com/a/b", "https://gh-proxy.com///"), "https://gh-proxy.com/https://github.com/a/b");
        // API 检查不改写
        assert_eq!(apply_github_mirror("https://api.github.com/repos/dardiao/HapFQ/releases/latest", m), "https://api.github.com/repos/dardiao/HapFQ/releases/latest");
        // 非 GitHub（订阅链接等）不改写
        assert_eq!(apply_github_mirror("https://example.com/sub?token=x", m), "https://example.com/sub?token=x");
        // 伪装主机不改写（github.com.evil.com / 子域冒充）
        assert_eq!(apply_github_mirror("https://github.com.evil.com/a", m), "https://github.com.evil.com/a");
        assert_eq!(apply_github_mirror("https://evilgithub.com/a", m), "https://evilgithub.com/a");
        // http 的 github 链接不改写（下载源一律 https）
        assert_eq!(apply_github_mirror("http://github.com/a/b", m), "http://github.com/a/b");
        // 空镜像原样
        assert_eq!(apply_github_mirror("https://github.com/a/b", ""), "https://github.com/a/b");
        // 带端口/用户信息的主机解析
        assert!(is_mirrorable_github_url("https://github.com:443/a"));
        assert!(!is_mirrorable_github_url("https://api.github.com/a"));
        assert!(!is_mirrorable_github_url("not a url"));
    }

    #[test]
    fn mirror_validation() {
        assert_eq!(validate_github_mirror("").unwrap(), "");
        assert_eq!(validate_github_mirror("  ").unwrap(), "");
        assert_eq!(validate_github_mirror("https://gh-proxy.com").unwrap(), "https://gh-proxy.com/");
        assert_eq!(validate_github_mirror(" https://gh-proxy.com/ ").unwrap(), "https://gh-proxy.com/");
        assert_eq!(validate_github_mirror("http://127.0.0.1:8080/gh").unwrap(), "http://127.0.0.1:8080/gh/");
        assert!(validate_github_mirror("gh-proxy.com").is_err());
        assert!(validate_github_mirror("ftp://gh-proxy.com/").is_err());
        assert!(validate_github_mirror("https://gh proxy.com/").is_err());
        assert!(validate_github_mirror("https://").is_err());
    }

    #[test]
    fn multi_mirror_parse_and_normalize() {
        // 分号 / 全角分号 / 逗号 / 全角逗号 / 换行都认，空项跳过，逐项归一补斜杠
        let v = parse_github_mirrors("https://a.com; https://b.com/gh；https://c.com\nhttps://d.com，https://e.com,,").unwrap();
        assert_eq!(v, vec!["https://a.com/", "https://b.com/gh/", "https://c.com/", "https://d.com/", "https://e.com/"]);
        // 存储归一以 ';' 连接
        assert_eq!(normalize_github_mirrors("https://a.com;https://b.com").unwrap(), "https://a.com/;https://b.com/");
        // 旧单镜像值兼容（归一结果与旧 validate 一致）
        assert_eq!(normalize_github_mirrors("https://gh-proxy.com").unwrap(), "https://gh-proxy.com/");
        assert_eq!(parse_github_mirrors("https://gh-proxy.com/").unwrap(), vec!["https://gh-proxy.com/"]);
        // 空 / 全分隔符 = 直连官方
        assert_eq!(normalize_github_mirrors("").unwrap(), "");
        assert_eq!(normalize_github_mirrors(" ; ；\n, ").unwrap(), "");
        // 重复项去重保序
        assert_eq!(parse_github_mirrors("https://a.com;https://a.com/;https://b.com").unwrap().len(), 2);
        // 非法项报错指出第几个与原文
        let e = parse_github_mirrors("https://a.com;not-a-url;https://b.com").unwrap_err();
        assert!(e.contains("第 2 个") && e.contains("not-a-url"), "{e}");
        assert!(parse_github_mirrors("ftp://a.com").is_err());
    }

    #[test]
    fn mirror_ranking_and_candidates() {
        let mirrors = vec!["https://slow.com/".to_string(), "https://fast.com/".to_string(), "https://dead.com/".to_string(), "https://unprobed.com/".to_string()];
        let probes = vec![
            MirrorProbe { mirror: "https://slow.com/".into(), ms: Some(900), kbps: Some(200) },
            MirrorProbe { mirror: "https://fast.com/".into(), ms: Some(300), kbps: Some(5000) },
            MirrorProbe { mirror: "https://dead.com/".into(), ms: None, kbps: None },
        ];
        // 可用按吞吐排（fast 先于 slow），未测速居中，失败垫底
        assert_eq!(rank_mirrors(&mirrors, &probes), vec!["https://fast.com/", "https://slow.com/", "https://unprobed.com/", "https://dead.com/"]);
        // 无测速结果：保持输入顺序
        assert_eq!(rank_mirrors(&mirrors, &[]), mirrors);
        // 吞吐相同比耗时
        let probes2 = vec![
            MirrorProbe { mirror: "https://slow.com/".into(), ms: Some(100), kbps: Some(1000) },
            MirrorProbe { mirror: "https://fast.com/".into(), ms: Some(500), kbps: Some(1000) },
        ];
        assert_eq!(rank_mirrors(&mirrors[..2], &probes2), vec!["https://slow.com/", "https://fast.com/"]);

        // 候选：排序后的镜像逐个 + 官方兜底
        let ranked = rank_mirrors(&mirrors, &probes);
        let c = mirror_candidates_multi("https://github.com/a/b/releases/download/v1/x.zip", &ranked);
        assert_eq!(c.len(), 5);
        assert_eq!(c[0], ("https://fast.com/https://github.com/a/b/releases/download/v1/x.zip".to_string(), Some("https://fast.com/".to_string())));
        assert_eq!(c[4], ("https://github.com/a/b/releases/download/v1/x.zip".to_string(), None));
        // 不可镜像 URL / 无镜像：只有官方
        assert_eq!(mirror_candidates_multi("https://api.github.com/x", &ranked).len(), 1);
        assert_eq!(mirror_candidates_multi("https://github.com/a/b", &[]), vec![("https://github.com/a/b".to_string(), None)]);
    }

    #[test]
    fn download_route_ranking() {
        let mirrors = vec!["https://m1.com/".to_string(), "https://m2.com/".to_string()];
        let probes = vec![
            RouteProbe { id: "https://m1.com/".into(), kind: RouteKind::Mirror, ms: Some(900), kbps: Some(437) },
            RouteProbe { id: "https://m2.com/".into(), kind: RouteKind::Mirror, ms: None, kbps: None },
            RouteProbe { id: ROUTE_PROXY_ID.into(), kind: RouteKind::Proxy, ms: Some(300), kbps: Some(5000) },
            RouteProbe { id: ROUTE_DIRECT_ID.into(), kind: RouteKind::Direct, ms: Some(2000), kbps: Some(100) },
        ];
        // auto：纯测速排（代理最快先行，失败镜像垫底）
        assert_eq!(
            rank_download_routes("auto", &mirrors, &probes, true),
            vec![ROUTE_PROXY_ID, "https://m1.com/", ROUTE_DIRECT_ID, "https://m2.com/"]
        );
        // 优先镜像：镜像组先行（组内可用先于失败），再代理、再直连
        assert_eq!(
            rank_download_routes("mirror", &mirrors, &probes, true),
            vec!["https://m1.com/", "https://m2.com/", ROUTE_PROXY_ID, ROUTE_DIRECT_ID]
        );
        // 优先代理：代理先行，再镜像组、再直连
        assert_eq!(
            rank_download_routes("proxy", &mirrors, &probes, true),
            vec![ROUTE_PROXY_ID, "https://m1.com/", "https://m2.com/", ROUTE_DIRECT_ID]
        );
        // 仅官方直连：只有直连一条
        assert_eq!(rank_download_routes("direct", &mirrors, &probes, true), vec![ROUTE_DIRECT_ID]);
        // 核心未运行：代理路线剔除（auto 与优先代理都不入列）
        assert_eq!(
            rank_download_routes("auto", &mirrors, &probes, false),
            vec!["https://m1.com/", ROUTE_DIRECT_ID, "https://m2.com/"]
        );
        assert_eq!(
            rank_download_routes("proxy", &mirrors, &probes, false),
            vec!["https://m1.com/", "https://m2.com/", ROUTE_DIRECT_ID]
        );
        // 未测速：保持默认序（镜像输入序 → 代理 → 直连）；未知模式按 auto
        assert_eq!(
            rank_download_routes("auto", &mirrors, &[], true),
            vec!["https://m1.com/", "https://m2.com/", ROUTE_PROXY_ID, ROUTE_DIRECT_ID]
        );
        assert_eq!(rank_download_routes("bogus", &mirrors, &probes, true), rank_download_routes("auto", &mirrors, &probes, true));
        // 无镜像：代理与直连按测速排
        assert_eq!(rank_download_routes("auto", &[], &probes, true), vec![ROUTE_PROXY_ID, ROUTE_DIRECT_ID]);
        // 校验与展示名
        assert!(validate_download_route_mode("auto").is_ok());
        assert!(validate_download_route_mode("bogus").is_err());
        assert_eq!(route_display_label(ROUTE_PROXY_ID), "代理 → GitHub 官方");
        assert_eq!(route_display_label(ROUTE_DIRECT_ID), "官方直连");
        assert_eq!(route_display_label("https://m1.com/"), "https://m1.com/");
    }

    #[test]
    fn manual_proxy_url_building() {
        assert_eq!(manual_proxy_url("socks5", "127.0.0.1", 1080, "", "").unwrap(), "socks5h://127.0.0.1:1080");
        assert_eq!(manual_proxy_url("http", "proxy.example.com", 8080, "", "").unwrap(), "http://proxy.example.com:8080");
        // 账号密码百分号编码（@ : / 等特殊字符不破坏 URL 结构）
        assert_eq!(
            manual_proxy_url("socks5", "127.0.0.1", 1080, "us@er", "p:ss/wd").unwrap(),
            "socks5h://us%40er:p%3Ass%2Fwd@127.0.0.1:1080"
        );
        // 只填用户名
        assert_eq!(manual_proxy_url("http", "127.0.0.1", 3128, "alice", "").unwrap(), "http://alice@127.0.0.1:3128");
        // IPv6 地址补方括号
        assert_eq!(manual_proxy_url("socks5", "::1", 1080, "", "").unwrap(), "socks5h://[::1]:1080");
        // 校验失败
        assert!(manual_proxy_url("socks5", "", 1080, "", "").is_err());
        assert!(manual_proxy_url("socks5", "127.0.0.1", 0, "", "").is_err());
        assert!(manual_proxy_url("socks5", "http://127.0.0.1", 1080, "", "").is_err());
        assert!(manual_proxy_url("socks4", "127.0.0.1", 1080, "", "").is_err());
        // auto/none 模式不校验手动字段（字段可留空）
        assert!(validate_app_proxy("auto", "", "", 0).is_ok());
        assert!(validate_app_proxy("none", "", "", 0).is_ok());
        assert!(validate_app_proxy("bogus", "socks5", "127.0.0.1", 1080).is_err());
    }

    #[test]
    fn curl_args_and_route_ordering() {
        assert_eq!(curl_proxy_args(Some("socks5h://127.0.0.1:1080")), vec!["--proxy".to_string(), "socks5h://127.0.0.1:1080".to_string(), "--noproxy".to_string(), String::new()]);
        assert_eq!(curl_proxy_args(None), vec!["--noproxy".to_string(), "*".to_string()]);

        let sys = Some("http://127.0.0.1:7890".to_string());
        let env = Some("http://127.0.0.1:3067".to_string());
        fn labels(v: &[(String, Option<String>)]) -> Vec<&str> {
            v.iter().map(|(l, _)| l.as_str()).collect()
        }

        // auto 下载路线：核心 -> 系统 -> 环境 -> 直连
        let a = route_attempts("auto", None, true, 20170, sys.clone(), env.clone(), false);
        assert_eq!(labels(&a), vec!["HapFQ SOCKS", "系统代理", "环境代理", "直连"]);
        assert_eq!(a[0].1.as_deref(), Some("socks5h://127.0.0.1:20170"));
        assert_eq!(a[3].1, None);
        // auto 核心没跑：无 SOCKS 路线
        let a = route_attempts("auto", None, false, 20170, None, None, false);
        assert_eq!(labels(&a), vec!["直连"]);
        // auto 订阅直连优先：直连 -> 系统 -> 环境（不走核心）
        let a = route_attempts("auto", None, true, 20170, sys.clone(), env.clone(), true);
        assert_eq!(labels(&a), vec!["直连", "系统代理", "环境代理"]);
        // 同 URL 去重
        let a = route_attempts("auto", None, false, 20170, sys.clone(), sys.clone(), false);
        assert_eq!(labels(&a), vec!["系统代理", "直连"]);
        // manual：手动优先 + 直连兜底；系统/环境代理不掺入
        let a = route_attempts("manual", Some("socks5h://127.0.0.1:1080".into()), true, 20170, sys.clone(), env.clone(), false);
        assert_eq!(labels(&a), vec!["手动代理", "直连"]);
        // none：始终直连
        let a = route_attempts("none", None, true, 20170, sys, env, false);
        assert_eq!(labels(&a), vec!["直连"]);
        assert_eq!(a[0].1, None);
    }
}
