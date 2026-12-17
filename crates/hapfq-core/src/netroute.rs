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
