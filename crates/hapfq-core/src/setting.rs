//! 设置与端口：字段名 camelCase，
//! 前端/旧 GUI 读到的 JSON 形状一致。v0.1 只实现 lite 模式真正用到的字段，
//! 透明代理相关字段保留占位，保存/回读不丢。

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Ports {
    pub socks5: u16,
    pub http: u16,
    pub http_with_pac: u16,
    /// 核心 stats API 端口；0 = 自动
    pub api: u16,
    /// 页面（守护 HTTP 服务）端口（3.0.3 起可设置）：旧存档无此字段时
    /// 按 default_ui_port 回退 1949（存档四口在守护首次启动时
    /// 被一次性强制重置为 1949 系，见 ports_reset_3025）。
    #[serde(default = "default_ui_port")]
    pub ui_port: u16,
}

fn default_ui_port() -> u16 {
    DEFAULT_UI_PORT
}

impl Default for Ports {
    fn default() -> Self {
        Self { socks5: DEFAULT_SOCKS_PORT, http: DEFAULT_HTTP_PORT, http_with_pac: DEFAULT_RULES_PORT, api: 0, ui_port: DEFAULT_UI_PORT }
    }
}

/// 出厂默认端口（3.0.3 起：UI 1949 / SOCKS 19490 / HTTP 19491 / 规则 19492）。
/// 新装种子用；3.0.25 起已有安装在守护首次启动时也被一次性强制
/// 重置为这组（自定义值同样覆盖，见 state.ports_reset_3025）。
pub const DEFAULT_UI_PORT: u16 = 1949;
pub const DEFAULT_SOCKS_PORT: u16 = 19490;
pub const DEFAULT_HTTP_PORT: u16 = 19491;
pub const DEFAULT_RULES_PORT: u16 = 19492;
/// 核心内部 API 固定端口：Xray StatsService（api=0 时）与 sing-box clash_api
pub const XRAY_API_PORT: u16 = 20173;
pub const CLASH_API_PORT_FIXED: u16 = 20174;

impl Ports {
    /// 端口校验：页面口与三个用户端口须在 1024–65535、互不相同、不与
    /// 核心内部 API 端口（20173/20174）冲突；api 非 0 时同样校验且不得与四者重合。
    pub fn validate(&self) -> Result<(), String> {
        if self.ui_port < 1024 {
            return Err(format!("页面端口 {} 不合法：端口须在 1024–65535 之间", self.ui_port));
        }
        if self.ui_port == XRAY_API_PORT || self.ui_port == CLASH_API_PORT_FIXED {
            return Err(format!("页面端口不能用 {}：这是核心内部 API 端口（20173/20174）", self.ui_port));
        }
        let named = [("SOCKS 端口", self.socks5), ("HTTP 端口", self.http), ("规则端口", self.http_with_pac)];
        for (name, p) in named {
            if p < 1024 {
                return Err(format!("{name} {p} 不合法：端口须在 1024–65535 之间"));
            }
            if p == self.ui_port {
                return Err(format!("{name} 不能用 {}：这是 HapFQ 页面端口", self.ui_port));
            }
            if p == XRAY_API_PORT || p == CLASH_API_PORT_FIXED {
                return Err(format!("{name} 不能用 {p}：这是核心内部 API 端口（20173/20174）"));
            }
        }
        if self.socks5 == self.http || self.socks5 == self.http_with_pac || self.http == self.http_with_pac {
            return Err("SOCKS / HTTP / 规则三个端口不能相同".into());
        }
        if self.api != 0 {
            if self.api < 1024 {
                return Err(format!("API 端口 {} 不合法：端口须在 1024–65535 之间（0 = 自动）", self.api));
            }
            if self.api == self.ui_port || self.api == self.socks5 || self.api == self.http || self.api == self.http_with_pac {
                return Err(format!("API 端口 {} 与其他端口冲突", self.api));
            }
            if self.api == XRAY_API_PORT || self.api == CLASH_API_PORT_FIXED {
                return Err(format!("API 端口 {} 不能用：这是核心内部 API 端口（20173/20174）", self.api));
            }
        }
        Ok(())
    }

    /// 四口是否已是出厂默认 1949 系（api 不论）。
    pub fn is_factory_defaults(&self) -> bool {
        self.ui_port == DEFAULT_UI_PORT
            && self.socks5 == DEFAULT_SOCKS_PORT
            && self.http == DEFAULT_HTTP_PORT
            && self.http_with_pac == DEFAULT_RULES_PORT
    }

    /// 3.0.25 一次性强制重置的目标端口（纯函数）：四口无条件回
    /// 1949 系，自定义值同样覆盖；api 保留，但与新四口撞上时清 0
    /// （自动），免得重置后 validate 不过。env_override 时页面口
    /// 监听以环境为准，保留存档页面口不动、只重置三口。
    pub fn force_reset_3025(&self, env_override: bool) -> Ports {
        let api = if [DEFAULT_UI_PORT, DEFAULT_SOCKS_PORT, DEFAULT_HTTP_PORT, DEFAULT_RULES_PORT].contains(&self.api) {
            0
        } else {
            self.api
        };
        Ports {
            socks5: DEFAULT_SOCKS_PORT,
            http: DEFAULT_HTTP_PORT,
            http_with_pac: DEFAULT_RULES_PORT,
            api,
            ui_port: if env_override { self.ui_port } else { DEFAULT_UI_PORT },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Setting {
    pub log_level: String,
    /// 规则端口模式：whitelist | blacklist | gfwlist | rules（自定义规则） | global
    pub pac_mode: String,
    pub proxy_mode_when_subscribe: String,
    pub pac_auto_update_mode: String,
    pub pac_auto_update_interval_hour: i64,
    pub subscription_auto_update_mode: String,
    pub subscription_auto_update_interval_hour: i64,
    pub tcp_fast_open: String,
    pub mux_on: String,
    pub mux: i64,
    pub inbound_sniffing: String,
    /// 透明代理：close | proxy | direct...（v0.1 lite 模式不生效，保留回读）
    pub transparent: String,
    pub transparent_type: String,
    pub dns_hijack: String,
    /// DNS 模式：system（系统/本地解析）| remote（远程 DoH + 国内域名本地）| custom（dns_servers 自定义）
    pub dns_mode: String,
    /// custom DNS 服务器，逗号分隔；纯 IP（如 223.5.5.5）或 DoH URL（https://...）。空 = 默认服务器
    pub dns_servers: String,
    /// 自定义 DNS hosts 映射：每行 `域名=IP`（多 IP 逗号分隔，# 开头为注释行）。
    /// 空 = 不启用（生成配置与未启用时一致）。解析见 parse_dns_hosts。
    pub dns_hosts: String,
    pub ipforward: bool,
    pub route_only: bool,
    pub port_sharing: bool,
    /// TUN 直连排除的进程名，逗号分隔（如 "WeChat,QQ"）；链式 TUN 的 process_name 规则在 xray 之外追加
    pub tun_exclude_processes: String,
    pub tun_auto_route: bool,
    pub dns_listen_addr: String,
    pub node_probe_mode: String,
    pub node_probe_url: String,
    /// 自动组负载策略：leastPing（最快）| random（随机）| roundRobin（轮询）| leastLoad（最少连接）
    pub auto_strategy: String,
    /// 本实现扩展：外部核心路径（xray / sing-box）
    pub core_path: String,
    pub core_type: String,
    /// 允许局域网访问管理页面：false（默认）守护只绑 127.0.0.1，true 绑 0.0.0.0。
    /// 与 port_sharing（代理入站监听所有网卡）是两回事，互不影响。改后需重启守护生效。
    pub allow_lan_ui: bool,
    /// 定时自动真测速间隔（小时）：0=关（默认），可选 1/3/6/12/24。
    pub auto_speedtest_interval_hours: i64,
    /// GitHub 下载加速镜像前缀（如 https://gh-proxy.com/）：非空时全部 GitHub
    /// 文件下载（本体/核心/Geo/规则集/GFWList）改走镜像，API 检查不改写。
    /// 空 = 直连官方。校验与改写见 netroute。
    pub github_mirror: String,
    /// 下载路线模式（3.0.5）：auto（默认，镜像+代理→官方+官方直连一起
    /// 测速排序）| mirror（优先镜像）| proxy（优先代理）| direct（仅官方
    /// 直连）。代理路线经当前核心本地 SOCKS 入口访问 GitHub 官方地址，
    /// 核心未运行时该路线不可用并跳过。旧存档无此字段时默认 auto。
    pub download_route_mode: String,
    /// 应用内代理模式：auto（默认，核心在跑经核心、没跑直连）| none（始终直连）
    /// | manual（手动代理优先）。作用于守护自身请求：版本检查、全部下载、订阅更新。
    pub app_proxy_mode: String,
    /// 手动代理类型：socks5 | http
    pub app_proxy_kind: String,
    /// 手动代理地址（主机名或 IP，不带协议）
    pub app_proxy_host: String,
    /// 手动代理端口（1–65535）
    pub app_proxy_port: u16,
    /// 手动代理用户名（可选）
    pub app_proxy_username: String,
    /// 手动代理密码（可选）
    pub app_proxy_password: String,
    /// 自动升级：true 时守护发现新版自动后台下载校验，下载完成后等用户点
    /// 「重启并安装」才安装（默认 false，手动点「立即更新」）。
    pub auto_update_download: bool,
    /// 菜单栏/托盘快捷控制（2.6.0）：true（默认）守护拉起托盘进程常驻
    /// 菜单栏（macOS）/系统托盘（Windows），可快速开关核心/TUN/系统代理、
    /// 切换节点；false 时守护终止托盘进程。托盘菜单「退出托盘」即关此开关。
    pub tray_enabled: bool,
    /// 页面打开方式（3.0.0-rc.1）：window（默认，应用窗口）| browser
    /// （系统浏览器）。托盘菜单/桌面入口/恢复 pill 三入口统一按此判定；
    /// 浏览器模式即 2.6.x 行为。改此项不重启核心。
    pub page_open_mode: String,
    /// 网关 DNS 上游（3.0.5）：网关模式下转发 DNS 查询的上游地址，
    /// 形如 IP 或 IP:port（IPv6 可带方括号）。空 = 自动（取自定义 DNS
    /// 首个纯 IP 条目，再回退 223.5.5.5:53，见 singbox_gen::gateway_dns_upstream_addr）。
    pub gateway_dns_upstream: String,
    /// 登录令牌有效期天数（3.0.5）：默认 30 天；0 = 永不过期（仍受
    /// 闲置过期约束，见 session::session_expired）。范围 0–3650。
    pub token_ttl_days: i64,
}

impl Setting {
    /// dns_servers 拆成条目：逗号分隔、去空白、去空项。合法性（IP / DoH URL）由各生成器校验。
    pub fn dns_server_entries(&self) -> Vec<String> {
        self.dns_servers.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
    }

    /// 解析 dns_hosts 文本（保存时校验、生成配置时取用）。出错返回带行号的中文说明。
    pub fn dns_hosts_entries(&self) -> Result<Vec<(String, Vec<String>)>, String> {
        parse_dns_hosts(&self.dns_hosts)
    }

    /// 定时自动测速间隔校验：只允许 0（关）/1/3/6/12/24 小时。
    pub fn validate_auto_speedtest_interval(&self) -> Result<(), String> {
        if [0, 1, 3, 6, 12, 24].contains(&self.auto_speedtest_interval_hours) {
            Ok(())
        } else {
            Err(format!("定时自动测速间隔 {} 不合法：只能选关/1/3/6/12/24 小时", self.auto_speedtest_interval_hours))
        }
    }

    /// 网关 DNS 上游校验（3.0.5）：空合法（自动）；非空须为 IP 或 IP:port
    /// （端口 1–65535，IPv6 可写 [addr] 或 [addr]:port，裸 IPv6 按无端口处理）。
    pub fn validate_gateway_dns(&self) -> Result<(), String> {
        let v = self.gateway_dns_upstream.trim();
        if v.is_empty() {
            return Ok(());
        }
        match parse_ip_port(v) {
            Some(_) => Ok(()),
            None => Err(format!("网关 DNS 上游「{v}」不合法：应填 IP 或 IP:端口（如 223.5.5.5 或 223.5.5.5:53），端口须在 1–65535 之间")),
        }
    }

    /// 登录令牌有效期校验（3.0.5）：0–3650 天，0 = 永不过期。
    pub fn validate_token_ttl(&self) -> Result<(), String> {
        if (0..=3650).contains(&self.token_ttl_days) {
            Ok(())
        } else {
            Err(format!("登录令牌有效期 {} 天不合法：须在 0–3650 天之间（0 = 永不过期）", self.token_ttl_days))
        }
    }

    /// 下载加速与应用内代理校验（保存前调用）：镜像前缀须合法 URL；
    /// 手动代理模式下类型/地址/端口须合法。返回归一化后的镜像前缀。
    /// 枚举字段校验：非法值在保存时就报人话，不等启核时核心原始报错
    pub fn validate_enums(&self) -> Result<(), String> {
        if !matches!(self.pac_mode.as_str(), "whitelist" | "blacklist" | "gfwlist" | "global" | "rules") {
            return Err(format!("分流模式不合法：{}", self.pac_mode));
        }
        if !matches!(self.dns_mode.as_str(), "system" | "remote" | "custom") {
            return Err(format!("DNS 模式不合法：{}", self.dns_mode));
        }
        if !matches!(self.log_level.as_str(), "debug" | "info" | "warning" | "error" | "none") {
            return Err(format!("日志级别不合法：{}", self.log_level));
        }
        if !matches!(self.dns_hijack.as_str(), "yes" | "no" | "") {
            return Err(format!("DNS 劫持设置不合法：{}", self.dns_hijack));
        }
        if !matches!(self.page_open_mode.as_str(), "window" | "browser" | "") {
            return Err(format!("页面打开方式不合法：{}", self.page_open_mode));
        }
        Ok(())
    }

    pub fn validate_net_settings(&self) -> Result<String, String> {
        // 多镜像：分号/逗号/换行分隔，逐项校验后以 ';' 连接归一（旧单镜像值兼容）
        let mirror = crate::netroute::normalize_github_mirrors(&self.github_mirror)?;
        crate::netroute::validate_app_proxy(&self.app_proxy_mode, &self.app_proxy_kind, &self.app_proxy_host, self.app_proxy_port)?;
        crate::netroute::validate_download_route_mode(&self.download_route_mode)?;
        Ok(mirror)
    }

    /// 下载路线模式归一化：非法/空值回退 auto（旧 state 无此字段时 serde default 给 auto）。
    pub fn normalized_download_route_mode(&self) -> &'static str {
        match self.download_route_mode.trim() {
            "mirror" => "mirror",
            "proxy" => "proxy",
            "direct" => "direct",
            _ => "auto",
        }
    }

    /// 手动代理 URL（manual 模式且字段合法时 Some）；auto/none 或字段非法为 None
    /// （保存时已校验，运行期非法只可能是旧数据，路线选择回退直连）。
    pub fn manual_proxy_url(&self) -> Option<String> {
        if self.app_proxy_mode != "manual" {
            return None;
        }
        crate::netroute::manual_proxy_url(&self.app_proxy_kind, &self.app_proxy_host, self.app_proxy_port, &self.app_proxy_username, &self.app_proxy_password).ok()
    }

    /// 自动组负载策略归一化：非法/空值回退 leastPing（旧 state 无此字段时 serde default 给 leastPing）。
    pub fn normalized_auto_strategy(&self) -> &'static str {
        match self.auto_strategy.trim() {
            "random" => "random",
            "roundRobin" => "roundRobin",
            "leastLoad" => "leastLoad",
            _ => "leastPing",
        }
    }
}

/// 解析 IP 或 IP:port（网关 DNS 上游用，3.0.5）：无端口时补 53。
/// IPv6 接受裸地址（无端口）与 [addr] / [addr]:port 两种写法；
/// 裸 IPv6 与端口无法区分，按无端口处理。端口须在 1–65535。
pub(crate) fn parse_ip_port(s: &str) -> Option<(std::net::IpAddr, u16)> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    // [IPv6] 或 [IPv6]:port
    if let Some(rest) = s.strip_prefix('[') {
        let (addr, tail) = rest.split_once(']')?;
        let ip: std::net::IpAddr = addr.parse().ok()?;
        if tail.is_empty() {
            return Some((ip, 53));
        }
        let port: u16 = tail.strip_prefix(':')?.parse().ok()?;
        return (port >= 1).then_some((ip, port));
    }
    // 纯 IP（IPv4 或裸 IPv6）
    if let Ok(ip) = s.parse::<std::net::IpAddr>() {
        return Some((ip, 53));
    }
    // IP:port（IPv4:port；裸 IPv6 已在上一步命中，不会走到这里）
    let (host, port_s) = s.rsplit_once(':')?;
    let ip: std::net::IpAddr = host.parse().ok()?;
    let port: u16 = port_s.parse().ok()?;
    (port >= 1).then_some((ip, port))
}

/// 解析 DNS hosts 文本：每行 `域名=IP`，多 IP 逗号分隔；空行与 # 注释行跳过；
/// 同一域名多行出现时合并 IP（去重、保序）。域名小写化；IP 须能解析为 IpAddr。
/// 任一行非法即报错并指明行号（1 起），不静默跳过——hosts 写错会让解析悄悄失效。
pub fn parse_dns_hosts(text: &str) -> Result<Vec<(String, Vec<String>)>, String> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line_no = i + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((domain, ips)) = line.split_once('=') else {
            return Err(format!("DNS hosts 第 {line_no} 行格式错误：应为「域名=IP」，如 example.com=1.2.3.4"));
        };
        let domain = domain.trim().to_lowercase();
        // 单标签内网名（如 nas）也允许；拒绝空标签与首尾点/连字符
        if domain.is_empty()
            || domain.chars().any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')))
            || domain.starts_with(['.', '-'])
            || domain.ends_with(['.', '-'])
            || domain.contains("..")
        {
            return Err(format!("DNS hosts 第 {line_no} 行域名不合法：「{}」", domain.trim()));
        }
        let mut parsed: Vec<String> = Vec::new();
        for part in ips.split(',') {
            let ip = part.trim();
            if ip.is_empty() {
                continue;
            }
            match ip.parse::<std::net::IpAddr>() {
                Ok(v) => {
                    let s = v.to_string();
                    if !parsed.contains(&s) {
                        parsed.push(s);
                    }
                }
                Err(_) => return Err(format!("DNS hosts 第 {line_no} 行 IP 不合法：「{ip}」")),
            }
        }
        if parsed.is_empty() {
            return Err(format!("DNS hosts 第 {line_no} 行缺少 IP：域名 {domain} 后应填至少一个 IP"));
        }
        match out.iter_mut().find(|(d, _)| *d == domain) {
            Some((_, existing)) => {
                for ip in parsed {
                    if !existing.contains(&ip) {
                        existing.push(ip);
                    }
                }
            }
            None => out.push((domain, parsed)),
        }
    }
    Ok(out)
}

impl Default for Setting {
    fn default() -> Self {
        Self {
            log_level: "info".into(),
            pac_mode: "whitelist".into(),
            proxy_mode_when_subscribe: "direct".into(),
            pac_auto_update_mode: "notAutoUpdate".into(),
            pac_auto_update_interval_hour: 0,
            subscription_auto_update_mode: "autoUpdate".into(),
            subscription_auto_update_interval_hour: 24,
            tcp_fast_open: "default".into(),
            mux_on: "no".into(),
            mux: 8,
            inbound_sniffing: "http,tls,quic".into(),
            transparent: "close".into(),
            transparent_type: "redirect".into(),
            dns_hijack: "yes".into(),
            dns_mode: "system".into(),
            dns_servers: String::new(),
            dns_hosts: String::new(),
            ipforward: false,
            route_only: false,
            port_sharing: false,
            tun_exclude_processes: String::new(),
            tun_auto_route: true,
            dns_listen_addr: "0.0.0.0:52353".into(),
            node_probe_mode: "tcping".into(),
            node_probe_url: "https://www.google.com/generate_204".into(),
            auto_strategy: "leastPing".into(),
            core_path: String::new(),
            core_type: "xray".into(),
            allow_lan_ui: false,
            auto_speedtest_interval_hours: 0,
            github_mirror: String::new(),
            download_route_mode: "auto".into(),
            app_proxy_mode: "auto".into(),
            app_proxy_kind: "socks5".into(),
            app_proxy_host: String::new(),
            app_proxy_port: 0,
            app_proxy_username: String::new(),
            app_proxy_password: String::new(),
            auto_update_download: false,
            tray_enabled: true,
            page_open_mode: "window".into(),
            gateway_dns_upstream: String::new(),
            token_ttl_days: 30,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_json_without_tun_exclude_processes_defaults_empty() {
        // 旧版本存下的 state JSON 没有 tunExcludeProcesses，serde default 须兜底为空串
        let s: Setting = serde_json::from_str(r#"{"logLevel":"debug","portSharing":true}"#).unwrap();
        assert_eq!(s.tun_exclude_processes, "");
        assert_eq!(s.dns_servers, "");
        assert_eq!(s.log_level, "debug");
        assert!(s.port_sharing);
        // camelCase 序列化形状
        let v = serde_json::to_value(Setting::default()).unwrap();
        assert_eq!(v["dnsServers"], "");
        assert_eq!(v["tunExcludeProcesses"], "");
        assert_eq!(v["dnsHosts"], "");
        // 1.8.0 新字段：旧 JSON 缺失时默认关/0
        assert!(!s.allow_lan_ui);
        assert_eq!(s.auto_speedtest_interval_hours, 0);
        assert_eq!(v["allowLanUi"], false);
        assert_eq!(v["autoSpeedtestIntervalHours"], 0);
        // 2.2.0 新字段：旧 JSON 缺失时镜像空、代理自动、自动升级关
        assert_eq!(s.github_mirror, "");
        assert_eq!(s.app_proxy_mode, "auto");
        assert!(!s.auto_update_download);
        assert_eq!(v["githubMirror"], "");
        assert_eq!(v["appProxyMode"], "auto");
        // 3.0.5 下载路线：旧 JSON 缺失时默认自动，非法值归一回自动
        assert_eq!(s.download_route_mode, "auto");
        assert_eq!(v["downloadRouteMode"], "auto");
        assert_eq!(s.normalized_download_route_mode(), "auto");
        let s3: Setting = serde_json::from_str(r#"{"downloadRouteMode":"proxy"}"#).unwrap();
        assert_eq!(s3.normalized_download_route_mode(), "proxy");
        let s4: Setting = serde_json::from_str(r#"{"downloadRouteMode":"bogus"}"#).unwrap();
        assert_eq!(s4.normalized_download_route_mode(), "auto");
        assert!(s4.validate_net_settings().is_err());
        assert_eq!(v["autoUpdateDownload"], false);
        // 2.6.0 托盘开关：旧 JSON 缺失时默认开（装包即有菜单栏图标）
        assert!(s.tray_enabled);
        assert_eq!(v["trayEnabled"], true);
        let s2: Setting = serde_json::from_str(r#"{"trayEnabled":false}"#).unwrap();
        assert!(!s2.tray_enabled);
        // 3.0.0-rc.1 页面打开方式：旧 JSON 缺失时默认应用窗口
        assert_eq!(s.page_open_mode, "window");
        assert_eq!(v["pageOpenMode"], "window");
        let s3: Setting = serde_json::from_str(r#"{"pageOpenMode":"browser"}"#).unwrap();
        assert_eq!(s3.page_open_mode, "browser");
        assert!(s3.validate_enums().is_ok());
        let s4: Setting = serde_json::from_str(r#"{"pageOpenMode":"popup"}"#).unwrap();
        assert!(s4.validate_enums().is_err());
    }

    #[test]
    fn net_settings_validation() {
        let mut s = Setting::default();
        assert_eq!(s.validate_net_settings().unwrap(), "");
        s.github_mirror = "https://gh-proxy.com".into();
        assert_eq!(s.validate_net_settings().unwrap(), "https://gh-proxy.com/");
        s.github_mirror = "gh-proxy.com".into();
        assert!(s.validate_net_settings().is_err());
        s.github_mirror = String::new();
        // manual 模式字段不全被拒；补全后通过且能拼出代理 URL
        s.app_proxy_mode = "manual".into();
        assert!(s.validate_net_settings().is_err());
        assert!(s.manual_proxy_url().is_none());
        s.app_proxy_host = "127.0.0.1".into();
        s.app_proxy_port = 1080;
        assert!(s.validate_net_settings().is_ok());
        assert_eq!(s.manual_proxy_url().as_deref(), Some("socks5h://127.0.0.1:1080"));
        // auto 模式不拼手动 URL
        s.app_proxy_mode = "auto".into();
        assert!(s.manual_proxy_url().is_none());
    }

    #[test]
    fn auto_speedtest_interval_validation() {
        let mut s = Setting::default();
        for ok in [0, 1, 3, 6, 12, 24] {
            s.auto_speedtest_interval_hours = ok;
            assert!(s.validate_auto_speedtest_interval().is_ok(), "{ok}");
        }
        for bad in [-1, 2, 5, 48] {
            s.auto_speedtest_interval_hours = bad;
            assert!(s.validate_auto_speedtest_interval().is_err(), "{bad}");
        }
    }

    #[test]
    fn ports_validate_rules() {
        assert!(Ports::default().validate().is_ok());
        // 小于 1024
        let p = Ports { socks5: 80, ..Default::default() };
        assert!(p.validate().unwrap_err().contains("1024"));
        // 页面端口冲突
        let p = Ports { http: DEFAULT_UI_PORT, ..Default::default() };
        assert!(p.validate().unwrap_err().contains("1949"));
        // 页面端口本身不合法
        let p = Ports { ui_port: 80, ..Default::default() };
        assert!(p.validate().unwrap_err().contains("页面端口"));
        let p = Ports { ui_port: 20173, ..Default::default() };
        assert!(p.validate().unwrap_err().contains("内部"));
        // 内部 API 端口冲突
        let p = Ports { http_with_pac: 20173, ..Default::default() };
        assert!(p.validate().unwrap_err().contains("内部"));
        let p = Ports { socks5: 20174, ..Default::default() };
        assert!(p.validate().is_err());
        // 三者重复
        let mut p = Ports::default();
        p.http = p.socks5;
        assert!(p.validate().unwrap_err().contains("不能相同"));
        // api 自定义合法 / 冲突
        let mut p = Ports { api: 21073, ..Default::default() };
        assert!(p.validate().is_ok());
        p.api = DEFAULT_SOCKS_PORT;
        assert!(p.validate().is_err());
        // 自定义三端口合法
        let p = Ports { socks5: 11080, http: 11081, http_with_pac: 11082, api: 0, ui_port: DEFAULT_UI_PORT };
        assert!(p.validate().is_ok());
    }

    #[test]
    fn default_ports_are_1949_series_and_missing_ui_port_falls_back_1949() {
        // 新装种子（3.0.3 起）
        let p = Ports::default();
        assert_eq!((p.ui_port, p.socks5, p.http, p.http_with_pac), (1949, 19490, 19491, 19492));
        assert!(p.is_factory_defaults());
        // 旧存档 JSON 无 uiPort 字段：页面口回退 1949，三口读存档值，
        // 随后由守护启动的一次性强制重置统一（旧值字面量为迁移判定用）
        let old: Ports = serde_json::from_str(r#"{"socks5":20170,"http":20171,"httpWithPac":20172,"api":0}"#).unwrap();
        assert_eq!((old.ui_port, old.socks5, old.http, old.http_with_pac), (1949, 20170, 20171, 20172));
        assert!(old.validate().is_ok());
        assert!(!old.is_factory_defaults());
        // 新存档带 uiPort 时读存档值
        let cur: Ports = serde_json::from_str(r#"{"socks5":19490,"http":19491,"httpWithPac":19492,"api":0,"uiPort":1949}"#).unwrap();
        assert_eq!(cur.ui_port, 1949);
    }

    #[test]
    fn force_reset_3025_overwrites_custom_ports() {
        // 旧默认四口与自定义四口都无条件回 1949 系（旧值字面量为一次性迁移判定用）
        for old in [
            Ports { socks5: 20170, http: 20171, http_with_pac: 20172, api: 0, ui_port: 2017 },
            Ports { socks5: 11080, http: 11081, http_with_pac: 11082, api: 21073, ui_port: 8899 },
        ] {
            let r = old.force_reset_3025(false);
            assert!(r.is_factory_defaults(), "{r:?}");
            assert!(r.validate().is_ok(), "{r:?}");
        }
        // api 自定义保留；api 撞新四口时清 0
        let keep = Ports { api: 21073, ..Ports::default() }.force_reset_3025(false);
        assert_eq!(keep.api, 21073);
        let clash = Ports { api: DEFAULT_SOCKS_PORT, ..Ports::default() }.force_reset_3025(false);
        assert_eq!(clash.api, 0);
        assert!(clash.validate().is_ok());
        // env_override：页面口保留存档值，只重置三口
        let env = Ports { socks5: 11080, http: 11081, http_with_pac: 11082, api: 0, ui_port: 8899 }.force_reset_3025(true);
        assert_eq!((env.ui_port, env.socks5, env.http, env.http_with_pac), (8899, 19490, 19491, 19492));
        assert!(env.validate().is_ok());
    }

    #[test]
    fn gateway_dns_and_token_ttl_defaults_and_validation() {
        // 旧 JSON 缺新字段：网关 DNS 上游默认空（自动）、令牌有效期默认 30 天
        let s: Setting = serde_json::from_str(r#"{"logLevel":"info"}"#).unwrap();
        assert_eq!(s.gateway_dns_upstream, "");
        assert_eq!(s.token_ttl_days, 30);
        let v = serde_json::to_value(Setting::default()).unwrap();
        assert_eq!(v["gatewayDnsUpstream"], "");
        assert_eq!(v["tokenTtlDays"], 30);
        // 网关 DNS：空 / IP / IP:port / IPv6 合法；坏 IP、端口 0 与越界拒绝
        let mut s = Setting::default();
        for ok in ["", "223.5.5.5", "223.5.5.5:53", "223.5.5.5:5353", "::1", "[::1]", "[::1]:53", " 1.1.1.1 "] {
            s.gateway_dns_upstream = ok.into();
            assert!(s.validate_gateway_dns().is_ok(), "{ok}");
        }
        for bad in ["dns.example.com", "223.5.5.5:0", "223.5.5.5:70000", "223.5.5.5:abc", "999.1.1.1", "[::1]:0", "https://dns.google/dns-query"] {
            s.gateway_dns_upstream = bad.into();
            let e = s.validate_gateway_dns().unwrap_err();
            assert!(e.contains("网关 DNS 上游"), "{bad}: {e}");
        }
        // 令牌有效期：0（永不过期）–3650 合法，越界拒绝
        for ok in [0, 1, 30, 3650] {
            s.token_ttl_days = ok;
            assert!(s.validate_token_ttl().is_ok(), "{ok}");
        }
        for bad in [-1, 3651] {
            s.token_ttl_days = bad;
            assert!(s.validate_token_ttl().is_err(), "{bad}");
        }
        // parse_ip_port 规范化口径（无端口补 53）
        assert_eq!(parse_ip_port("223.5.5.5"), Some(("223.5.5.5".parse().unwrap(), 53)));
        assert_eq!(parse_ip_port("[2001:db8::1]:5353"), Some(("2001:db8::1".parse().unwrap(), 5353)));
        assert_eq!(parse_ip_port("223.5.5.5:0"), None);
    }

    #[test]
    fn parse_dns_hosts_ok_and_errors() {
        let text = "# 注释行\nExample.COM=1.2.3.4, 5.6.7.8\n\nnas.home=192.168.1.10\nexample.com=9.9.9.9,1.2.3.4\nv6.example.com=::1\n";
        let hosts = parse_dns_hosts(text).unwrap();
        assert_eq!(hosts.len(), 3);
        // 域名小写化；同域名多行合并去重
        assert_eq!(hosts[0], ("example.com".to_string(), vec!["1.2.3.4".to_string(), "5.6.7.8".to_string(), "9.9.9.9".to_string()]));
        assert_eq!(hosts[1].0, "nas.home");
        assert_eq!(hosts[2].1, vec!["::1".to_string()]);
        // 空文本 -> 空列表
        assert!(parse_dns_hosts("  \n# 只有注释\n").unwrap().is_empty());
        // 错误带行号
        assert!(parse_dns_hosts("ok.com=1.1.1.1\nbadline\n").unwrap_err().contains("第 2 行"));
        assert!(parse_dns_hosts("ok.com=999.1.1.1\n").unwrap_err().contains("第 1 行"));
        // 单标签内网名允许；空标签不合法
        assert_eq!(parse_dns_hosts("nas=192.168.1.10\n").unwrap()[0].0, "nas");
        assert!(parse_dns_hosts("a..b=1.1.1.1\n").unwrap_err().contains("域名不合法"));
        assert!(parse_dns_hosts("ok.com=\n").unwrap_err().contains("缺少 IP"));
        assert!(parse_dns_hosts("ok.com=1.1.1.1,abc\n").unwrap_err().contains("IP 不合法"));
    }
}
