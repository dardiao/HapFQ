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
}

impl Default for Ports {
    fn default() -> Self {
        Self { socks5: 20170, http: 20171, http_with_pac: 20172, api: 0 }
    }
}

/// UI 监听端口（守护 HTTP 服务）：用户端口不得与之冲突
pub const UI_PORT: u16 = 2017;
/// 核心内部 API 固定端口：Xray StatsService（api=0 时）与 sing-box clash_api
pub const XRAY_API_PORT: u16 = 20173;
pub const CLASH_API_PORT_FIXED: u16 = 20174;

impl Ports {
    /// 端口校验：三个用户端口须在 1024–65535、互不相同、不与 UI 2017 及
    /// 核心内部 API 端口（20173/20174）冲突；api 非 0 时同样校验且不得与三者重合。
    pub fn validate(&self) -> Result<(), String> {
        let named = [("SOCKS 端口", self.socks5), ("HTTP 端口", self.http), ("规则端口", self.http_with_pac)];
        for (name, p) in named {
            if p < 1024 {
                return Err(format!("{name} {p} 不合法：端口须在 1024–65535 之间"));
            }
            if p == UI_PORT {
                return Err(format!("{name} 不能用 {UI_PORT}：这是 HapFQ 页面端口"));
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
            if self.api == UI_PORT || self.api == self.socks5 || self.api == self.http || self.api == self.http_with_pac {
                return Err(format!("API 端口 {} 与其他端口冲突", self.api));
            }
            if self.api == XRAY_API_PORT || self.api == CLASH_API_PORT_FIXED {
                return Err(format!("API 端口 {} 不能用：这是核心内部 API 端口（20173/20174）", self.api));
            }
        }
        Ok(())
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
        assert_eq!(s.allow_lan_ui, false);
        assert_eq!(s.auto_speedtest_interval_hours, 0);
        assert_eq!(v["allowLanUi"], false);
        assert_eq!(v["autoSpeedtestIntervalHours"], 0);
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
        let mut p = Ports::default();
        p.socks5 = 80;
        assert!(p.validate().unwrap_err().contains("1024"));
        // UI 端口冲突
        let mut p = Ports::default();
        p.http = 2017;
        assert!(p.validate().unwrap_err().contains("2017"));
        // 内部 API 端口冲突
        let mut p = Ports::default();
        p.http_with_pac = 20173;
        assert!(p.validate().unwrap_err().contains("内部"));
        let mut p = Ports::default();
        p.socks5 = 20174;
        assert!(p.validate().is_err());
        // 三者重复
        let mut p = Ports::default();
        p.http = p.socks5;
        assert!(p.validate().unwrap_err().contains("不能相同"));
        // api 自定义合法 / 冲突
        let mut p = Ports::default();
        p.api = 21073;
        assert!(p.validate().is_ok());
        p.api = 20170;
        assert!(p.validate().is_err());
        // 自定义三端口合法
        let p = Ports { socks5: 11080, http: 11081, http_with_pac: 11082, api: 0 };
        assert!(p.validate().is_ok());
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
