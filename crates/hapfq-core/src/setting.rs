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
}

impl Setting {
    /// dns_servers 拆成条目：逗号分隔、去空白、去空项。合法性（IP / DoH URL）由各生成器校验。
    pub fn dns_server_entries(&self) -> Vec<String> {
        self.dns_servers.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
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
    }
}
