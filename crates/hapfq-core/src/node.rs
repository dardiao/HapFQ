//! 节点模型：各协议字段的交集，
//! 只保留两家都有的核心字段。协议实现不在这里——这里只做模型与解析，
//! 真正跑流量的是外部 Xray / sing-box 核心（二进制子进程）。

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Vmess,
    Vless,
    Trojan,
    Shadowsocks,
    Socks,
    Http,
    Hysteria2,
    Tuic,
    Anytls,
    Juicity,
    Wireguard,
    #[serde(other)]
    Unknown,
}

impl Protocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Protocol::Vmess => "vmess",
            Protocol::Vless => "vless",
            Protocol::Trojan => "trojan",
            Protocol::Shadowsocks => "ss",
            Protocol::Socks => "socks",
            Protocol::Http => "http",
            Protocol::Hysteria2 => "hysteria2",
            Protocol::Tuic => "tuic",
            Protocol::Anytls => "anytls",
            Protocol::Juicity => "juicity",
            Protocol::Wireguard => "wireguard",
            Protocol::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Node {
    /// 显示名（链接 # 后面的 remark，缺省用 host:port）
    pub name: String,
    /// 手动分组名（空 = 默认分组；订阅节点忽略此字段）
    #[serde(default)]
    pub mgroup: String,
    pub protocol: Protocol,
    pub address: String,
    pub port: u16,
    /// uuid / password / method 视协议而定：vmess/vless=uuid, trojan/ss=密码
    pub credential: String,
    /// ss 的加密方法、vmess 的 alterId 等，按协议解释
    #[serde(default)]
    pub method: String,
    /// vmess/vless/trojan 的传输层：tcp/ws/grpc/h2/quic/xhttp…
    #[serde(default)]
    pub network: String,
    /// TLS / Reality 等
    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub sni: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub host: String,
    /// 来源订阅名（为空表示手动添加）
    #[serde(default)]
    pub group: String,
    /// 安全层："" / "tls" / "reality"（tls 字段保留兼容，reality 时 tls 也为 true）
    #[serde(default)]
    pub security: String,
    /// VLESS flow，如 xtls-rprx-vision
    #[serde(default)]
    pub flow: String,
    /// Reality publicKey（链接参数 pbk）
    #[serde(default)]
    pub public_key: String,
    /// Reality shortId（链接参数 sid）
    #[serde(default)]
    pub short_id: String,
    /// TLS/Reality 指纹（链接参数 fp），空时生成器用 chrome
    #[serde(default)]
    pub fingerprint: String,
    /// vmess alterId（旧版节点 >0，新版恒 0）
    #[serde(default)]
    pub alter_id: u16,
    /// 跳过证书校验（Clash skip-cert-verify / 链接 allowInsecure=1）
    #[serde(default)]
    pub allow_insecure: bool,
    /// socks/http 上游用户名（credential 存密码）；tuic 的 uuid 也存这里（credential 存 password）
    #[serde(default)]
    pub username: String,
    /// allow_insecure 节点启动时抓取的证书 SHA256 指纹（Xray 新版已移除 allowInsecure，改用证书钉扎）
    #[serde(default)]
    pub cert_pin: String,
    /// xhttp mode（auto/packet-up/stream-up/stream-one），空时生成器用 auto
    #[serde(default)]
    pub mode: String,
    /// hysteria2 obfs 类型（目前只有 salamander），空表示无 obfs
    #[serde(default)]
    pub obfs: String,
    /// hysteria2 obfs 密码
    #[serde(default)]
    pub obfs_password: String,
    /// hysteria2 上行带宽 Mbps（0 = 不限制/不生成）
    #[serde(default)]
    pub up_mbps: u32,
    /// hysteria2 下行带宽 Mbps（0 = 不限制/不生成）
    #[serde(default)]
    pub down_mbps: u32,
    /// tuic 拥塞控制（bbr/cubic/new_reno），空时生成器用 bbr
    #[serde(default)]
    pub congestion_control: String,
    /// tuic UDP 中继模式（native/quic），空时生成器用 native
    #[serde(default)]
    pub udp_relay_mode: String,
    /// anytls padding scheme（多行文本，一行一条规则）。
    /// 注意：sing-box 的 anytls 出站没有 padding_scheme 字段（scheme 由服务端下发），
    /// 写进出站配置会被 sing-box 拒收；此字段只做解析保留，不进生成配置。
    #[serde(default)]
    pub padding_scheme: String,
    /// WireGuard 本机私钥（base64）
    #[serde(default)]
    pub wg_private_key: String,
    /// WireGuard 对端公钥（base64）；与 Reality 的 public_key 分开存，避免混淆
    #[serde(default)]
    pub wg_public_key: String,
    /// WireGuard 本机隧道地址，逗号分隔可多个（如 "172.16.0.2/32,fd00::2/128"）
    #[serde(default)]
    pub wg_address: String,
    /// WireGuard MTU（0 = 不写，用核心默认）
    #[serde(default)]
    pub wg_mtu: u16,
    /// WireGuard reserved 三字节，逗号分隔（如 "1,2,3"），空表示无
    #[serde(default)]
    pub wg_reserved: String,
    /// WireGuard 预共享密钥（base64），空表示无
    #[serde(default)]
    pub wg_preshared_key: String,
    /// 前置节点（链式代理，2.5.0）：本节点拨号经前置节点出口。
    /// 编码：""=无前置；"node:<identity_key>"=前置为某节点（按身份解析，
    /// 订阅更新后同身份节点自动续上）；"auto:sub:N"/"auto:grp:N"=前置为自动组。
    #[serde(default)]
    pub dialer: String,
}

impl Default for Node {
    fn default() -> Self {
        Self {
            name: String::new(),
            mgroup: String::new(),
            protocol: Protocol::Unknown,
            address: String::new(),
            port: 0,
            credential: String::new(),
            method: String::new(),
            network: String::new(),
            tls: false,
            sni: String::new(),
            path: String::new(),
            host: String::new(),
            group: String::new(),
            security: String::new(),
            flow: String::new(),
            public_key: String::new(),
            short_id: String::new(),
            fingerprint: String::new(),
            alter_id: 0,
            allow_insecure: false,
            username: String::new(),
            cert_pin: String::new(),
            mode: String::new(),
            obfs: String::new(),
            obfs_password: String::new(),
            up_mbps: 0,
            down_mbps: 0,
            congestion_control: String::new(),
            udp_relay_mode: String::new(),
            padding_scheme: String::new(),
            wg_private_key: String::new(),
            wg_public_key: String::new(),
            wg_address: String::new(),
            wg_mtu: 0,
            wg_reserved: String::new(),
            wg_preshared_key: String::new(),
            dialer: String::new(),
        }
    }
}

/// 传输层归一化：Xray 26 已移除 splithttp（透传旧名有拒启动风险），统一成 xhttp；
/// 顺带小写去空白，解析层与生成层共用，保证两边看到的 network 一致。
pub fn normalize_network(raw: &str) -> String {
    match raw.trim().to_lowercase().as_str() {
        "splithttp" => "xhttp".to_string(),
        other => other.to_string(),
    }
}

impl Node {
    /// 节点身份键（去重判定）：协议+服务器+端口+凭据+传输关键参数。
    /// 不含显示名/分组/证书指纹/指纹伪装——同身份不同名字的机场节点视为同一节点。
    pub fn identity_key(&self) -> String {
        // 含全部会影响连接行为的字段：tls/allow_insecure（安全语义不同不得合并）、
        // hysteria2 带宽、WireGuard 地址/reserved/预共享密钥；不含显示名/分组/utls 指纹。
        // 字段用 \u{1f} 连接并剔除字段内的该字符，避免分隔符碰撞误判同一节点。
        let parts: Vec<String> = vec![
            self.protocol.as_str().to_string(),
            self.address.trim().to_lowercase(),
            self.port.to_string(),
            self.credential.clone(),
            self.username.clone(),
            self.method.clone(),
            normalize_network(&self.network),
            self.tls.to_string(),
            self.security.clone(),
            self.sni.clone(),
            self.path.clone(),
            self.host.clone(),
            self.flow.clone(),
            self.public_key.clone(),
            self.short_id.clone(),
            self.alter_id.to_string(),
            self.allow_insecure.to_string(),
            self.mode.clone(),
            self.obfs.clone(),
            self.obfs_password.clone(),
            self.up_mbps.to_string(),
            self.down_mbps.to_string(),
            self.congestion_control.clone(),
            self.udp_relay_mode.clone(),
            self.wg_private_key.clone(),
            self.wg_public_key.clone(),
            self.wg_address.clone(),
            self.wg_mtu.to_string(),
            self.wg_reserved.clone(),
            self.wg_preshared_key.clone(),
        ];
        parts.iter().map(|p| p.replace('\u{1f}', "")).collect::<Vec<_>>().join("\u{1f}")
    }

    pub fn display(&self) -> String {
        format!("{} [{}] {}:{}", self.name, self.protocol.as_str(), self.address, self.port)
    }

    /// 核心选择：anytls/hysteria2/tuic 只有 sing-box 支持，走 sing-box；
    /// 其余走 Xray（xhttp 传输只有 Xray 支持，必须走 Xray）。
    /// WireGuard 两边都支持，归 Xray 家族（链式 TUN 可用）。
    /// juicity 经 juicity-client 链式转换成本地 socks 节点（juicity.rs），
    /// 家族中立：单节点归 Xray 家族，自动组两家族都可入候选。
    pub fn uses_singbox(&self) -> bool {
        matches!(self.protocol, Protocol::Anytls | Protocol::Hysteria2 | Protocol::Tuic)
    }

    /// WireGuard 本机隧道地址列表：逗号拆分、去空，并给裸 IP 补主机前缀
    /// （IPv4 /32、IPv6 /128）——Clash 的 ip 字段常是裸 IP，Xray/sing-box 都要 CIDR。
    pub fn wg_addresses(&self) -> Vec<String> {
        self.wg_address
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| {
                if s.contains('/') {
                    s.to_string()
                } else if s.contains(':') {
                    format!("{s}/128")
                } else {
                    format!("{s}/32")
                }
            })
            .collect()
    }

    /// WireGuard reserved 三字节：解析 "1,2,3" 形式，非法/为空返回空 vec。
    pub fn wg_reserved_bytes(&self) -> Vec<u8> {
        self.wg_reserved
            .split(',')
            .map(|s| s.trim().parse::<u8>())
            .collect::<Result<Vec<u8>, _>>()
            .unwrap_or_default()
    }
}
