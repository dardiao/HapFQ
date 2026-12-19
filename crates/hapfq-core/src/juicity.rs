//! Juicity 支持：官方 juicity-client 子进程提供本地 SOCKS5 入站，
//! HapFQ 把 juicity 节点链式转换成本地 socks 节点，Xray / sing-box 生成器
//! 与 TUN 链式模式全部复用，不自研 QUIC 握手。
//!
//! 链式端口从 20175 起分配（内部口），避开用户三口、UI 2017 与
//! Xray stats 20173 / sing-box clash_api 20174；用户改端口撞上时自动顺延。

use crate::node::{Node, Protocol};
use crate::setting::Ports;
use serde_json::{json, Value};

/// Juicity 链式本地 SOCKS 口起始值（内部口，不进用户端口设置）
pub const JUICITY_PORT_BASE: u16 = 20175;

/// 分配 count 个链式端口：从 JUICITY_PORT_BASE 起递增，跳过 reserved。
/// reserved 应含用户 socks/http/规则口、UI 2017、stats 20173、clash_api 20174。
pub fn alloc_chain_ports(count: usize, reserved: &[u16]) -> Vec<u16> {
    let mut out = Vec::new();
    let mut p = JUICITY_PORT_BASE;
    while out.len() < count && p < u16::MAX {
        if !reserved.contains(&p) && !out.contains(&p) {
            out.push(p);
        }
        p += 1;
    }
    out
}

/// 保留端口集合：用户三口 + UI/stats/clash_api 内部口
pub fn reserved_ports(ports: &Ports) -> Vec<u16> {
    vec![2017, 20173, 20174, ports.socks5, ports.http, ports.http_with_pac]
}

/// juicity-client 配置（官方 example-client.json 字段）。
/// server_addr 为实际拨号地址（守护启动前已把域名解析成 IP 时传 IP，
/// 避免客户端在 TUN 下解析自身节点域名成环；sni 仍用节点域名/SNI）。
pub fn juicity_client_config(node: &Node, listen_port: u16, server_addr: &str) -> Value {
    let sni = if !node.sni.is_empty() {
        node.sni.clone()
    } else if node.address.parse::<std::net::IpAddr>().is_err() {
        node.address.clone()
    } else {
        String::new()
    };
    let cc = if node.congestion_control.is_empty() { "bbr".to_string() } else { node.congestion_control.clone() };
    let mut cfg = json!({
        "listen": format!("127.0.0.1:{listen_port}"),
        "server": format!("{}:{}", server_addr, node.port),
        "uuid": node.username,
        "password": node.credential,
        "allow_insecure": node.allow_insecure,
        "congestion_control": cc,
        "log_level": "info"
    });
    if !sni.is_empty() {
        cfg["sni"] = json!(sni);
    }
    if !node.cert_pin.is_empty() {
        cfg["pinned_certchain_sha256"] = json!(node.cert_pin);
    }
    cfg
}

/// 单个 juicity 节点的链式形态：指向本地 juicity-client 的 socks 节点
/// （链式代理的实体图变换与 chain_transform 共用，保证形状一致）。
pub fn chained_socks_node(node: &Node, port: u16) -> Node {
    Node {
        name: node.name.clone(),
        mgroup: node.mgroup.clone(),
        protocol: Protocol::Socks,
        address: "127.0.0.1".into(),
        port,
        group: node.group.clone(),
        ..Default::default()
    }
}

/// 链式转换：juicity 节点替换为指向本地 juicity-client 的 socks 节点，
/// 其余节点原样。返回（转换后节点列表，与原列表同序同长；
/// juicity 原节点与其链式端口的配对，供守护拉起客户端）。
/// 同序同长保证 Xray balancer 的 proxy-N 编号与 observatory 映射不变。
pub fn chain_transform(nodes: &[Node], ports: &Ports) -> (Vec<Node>, Vec<(Node, u16)>) {
    let juicity_count = nodes.iter().filter(|n| n.protocol == Protocol::Juicity).count();
    if juicity_count == 0 {
        return (nodes.to_vec(), Vec::new());
    }
    let chain_ports = alloc_chain_ports(juicity_count, &reserved_ports(ports));
    let mut out = Vec::with_capacity(nodes.len());
    let mut pairs: Vec<(Node, u16)> = Vec::new();
    let mut idx = 0usize;
    for n in nodes {
        if n.protocol == Protocol::Juicity {
            let port = chain_ports[idx];
            idx += 1;
            pairs.push((n.clone(), port));
            out.push(chained_socks_node(n, port));
        } else {
            out.push(n.clone());
        }
    }
    (out, pairs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ju_node(name: &str) -> Node {
        Node {
            name: name.into(),
            protocol: Protocol::Juicity,
            address: "ju.example.com".into(),
            port: 443,
            username: "00000000-0000-0000-0000-000000000001".into(),
            credential: "pw".into(),
            sni: "www.example.com".into(),
            congestion_control: "bbr".into(),
            tls: true,
            security: "tls".into(),
            ..Default::default()
        }
    }

    #[test]
    fn alloc_ports_skips_reserved() {
        let ports = Ports::default();
        assert_eq!(alloc_chain_ports(3, &reserved_ports(&ports)), vec![20175, 20176, 20177]);
        // 用户把 socks 口改到 20175：链式口顺延避开
        let ports = Ports { socks5: 20175, http: 20176, ..Ports::default() };
        assert_eq!(alloc_chain_ports(2, &reserved_ports(&ports)), vec![20177, 20178]);
    }

    #[test]
    fn client_config_fields() {
        let n = ju_node("JU-01");
        let cfg = juicity_client_config(&n, 20175, "203.0.113.9");
        assert_eq!(cfg["listen"], "127.0.0.1:20175");
        assert_eq!(cfg["server"], "203.0.113.9:443");
        assert_eq!(cfg["uuid"], "00000000-0000-0000-0000-000000000001");
        assert_eq!(cfg["password"], "pw");
        assert_eq!(cfg["sni"], "www.example.com");
        assert_eq!(cfg["congestion_control"], "bbr");
        assert_eq!(cfg["allow_insecure"], false);
        assert!(cfg.get("pinned_certchain_sha256").is_none());
        // sni 缺省时用节点域名；拥塞控制缺省 bbr；钉扎写入
        let mut n2 = ju_node("JU-02");
        n2.sni = String::new();
        n2.congestion_control = String::new();
        n2.cert_pin = "abc123".into();
        n2.allow_insecure = true;
        let cfg = juicity_client_config(&n2, 20176, "ju.example.com");
        assert_eq!(cfg["sni"], "ju.example.com");
        assert_eq!(cfg["congestion_control"], "bbr");
        assert_eq!(cfg["pinned_certchain_sha256"], "abc123");
        assert_eq!(cfg["allow_insecure"], true);
    }

    #[test]
    fn chain_transform_preserves_order() {
        let vless = Node { name: "V".into(), protocol: Protocol::Vless, address: "1.2.3.4".into(), port: 443, credential: "u".into(), ..Default::default() };
        let nodes = vec![ju_node("J1"), vless.clone(), ju_node("J2")];
        let (out, pairs) = chain_transform(&nodes, &Ports::default());
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].protocol, Protocol::Socks);
        assert_eq!(out[0].address, "127.0.0.1");
        assert_eq!(out[0].port, 20175);
        assert_eq!(out[0].name, "J1");
        assert_eq!(out[1], vless);
        assert_eq!(out[2].port, 20176);
        assert_eq!(pairs.len(), 2);
        assert_eq!(pairs[0].0.name, "J1");
        assert_eq!(pairs[1].1, 20176);
        // 无 juicity 时原样返回
        let (out2, pairs2) = chain_transform(&[vless], &Ports::default());
        assert_eq!(out2.len(), 1);
        assert!(pairs2.is_empty());
    }
}
