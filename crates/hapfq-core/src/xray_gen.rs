//! Xray 配置生成：
//! socks(20170) / http(20171) 全局代理口 + rule-http(20172) 规则口，
//! 规则口走自定义规则（或 pacMode 预设），全局口直达 proxy。
//! 协议握手不在这里实现：生成配置后拉起外部 Xray 子进程。

use crate::node::{normalize_network, Node, Protocol};
use crate::rules::{pac_uses_rules_text, parse_rules, preset_rules, rules_to_xray_rules, ExtOutbound, Rules};
use crate::setting::{Ports, Setting, XRAY_API_PORT};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};

/// Xray StatsService API 端口：Ports.api 非 0 用它，0 时固定 20173（避开 20170-20172）
pub fn stats_api_port(ports: &Ports) -> u16 {
    if ports.api == 0 { XRAY_API_PORT } else { ports.api }
}

/// 流量统计三件套：stats 开关 + StatsService + policy（入站/出站双向计数）。
/// api 入站与路由规则在生成函数里单独加（dokodemo-door 127.0.0.1:api端口 -> api outbound）。
fn stats_blocks() -> (Value, Value, Value) {
    (
        json!({}),
        json!({"tag": "api", "services": ["StatsService"]}),
        json!({
            "levels": {"0": {"statsUserUplink": true, "statsUserDownlink": true}},
            "system": {"statsInboundUplink": true, "statsInboundDownlink": true, "statsOutboundUplink": true, "statsOutboundDownlink": true}
        }),
    )
}

fn api_inbound(ports: &Ports) -> Value {
    json!({"tag": "api", "port": stats_api_port(ports), "listen": "127.0.0.1", "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"}})
}

fn api_route_rule() -> Value {
    json!({"type": "field", "inboundTag": ["api"], "outboundTag": "api"})
}

fn stream_settings(node: &Node) -> Value {
    // 生成层再归一化一次：老 state.json 里可能存着 splithttp，Xray 26 已无此传输名
    let normalized = normalize_network(&node.network);
    let network = if normalized.is_empty() { "tcp" } else { normalized.as_str() };
    let mut ss = json!({"network": network});
    let sni = if !node.sni.is_empty() { &node.sni } else { &node.address };
    let fingerprint = if node.fingerprint.is_empty() { "chrome" } else { &node.fingerprint };
    if node.security == "reality" {
        ss["security"] = json!("reality");
        ss["realitySettings"] = json!({
            "serverName": sni,
            "fingerprint": fingerprint,
            "publicKey": node.public_key,
            "shortId": node.short_id,
            "spiderX": ""
        });
    } else if node.tls {
        ss["security"] = json!("tls");
        // Xray 26.x 已移除 allowInsecure（写 true 核心直接拒启动）；skip-cert-verify 节点改走证书钉扎
        let mut tls = json!({"serverName": sni, "fingerprint": fingerprint});
        if !node.cert_pin.is_empty() {
            tls["pinnedPeerCertSha256"] = json!(node.cert_pin);
        }
        ss["tlsSettings"] = tls;
    } else {
        ss["security"] = json!("none");
    }
    match network {
        "ws" => {
            let mut ws = json!({"path": if node.path.is_empty() { "/" } else { &node.path }});
            if !node.host.is_empty() {
                ws["headers"] = json!({"Host": node.host});
            }
            ss["wsSettings"] = ws;
        }
        "grpc" => {
            let mut grpc = json!({"serviceName": node.path});
            if !node.host.is_empty() {
                grpc["authority"] = json!(node.host);
            }
            ss["grpcSettings"] = grpc;
        }
        "xhttp" => {
            ss["xhttpSettings"] = json!({"path": if node.path.is_empty() { "/" } else { &node.path }, "host": node.host, "mode": if node.mode.is_empty() { "auto" } else { &node.mode }});
        }
        "httpupgrade" => {
            ss["httpupgradeSettings"] = json!({"path": if node.path.is_empty() { "/" } else { &node.path }, "host": node.host});
        }
        "h2" | "http" => {
            ss["httpSettings"] = json!({"path": if node.path.is_empty() { "/" } else { &node.path }, "host": if node.host.is_empty() { vec![] } else { vec![node.host.clone()] }});
        }
        _ => {}
    }
    ss
}

pub fn outbound_json(node: &Node, tag: &str) -> Result<Value> {
    let (proto, settings) = match node.protocol {
        Protocol::Vmess => ("vmess", json!({"vnext":[{"address":node.address,"port":node.port,"users":[{"id":node.credential,"alterId":node.alter_id,"security": if matches!(node.method.as_str(), "auto"|"aes-128-gcm"|"chacha20-poly1305"|"none") { node.method.as_str() } else { "auto" }}]}]})),
        Protocol::Vless => ("vless", json!({"vnext":[{"address":node.address,"port":node.port,"users":[{"id":node.credential,"encryption":"none","flow": if matches!(normalize_network(&node.network).as_str(), "" | "tcp") { node.flow.as_str() } else { "" }}]}]})),
        Protocol::Trojan => ("trojan", json!({"servers":[{"address":node.address,"port":node.port,"password":node.credential}]})),
        Protocol::Shadowsocks => ("shadowsocks", json!({"servers":[{"address":node.address,"port":node.port,"method":node.method,"password":node.credential}]})),
        Protocol::Socks => ("socks", {
            let mut srv = json!({"address":node.address,"port":node.port});
            if !node.username.is_empty() { srv["users"] = json!([{"user": node.username, "pass": node.credential}]); }
            json!({"servers":[srv]})
        }),
        Protocol::Http => ("http", {
            let mut srv = json!({"address":node.address,"port":node.port});
            if !node.username.is_empty() { srv["users"] = json!([{"user": node.username, "pass": node.credential}]); }
            json!({"servers":[srv]})
        }),
        Protocol::Wireguard => ("wireguard", {
            // Xray 26.11.9 实测支持 settings.reserved（[u8;3] 数组，WARP 场景用），非空才写
            let endpoint = if node.address.contains(':') && !node.address.starts_with('[') {
                format!("[{}]:{}", node.address, node.port)
            } else {
                format!("{}:{}", node.address, node.port)
            };
            let mut peer = json!({
                "publicKey": node.wg_public_key,
                "endpoint": endpoint,
                "allowedIPs": ["0.0.0.0/0", "::/0"],
                "keepAlive": 25
            });
            if !node.wg_preshared_key.is_empty() {
                peer["preSharedKey"] = json!(node.wg_preshared_key);
            }
            let mut s = json!({
                "secretKey": node.wg_private_key,
                "address": node.wg_addresses(),
                "peers": [peer]
            });
            if node.wg_mtu > 0 {
                s["mtu"] = json!(node.wg_mtu);
            }
            let reserved = node.wg_reserved_bytes();
            if !reserved.is_empty() {
                s["reserved"] = json!(reserved);
            }
            s
        }),
        Protocol::Juicity => return Err(anyhow!("juicity 节点须先经链式转换（juicity::chain_transform）再生成配置")),
        p => return Err(anyhow!("{} 协议需 sing-box 核心，Xray 不支持（守护进程会按协议自动选核心）", p.as_str())),
    };
    let mut ob = json!({"tag": tag, "protocol": proto, "settings": settings});
    // ss+ws/tls 节点也要挂 streamSettings，否则传输层被丢、握手必失败；
    // 纯 tcp 无 TLS 的 ss 保持原有形状不变
    let ss_needs_stream = node.protocol == Protocol::Shadowsocks
        && (!matches!(normalize_network(&node.network).as_str(), "" | "tcp") || node.tls);
    if matches!(node.protocol, Protocol::Vmess | Protocol::Vless | Protocol::Trojan) || ss_needs_stream {
        ob["streamSettings"] = stream_settings(node);
    }
    Ok(ob)
}

/// 入站监听地址：port_sharing 开 = 局域网共享（0.0.0.0），关 = 仅本机。
/// TUN 链式经 127.0.0.1:20170 连入，两种监听都不受影响。
pub(crate) fn listen_addr(setting: &Setting) -> &'static str {
    if setting.port_sharing { "0.0.0.0" } else { "127.0.0.1" }
}

/// outbound 是否带 xtls-rprx-vision flow（mux 与 vision 不兼容，Xray 会拒收/失效）。
fn has_vision_flow(ob: &Value) -> bool {
    ob.pointer("/settings/vnext/0/users/0/flow")
        .and_then(|v| v.as_str())
        .map(|f| f.contains("vision"))
        .unwrap_or(false)
}

/// 把 mux / TCP Fast Open 设置落到代理 outbound 上（direct/block 不调用）。
/// WireGuard 跳过：mux 是 TCP 流复用、TFO 是 TCP sockopt，对 UDP 隧道无意义，
/// 写上只会增加运行时不确定性。
fn apply_proxy_options(ob: &mut Value, setting: &Setting) {
    if ob.get("protocol").and_then(|p| p.as_str()) == Some("wireguard") {
        return;
    }
    if setting.mux_on == "yes" && !has_vision_flow(ob) {
        ob["mux"] = json!({"enabled": true, "concurrency": setting.mux.clamp(1, 1024)});
    }
    if setting.tcp_fast_open == "yes" {
        if ob.get("streamSettings").is_none() {
            ob["streamSettings"] = json!({"network": "tcp"});
        }
        if let Some(ss) = ob["streamSettings"].as_object_mut() {
            let sockopt = ss.entry("sockopt".to_string()).or_insert_with(|| json!({}));
            if let Some(so) = sockopt.as_object_mut() {
                // 合并进已有 sockopt，不覆盖其他键（如 mark）
                so.insert("tcpFastOpen".to_string(), json!(true));
            }
        }
    }
}

fn sniffing(setting: &Setting) -> Value {
    let dest: Vec<&str> = setting.inbound_sniffing.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    json!({"enabled": !dest.is_empty(), "destOverride": dest, "routeOnly": setting.route_only})
}

/// 生成规则是否取 rules_text 解析结果：自定义与 GFWList（下载清单写在 rules_text 里）。
/// GFWList 模式下 rules_text 无任何规则条目时回退预设（旧状态未下载过清单时
/// rules_text 可能为空，生成空规则会让全部流量落到默认出口）。
fn use_rules_text(setting: &Setting, custom_rules: &Rules) -> bool {
    pac_uses_rules_text(&setting.pac_mode)
        && !(setting.pac_mode == "gfwlist" && custom_rules.rules.is_empty())
}

/// 非自定义模式的预设规则：直接用 rules::preset_rules 的文本生成，
/// 与页面上展示/可编辑的预设文本保持同一语义（whitelist/blacklist/gfwlist/global）。
fn preset_xray_rules(setting: &Setting) -> Vec<Value> {
    let text = preset_rules(&setting.pac_mode).unwrap_or_else(|| preset_rules("whitelist").unwrap());
    parse_rules(&text).map(|r| rules_to_xray_rules(&r)).unwrap_or_default()
}

/// custom DNS 条目是否可写进 Xray dns.servers：DoH URL、IP、IP:端口或主机名。
fn valid_xray_dns_entry(entry: &str) -> bool {
    if entry.chars().any(|c| c.is_whitespace()) {
        return false;
    }
    if let Some(rest) = entry.strip_prefix("https://") {
        return !rest.is_empty();
    }
    entry.parse::<std::net::IpAddr>().is_ok()
        || entry.parse::<std::net::SocketAddr>().is_ok()
        || entry.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// Xray dns 段。dns_hijack=no 或 system 模式不写 dns 段（用系统解析）；
/// remote：国内域名走 223.5.5.5，其余走 1.1.1.1 DoH（IP 形式免引导解析，
/// DoH 流量经 dns_route_rules 的 hapfq-dns 路由强制走 proxy）；custom：dns_servers 逐条写入，空/全非法回退默认。
fn dns_config(setting: &Setting) -> Option<Value> {
    if setting.dns_hijack == "no" {
        return None;
    }
    // 自定义 hosts：解析失败时按无 hosts 处理（保存入口已校验，生成层不因坏数据拒启动）
    let hosts = setting.dns_hosts_entries().unwrap_or_default();
    let hosts_json = |hosts: &[(String, Vec<String>)]| -> Value {
        let mut map = serde_json::Map::new();
        for (d, ips) in hosts {
            map.insert(d.clone(), json!(ips));
        }
        Value::Object(map)
    };
    match setting.dns_mode.as_str() {
        "remote" => {
            let mut v = json!({
                "tag": "hapfq-dns",
                "servers": [
                    {"address": "223.5.5.5", "domains": ["geosite:cn"]},
                    "https://1.1.1.1/dns-query"
                ],
                "queryStrategy": "UseIP"
            });
            if !hosts.is_empty() {
                v["hosts"] = hosts_json(&hosts);
            }
            Some(v)
        }
        "custom" => {
            let mut servers: Vec<Value> = setting
                .dns_server_entries()
                .into_iter()
                .filter(|e| valid_xray_dns_entry(e))
                .map(|e| json!(e))
                .collect();
            if servers.is_empty() {
                servers = vec![json!("223.5.5.5"), json!("8.8.8.8")];
            }
            let mut v = json!({"servers": servers, "queryStrategy": "UseIP"});
            if !hosts.is_empty() {
                v["hosts"] = hosts_json(&hosts);
            }
            Some(v)
        }
        // system 模式：无 hosts 时不写 dns 段（与旧行为一致）；有 hosts 时写
        // hosts + localhost（系统解析器），hosts 命中优先、其余仍走系统解析
        _ => {
            if hosts.is_empty() {
                None
            } else {
                Some(json!({"hosts": hosts_json(&hosts), "servers": ["localhost"], "queryStrategy": "UseIP"}))
            }
        }
    }
}

/// remote DNS 的路由规则：dns 段的查询以 hapfq-dns 入站身份进路由。
/// 1.1.1.1 的 DoH 流量强制走 proxy（auto 组用 balancerTag），其余 DNS 流量
/// （223.5.5.5 国内解析）直连——不靠普通分流规则碰运气，DoH 也不会被本地污染。
/// 仅 remote 模式且 dns_hijack != "no" 时生成（与 dns_config 的 tag 对应）。
fn dns_route_rules(setting: &Setting, auto: bool) -> Vec<Value> {
    if setting.dns_mode != "remote" || setting.dns_hijack == "no" {
        return Vec::new();
    }
    let doh = if auto {
        json!({"type":"field","balancerTag":"proxy","inboundTag":["hapfq-dns"],"ip":["1.1.1.1"]})
    } else {
        json!({"type":"field","outboundTag":"proxy","inboundTag":["hapfq-dns"],"ip":["1.1.1.1"]})
    };
    vec![doh, json!({"type":"field","outboundTag":"direct","inboundTag":["hapfq-dns"]})]
}

pub fn generate_xray(node: &Node, setting: &Setting, ports: &Ports, custom_rules: &Rules, ext_outbounds: &[ExtOutbound]) -> Result<Value> {
    let mut proxy_ob = outbound_json(node, "proxy")?;
    apply_proxy_options(&mut proxy_ob, setting);
    let mut outbounds = vec![
        proxy_ob,
        // Xray 26.11.9 的 freedom 默认 finalRules 会黑洞私有/回环目标，与白名单「private 直连」语义冲突；
        // 显式 allow-all 恢复直连本意（本机代理客户端的 direct 出口本就该能达局域网）
        json!({"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"UseIP","finalRules":[{"action":"allow"}]}}),
        json!({"tag":"block","protocol":"blackhole"}),
    ];
    for ext in ext_outbounds {
        let mut server = json!({"address": ext.address, "port": ext.port});
        if !ext.user.is_empty() {
            server["users"] = json!([{"user": ext.user, "pass": ext.pass}]);
        }
        outbounds.push(json!({"tag": ext.name, "protocol": ext.protocol, "settings": {"servers":[server]}}));
    }

    // 全局口（socks/http）直达 proxy；规则口走 rules_text（自定义/GFWList）/ 预设
    let mut rules = vec![json!({"type":"field","outboundTag":"proxy","inboundTag":["socks","http"]})];
    if use_rules_text(setting, custom_rules) {
        rules.extend(rules_to_xray_rules(custom_rules));
    } else {
        rules.extend(preset_xray_rules(setting));
    }
    // 代理服务器自身直连，避免回环
    if node.address.parse::<std::net::IpAddr>().is_ok() {
        rules.insert(0, json!({"type":"field","outboundTag":"direct","ip":[node.address.clone()]}));
    } else {
        rules.insert(0, json!({"type":"field","outboundTag":"direct","domain":[format!("full:{}", node.address)]}));
    }
    // remote DNS 路由紧随节点直连之后、其余规则之前（DoH 走 proxy 不被分流规则改道）
    for (i, r) in dns_route_rules(setting, false).into_iter().enumerate() {
        rules.insert(1 + i, r);
    }
    // StatsService api 入站流量必须直达 api outbound，放最前
    rules.insert(0, api_route_rule());

    let sn = sniffing(setting);
    let (stats, api, policy) = stats_blocks();
    let mut cfg = json!({
        "log": {"loglevel": setting.log_level},
        "stats": stats,
        "api": api,
        "policy": policy,
        "inbounds": [
            {"tag":"socks","port":ports.socks5,"listen":listen_addr(setting),"protocol":"socks","settings":{"auth":"noauth","udp":true},"sniffing":sn},
            {"tag":"http","port":ports.http,"listen":listen_addr(setting),"protocol":"http","sniffing":sn},
            {"tag":"rule-http","port":ports.http_with_pac,"listen":listen_addr(setting),"protocol":"http","sniffing":sn},
            api_inbound(ports)
        ],
        "outbounds": outbounds,
        "routing": {"domainStrategy":"AsIs","rules":rules}
    });
    if let Some(dns) = dns_config(setting) {
        cfg["dns"] = dns;
    }
    Ok(cfg)
}

/// leastPing 自动组：多出口 + balancer + observatory 持续探测，流量走当前最快节点。
pub fn generate_xray_auto(nodes: &[Node], setting: &Setting, ports: &Ports, custom_rules: &Rules, ext_outbounds: &[ExtOutbound]) -> Result<Value> {
    if nodes.is_empty() {
        anyhow::bail!("自动组没有候选节点");
    }
    let mut outbounds: Vec<Value> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| {
            let mut ob = outbound_json(n, &format!("proxy-{}", i + 1))?;
            apply_proxy_options(&mut ob, setting);
            Ok(ob)
        })
        .collect::<Result<_>>()?;
    outbounds.push(json!({"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"UseIP","finalRules":[{"action":"allow"}]}}));
    outbounds.push(json!({"tag":"block","protocol":"blackhole"}));
    for ext in ext_outbounds {
        let mut server = json!({"address": ext.address, "port": ext.port});
        if !ext.user.is_empty() {
            server["users"] = json!([{"user": ext.user, "pass": ext.pass}]);
        }
        outbounds.push(json!({"tag": ext.name, "protocol": ext.protocol, "settings": {"servers":[server]}}));
    }

    let mut rules = vec![json!({"type":"field","outboundTag":"proxy","inboundTag":["socks","http"]})];
    if use_rules_text(setting, custom_rules) {
        rules.extend(rules_to_xray_rules(custom_rules));
    } else {
        rules.extend(preset_xray_rules(setting));
    }
    // 指向 proxy 的规则改走 balancer
    for r in rules.iter_mut() {
        if r.get("outboundTag").and_then(|v| v.as_str()) == Some("proxy") {
            r.as_object_mut().unwrap().remove("outboundTag");
            r["balancerTag"] = json!("proxy");
        }
    }
    // remote DNS 路由在改写循环之后插入（直接写 balancerTag 形式）；
    // 下面的节点直连 insert(0) 会把它们顶到节点直连之后、其余规则之前
    for (i, r) in dns_route_rules(setting, true).into_iter().enumerate() {
        rules.insert(i, r);
    }
    // 全部候选服务器自身直连，避免回环
    let ips: Vec<String> = nodes.iter().filter(|n| n.address.parse::<std::net::IpAddr>().is_ok()).map(|n| n.address.clone()).collect();
    let domains: Vec<String> = nodes.iter().filter(|n| n.address.parse::<std::net::IpAddr>().is_err()).map(|n| format!("full:{}", n.address)).collect();
    if !domains.is_empty() {
        rules.insert(0, json!({"type":"field","outboundTag":"direct","domain":domains}));
    }
    if !ips.is_empty() {
        rules.insert(0, json!({"type":"field","outboundTag":"direct","ip":ips}));
    }
    // StatsService api 入站流量必须直达 api outbound，放最前（balancer 改写只动 outboundTag=proxy 的规则，不影响它）
    rules.insert(0, api_route_rule());

    let sn = sniffing(setting);
    let (stats, api, policy) = stats_blocks();
    // 负载策略：leastPing/leastLoad 靠 observatory 探测数据选路；
    // random/roundRobin 虽不靠探测，但 Xray 26.11.9 实测无 observatory 时 balancer
    // 报 "not all dependencies are resolved" 拒启动，故四种策略都带 observatory。
    let strategy = setting.normalized_auto_strategy();
    let mut cfg = json!({
        "log": {"loglevel": setting.log_level},
        "stats": stats,
        "api": api,
        "policy": policy,
        "inbounds": [
            {"tag":"socks","port":ports.socks5,"listen":listen_addr(setting),"protocol":"socks","settings":{"auth":"noauth","udp":true},"sniffing":sn},
            {"tag":"http","port":ports.http,"listen":listen_addr(setting),"protocol":"http","sniffing":sn},
            {"tag":"rule-http","port":ports.http_with_pac,"listen":listen_addr(setting),"protocol":"http","sniffing":sn},
            api_inbound(ports)
        ],
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "AsIs",
            "balancers": [{"tag":"proxy","selector":["proxy-"],"strategy":{"type":strategy},"fallbackTag":"proxy-1"}],
            "rules": rules
        }
    });
    cfg["observatory"] = json!({"subjectSelector":["proxy-"],"probeURL":setting.node_probe_url,"probeInterval":"10s","enableConcurrency":true});
    if let Some(dns) = dns_config(setting) {
        cfg["dns"] = dns;
    }
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{parse_rules, DEFAULT_RULES};

    fn sample() -> Node {
        Node { name: "HK-01".into(), protocol: Protocol::Vless, address: "example.com".into(), port: 443, credential: "u1".into(), method: String::new(), network: "ws".into(), tls: true, sni: "example.com".into(), path: "/ws".into(), host: "example.com".into(), group: String::new(), ..Default::default() }
    }

    fn wg_node() -> Node {
        Node {
            name: "WG-01".into(), protocol: Protocol::Wireguard,
            address: "engage.cloudflareclient.com".into(), port: 2408, network: "udp".into(),
            wg_private_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=".into(),
            wg_public_key: "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=".into(),
            wg_address: "172.16.0.2".into(), wg_mtu: 1280, wg_reserved: "1,2,3".into(),
            wg_preshared_key: "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=".into(),
            ..Default::default()
        }
    }

    #[test]
    fn wireguard_outbound_shape() {
        let ob = outbound_json(&wg_node(), "proxy").unwrap();
        assert_eq!(ob["protocol"], "wireguard");
        let s = &ob["settings"];
        assert_eq!(s["secretKey"], "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=");
        // 裸 IP 自动补 /32
        assert_eq!(s["address"][0], "172.16.0.2/32");
        assert_eq!(s["mtu"], 1280);
        assert_eq!(s["reserved"], json!([1, 2, 3]));
        let peer = &s["peers"][0];
        assert_eq!(peer["publicKey"], "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=");
        assert_eq!(peer["endpoint"], "engage.cloudflareclient.com:2408");
        assert_eq!(peer["allowedIPs"], json!(["0.0.0.0/0", "::/0"]));
        assert_eq!(peer["keepAlive"], 25);
        assert_eq!(peer["preSharedKey"], "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=");
        assert!(ob.get("streamSettings").is_none(), "WG 不挂 streamSettings");
        // mux/TFO 设置不落到 WG（UDP 隧道无意义）
        let mut setting = Setting::default();
        setting.mux_on = "yes".into();
        setting.tcp_fast_open = "yes".into();
        let v = generate_xray(&wg_node(), &setting, &Ports::default(), &parse_rules(DEFAULT_RULES).unwrap(), &[]).unwrap();
        let proxy = &v["outbounds"][0];
        assert_eq!(proxy["protocol"], "wireguard");
        assert!(proxy.get("mux").is_none());
        assert!(proxy.get("streamSettings").is_none());
    }

    #[test]
    fn inbounds_and_rules_shape() {
        let mut setting = Setting::default();
        setting.pac_mode = "rules".into();
        let ra = parse_rules(DEFAULT_RULES).unwrap();
        let v = generate_xray(&sample(), &setting, &Ports::default(), &ra, &[]).unwrap();
        let inbounds = v["inbounds"].as_array().unwrap();
        // 自定义端口：三个入站跟随 Ports 设置值（api 入站仍走内部端口）
        let custom = Ports { socks5: 11080, http: 11081, http_with_pac: 11082, api: 0 };
        let v = generate_xray(&sample(), &setting, &custom, &ra, &[]).unwrap();
        let inbounds = v["inbounds"].as_array().unwrap();
        assert_eq!(inbounds[0]["port"], 11080);
        assert_eq!(inbounds[1]["port"], 11081);
        assert_eq!(inbounds[2]["port"], 11082);
        let v = generate_xray(&sample(), &setting, &Ports::default(), &ra, &[]).unwrap();
        let inbounds = v["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 4);
        assert_eq!(inbounds[0]["port"], 20170);
        assert_eq!(inbounds[2]["port"], 20172);
        assert_eq!(v["outbounds"][0]["streamSettings"]["wsSettings"]["path"], "/ws");
        let rules = v["routing"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r["outboundTag"] == "block"));
    }

    #[test]
    fn stats_api_blocks_present() {
        let v = generate_xray(&sample(), &Setting::default(), &Ports::default(), &parse_rules(DEFAULT_RULES).unwrap(), &[]).unwrap();
        assert!(v["stats"].is_object());
        assert_eq!(v["api"]["tag"], "api");
        assert_eq!(v["api"]["services"][0], "StatsService");
        assert_eq!(v["policy"]["system"]["statsInboundUplink"], true);
        assert_eq!(v["policy"]["system"]["statsOutboundDownlink"], true);
        let api_in = &v["inbounds"][3];
        assert_eq!(api_in["tag"], "api");
        assert_eq!(api_in["protocol"], "dokodemo-door");
        assert_eq!(api_in["port"], 20173, "Ports.api=0 时固定 20173");
        assert_eq!(api_in["listen"], "127.0.0.1");
        let rules = v["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["outboundTag"], "api", "api 路由规则必须在最前");
        assert_eq!(rules[0]["inboundTag"][0], "api");
        // Ports.api 非 0 时用它
        let ports = Ports { api: 21000, ..Ports::default() };
        assert_eq!(stats_api_port(&ports), 21000);
        let v2 = generate_xray_auto(&[sample()], &Setting::default(), &ports, &parse_rules(DEFAULT_RULES).unwrap(), &[]).unwrap();
        assert_eq!(v2["inbounds"][3]["port"], 21000);
        assert_eq!(v2["routing"]["rules"][0]["outboundTag"], "api");
    }

    #[test]
    fn clash_meta_ws_node_generates_ws_host_and_path() {
        let yaml = "proxies:\n  - {name: WS-01, type: vmess, server: example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, alterId: 0, cipher: auto, network: ws, tls: true, servername: example.com, ws-opts: {path: /ws-path, headers: {Host: cdn.example.com}}}\n";
        let nodes = crate::subscription::parse_subscription_text(yaml, "meta");
        let v = generate_xray(&nodes[0], &Setting::default(), &Ports::default(), &parse_rules(crate::rules::DEFAULT_RULES).unwrap(), &[]).unwrap();
        let ws = &v["outbounds"][0]["streamSettings"]["wsSettings"];
        assert_eq!(ws["path"], "/ws-path");
        assert_eq!(ws["headers"]["Host"], "cdn.example.com");
        assert_eq!(v["outbounds"][0]["streamSettings"]["security"], "tls");
    }

    #[test]
    fn routing_asis_and_flow_sanitized() {
        let node = crate::parse_link("vless://u1@1.2.3.4:443?flow=xtls-rprx-vision&security=tls&type=ws&path=/ws#W").unwrap();
        let v = generate_xray(&node, &Setting::default(), &Ports::default(), &parse_rules(crate::rules::DEFAULT_RULES).unwrap(), &[]).unwrap();
        assert_eq!(v["routing"]["domainStrategy"], "AsIs");
        assert_eq!(v["outbounds"][0]["settings"]["vnext"][0]["users"][0]["flow"], "", "ws 传输不能带 vision flow");
        let rules = v["routing"]["rules"].as_array().unwrap();
        // 默认 whitelist 预设与 DEFAULT_RULES 同语义：国内直连、其余默认走 proxy（首个 outbound）
        assert!(rules.iter().any(|r| r["outboundTag"] == "direct" && r["domain"][0] == "geosite:cn"));
    }

    #[test]
    fn splithttp_generates_xhttp() {
        // 老 state.json 里存的 splithttp 也要在生成层归一化
        let mut node = sample();
        node.network = "splithttp".into();
        node.path = "/xh".into();
        let v = generate_xray(&node, &Setting::default(), &Ports::default(), &parse_rules(crate::rules::DEFAULT_RULES).unwrap(), &[]).unwrap();
        let ss = &v["outbounds"][0]["streamSettings"];
        assert_eq!(ss["network"], "xhttp");
        assert_eq!(ss["xhttpSettings"]["path"], "/xh");
    }

    #[test]
    fn httpupgrade_settings() {
        let mut node = sample();
        node.network = "httpupgrade".into();
        node.path = "/hu".into();
        node.host = "cdn.example.com".into();
        let v = generate_xray(&node, &Setting::default(), &Ports::default(), &parse_rules(crate::rules::DEFAULT_RULES).unwrap(), &[]).unwrap();
        let hu = &v["outbounds"][0]["streamSettings"]["httpupgradeSettings"];
        assert_eq!(hu["path"], "/hu");
        assert_eq!(hu["host"], "cdn.example.com");
    }

    #[test]
    fn ss_ws_gets_stream_settings() {
        let yaml = "proxies:\n  - {name: SSWS-01, type: ss, server: example.com, port: 443, cipher: aes-256-gcm, password: p1, network: ws, tls: true, ws-opts: {path: /ss-ws, headers: {Host: cdn.example.com}}}\n";
        let nodes = crate::subscription::parse_subscription_text(yaml, "t");
        assert_eq!(nodes.len(), 1);
        let v = generate_xray(&nodes[0], &Setting::default(), &Ports::default(), &parse_rules(crate::rules::DEFAULT_RULES).unwrap(), &[]).unwrap();
        let ss = &v["outbounds"][0]["streamSettings"];
        assert_eq!(ss["network"], "ws");
        assert_eq!(ss["wsSettings"]["path"], "/ss-ws");
        assert_eq!(ss["security"], "tls");
        // 纯 ss（tcp 无 TLS）不挂 streamSettings，保持旧形状
        let plain = crate::parse_link("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@example.com:8388#SS-01").unwrap();
        let v2 = generate_xray(&plain, &Setting::default(), &Ports::default(), &parse_rules(crate::rules::DEFAULT_RULES).unwrap(), &[]).unwrap();
        assert!(v2["outbounds"][0].get("streamSettings").is_none());
    }

    #[test]
    fn grpc_authority_from_host() {
        let mut node = sample();
        node.network = "grpc".into();
        node.path = "grpc-svc".into();
        node.host = "authority.example.com".into();
        let v = generate_xray(&node, &Setting::default(), &Ports::default(), &parse_rules(crate::rules::DEFAULT_RULES).unwrap(), &[]).unwrap();
        let grpc = &v["outbounds"][0]["streamSettings"]["grpcSettings"];
        assert_eq!(grpc["serviceName"], "grpc-svc");
        assert_eq!(grpc["authority"], "authority.example.com");
        node.host = String::new();
        let v2 = generate_xray(&node, &Setting::default(), &Ports::default(), &parse_rules(crate::rules::DEFAULT_RULES).unwrap(), &[]).unwrap();
        assert!(v2["outbounds"][0]["streamSettings"]["grpcSettings"].get("authority").is_none());
    }

    #[test]
    fn auto_balancer_shape() {
        let n1 = crate::parse_link("vless://u1@1.2.3.4:443#N1").unwrap();
        let n2 = crate::parse_link("vless://u1@5.6.7.8:443#N2").unwrap();
        let v = generate_xray_auto(&[n1, n2], &Setting::default(), &Ports::default(), &Rules::default(), &[]).unwrap();
        let obs = v["outbounds"].as_array().unwrap();
        assert_eq!(obs[0]["tag"], "proxy-1");
        assert_eq!(obs[1]["tag"], "proxy-2");
        assert_eq!(v["routing"]["balancers"][0]["strategy"]["type"], "leastPing");
        assert_eq!(v["routing"]["balancers"][0]["fallbackTag"], "proxy-1");
        assert_eq!(v["observatory"]["subjectSelector"][0], "proxy-");
        let rules = v["routing"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r["balancerTag"] == "proxy" && r["inboundTag"][0] == "socks"));
        assert!(rules.iter().all(|r| r.get("outboundTag").and_then(|x| x.as_str()) != Some("proxy")));
        // 节点直连规则（api 规则在最前，按内容找，不按下标）
        let direct_rule = rules.iter().find(|r| r["outboundTag"] == "direct" && r.get("ip").is_some()).unwrap();
        assert_eq!(direct_rule["ip"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn auto_strategy_mapping() {
        let mk = || {
            vec![
                crate::parse_link("vless://u1@1.2.3.4:443#N1").unwrap(),
                crate::parse_link("vless://u1@5.6.7.8:443#N2").unwrap(),
            ]
        };
        for (strategy, want_type, want_obs) in [
            ("leastPing", "leastPing", true),
            ("leastLoad", "leastLoad", true),
            // Xray 26.11.9 实测：random/roundRobin 无 observatory 也拒启动，故恒带
            ("random", "random", true),
            ("roundRobin", "roundRobin", true),
            ("bogus", "leastPing", true),
        ] {
            let s = Setting { auto_strategy: strategy.into(), ..Default::default() };
            let v = generate_xray_auto(&mk(), &s, &Ports::default(), &Rules::default(), &[]).unwrap();
            assert_eq!(v["routing"]["balancers"][0]["strategy"]["type"], want_type, "{strategy}");
            assert_eq!(v.get("observatory").is_some(), want_obs, "{strategy}");
        }
    }

    #[test]
    fn reality_outbound_shape() {
        let node = crate::parse_link("vless://u1@1.2.3.4:443?flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&pbk=PK&sid=01&type=tcp#R").unwrap();
        let v = generate_xray(&node, &Setting::default(), &Ports::default(), &parse_rules(crate::rules::DEFAULT_RULES).unwrap(), &[]).unwrap();
        let ss = &v["outbounds"][0]["streamSettings"];
        assert_eq!(ss["security"], "reality");
        assert_eq!(ss["realitySettings"]["publicKey"], "PK");
        assert_eq!(ss["realitySettings"]["shortId"], "01");
        assert_eq!(v["outbounds"][0]["settings"]["vnext"][0]["users"][0]["flow"], "xtls-rprx-vision");
    }

    #[test]
    fn preset_modes_and_dns_modes_shape() {
        let rules = parse_rules(DEFAULT_RULES).unwrap();
        // blacklist 预设：境外走 proxy、默认直连（兜底 network 规则）
        let mut s = Setting::default();
        s.pac_mode = "blacklist".into();
        let v = generate_xray(&sample(), &s, &Ports::default(), &rules, &[]).unwrap();
        let rs = v["routing"]["rules"].as_array().unwrap();
        assert!(rs.iter().any(|r| r["outboundTag"] == "proxy" && r["domain"][0] == "geosite:geolocation-!cn"));
        assert!(rs.iter().any(|r| r["outboundTag"] == "direct" && r["network"] == "tcp,udp"));
        // gfwlist 且 rules_text 无规则条目：回退预设，geosite:gfw 走 proxy
        // （Xray 侧映射 geolocation-!cn，官方 dat 无 GFW 类别）、默认直连
        s.pac_mode = "gfwlist".into();
        let v = generate_xray(&sample(), &s, &Ports::default(), &Rules::default(), &[]).unwrap();
        let rs = v["routing"]["rules"].as_array().unwrap();
        assert!(rs.iter().any(|r| r["outboundTag"] == "proxy" && r["domain"][0] == "geosite:geolocation-!cn"));
        // global 预设：私有 IP 直连，其余默认 proxy（不补兜底）
        s.pac_mode = "global".into();
        let v = generate_xray(&sample(), &s, &Ports::default(), &rules, &[]).unwrap();
        let rs = v["routing"]["rules"].as_array().unwrap();
        assert!(rs.iter().any(|r| r["outboundTag"] == "direct" && r["ip"][0] == "geoip:private"));
        assert!(rs.iter().all(|r| r.get("network").is_none() || r["inboundTag"].is_array()));

        // DNS system（默认）：不写 dns 段
        let v = generate_xray(&sample(), &Setting::default(), &Ports::default(), &rules, &[]).unwrap();
        assert!(v.get("dns").is_none());
        // DNS remote：国内域名走 223.5.5.5，其余 1.1.1.1 DoH（IP 形式免引导解析），dns 带 tag 供路由引用
        let mut s = Setting::default();
        s.dns_mode = "remote".into();
        let v = generate_xray(&sample(), &s, &Ports::default(), &rules, &[]).unwrap();
        assert_eq!(v["dns"]["tag"], "hapfq-dns");
        assert_eq!(v["dns"]["servers"][0]["address"], "223.5.5.5");
        assert_eq!(v["dns"]["servers"][0]["domains"][0], "geosite:cn");
        assert_eq!(v["dns"]["servers"][1], "https://1.1.1.1/dns-query");
        // dns_hijack=no：即使 remote 也不写 dns 段
        s.dns_hijack = "no".into();
        let v = generate_xray(&sample(), &s, &Ports::default(), &rules, &[]).unwrap();
        assert!(v.get("dns").is_none());

        // DNS hosts：remote/custom 注入 dns.hosts；system 写 hosts+localhost；hijack=no 不写
        let mut s = Setting::default();
        s.dns_mode = "remote".into();
        s.dns_hosts = "example.com=1.2.3.4,5.6.7.8\nnas.home=192.168.1.10".into();
        let v = generate_xray(&sample(), &s, &Ports::default(), &rules, &[]).unwrap();
        assert_eq!(v["dns"]["hosts"]["example.com"][0], "1.2.3.4");
        assert_eq!(v["dns"]["hosts"]["example.com"][1], "5.6.7.8");
        assert_eq!(v["dns"]["hosts"]["nas.home"][0], "192.168.1.10");
        assert_eq!(v["dns"]["servers"][1], "https://1.1.1.1/dns-query");
        // system + hosts：dns 段出现，servers 为 localhost（系统解析兜底）
        s.dns_mode = "system".into();
        let v = generate_xray(&sample(), &s, &Ports::default(), &rules, &[]).unwrap();
        assert_eq!(v["dns"]["hosts"]["example.com"][0], "1.2.3.4");
        assert_eq!(v["dns"]["servers"][0], "localhost");
        // system + 无 hosts：与旧版一致，不写 dns 段（回归）
        s.dns_hosts = String::new();
        let v = generate_xray(&sample(), &s, &Ports::default(), &rules, &[]).unwrap();
        assert!(v.get("dns").is_none());
        // remote + 无 hosts：dns 段不带 hosts 键（回归）
        s.dns_mode = "remote".into();
        let v = generate_xray(&sample(), &s, &Ports::default(), &rules, &[]).unwrap();
        assert!(v["dns"].get("hosts").is_none());
        // hijack=no + hosts：不写 dns 段
        s.dns_hosts = "example.com=1.2.3.4".into();
        s.dns_hijack = "no".into();
        let v = generate_xray(&sample(), &s, &Ports::default(), &rules, &[]).unwrap();
        assert!(v.get("dns").is_none());
        // DNS custom：IP 与 DoH 逐条写入，非法条目过滤；空回退默认
        let mut s = Setting::default();
        s.dns_mode = "custom".into();
        s.dns_servers = "119.29.29.29, https://dns.google/dns-query, bad entry".into();
        let v = generate_xray(&sample(), &s, &Ports::default(), &rules, &[]).unwrap();
        assert_eq!(v["dns"]["servers"][0], "119.29.29.29");
        assert_eq!(v["dns"]["servers"][1], "https://dns.google/dns-query");
        assert_eq!(v["dns"]["servers"].as_array().unwrap().len(), 2);
        s.dns_servers = String::new();
        let v = generate_xray(&sample(), &s, &Ports::default(), &rules, &[]).unwrap();
        assert_eq!(v["dns"]["servers"][0], "223.5.5.5");
        // auto 组同规则
        let n1 = crate::parse_link("vless://u1@1.2.3.4:443#N1").unwrap();
        let v = generate_xray_auto(&[n1], &s, &Ports::default(), &Rules::default(), &[]).unwrap();
        assert_eq!(v["dns"]["servers"][1], "8.8.8.8");
    }

    #[test]
    fn gfwlist_uses_downloaded_rules_text() {
        // GFWList 更新把下载清单写进 rules_text：生成必须用清单而不是预设文本
        let mut s = Setting::default();
        s.pac_mode = "gfwlist".into();
        let downloaded = parse_rules("suffix:example-gfw.com -> proxy\ndefault -> direct\n").unwrap();
        let v = generate_xray(&sample(), &s, &Ports::default(), &downloaded, &[]).unwrap();
        let rs = v["routing"]["rules"].as_array().unwrap();
        assert!(rs.iter().any(|r| r["outboundTag"] == "proxy" && r["domain"][0] == "domain:example-gfw.com"), "{rs:?}");
        // 清单的 default direct 兜底也在
        assert!(rs.iter().any(|r| r["outboundTag"] == "direct" && r["network"] == "tcp,udp"));
        // 预设的 geosite:gfw 映射不应出现（用的不是预设文本）
        assert!(rs.iter().all(|r| r["domain"][0] != "geosite:geolocation-!cn"));
        // rules_text 无规则条目时回退预设（旧状态未下载过清单）
        let v = generate_xray(&sample(), &s, &Ports::default(), &Rules::default(), &[]).unwrap();
        let rs = v["routing"]["rules"].as_array().unwrap();
        assert!(rs.iter().any(|r| r["outboundTag"] == "proxy" && r["domain"][0] == "geosite:geolocation-!cn"));
        // auto 组同规则：清单域名走 balancer
        let n1 = crate::parse_link("vless://u1@1.2.3.4:443#N1").unwrap();
        let v = generate_xray_auto(&[n1], &s, &Ports::default(), &downloaded, &[]).unwrap();
        let rs = v["routing"]["rules"].as_array().unwrap();
        assert!(rs.iter().any(|r| r["balancerTag"] == "proxy" && r["domain"][0] == "domain:example-gfw.com"));
    }

    #[test]
    fn remote_dns_routes_doh_via_proxy() {
        let rules = parse_rules(DEFAULT_RULES).unwrap();
        let mut s = Setting::default();
        s.dns_mode = "remote".into();
        let v = generate_xray(&sample(), &s, &Ports::default(), &rules, &[]).unwrap();
        assert_eq!(v["dns"]["tag"], "hapfq-dns");
        assert_eq!(v["dns"]["servers"][1], "https://1.1.1.1/dns-query");
        let rs = v["routing"]["rules"].as_array().unwrap();
        // api 规则在最前，其后节点直连，hapfq-dns 两条紧随：ip 规则在前（DoH 走 proxy），无 ip 的直连在后
        assert_eq!(rs[1]["domain"][0], "full:example.com");
        assert_eq!(rs[2]["inboundTag"][0], "hapfq-dns");
        assert_eq!(rs[2]["ip"][0], "1.1.1.1");
        assert_eq!(rs[2]["outboundTag"], "proxy");
        assert_eq!(rs[3]["inboundTag"][0], "hapfq-dns");
        assert!(rs[3].get("ip").is_none());
        assert_eq!(rs[3]["outboundTag"], "direct");
        assert_eq!(rs.iter().filter(|r| r["inboundTag"][0] == "hapfq-dns").count(), 2);
        // auto 版：第一条用 balancerTag，且全表无 outboundTag=proxy
        let n1 = crate::parse_link("vless://u1@1.2.3.4:443#N1").unwrap();
        let v = generate_xray_auto(&[n1], &s, &Ports::default(), &Rules::default(), &[]).unwrap();
        assert_eq!(v["dns"]["tag"], "hapfq-dns");
        let rs = v["routing"]["rules"].as_array().unwrap();
        let dns_rules: Vec<&Value> = rs.iter().filter(|r| r["inboundTag"][0] == "hapfq-dns").collect();
        assert_eq!(dns_rules.len(), 2);
        assert_eq!(dns_rules[0]["balancerTag"], "proxy");
        assert_eq!(dns_rules[0]["ip"][0], "1.1.1.1");
        assert_eq!(dns_rules[1]["outboundTag"], "direct");
        // 节点直连仍在 DNS 路由之前
        let pos = |pred: &dyn Fn(&Value) -> bool| rs.iter().position(|r| pred(r)).unwrap();
        assert!(pos(&|r| r["ip"][0] == "1.2.3.4") < pos(&|r| r["inboundTag"][0] == "hapfq-dns"));
        // dns_hijack=no：无 dns 段也无 hapfq-dns 路由
        s.dns_hijack = "no".into();
        let v = generate_xray(&sample(), &s, &Ports::default(), &rules, &[]).unwrap();
        assert!(v.get("dns").is_none());
        assert!(v["routing"]["rules"].as_array().unwrap().iter().all(|r| r["inboundTag"][0] != "hapfq-dns"));
    }

    #[test]
    fn port_sharing_controls_listen() {
        let rules = parse_rules(DEFAULT_RULES).unwrap();
        // 默认关：仅本机
        let v = generate_xray(&sample(), &Setting::default(), &Ports::default(), &rules, &[]).unwrap();
        for ib in v["inbounds"].as_array().unwrap() {
            assert_eq!(ib["listen"], "127.0.0.1");
        }
        // 开：局域网共享（api 入站恒为 127.0.0.1，不参与共享）
        let mut s = Setting::default();
        s.port_sharing = true;
        let v = generate_xray(&sample(), &s, &Ports::default(), &rules, &[]).unwrap();
        for ib in v["inbounds"].as_array().unwrap() {
            if ib["tag"] == "api" { continue; }
            assert_eq!(ib["listen"], "0.0.0.0");
        }
        // auto 组同规则
        let n1 = crate::parse_link("vless://u1@1.2.3.4:443#N1").unwrap();
        let v = generate_xray_auto(&[n1], &s, &Ports::default(), &Rules::default(), &[]).unwrap();
        for ib in v["inbounds"].as_array().unwrap() {
            if ib["tag"] == "api" { continue; }
            assert_eq!(ib["listen"], "0.0.0.0");
        }
    }

    #[test]
    fn mux_applied_to_proxy_only() {
        let rules = parse_rules(DEFAULT_RULES).unwrap();
        // 默认关：无 mux 字段
        let v = generate_xray(&sample(), &Setting::default(), &Ports::default(), &rules, &[]).unwrap();
        assert!(v["outbounds"][0].get("mux").is_none());
        // 开：proxy 有 mux，direct/block 没有
        let mut s = Setting::default();
        s.mux_on = "yes".into();
        s.mux = 16;
        let v = generate_xray(&sample(), &s, &Ports::default(), &rules, &[]).unwrap();
        assert_eq!(v["outbounds"][0]["mux"]["enabled"], true);
        assert_eq!(v["outbounds"][0]["mux"]["concurrency"], 16);
        assert!(v["outbounds"][1].get("mux").is_none(), "direct 不加 mux");
        assert!(v["outbounds"][2].get("mux").is_none(), "block 不加 mux");
        // 并发钳制 1..=1024
        s.mux = 0;
        let v = generate_xray(&sample(), &s, &Ports::default(), &rules, &[]).unwrap();
        assert_eq!(v["outbounds"][0]["mux"]["concurrency"], 1);
        s.mux = 99999;
        let v = generate_xray(&sample(), &s, &Ports::default(), &rules, &[]).unwrap();
        assert_eq!(v["outbounds"][0]["mux"]["concurrency"], 1024);
        // auto 组各成员都加
        let n1 = crate::parse_link("vless://u1@1.2.3.4:443#N1").unwrap();
        let n2 = crate::parse_link("trojan://pw@5.6.7.8:443#N2").unwrap();
        let v = generate_xray_auto(&[n1, n2], &s, &Ports::default(), &Rules::default(), &[]).unwrap();
        assert_eq!(v["outbounds"][0]["mux"]["enabled"], true);
        assert_eq!(v["outbounds"][1]["mux"]["enabled"], true);
        assert!(v["outbounds"][2].get("mux").is_none(), "auto 的 direct 不加 mux");
    }

    #[test]
    fn mux_skipped_for_vision_flow() {
        // mux 与 xtls-rprx-vision 不兼容：带 vision 的节点即使开 mux 也不写
        let node = crate::parse_link("vless://u1@1.2.3.4:443?flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&pbk=PK&sid=01&type=tcp#R").unwrap();
        let mut s = Setting::default();
        s.mux_on = "yes".into();
        let v = generate_xray(&node, &s, &Ports::default(), &parse_rules(DEFAULT_RULES).unwrap(), &[]).unwrap();
        assert!(v["outbounds"][0].get("mux").is_none());
    }

    #[test]
    fn tcp_fast_open_sockopt() {
        let rules = parse_rules(DEFAULT_RULES).unwrap();
        // 默认 default：不写 tcpFastOpen
        let v = generate_xray(&sample(), &Setting::default(), &Ports::default(), &rules, &[]).unwrap();
        assert!(v["outbounds"][0]["streamSettings"].get("sockopt").is_none());
        // yes：streamSettings.sockopt.tcpFastOpen=true
        let mut s = Setting::default();
        s.tcp_fast_open = "yes".into();
        let v = generate_xray(&sample(), &s, &Ports::default(), &rules, &[]).unwrap();
        assert_eq!(v["outbounds"][0]["streamSettings"]["sockopt"]["tcpFastOpen"], true);
        assert!(v["outbounds"][1].get("streamSettings").is_none(), "direct 不动");
        // 无 streamSettings 的 outbound（纯 ss）补建 tcp + sockopt
        let plain = crate::parse_link("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@example.com:8388#SS-01").unwrap();
        let v = generate_xray(&plain, &s, &Ports::default(), &rules, &[]).unwrap();
        assert_eq!(v["outbounds"][0]["streamSettings"]["network"], "tcp");
        assert_eq!(v["outbounds"][0]["streamSettings"]["sockopt"]["tcpFastOpen"], true);
        // 已有 sockopt 时合并、不覆盖其他键
        let mut ob = json!({"tag": "proxy", "protocol": "vless", "streamSettings": {"network": "tcp", "sockopt": {"mark": 255}}});
        apply_proxy_options(&mut ob, &s);
        assert_eq!(ob["streamSettings"]["sockopt"]["mark"], 255);
        assert_eq!(ob["streamSettings"]["sockopt"]["tcpFastOpen"], true);
        // auto 成员同样落
        let n1 = crate::parse_link("vless://u1@1.2.3.4:443#N1").unwrap();
        let v = generate_xray_auto(&[n1], &s, &Ports::default(), &Rules::default(), &[]).unwrap();
        assert_eq!(v["outbounds"][0]["streamSettings"]["sockopt"]["tcpFastOpen"], true);
    }
}
