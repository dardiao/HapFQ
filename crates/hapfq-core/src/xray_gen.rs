//! Xray 配置生成：
//! socks / http 全局代理口 + rule-http 规则口（端口取 Ports 设置），
//! 规则口走自定义规则（或 pacMode 预设），全局口直达 proxy。
//! 协议握手不在这里实现：生成配置后拉起外部 Xray 子进程。

use crate::chain::{ChainContext, Family, GenCtx};
use crate::node::{normalize_network, Node, Protocol};
use crate::rules::{effective_rules_from, rules_to_xray_rules, ExtOutbound, Rules};
use crate::setting::{Ports, Setting, XRAY_API_PORT};
use std::collections::HashMap;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};

/// Xray StatsService API 端口：Ports.api 非 0 用它，0 时固定 20173（避开用户端口段）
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
            // Xray 26.12 起 headers 里的 host 已弃用，迁独立 "host" 字段（旧版 26.11.9 同样接受）
            let mut ws = json!({"path": if node.path.is_empty() { "/" } else { &node.path }});
            if !node.host.is_empty() {
                ws["host"] = json!(node.host);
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
        // Xray 26.12.22 起移除嵌套 outbound（vnext/servers），全部 flat settings；
        // flat 格式旧版 26.11.9 同样接受，可先迁配置再升核心
        Protocol::Vmess => ("vmess", json!({"address":node.address,"port":node.port,"id":node.credential,"alterId":node.alter_id,"security": if matches!(node.method.as_str(), "auto"|"aes-128-gcm"|"chacha20-poly1305"|"none") { node.method.as_str() } else { "auto" }})),
        Protocol::Vless => ("vless", json!({"address":node.address,"port":node.port,"id":node.credential,"encryption":"none","flow": if matches!(normalize_network(&node.network).as_str(), "" | "tcp") { node.flow.as_str() } else { "" }})),
        Protocol::Trojan => ("trojan", json!({"address":node.address,"port":node.port,"password":node.credential})),
        Protocol::Shadowsocks => ("shadowsocks", json!({"address":node.address,"port":node.port,"method":node.method,"password":node.credential})),
        Protocol::Socks => ("socks", {
            let mut srv = json!({"address":node.address,"port":node.port});
            if !node.username.is_empty() { srv["user"] = json!(node.username); srv["pass"] = json!(node.credential); }
            srv
        }),
        Protocol::Http => ("http", {
            let mut srv = json!({"address":node.address,"port":node.port});
            if !node.username.is_empty() { srv["user"] = json!(node.username); srv["pass"] = json!(node.credential); }
            srv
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
/// TUN 链式经本地 SOCKS 口连入，两种监听都不受影响。
pub(crate) fn listen_addr(setting: &Setting) -> &'static str {
    if setting.port_sharing { "0.0.0.0" } else { "127.0.0.1" }
}

/// outbound 是否带 xtls-rprx-vision flow（mux 与 vision 不兼容，Xray 会拒收/失效）。
fn has_vision_flow(ob: &Value) -> bool {
    ob.pointer("/settings/flow")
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

/// 生效规则的 Xray 翻译：规则来源判定与连接页规则求值共用
/// rules::effective_rules_from（rules_text 适用取其解析结果，否则取预设），保证同源。
/// ruleset 规则不可展开/超上限时部分展开或跳过该规则（永不阻断启动），
/// 原因由 rules::xray_ruleset_warnings 汇总给守护日志与页面警告。
fn effective_xray_rules(setting: &Setting, custom_rules: &Rules, ctx: &GenCtx) -> Result<Vec<Value>> {
    Ok(rules_to_xray_rules(&effective_rules_from(&setting.pac_mode, custom_rules), ctx.rulesets))
}

/// 给 outbound 设置 dialerProxy（链式代理）：合并进已有 sockopt 不覆盖其他键；
/// 无 streamSettings 时补建 tcp（WireGuard 的 sockopt.dialerProxy 经真核心
/// run -test 验证可用）。
fn set_dialer_proxy(ob: &mut Value, dialer_tag: &str) {
    if ob.get("streamSettings").is_none() {
        ob["streamSettings"] = json!({"network": "tcp"});
    }
    if let Some(ss) = ob["streamSettings"].as_object_mut() {
        let sockopt = ss.entry("sockopt".to_string()).or_insert_with(|| json!({}));
        if let Some(so) = sockopt.as_object_mut() {
            so.insert("dialerProxy".to_string(), json!(dialer_tag));
        }
    }
}

/// 链式实体构建器（Xray）：递归把实体图生成 outbounds + balancers。
/// 同家族前置内联（dialerProxy 指向前置 tag/balancer tag），跨家族前置
/// 生成指向 provider 本地 SOCKS 的 socks outbound。主实体先入列，
/// 保证 outbounds[0] 仍是主出口（Xray 未命中路由走第一个 outbound）。
struct XrayBuild<'a> {
    ctx: &'a ChainContext,
    setting: &'a Setting,
    outbounds: Vec<Value>,
    balancers: Vec<Value>,
    selectors: Vec<String>,
    memo: HashMap<String, String>,
    counter: usize,
}

impl<'a> XrayBuild<'a> {
    fn fresh_tag(&mut self) -> String {
        self.counter += 1;
        format!("chain{}", self.counter)
    }

    fn build_entity(&mut self, key: &str, tag: &str) -> Result<String> {
        if let Some(t) = self.memo.get(key) {
            return Ok(t.clone());
        }
        if let Some(port) = self.ctx.provider_port(key, Family::Xray) {
            self.outbounds.push(json!({"tag": tag, "protocol": "socks", "settings": {"address": "127.0.0.1", "port": port}}));
            self.memo.insert(key.to_string(), tag.to_string());
            return Ok(tag.to_string());
        }
        let entity = self.ctx.graph.entities.get(key).cloned().ok_or_else(|| anyhow!("链式实体不存在: {key}"))?;
        if entity.is_auto {
            let prefix = if tag == "proxy" { "proxy-".to_string() } else { format!("{tag}p") };
            let mut first_tag = String::new();
            for (i, (node, dialer)) in entity.nodes.iter().zip(entity.node_dialers.iter()).enumerate() {
                let ct = format!("{prefix}{}", i + 1);
                if i == 0 {
                    first_tag = ct.clone();
                }
                self.build_node(node, &ct, dialer.as_deref())?;
            }
            self.balancers.push(json!({
                "tag": tag,
                "selector": [prefix.clone()],
                "strategy": {"type": self.setting.normalized_auto_strategy()},
                "fallbackTag": first_tag
            }));
            self.selectors.push(prefix);
        } else {
            self.build_node(&entity.nodes[0], tag, entity.dialer.as_deref())?;
        }
        self.memo.insert(key.to_string(), tag.to_string());
        Ok(tag.to_string())
    }

    fn build_node(&mut self, node: &Node, tag: &str, dialer: Option<&str>) -> Result<()> {
        let mut ob = outbound_json(node, tag)?;
        apply_proxy_options(&mut ob, self.setting);
        // 先定前置 tag 并入列本 outbound（保主出口在 outbounds[0]），再递归建前置
        let dialer_tag = dialer.map(|dk| self.memo.get(dk).cloned().unwrap_or_else(|| self.fresh_tag()));
        if let Some(dt) = &dialer_tag {
            set_dialer_proxy(&mut ob, dt);
        }
        self.outbounds.push(ob);
        if let (Some(dk), Some(dt)) = (dialer, dialer_tag) {
            if !self.memo.contains_key(dk) {
                self.build_entity(dk, &dt)?;
            }
        }
        Ok(())
    }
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
    generate_xray_inner(std::slice::from_ref(node), false, setting, ports, custom_rules, ext_outbounds, &GenCtx::default())
}

/// 带生成上下文版（规则集展开 + 链式代理）：守护启动核心走这条。
pub fn generate_xray_ctx(node: &Node, setting: &Setting, ports: &Ports, custom_rules: &Rules, ext_outbounds: &[ExtOutbound], ctx: &GenCtx) -> Result<Value> {
    generate_xray_inner(std::slice::from_ref(node), false, setting, ports, custom_rules, ext_outbounds, ctx)
}

fn generate_xray_inner(nodes: &[Node], is_auto: bool, setting: &Setting, ports: &Ports, custom_rules: &Rules, ext_outbounds: &[ExtOutbound], ctx: &GenCtx) -> Result<Value> {
    // 出口构建：有链路图时按实体图递归（同家族 dialerProxy 内联、跨家族走
    // provider SOCKS）；无链路时与旧版逐项一致（单节点 proxy / 自动组
    // proxy-N + balancer proxy）。
    let (mut outbounds, balancers, selectors, direct_nodes, main_is_balancer) = match ctx.chain {
        Some(chain) => {
            let mut b = XrayBuild {
                ctx: chain,
                setting,
                outbounds: Vec::new(),
                balancers: Vec::new(),
                selectors: Vec::new(),
                memo: HashMap::new(),
                counter: 0,
            };
            b.build_entity(&chain.graph.main_key.clone(), "proxy")?;
            let main_is_balancer = chain.graph.main().is_auto;
            (b.outbounds, b.balancers, b.selectors, chain.graph.all_nodes(), main_is_balancer)
        }
        None => {
            if is_auto {
                let mut obs: Vec<Value> = nodes
                    .iter()
                    .enumerate()
                    .map(|(i, n)| {
                        let mut ob = outbound_json(n, &format!("proxy-{}", i + 1))?;
                        apply_proxy_options(&mut ob, setting);
                        Ok(ob)
                    })
                    .collect::<Result<_>>()?;
                let bal = vec![json!({"tag":"proxy","selector":["proxy-"],"strategy":{"type":setting.normalized_auto_strategy()},"fallbackTag":"proxy-1"})];
                (std::mem::take(&mut obs), bal, vec!["proxy-".to_string()], nodes.to_vec(), true)
            } else {
                let mut proxy_ob = outbound_json(&nodes[0], "proxy")?;
                apply_proxy_options(&mut proxy_ob, setting);
                (vec![proxy_ob], Vec::new(), Vec::new(), nodes.to_vec(), false)
            }
        }
    };
    // Xray 26.11.9 的 freedom 默认 finalRules 会黑洞私有/回环目标，与白名单「private 直连」语义冲突；
    // 显式 allow-all 恢复直连本意（本机代理客户端的 direct 出口本就该能达局域网）
    outbounds.push(json!({"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"UseIP","finalRules":[{"action":"allow"}]}}));
    outbounds.push(json!({"tag":"block","protocol":"blackhole"}));
    for ext in ext_outbounds {
        let mut server = json!({"address": ext.address, "port": ext.port});
        if !ext.user.is_empty() {
            server["user"] = json!(ext.user);
            server["pass"] = json!(ext.pass);
        }
        outbounds.push(json!({"tag": ext.name, "protocol": ext.protocol, "settings": server}));
    }

    // 全局口（socks/http）直达 proxy；规则口走生效规则（自定义/GFWList 文本或预设）
    let mut rules = vec![json!({"type":"field","outboundTag":"proxy","inboundTag":["socks","http"]})];
    rules.extend(effective_xray_rules(setting, custom_rules, ctx)?);
    // 主出口是 balancer 时，指向 proxy 的规则改走 balancer
    if main_is_balancer {
        for r in rules.iter_mut() {
            if r.get("outboundTag").and_then(|v| v.as_str()) == Some("proxy") {
                r.as_object_mut().unwrap().remove("outboundTag");
                r["balancerTag"] = json!("proxy");
            }
        }
    }
    // remote DNS 路由紧随节点直连之后、其余规则之前（DoH 走 proxy 不被分流规则改道）
    for (i, r) in dns_route_rules(setting, main_is_balancer).into_iter().enumerate() {
        rules.insert(i, r);
    }
    // 全部跳的代理服务器自身直连，避免回环（链式含前置服务器）
    let ips: Vec<String> = direct_nodes.iter().filter(|n| n.address.parse::<std::net::IpAddr>().is_ok()).map(|n| n.address.clone()).collect();
    let domains: Vec<String> = direct_nodes.iter().filter(|n| n.address.parse::<std::net::IpAddr>().is_err()).map(|n| format!("full:{}", n.address)).collect();
    if !domains.is_empty() {
        rules.insert(0, json!({"type":"field","outboundTag":"direct","domain":domains}));
    }
    if !ips.is_empty() {
        rules.insert(0, json!({"type":"field","outboundTag":"direct","ip":ips}));
    }
    // StatsService api 入站流量必须直达 api outbound，放最前
    rules.insert(0, api_route_rule());

    let sn = sniffing(setting);
    let (stats, api, policy) = stats_blocks();
    let mut routing = json!({"domainStrategy":"AsIs","rules":rules});
    if !balancers.is_empty() {
        routing["balancers"] = json!(balancers);
    }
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
        "routing": routing
    });
    // 有 balancer 必须带 observatory（Xray 26.11.9 实测无 observatory 时
    // balancer 报 "not all dependencies are resolved" 拒启动）；selector
    // 覆盖主组与链式前置组的全部候选前缀
    if !selectors.is_empty() {
        cfg["observatory"] = json!({"subjectSelector": selectors, "probeURL": setting.node_probe_url, "probeInterval": "10s", "enableConcurrency": true});
    }
    if let Some(dns) = dns_config(setting) {
        cfg["dns"] = dns;
    }
    Ok(cfg)
}

/// 链式临时测速配置（Xray）：本地 SOCKS → 主实体整链出口。
/// 与 provider 配置同构（入站口不同），真测速/TCPing 整链共用。
pub fn build_xray_temp_chain(ctx: &ChainContext, port: u16, setting: &Setting) -> Result<Value> {
    build_xray_provider(ctx, &ctx.graph.main_key.clone(), port, setting)
}

/// 跨家族 provider 的 Xray 配置：本地 SOCKS 入站 → 前置实体出口。
/// 守护按 plan_providers 拉起独立 Xray 进程，主核心经 dialerProxy 指过来。
pub fn build_xray_provider(ctx: &ChainContext, entity_key: &str, port: u16, setting: &Setting) -> Result<Value> {
    let mut b = XrayBuild {
        ctx,
        setting,
        outbounds: Vec::new(),
        balancers: Vec::new(),
        selectors: Vec::new(),
        memo: HashMap::new(),
        counter: 0,
    };
    b.build_entity(entity_key, "proxy")?;
    let is_balancer = ctx.graph.entities.get(entity_key).map(|e| e.is_auto).unwrap_or(false);
    let mut outbounds = b.outbounds;
    outbounds.push(json!({"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"UseIP","finalRules":[{"action":"allow"}]}}));
    outbounds.push(json!({"tag":"block","protocol":"blackhole"}));
    // 本实体子图全部跳的服务器直连（拨号目标不绕回自身）
    let nodes = ctx.graph.subgraph_nodes(entity_key);
    let mut rules: Vec<Value> = Vec::new();
    let ips: Vec<String> = nodes.iter().filter(|n| n.address.parse::<std::net::IpAddr>().is_ok()).map(|n| n.address.clone()).collect();
    let domains: Vec<String> = nodes.iter().filter(|n| n.address.parse::<std::net::IpAddr>().is_err()).map(|n| format!("full:{}", n.address)).collect();
    if !ips.is_empty() {
        rules.push(json!({"type":"field","outboundTag":"direct","ip":ips}));
    }
    if !domains.is_empty() {
        rules.push(json!({"type":"field","outboundTag":"direct","domain":domains}));
    }
    if is_balancer {
        rules.push(json!({"type":"field","balancerTag":"proxy","inboundTag":["socks"]}));
    } else {
        rules.push(json!({"type":"field","outboundTag":"proxy","inboundTag":["socks"]}));
    }
    let mut routing = json!({"domainStrategy":"AsIs","rules":rules});
    if !b.balancers.is_empty() {
        routing["balancers"] = json!(b.balancers);
    }
    let mut cfg = json!({
        "log": {"loglevel": setting.log_level},
        "inbounds": [
            {"tag":"socks","port":port,"listen":"127.0.0.1","protocol":"socks","settings":{"auth":"noauth","udp":true},"sniffing":sniffing(setting)}
        ],
        "outbounds": outbounds,
        "routing": routing
    });
    if !b.selectors.is_empty() {
        cfg["observatory"] = json!({"subjectSelector": b.selectors, "probeURL": setting.node_probe_url, "probeInterval": "10s", "enableConcurrency": true});
    }
    Ok(cfg)
}

/// leastPing 自动组：多出口 + balancer + observatory 持续探测，流量走当前最快节点。
pub fn generate_xray_auto(nodes: &[Node], setting: &Setting, ports: &Ports, custom_rules: &Rules, ext_outbounds: &[ExtOutbound]) -> Result<Value> {
    generate_xray_auto_ctx(nodes, setting, ports, custom_rules, ext_outbounds, &GenCtx::default())
}

/// 带生成上下文版自动组（规则集展开 + 链式代理）。
pub fn generate_xray_auto_ctx(nodes: &[Node], setting: &Setting, ports: &Ports, custom_rules: &Rules, ext_outbounds: &[ExtOutbound], ctx: &GenCtx) -> Result<Value> {
    if nodes.is_empty() && ctx.chain.is_none() {
        anyhow::bail!("自动组没有候选节点");
    }
    generate_xray_inner(nodes, true, setting, ports, custom_rules, ext_outbounds, ctx)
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
    fn flat_outbound_settings_shape() {
        // Xray 26.12.22 移除嵌套 vnext/servers；flat 旧版 26.11.9 同样接受
        for link in [
            "vmess://eyJ2IjoiMiIsInBzIjoiYSIsImFkZCI6ImEuZXhhbXBsZS5jb20iLCJwb3J0IjoiNDQzIiwiaWQiOiIxMTExMTExMS0yMjIyLTMzMzMtNDQ0NC01NTU1NTU1NTU1NTUiLCJhaWQiOiIwIiwic2N5IjoiYXV0byIsIm5ldCI6InRjcCJ9",
            "vless://u1@a.example.com:443?security=tls&type=tcp#A",
            "trojan://pw@a.example.com:443#A",
            "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@a.example.com:8388#A",
            "socks://user:pass@a.example.com:1080#A",
            "http://user:pass@a.example.com:8080#A",
        ] {
            let node = crate::parse_link(link).unwrap();
            let ob = outbound_json(&node, "proxy").unwrap();
            let st = &ob["settings"];
            assert_eq!(st["address"], "a.example.com", "{link}");
            assert!(st.get("vnext").is_none() && st.get("servers").is_none(), "{link} 残留嵌套: {st}");
        }
        let tj = outbound_json(&crate::parse_link("trojan://pw@a.example.com:443#A").unwrap(), "proxy").unwrap();
        assert_eq!(tj["settings"]["password"], "pw");
        let sk = outbound_json(&crate::parse_link("socks://user:pass@a.example.com:1080#A").unwrap(), "proxy").unwrap();
        assert_eq!(sk["settings"]["user"], "user");
        assert_eq!(sk["settings"]["pass"], "pass");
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
        let setting = Setting { mux_on: "yes".into(), tcp_fast_open: "yes".into(), ..Default::default() };
        let v = generate_xray(&wg_node(), &setting, &Ports::default(), &parse_rules(DEFAULT_RULES).unwrap(), &[]).unwrap();
        let proxy = &v["outbounds"][0];
        assert_eq!(proxy["protocol"], "wireguard");
        assert!(proxy.get("mux").is_none());
        assert!(proxy.get("streamSettings").is_none());
    }

    #[test]
    fn inbounds_and_rules_shape() {
        let setting = Setting { pac_mode: "rules".into(), ..Default::default() };
        let ra = parse_rules(DEFAULT_RULES).unwrap();
        // 自定义端口：三个入站跟随 Ports 设置值（api 入站仍走内部端口）
        let custom = Ports { socks5: 11080, http: 11081, http_with_pac: 11082, api: 0, ui_port: 1949 };
        let v = generate_xray(&sample(), &setting, &custom, &ra, &[]).unwrap();
        let inbounds = v["inbounds"].as_array().unwrap();
        assert_eq!(inbounds[0]["port"], 11080);
        assert_eq!(inbounds[1]["port"], 11081);
        assert_eq!(inbounds[2]["port"], 11082);
        let v = generate_xray(&sample(), &setting, &Ports::default(), &ra, &[]).unwrap();
        let inbounds = v["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 4);
        assert_eq!(inbounds[0]["port"], 19490);
        assert_eq!(inbounds[2]["port"], 19492);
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
        assert_eq!(ws["host"], "cdn.example.com");
        assert!(ws.get("headers").is_none(), "host 迁独立字段，不再写 headers");
        assert_eq!(v["outbounds"][0]["streamSettings"]["security"], "tls");
    }

    #[test]
    fn routing_asis_and_flow_sanitized() {
        let node = crate::parse_link("vless://u1@1.2.3.4:443?flow=xtls-rprx-vision&security=tls&type=ws&path=/ws#W").unwrap();
        let v = generate_xray(&node, &Setting::default(), &Ports::default(), &parse_rules(crate::rules::DEFAULT_RULES).unwrap(), &[]).unwrap();
        assert_eq!(v["routing"]["domainStrategy"], "AsIs");
        assert_eq!(v["outbounds"][0]["settings"]["flow"], "", "ws 传输不能带 vision flow");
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
        assert_eq!(v["outbounds"][0]["settings"]["flow"], "xtls-rprx-vision");
    }

    #[test]
    fn preset_modes_and_dns_modes_shape() {
        let rules = parse_rules(DEFAULT_RULES).unwrap();
        // blacklist 预设：境外走 proxy、默认直连（兜底 network 规则）
        let mut s = Setting { pac_mode: "blacklist".into(), ..Default::default() };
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
        let mut s = Setting { dns_mode: "remote".into(), ..Default::default() };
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
        let mut s = Setting { dns_mode: "remote".into(), dns_hosts: "example.com=1.2.3.4,5.6.7.8\nnas.home=192.168.1.10".into(), ..Default::default() };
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
        let mut s = Setting { dns_mode: "custom".into(), dns_servers: "119.29.29.29, https://dns.google/dns-query, bad entry".into(), ..Default::default() };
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
        let s = Setting { pac_mode: "gfwlist".into(), ..Default::default() };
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
        let mut s = Setting { dns_mode: "remote".into(), ..Default::default() };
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
        let pos = |pred: &dyn Fn(&Value) -> bool| rs.iter().position(pred).unwrap();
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
        let s = Setting { port_sharing: true, ..Default::default() };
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
        let mut s = Setting { mux_on: "yes".into(), mux: 16, ..Default::default() };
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
        let s = Setting { mux_on: "yes".into(), ..Default::default() };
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
        let s = Setting { tcp_fast_open: "yes".into(), ..Default::default() };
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

    fn chain_ctx(st: &crate::state::State, locator: &str) -> (crate::chain::ChainContext, crate::chain::ChainGraph) {
        let graph = crate::chain::build_chain_graph(st, locator).unwrap();
        let providers = crate::chain::plan_providers(&graph);
        let mut ports = HashMap::new();
        for (i, k) in providers.iter().enumerate() {
            ports.insert(k.clone(), 21000 + i as u16);
        }
        (crate::chain::ChainContext { graph: graph.clone(), provider_ports: ports }, graph)
    }

    fn vless_named(name: &str, addr: &str) -> Node {
        Node { name: name.into(), protocol: Protocol::Vless, address: addr.into(), port: 443, credential: format!("uuid-{name}"), tls: true, sni: addr.into(), ..Default::default() }
    }

    #[test]
    fn chain_same_family_dialer_proxy() {
        let mut a = vless_named("主", "a.example.com");
        let b = vless_named("前置", "b.example.com");
        a.dialer = crate::chain::node_entity_key(&b);
        let mut st = crate::state::State::default();
        st.servers = vec![a.clone(), b];
        let (ctx, _) = chain_ctx(&st, "server:1");
        let gctx = GenCtx { rulesets: &[], chain: Some(&ctx), process_rules: &[] };
        let v = generate_xray_ctx(&a, &Setting::default(), &Ports::default(), &Rules::default(), &[], &gctx).unwrap();
        let obs = v["outbounds"].as_array().unwrap();
        // 主出口在 outbounds[0]，dialerProxy 指向前置 tag
        assert_eq!(obs[0]["tag"], "proxy");
        assert_eq!(obs[0]["streamSettings"]["sockopt"]["dialerProxy"], "chain1");
        assert_eq!(obs[1]["tag"], "chain1");
        // 节点直连规则含两跳服务器
        let rules = v["routing"]["rules"].as_array().unwrap();
        let direct_domains: Vec<&str> = rules.iter().filter_map(|r| r.get("domain")).flat_map(|d| d.as_array().unwrap().iter().filter_map(|x| x.as_str())).collect();
        assert!(direct_domains.contains(&"full:a.example.com"), "{direct_domains:?}");
        assert!(direct_domains.contains(&"full:b.example.com"), "{direct_domains:?}");
    }

    #[test]
    fn chain_auto_dialer_balancer() {
        // 主节点前置为自动组：dialerProxy 指向 balancer tag，候选 chain1pN
        let mut a = vless_named("主", "a.example.com");
        a.dialer = "auto:sub:1".into();
        let mut st = crate::state::State::default();
        st.servers = vec![a.clone()];
        st.subscriptions.push(crate::state::Subscription {
            address: "https://example.com/sub".into(),
            servers: vec![vless_named("候选1", "c1.example.com"), vless_named("候选2", "c2.example.com")],
            ..Default::default()
        });
        let (ctx, _) = chain_ctx(&st, "server:1");
        let gctx = GenCtx { rulesets: &[], chain: Some(&ctx), process_rules: &[] };
        let v = generate_xray_ctx(&a, &Setting::default(), &Ports::default(), &Rules::default(), &[], &gctx).unwrap();
        let obs = v["outbounds"].as_array().unwrap();
        assert_eq!(obs[0]["streamSettings"]["sockopt"]["dialerProxy"], "chain1");
        let tags: Vec<&str> = obs.iter().filter_map(|o| o["tag"].as_str()).collect();
        assert!(tags.contains(&"chain1p1") && tags.contains(&"chain1p2"), "{tags:?}");
        let bals = v["routing"]["balancers"].as_array().unwrap();
        assert_eq!(bals[0]["tag"], "chain1");
        assert_eq!(bals[0]["selector"][0], "chain1p");
        // observatory 覆盖前置组候选
        let sels = v["observatory"]["subjectSelector"].as_array().unwrap();
        assert!(sels.iter().any(|s| s == "chain1p"), "{sels:?}");
    }

    #[test]
    fn chain_cross_family_provider_socks() {
        // 主 Xray、前置 sing-box 家族 → 前置走 provider SOCKS outbound
        let mut a = vless_named("主", "a.example.com");
        let b = Node { name: "前置".into(), protocol: Protocol::Hysteria2, address: "b.example.com".into(), port: 443, credential: "pw".into(), tls: true, sni: "b.example.com".into(), ..Default::default() };
        a.dialer = crate::chain::node_entity_key(&b);
        let mut st = crate::state::State::default();
        st.servers = vec![a.clone(), b.clone()];
        let (ctx, _) = chain_ctx(&st, "server:1");
        let gctx = GenCtx { rulesets: &[], chain: Some(&ctx), process_rules: &[] };
        let v = generate_xray_ctx(&a, &Setting::default(), &Ports::default(), &Rules::default(), &[], &gctx).unwrap();
        let obs = v["outbounds"].as_array().unwrap();
        assert_eq!(obs[0]["streamSettings"]["sockopt"]["dialerProxy"], "chain1");
        assert_eq!(obs[1]["tag"], "chain1");
        assert_eq!(obs[1]["protocol"], "socks");
        assert_eq!(obs[1]["settings"]["address"], "127.0.0.1");
        assert_eq!(obs[1]["settings"]["port"], 21000);
        // provider 配置本身：socks 入站 21000 → hy2 出口（sing-box provider 另测）
        let pv = crate::singbox_gen::build_singbox_provider(&ctx, &crate::chain::node_entity_key(&b), 21000, &Setting::default()).unwrap();
        assert_eq!(pv["inbounds"][0]["listen_port"], 21000);
        assert_eq!(pv["outbounds"][0]["tag"], "proxy");
        assert_eq!(pv["outbounds"][0]["type"], "hysteria2");
    }

    #[test]
    fn chain_wg_dialer_proxy() {
        let mut wg = wg_node();
        let b = vless_named("前置", "b.example.com");
        wg.dialer = crate::chain::node_entity_key(&b);
        let mut st = crate::state::State::default();
        st.servers = vec![wg.clone(), b];
        let (ctx, _) = chain_ctx(&st, "server:1");
        let gctx = GenCtx { rulesets: &[], chain: Some(&ctx), process_rules: &[] };
        let v = generate_xray_ctx(&wg, &Setting::default(), &Ports::default(), &Rules::default(), &[], &gctx).unwrap();
        let proxy = &v["outbounds"][0];
        assert_eq!(proxy["protocol"], "wireguard");
        assert_eq!(proxy["streamSettings"]["sockopt"]["dialerProxy"], "chain1");
    }

    #[test]
    fn ruleset_expansion_and_process_absent_in_xray() {
        use crate::ruleset::{ResolvedRuleset, RsEntry, RsKind, RulesetFile, RulesetMatcher};
        let entries = vec![RsEntry { kind: RsKind::Suffix, value: "example.com".into() }];
        let sets = vec![ResolvedRuleset {
            name: "myset".into(),
            tag: "user-myset".into(),
            file: Some(RulesetFile { path: "/tmp/myset.srs".into(), binary: true }),
            entries: Some(entries.clone()),
            matcher: Some(RulesetMatcher::from_entries(&entries)),
            entries_error: String::new(),
            unsupported: 0,
            xray_dropped: 0,
            warning: String::new(),
        }];
        let setting = Setting { pac_mode: "rules".into(), ..Default::default() };
        let rules = parse_rules("ruleset:myset -> direct\nprocess:WeChat -> direct\ndefault -> proxy\n").unwrap();
        let gctx = GenCtx { rulesets: &sets, chain: None, process_rules: &[] };
        let v = generate_xray_ctx(&sample(), &setting, &Ports::default(), &rules, &[], &gctx).unwrap();
        let text = v.to_string();
        assert!(text.contains("domain:example.com"), "规则集应展开进 Xray 规则");
        assert!(!text.contains("WeChat"), "进程规则不进 Xray 配置");
        // 部分展开（unsupported=25，geosite-cn 形态）：生成成功且展开域名在内，不阻断启动
        let mut partial = sets.clone();
        partial[0].unsupported = 25;
        partial[0].warning = crate::ruleset::partial_expand_warning(25);
        let gctx = GenCtx { rulesets: &partial, chain: None, process_rules: &[] };
        let v = generate_xray_ctx(&sample(), &setting, &Ports::default(), &rules, &[], &gctx).unwrap();
        assert!(v.to_string().contains("domain:example.com"), "部分展开应照常生成 Xray 配置");
    }

    #[test]
    fn partial_geosite_cn_source_generates_xray_config() {
        // 模拟公开 geosite-cn.srs 反编译形态：后缀清单 + 25 条 domain_regex。
        // 全链：parse_source_json → classify（部分展开）→ Xray 生成成功，
        // 展开域名/IP 在内、正则不进配置（真核心 xray run -test 已另行验证通过）。
        use crate::ruleset::{classify_parsed_entries, parse_source_json, ResolvedRuleset, RulesetFile, RulesetMatcher};
        let suffixes: Vec<String> = ["baidu.com", "qq.com", "taobao.com", "jd.com", "bilibili.com", "cn"].iter().map(|s| s.to_string()).chain((0..100).map(|i| format!("site{i}.cn"))).collect();
        let regexes: Vec<String> = (0..25).map(|i| format!("^.*\\.r{i}\\.example$")).collect();
        let src = serde_json::json!({"version": 1, "rules": [
            {"domain_suffix": suffixes, "domain_regex": regexes},
            {"domain": ["exact.example.cn"], "domain_keyword": ["ads"], "ip_cidr": ["1.2.3.0/24", "114.114.114.0/24"]}
        ]});
        let (entries, unsupported) = parse_source_json(&src);
        assert_eq!(unsupported, 25);
        let (entries_opt, err, warning) = classify_parsed_entries(entries, unsupported);
        assert!(err.is_empty() && warning.contains("25 条条目 Xray 无法展开已跳过"));
        let entries = entries_opt.expect("部分展开保留条目");
        let sets = vec![ResolvedRuleset {
            name: "geosite-cn".into(),
            tag: "user-geosite-cn".into(),
            file: Some(RulesetFile { path: "/tmp/geosite-cn.srs".into(), binary: true }),
            matcher: Some(RulesetMatcher::from_entries(&entries)),
            entries: Some(entries),
            entries_error: String::new(),
            unsupported,
            xray_dropped: 0,
            warning,
        }];
        let setting = Setting { pac_mode: "rules".into(), ..Default::default() };
        let rules = parse_rules("ruleset:geosite-cn -> direct\ngeoip:private -> direct\ndefault -> proxy\n").unwrap();
        let gctx = GenCtx { rulesets: &sets, chain: None, process_rules: &[] };
        let v = generate_xray_ctx(&sample(), &setting, &Ports::default(), &rules, &[], &gctx).unwrap();
        let text = v.to_string();
        assert!(text.contains("domain:baidu.com") && text.contains("domain:cn") && text.contains("114.114.114.0/24"), "展开条目应在配置内");
        assert!(!text.contains("r0"), "正则条目不应进入 Xray 配置");
    }

}
