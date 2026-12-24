//! 链式代理（2.5.0）：前置节点（dialer）的引用解析、实体图构建、环路检测、
//! 跨家族 provider 规划与链路文案。
//!
//! 模型：每个可拨号的「实体」要么是单个节点，要么是自动组（候选集）。
//! 实体键：`node:<identity_key>`（按节点身份，订阅更新后同身份自动续上）
//! 或自动组 locator（`auto:sub:N` / `auto:grp:N`，`auto:manual` 归一为
//! `auto:grp:0`）。节点的 `Node.dialer` 与 `State.auto_dialers` 存前置引用
//! （同编码）。自动组候选的有效前置 = 候选自身前置优先，否则组前置。
//!
//! 生成侧：同家族前置内联（Xray `sockopt.dialerProxy` / sing-box `detour`），
//! 跨家族前置由独立 provider 核心经本地 SOCKS 提供（端口由守护分配），
//! juicity 前置经 juicity-client 本地 SOCKS（节点先变换为 socks 节点）。

use crate::node::{Node, Protocol};
use crate::state::State;
use std::collections::{HashMap, HashSet};

/// 链路深度上限（跳数）：超过视为配置错误拒绝（防误配长链拖垮拨号）。
pub const MAX_CHAIN_DEPTH: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    Xray,
    Singbox,
    /// juicity：经 juicity-client 本地 SOCKS 家族中立
    Juicity,
}

pub fn node_family(n: &Node) -> Family {
    if n.protocol == Protocol::Juicity {
        Family::Juicity
    } else if n.uses_singbox() {
        Family::Singbox
    } else {
        Family::Xray
    }
}

/// 自动组 locator 归一：旧 `auto:manual` 等价 `auto:grp:0`。
pub fn normalize_auto_locator(loc: &str) -> String {
    if loc == "auto:manual" {
        "auto:grp:0".to_string()
    } else {
        loc.to_string()
    }
}

/// 解析前置引用编码：空串 = 无前置。
pub fn parse_dialer_ref(s: &str) -> Option<String> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(id) = s.strip_prefix("node:") {
        if id.is_empty() {
            return None;
        }
        return Some(format!("node:{id}"));
    }
    if s.starts_with("auto:") {
        return Some(normalize_auto_locator(s));
    }
    None
}

/// 节点实体的键（按身份）。
pub fn node_entity_key(n: &Node) -> String {
    format!("node:{}", n.identity_key())
}

/// locator（server:N / sub:M:N / auto:*）→ 实体键。
pub fn entity_key_of_locator(state: &State, locator: &str) -> Result<String, String> {
    if locator.starts_with("auto:") {
        return Ok(normalize_auto_locator(locator));
    }
    let node = state.resolve(locator).map_err(|e| e.to_string())?;
    Ok(node_entity_key(&node))
}

/// 按身份找节点（手动优先，其次各订阅；同身份多份取第一份）。
pub fn find_node_by_identity<'a>(state: &'a State, identity: &str) -> Option<&'a Node> {
    state
        .servers
        .iter()
        .chain(state.subscriptions.iter().flat_map(|s| s.servers.iter()))
        .find(|n| n.identity_key() == identity)
}

/// 实体显示名：节点名 / 自动组标签。
pub fn entity_label(state: &State, key: &str) -> String {
    if let Some(id) = key.strip_prefix("node:") {
        return find_node_by_identity(state, id).map(|n| n.name.clone()).unwrap_or_else(|| "已不存在的节点".into());
    }
    state.auto_label(key).unwrap_or_else(|| key.to_string())
}

/// 实体的直接前置边（实体键列表）：节点实体 = 其 dialer；自动组 =
/// 组前置 + 各候选的有效前置（候选自身优先）。目标不存在时边仍返回
/// （由调用方报缺失），环路检测与引用扫描共用。
pub fn dialer_edges(state: &State, key: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |k: Option<String>| {
        if let Some(k) = k {
            if !out.contains(&k) {
                out.push(k);
            }
        }
    };
    if let Some(id) = key.strip_prefix("node:") {
        if let Some(n) = find_node_by_identity(state, id) {
            push(parse_dialer_ref(&n.dialer));
        }
        return out;
    }
    // 自动组：组前置 + 候选有效前置
    let group_dialer = state.auto_dialers.get(key).and_then(|d| parse_dialer_ref(d));
    push(group_dialer.clone());
    for (_, cand) in state.auto_candidates(key) {
        push(parse_dialer_ref(&cand.dialer).or_else(|| group_dialer.clone()));
    }
    out
}

/// 校验「给实体 entity_locator 设置前置 dialer_ref」：目标存在、自引用拒绝、
/// juicity 节点设前置拒绝、成环拒绝并报环路路径。dialer_ref 空串 = 清除，恒通过。
pub fn validate_dialer_set(state: &State, entity_locator: &str, dialer_ref: &str) -> Result<(), String> {
    let Some(target) = parse_dialer_ref(dialer_ref) else {
        return Ok(());
    };
    let entity_key = entity_key_of_locator(state, entity_locator)?;
    if entity_key == target {
        return Err("不能把自己设为前置节点".into());
    }
    // juicity 节点本身设前置：juicity-client 无代理拨号能力，无法经前置拨号
    if let Some(id) = entity_key.strip_prefix("node:") {
        if let Some(n) = find_node_by_identity(state, id) {
            if n.protocol == Protocol::Juicity {
                return Err("Juicity 节点不支持设置前置节点（juicity-client 无法经代理拨号）；Juicity 节点可以作为其他节点的前置".into());
            }
        }
    }
    // 目标存在性
    if let Some(id) = target.strip_prefix("node:") {
        if find_node_by_identity(state, id).is_none() {
            return Err("前置节点不存在（可能已被删除）".into());
        }
    } else if state.auto_candidates(&target).is_empty() {
        return Err(format!("前置自动组「{}」没有候选节点", entity_label(state, &target)));
    }
    // 环路检测：从目标出发沿前置边 DFS，能回到实体自身即成环
    let mut stack: Vec<String> = vec![target.clone()];
    let mut visited: HashSet<String> = HashSet::new();
    fn dfs(state: &State, cur: &str, goal: &str, stack: &mut Vec<String>, visited: &mut HashSet<String>) -> Option<Vec<String>> {
        if cur == goal {
            return Some(stack.clone());
        }
        if stack.len() > MAX_CHAIN_DEPTH + 1 {
            return None;
        }
        for next in dialer_edges(state, cur) {
            if visited.contains(&next) {
                continue;
            }
            visited.insert(next.clone());
            stack.push(next.clone());
            if let Some(p) = dfs(state, &next, goal, stack, visited) {
                return Some(p);
            }
            stack.pop();
        }
        None
    }
    if let Some(path) = dfs(state, &target, &entity_key, &mut stack, &mut visited) {
        let labels: Vec<String> = std::iter::once(entity_label(state, &entity_key))
            .chain(path.iter().map(|k| entity_label(state, k)))
            .collect();
        return Err(format!("前置链路成环：{}", labels.join(" → ")));
    }
    Ok(())
}

/// 引用 target 作为前置的实体显示名列表（删除拦截用）：
/// 扫全部节点 dialer 与 auto_dialers（含自动组候选的有效前置）。
pub fn dialer_referrers(state: &State, target_key: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let all_nodes: Vec<&Node> = state.servers.iter().chain(state.subscriptions.iter().flat_map(|s| s.servers.iter())).collect();
    for n in &all_nodes {
        if parse_dialer_ref(&n.dialer).as_deref() == Some(target_key) {
            out.push(n.name.clone());
        }
    }
    for (auto_key, d) in &state.auto_dialers {
        if parse_dialer_ref(d).as_deref() == Some(target_key) {
            out.push(entity_label(state, auto_key));
        }
    }
    // 自动组候选经组前置引用：候选自身无前置但组前置指向 target 时，
    // 上面 auto_dialers 扫描已覆盖组本身，不再逐候选重复列
    out.sort();
    out.dedup();
    out
}

/// 不建图地算链路文案（touch 输出用）：沿实体级前置边走，
/// 「前置 美国-01 → 本节点」；无前置回空串（UI 据此决定是否显示标记）。
pub fn chain_display_from_state(state: &State, key: &str) -> String {
    let mut labels: Vec<String> = vec![entity_label(state, key)];
    let mut cur = key.to_string();
    for _ in 0..=MAX_CHAIN_DEPTH {
        let edges = dialer_edges(state, &cur);
        let Some(next) = edges.first() else { break };
        if labels.iter().any(|l| l == &entity_label(state, next)) && next == &cur {
            break;
        }
        labels.push(entity_label(state, next));
        if next == &cur {
            break;
        }
        cur = next.clone();
    }
    if labels.len() <= 1 {
        return String::new();
    }
    let mut parts: Vec<String> = labels[1..].iter().rev().cloned().collect();
    parts.push(labels[0].clone());
    format!("前置 {}", parts.join(" → "))
}

/// 前置引用是否指向已不存在的目标（订阅更新移除前置节点时标 missing）。
pub fn dialer_missing(state: &State, dialer_ref: &str) -> bool {
    match parse_dialer_ref(dialer_ref) {
        Some(k) => {
            if let Some(id) = k.strip_prefix("node:") {
                find_node_by_identity(state, id).is_none()
            } else {
                state.auto_candidates(&k).is_empty()
            }
        }
        None => false,
    }
}

/// 全部被用作前置的节点身份（超时清理保护集：删了前置会让链路断裂）。
pub fn dialer_front_identities(state: &State) -> HashSet<String> {
    let mut out = HashSet::new();
    let all_nodes: Vec<&Node> = state.servers.iter().chain(state.subscriptions.iter().flat_map(|s| s.servers.iter())).collect();
    for n in &all_nodes {
        if let Some(k) = parse_dialer_ref(&n.dialer) {
            if let Some(id) = k.strip_prefix("node:") {
                out.insert(id.to_string());
            }
        }
    }
    for d in state.auto_dialers.values() {
        if let Some(k) = parse_dialer_ref(d) {
            if let Some(id) = k.strip_prefix("node:") {
                out.insert(id.to_string());
            }
        }
    }
    out
}

/// 已解析实体（生成输入）。
#[derive(Debug, Clone)]
pub struct ResolvedEntity {
    pub key: String,
    pub label: String,
    pub family: Family,
    pub is_auto: bool,
    /// 节点实体 1 个；自动组为候选（顺序 = auto_candidates 排名）
    pub nodes: Vec<Node>,
    /// 与 nodes 平行的有效前置键（节点实体：[自身前置]；自动组：候选自身优先、否则组前置）
    pub node_dialers: Vec<Option<String>>,
    /// 实体级前置（节点实体 = 节点前置；自动组 = 组前置）
    pub dialer: Option<String>,
}

/// 链路实体图：主实体 + 全部可达前置实体（构建时已做环路/缺失/深度校验）。
#[derive(Debug, Clone)]
pub struct ChainGraph {
    pub main_key: String,
    pub entities: HashMap<String, ResolvedEntity>,
}

impl ChainGraph {
    pub fn main(&self) -> &ResolvedEntity {
        &self.entities[&self.main_key]
    }

    /// 图中全部节点（TUN 防回环快照须含每一跳服务器）。
    pub fn all_nodes(&self) -> Vec<Node> {
        let mut out: Vec<Node> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for e in self.entities.values() {
            for n in &e.nodes {
                if seen.insert(n.identity_key()) {
                    out.push(n.clone());
                }
            }
        }
        out
    }

    /// 从某实体出发可达的全部节点（provider 的节点直连规则用）。
    pub fn subgraph_nodes(&self, from_key: &str) -> Vec<Node> {
        let mut out: Vec<Node> = Vec::new();
        let mut seen_nodes: HashSet<String> = HashSet::new();
        let mut seen_entities: HashSet<String> = HashSet::new();
        let mut stack: Vec<String> = vec![from_key.to_string()];
        while let Some(key) = stack.pop() {
            if !seen_entities.insert(key.clone()) {
                continue;
            }
            let Some(e) = self.entities.get(&key) else { continue };
            for n in &e.nodes {
                if seen_nodes.insert(n.identity_key()) {
                    out.push(n.clone());
                }
            }
            for d in e.node_dialers.iter().flatten() {
                stack.push(d.clone());
            }
            if let Some(d) = &e.dialer {
                stack.push(d.clone());
            }
        }
        out
    }

    /// 是否存在任何前置链路（无链路时生成结果与旧版逐字节一致）。
    pub fn has_chain(&self) -> bool {
        self.entities.values().any(|e| e.dialer.is_some() || e.node_dialers.iter().any(|d| d.is_some()))
    }

    /// 链路标签序列：[实体, 其前置, 前置的前置, …]（沿实体级前置走；
    /// 自动组按组前置走，候选自身前置不进文案——出口候选未定）。
    pub fn chain_labels(&self, key: &str) -> Vec<String> {
        let mut labels = Vec::new();
        let mut cur = key.to_string();
        let mut guard = 0;
        loop {
            let Some(e) = self.entities.get(&cur) else { break };
            labels.push(e.label.clone());
            guard += 1;
            if guard > MAX_CHAIN_DEPTH + 1 {
                break;
            }
            match &e.dialer {
                Some(d) => cur = d.clone(),
                None => break,
            }
        }
        labels
    }

    /// 链路文案：「前置 美国-01 → 本节点」；无前置时只回实体名。
    pub fn chain_display(&self, key: &str) -> String {
        let labels = self.chain_labels(key);
        if labels.len() <= 1 {
            return labels.into_iter().next().unwrap_or_default();
        }
        let mut parts: Vec<String> = labels[1..].iter().rev().cloned().collect();
        parts.push(labels[0].clone());
        format!("前置 {}", parts.join(" → "))
    }

    /// juicity 节点变换：把图中 juicity 节点替换为指向 juicity-client
    /// 本地 SOCKS 的 socks 节点（ports: 身份 → 链式口）。变换后实体家族
    /// 保持不变（juicity 实体在任一核心里都只是 socks 出口）。
    pub fn apply_juicity_transform(&mut self, ports: &HashMap<String, u16>) {
        for e in self.entities.values_mut() {
            for n in e.nodes.iter_mut() {
                if n.protocol == Protocol::Juicity {
                    if let Some(port) = ports.get(&n.identity_key()) {
                        *n = crate::juicity::chained_socks_node(n, *port);
                    }
                }
            }
        }
    }
}

/// 从主 locator 构建实体图：解析主实体与全部前置实体，
/// 环路/缺失/超深/juicity 带前置一律 Err 明说（核心启动失败原因直达页面）。
pub fn build_chain_graph(state: &State, main_locator: &str) -> Result<ChainGraph, String> {
    let main_key = entity_key_of_locator(state, main_locator)?;
    let mut entities: HashMap<String, ResolvedEntity> = HashMap::new();
    let mut stack: Vec<String> = Vec::new();
    fn resolve(
        state: &State,
        key: &str,
        entities: &mut HashMap<String, ResolvedEntity>,
        stack: &mut Vec<String>,
    ) -> Result<(), String> {
        // 先查递归栈（环路）再查完成集：实体在边全部解析后才进完成集
        if stack.iter().any(|k| k == key) {
            let labels: Vec<String> = stack.iter().chain(std::iter::once(&key.to_string())).map(|k| entity_label(state, k)).collect();
            return Err(format!("前置链路成环：{}", labels.join(" → ")));
        }
        if entities.contains_key(key) {
            return Ok(());
        }
        if stack.len() > MAX_CHAIN_DEPTH {
            return Err(format!("前置链路超过 {MAX_CHAIN_DEPTH} 跳，请缩短链路"));
        }
        let entity = if let Some(id) = key.strip_prefix("node:") {
            let Some(node) = find_node_by_identity(state, id) else {
                let referrer = stack.last().map(|k| entity_label(state, k)).unwrap_or_default();
                return Err(format!("「{referrer}」的前置节点已不存在（可能已被订阅更新移除）：请重新设置前置节点"));
            };
            let dialer = parse_dialer_ref(&node.dialer);
            if node.protocol == Protocol::Juicity && dialer.is_some() {
                return Err(format!("Juicity 节点「{}」不支持设置前置节点（juicity-client 无法经代理拨号）", node.name));
            }
            ResolvedEntity {
                key: key.to_string(),
                label: node.name.clone(),
                family: node_family(node),
                is_auto: false,
                nodes: vec![node.clone()],
                node_dialers: vec![dialer.clone()],
                dialer,
            }
        } else {
            let cands = state.auto_candidates(key);
            if cands.is_empty() {
                let referrer = stack.last().map(|k| entity_label(state, k)).unwrap_or_default();
                return Err(format!("「{referrer}」的前置自动组「{}」没有候选节点", entity_label(state, key)));
            }
            let nodes: Vec<Node> = cands.into_iter().map(|(_, n)| n).collect();
            // 家族：候选已按多数决过滤；取第一个非 juicity 候选的家族，全 juicity 归 Xray
            let family = nodes.iter().map(node_family).find(|f| *f != Family::Juicity).unwrap_or(Family::Xray);
            let group_dialer = state.auto_dialers.get(key).and_then(|d| parse_dialer_ref(d));
            let node_dialers: Vec<Option<String>> = nodes
                .iter()
                .map(|n| parse_dialer_ref(&n.dialer).or_else(|| group_dialer.clone()))
                .collect();
            ResolvedEntity {
                key: key.to_string(),
                label: entity_label(state, key),
                family,
                is_auto: true,
                nodes,
                node_dialers,
                dialer: group_dialer,
            }
        };
        let edges: Vec<String> = entity
            .node_dialers
            .iter()
            .flatten()
            .chain(entity.dialer.iter())
            .cloned()
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        stack.push(key.to_string());
        for edge in edges {
            resolve(state, &edge, entities, stack)?;
        }
        stack.pop();
        entities.insert(key.to_string(), entity);
        Ok(())
    }
    resolve(state, &main_key, &mut entities, &mut stack)?;
    Ok(ChainGraph { main_key, entities })
}

/// 主核心家族：主实体家族（juicity 主实体经变换后走 Xray 核心，与既有行为一致）。
pub fn main_family(graph: &ChainGraph) -> Family {
    match graph.main().family {
        Family::Juicity => Family::Xray,
        f => f,
    }
}

/// 跨家族 provider 规划：返回需要独立 provider 核心的实体键集合。
/// 从主核心出发走图：前置实体家族与当前核心一致则内联并同上下文继续走；
/// 不一致则该实体需要 provider（以其自身家族起核心），并以其家族为
/// 上下文继续走它的前置。juicity 实体变换后是 socks 出口，任一核心
/// 都可内联，不需要 provider。
pub fn plan_providers(graph: &ChainGraph) -> HashSet<String> {
    let mut providers: HashSet<String> = HashSet::new();
    fn walk(graph: &ChainGraph, key: &str, core: Family, providers: &mut HashSet<String>, seen: &mut HashSet<(String, Family)>) {
        if !seen.insert((key.to_string(), core)) {
            return;
        }
        let Some(e) = graph.entities.get(key) else { return };
        let mut edges: Vec<String> = e.node_dialers.iter().flatten().cloned().collect();
        if let Some(d) = &e.dialer {
            if !edges.contains(d) {
                edges.push(d.clone());
            }
        }
        for edge in edges {
            let Some(de) = graph.entities.get(&edge) else { continue };
            match de.family {
                Family::Juicity => walk(graph, &edge, core, providers, seen),
                f if f == core => walk(graph, &edge, core, providers, seen),
                f => {
                    providers.insert(edge.clone());
                    walk(graph, &edge, f, providers, seen);
                }
            }
        }
    }
    walk(graph, &graph.main_key, main_family(graph), &mut providers, &mut HashSet::new());
    providers
}

/// 生成上下文：实体图（已 juicity 变换）+ provider 端口表。
/// 生成器按 (实体, 当前核心家族) 决定内联还是走 provider SOCKS。
#[derive(Debug, Clone)]
pub struct ChainContext {
    pub graph: ChainGraph,
    pub provider_ports: HashMap<String, u16>,
}

impl ChainContext {
    /// 前置实体在当前核心里的拨号方式：
    /// Some(port) = 走 provider 本地 SOCKS；None = 内联生成该实体。
    pub fn provider_port(&self, key: &str, core: Family) -> Option<u16> {
        let e = self.graph.entities.get(key)?;
        match e.family {
            Family::Juicity => None,
            f if f == core => None,
            _ => self.provider_ports.get(key).copied(),
        }
    }
}

/// 配置生成上下文（2.5.0）：已解析规则集 + 链式代理图。
/// 旧生成入口以默认上下文调用（无规则集、无链路），产出与旧版一致。
#[derive(Debug, Clone, Copy, Default)]
pub struct GenCtx<'a> {
    pub rulesets: &'a [crate::ruleset::ResolvedRuleset],
    pub chain: Option<&'a ChainContext>,
    /// 独立进程规则（3.0.32）：所有分流模式下 TUN 层统一注入。
    pub process_rules: &'a [crate::rules::ProcessRule],
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::Protocol;

    fn vless(name: &str, addr: &str) -> Node {
        Node { name: name.into(), protocol: Protocol::Vless, address: addr.into(), port: 443, credential: format!("uuid-{name}"), tls: true, sni: addr.into(), ..Default::default() }
    }

    fn hy2(name: &str, addr: &str) -> Node {
        Node { name: name.into(), protocol: Protocol::Hysteria2, address: addr.into(), port: 443, credential: format!("pw-{name}"), tls: true, sni: addr.into(), ..Default::default() }
    }

    fn state_with(nodes: Vec<Node>) -> State {
        let mut st = State::default();
        st.servers = nodes;
        st
    }

    #[test]
    fn dialer_ref_parse_and_normalize() {
        assert_eq!(parse_dialer_ref(""), None);
        assert_eq!(parse_dialer_ref("node:abc"), Some("node:abc".into()));
        assert_eq!(parse_dialer_ref("auto:manual"), Some("auto:grp:0".into()));
        assert_eq!(parse_dialer_ref("auto:sub:2"), Some("auto:sub:2".into()));
        assert_eq!(parse_dialer_ref("bogus"), None);
    }

    #[test]
    fn graph_simple_chain_and_display() {
        let mut a = vless("本节点", "a.example.com");
        let b = vless("美国-01", "b.example.com");
        a.dialer = node_entity_key(&b);
        let st = state_with(vec![a, b]);
        let g = build_chain_graph(&st, "server:1").unwrap();
        assert!(g.has_chain());
        assert_eq!(g.entities.len(), 2);
        assert_eq!(g.chain_display(&g.main_key), "前置 美国-01 → 本节点");
        assert_eq!(g.all_nodes().len(), 2);
        assert!(plan_providers(&g).is_empty(), "同家族无 provider");
    }

    #[test]
    fn graph_no_chain() {
        let st = state_with(vec![vless("单节点", "a.example.com")]);
        let g = build_chain_graph(&st, "server:1").unwrap();
        assert!(!g.has_chain());
        assert_eq!(g.chain_display(&g.main_key), "单节点");
    }

    #[test]
    fn graph_loop_detected() {
        let mut a = vless("A", "a.example.com");
        let mut b = vless("B", "b.example.com");
        a.dialer = node_entity_key(&b);
        b.dialer = node_entity_key(&a);
        let st = state_with(vec![a, b]);
        let e = build_chain_graph(&st, "server:1").unwrap_err();
        assert!(e.contains("成环") && e.contains("A") && e.contains("B"), "{e}");
        // 设置校验同样拦截成环并报路径
        let mut a2 = vless("A", "a.example.com");
        let mut b2 = vless("B", "b.example.com");
        b2.dialer = node_entity_key(&a2);
        a2.dialer = String::new();
        let st = state_with(vec![a2, b2]);
        let e = validate_dialer_set(&st, "server:1", &node_entity_key(&st.servers[1])).unwrap_err();
        assert!(e.contains("成环"), "{e}");
        // 自引用拒绝
        assert!(validate_dialer_set(&st, "server:1", &node_entity_key(&st.servers[0])).is_err());
    }

    #[test]
    fn graph_missing_dialer_and_juicity() {
        let mut a = vless("A", "a.example.com");
        a.dialer = "node:gone-identity".into();
        let st = state_with(vec![a]);
        let e = build_chain_graph(&st, "server:1").unwrap_err();
        assert!(e.contains("已不存在"), "{e}");
        // juicity 节点带前置：构建与设置校验都拒绝
        let mut j = Node { name: "J".into(), protocol: Protocol::Juicity, address: "j.example.com".into(), port: 443, credential: "pw".into(), ..Default::default() };
        let b = vless("B", "b.example.com");
        j.dialer = node_entity_key(&b);
        let st = state_with(vec![j, b]);
        assert!(build_chain_graph(&st, "server:1").is_err());
        assert!(validate_dialer_set(&st, "server:1", &node_entity_key(&st.servers[1])).is_err());
    }

    #[test]
    fn graph_cross_family_provider_plan() {
        // 主节点 Xray 家族，前置 sing-box 家族 → 需要 provider
        let mut a = vless("主", "a.example.com");
        let b = hy2("前置", "b.example.com");
        a.dialer = node_entity_key(&b);
        let st = state_with(vec![a, b]);
        let g = build_chain_graph(&st, "server:1").unwrap();
        let providers = plan_providers(&g);
        assert_eq!(providers.len(), 1);
        assert!(providers.contains(&node_entity_key(&st.servers[1])));
        // 嵌套跨家族：主(X) → B(S) → C(X)：B 是 provider，C 在 B 的核心里跨家族 → C 也要 provider
        let mut a = vless("主", "a.example.com");
        let mut b = hy2("B", "b.example.com");
        let c = vless("C", "c.example.com");
        b.dialer = node_entity_key(&c);
        a.dialer = node_entity_key(&b);
        let st = state_with(vec![a, b, c]);
        let g = build_chain_graph(&st, "server:1").unwrap();
        let providers = plan_providers(&g);
        assert_eq!(providers.len(), 2, "{providers:?}");
        // 三跳文案
        assert_eq!(g.chain_display(&g.main_key), "前置 C → B → 主");
        // 子图节点含全部三跳
        assert_eq!(g.subgraph_nodes(&g.main_key).len(), 3);
    }

    #[test]
    fn graph_auto_entity_and_group_dialer() {
        let mut st = state_with(vec![vless("手动前置", "front.example.com")]);
        let front_key = node_entity_key(&st.servers[0]);
        st.subscriptions.push(crate::state::Subscription {
            address: "https://example.com/sub".into(),
            servers: vec![vless("候选1", "c1.example.com"), vless("候选2", "c2.example.com")],
            ..Default::default()
        });
        st.auto_dialers.insert("auto:sub:1".into(), front_key.clone());
        let g = build_chain_graph(&st, "auto:sub:1").unwrap();
        let main = g.main();
        assert!(main.is_auto);
        assert_eq!(main.nodes.len(), 2);
        assert_eq!(main.dialer.as_deref(), Some(front_key.as_str()));
        assert!(main.node_dialers.iter().all(|d| d.as_deref() == Some(front_key.as_str())));
        assert!(g.chain_display(&g.main_key).starts_with("前置 手动前置 → 自动·"));
        // 候选自身前置优先于组前置
        st.subscriptions[0].servers[0].dialer = node_entity_key(&st.subscriptions[0].servers[1]);
        let g = build_chain_graph(&st, "auto:sub:1").unwrap();
        let main = g.main();
        assert_ne!(main.node_dialers[0].as_deref(), Some(front_key.as_str()));
        assert_eq!(main.node_dialers[1].as_deref(), Some(front_key.as_str()));
    }

    #[test]
    fn referrers_and_front_identities() {
        let mut a = vless("A", "a.example.com");
        let b = vless("B", "b.example.com");
        a.dialer = node_entity_key(&b);
        let st = state_with(vec![a, b]);
        let refs = dialer_referrers(&st, &node_entity_key(&st.servers[1]));
        assert_eq!(refs, vec!["A".to_string()]);
        let fronts = dialer_front_identities(&st);
        assert!(fronts.contains(&st.servers[1].identity_key()));
        assert!(!fronts.contains(&st.servers[0].identity_key()));
    }
}
