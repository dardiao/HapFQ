//! 持久状态：整份 State 序列化为 JSON 存入 SQLite 单行
//! （WAL + 事务）。
//! Locator 用字符串：`server:1`（手动节点，1 起）/ `sub:1:2`（订阅 1 的第 2 个节点）。

use crate::node::Node;
use crate::setting::{Ports, Setting};
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Account {
    pub username: String,
    /// 旧版加盐 SHA-256（新账号为空，旧账号登录成功后自动升级并清空）
    #[serde(default)]
    pub salt: String,
    #[serde(default)]
    pub hash_hex: String,
    /// Argon2id PHC 字符串（现行密码哈希）
    #[serde(default)]
    pub hash_phc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Subscription {
    pub address: String,
    #[serde(default)]
    pub remarks: String,
    #[serde(default)]
    pub servers: Vec<Node>,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub info: String,
    /// subscription-userinfo 解析结果（2.4.0 起；旧数据为全 None）
    #[serde(default)]
    pub userinfo: crate::subscription::SubUserInfo,
    /// profile-title 头（已解码；订阅显示名在用户未改名时优先用它）
    #[serde(default)]
    pub profile_title: String,
    /// profile-web-page-url 头（机场官网，http/https 才存）
    #[serde(default)]
    pub profile_url: String,
    #[serde(default)]
    pub auto_select: bool,
    /// 上次成功更新时间（unix 秒），0 = 从未更新
    #[serde(default)]
    pub updated_at: i64,
    /// 节点过滤「保留关键词」（逗号分隔，匹配别名，大小写不敏感；空 = 全留）
    #[serde(default)]
    pub filter_include: String,
    /// 节点过滤「排除关键词」（逗号分隔；排除优先于保留）
    #[serde(default)]
    pub filter_exclude: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundGroup {
    pub name: String,
    /// 成员 Locator 列表
    #[serde(default)]
    pub members: Vec<String>,
    /// leastPing | pinned
    #[serde(default = "default_strategy")]
    pub strategy: String,
    #[serde(default)]
    pub pinned: Option<String>,
}

fn default_strategy() -> String {
    "leastPing".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct State {
    pub account: Option<Account>,
    #[serde(default)]
    pub servers: Vec<Node>,
    /// 默认手动分组的显示名（可重命名）
    #[serde(default = "default_manual_group_name")]
    pub manual_group_name: String,
    /// 额外手动分组名（有序；节点 Node.mgroup 指向其中之一，空 = 默认分组）
    #[serde(default)]
    pub manual_groups: Vec<String>,
    #[serde(default)]
    pub subscriptions: Vec<Subscription>,
    #[serde(default)]
    pub connected: Option<String>,
    #[serde(default)]
    pub outbounds: Vec<OutboundGroup>,
    #[serde(default)]
    pub setting: Setting,
    #[serde(default)]
    pub ports: Ports,
    /// 自研分流规则文本（rules.rs 的行式语言）
    #[serde(default)]
    pub rules_text: String,
    /// 用户的自定义规则文本（预设/GFWList 切换时保留，切回「自定义」时恢复）
    #[serde(default)]
    pub custom_rules_text: String,
    /// 独立进程规则（3.0.32）：所有分流模式下 TUN 统一注入，不随模式切换
    /// 丢失。None = 老存档未迁移（加载时从两份规则文本抽取）；Some = 已迁移
    /// （空表也算已迁移，用户删光后不从文本复活）。
    #[serde(default)]
    pub process_rules: Option<Vec<crate::rules::ProcessRule>>,
    /// locator -> "123ms" / "timeout"（TCPing）
    #[serde(default)]
    pub latencies: HashMap<String, String>,
    /// locator -> "123ms" / "timeout"（真测速：经节点 HTTP 请求延迟）
    #[serde(default)]
    pub http_latencies: HashMap<String, String>,
    /// 流媒体解锁检测缓存：节点 identity_key -> 结果（2.4.0 起）
    #[serde(default)]
    pub unlock_results: HashMap<String, crate::unlock::UnlockResult>,
    /// macOS 系统代理是否由本守护进程打开（stop_core 时据此自动关闭，避免核心停了全机断网）
    #[serde(default)]
    pub sys_proxy_on: bool,
    /// 登录 token 的 SHA-256（hex）-> 用户名。持久化后重启/升级不用重新登录；
    /// 只存哈希，state.json 泄露也拿不到可用 token
    #[serde(default)]
    pub token_hashes: HashMap<String, String>,
    /// token 签发顺序（旧->新）：淘汰按此删最旧，HashMap 本身无序
    #[serde(default)]
    pub token_order: Vec<String>,
    /// 登录会话元数据（2.6.4）：token 哈希 -> UA/IP/登录与活跃时间，供会话管理列表
    #[serde(default)]
    pub session_meta: HashMap<String, crate::session::SessionMeta>,
    /// TUN 透明代理开关（持久化；开启时核心经特权 helper 以 root 运行 sing-box TUN）
    #[serde(default)]
    pub tun_enabled: bool,
    /// IP 转发网关模式偏好（持久化；TUN 启动成功后自动恢复，关 TUN/停核心时清掉，
    /// 状态机见 gateway::gateway_transition）
    #[serde(default)]
    pub gateway_enabled: bool,
    /// 系统代理模式："global"（socks 全局）| "rule"（http 规则口）
    #[serde(default)]
    pub sys_proxy_mode: String,
    /// 规则集订阅（2.5.0）：远程规则集列表，文件落在数据目录 rulesets/
    #[serde(default)]
    pub rulesets: Vec<crate::ruleset::RulesetSub>,
    /// 自动组前置节点（2.5.0）：auto locator（auto:sub:N / auto:grp:N）-> 前置引用
    /// （编码同 Node.dialer）。节点前置存 Node.dialer 本身，随订阅更新按身份续上。
    #[serde(default)]
    pub auto_dialers: HashMap<String, String>,
    /// 3.0.25 一次性端口强制重置已完成标记：守护首次以 3.0.25 启动时
    /// 把存档四口无条件重置为 1949 系（自定义也覆盖）后置 true 并落盘；
    /// 之后用户改口照常保存、不再覆盖。新口被占时不置位，下次启动重试。
    #[serde(default)]
    pub ports_reset_3025: bool,
}

fn default_manual_group_name() -> String {
    "手动节点".to_string()
}

impl State {
    pub fn new() -> Self {
        Self {
            outbounds: vec![OutboundGroup { name: "proxy".into(), members: vec![], strategy: default_strategy(), pinned: None }],
            rules_text: crate::rules::DEFAULT_RULES.to_string(),
            process_rules: Some(Vec::new()),
            manual_group_name: default_manual_group_name(),
            ..Default::default()
        }
    }

    pub fn resolve(&self, locator: &str) -> Result<Node> {
        let parts: Vec<&str> = locator.split(':').collect();
        match parts.as_slice() {
            ["server", id] => {
                let i: usize = id.parse().map_err(|_| anyhow!("非法 locator {locator}"))?;
                self.servers.get(i.wrapping_sub(1)).cloned().ok_or_else(|| anyhow!("节点不存在 {locator}"))
            }
            ["sub", sid, id] => {
                let s: usize = sid.parse().map_err(|_| anyhow!("非法 locator {locator}"))?;
                let i: usize = id.parse().map_err(|_| anyhow!("非法 locator {locator}"))?;
                self.subscriptions
                    .get(s.wrapping_sub(1))
                    .and_then(|sub| sub.servers.get(i.wrapping_sub(1)))
                    .cloned()
                    .ok_or_else(|| anyhow!("节点不存在 {locator}"))
            }
            _ => Err(anyhow!("非法 locator {locator}（应为 server:N 或 sub:M:N）")),
        }
    }

    /// locator 当前指向节点的身份键（locator 解析不到返回 None）。
    /// 测速结果回写前用它复核：测速期间节点被替换/删除时旧结果不能写到新节点头上。
    pub fn identity_at(&self, locator: &str) -> Option<String> {
        self.resolve(locator).ok().map(|n| n.identity_key())
    }

    /// 全部节点 locator（手动 + 各订阅，按现有顺序）
    pub fn all_locators(&self) -> Vec<String> {
        let mut v: Vec<String> = (1..=self.servers.len()).map(|i| format!("server:{i}")).collect();
        for (si, sub) in self.subscriptions.iter().enumerate() {
            v.extend((1..=sub.servers.len()).map(|i| format!("sub:{}:{i}", si + 1)));
        }
        v
    }

    /// 整体替换一条订阅的节点（订阅更新）：按身份键重映射延迟/连接/outbound 引用，
    /// 同一身份的新节点继承旧延迟，消失的节点延迟随之清除（复用 replace_subscription_servers）。
    pub fn replace_subscription_by_identity(&mut self, si: usize, nodes: Vec<Node>) {
        if si >= self.subscriptions.len() {
            return;
        }
        let mut new_idx: HashMap<String, usize> = HashMap::new();
        for (i, n) in nodes.iter().enumerate() {
            new_idx.entry(n.identity_key()).or_insert(i);
        }
        let remap: Vec<Option<usize>> = self.subscriptions[si].servers.iter().map(|n| new_idx.get(&n.identity_key()).copied()).collect();
        self.replace_subscription_servers(si, nodes, &remap);
    }

    /// 延迟表按身份快照：身份键 -> (TCP 延迟, 真测速延迟)。删节点等会引起 locator
    /// 编号移位的变更前取快照，变更后按身份重建，避免延迟串到别的节点。
    pub fn latency_snapshot_by_identity(&self) -> HashMap<String, (Option<String>, Option<String>)> {
        let mut m: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
        for loc in self.all_locators() {
            if let Some(id) = self.identity_at(&loc) {
                let tcp = self.latencies.get(&loc).cloned();
                let http = self.http_latencies.get(&loc).cloned();
                if tcp.is_some() || http.is_some() {
                    m.entry(id).or_insert((tcp, http));
                }
            }
        }
        m
    }

    /// 按身份快照重建延迟表：当前每个 locator 的身份在快照里有记录才写入，
    /// 快照里已不存在的身份（被删节点）的延迟自然丢弃。
    pub fn apply_latency_snapshot(&mut self, snap: &HashMap<String, (Option<String>, Option<String>)>) {
        self.latencies.clear();
        self.http_latencies.clear();
        for loc in self.all_locators() {
            if let Some(id) = self.identity_at(&loc) {
                if let Some((tcp, http)) = snap.get(&id) {
                    if let Some(v) = tcp {
                        self.latencies.insert(loc.clone(), v.clone());
                    }
                    if let Some(v) = http {
                        self.http_latencies.insert(loc.clone(), v.clone());
                    }
                }
            }
        }
    }

    /// locator -> 身份键快照（变更前取，配合 remap_locators_by_identity）
    pub fn locator_identity_snapshot(&self) -> HashMap<String, String> {
        self.all_locators().into_iter().filter_map(|loc| self.identity_at(&loc).map(|id| (loc, id))).collect()
    }

    /// 节点增删后按身份重映射 connected 与 outbound 引用（locator 编号会移位）：
    /// 节点型 locator 按身份找回新编号，找不到清除；auto:sub:M 按订阅地址找回新下标；
    /// auto:grp/auto:manual 不受节点增删影响，原样保留。
    pub fn remap_locators_by_identity(&mut self, before: &HashMap<String, String>, sub_addr_before: &[String]) {
        let mut id2loc: HashMap<String, String> = HashMap::new();
        for loc in self.all_locators() {
            if let Some(id) = self.identity_at(&loc) {
                id2loc.entry(id).or_insert(loc);
            }
        }
        let remap = |loc: &str| -> Option<String> {
            if let Some(rest) = loc.strip_prefix("auto:sub:") {
                if let Ok(m) = rest.parse::<usize>() {
                    if let Some(addr) = sub_addr_before.get(m.wrapping_sub(1)) {
                        return self.subscriptions.iter().position(|s| &s.address == addr).map(|ni| format!("auto:sub:{}", ni + 1));
                    }
                }
                return Some(loc.to_string());
            }
            if loc.starts_with("auto:") {
                return Some(loc.to_string());
            }
            match before.get(loc) {
                Some(id) => id2loc.get(id).cloned(),
                None => Some(loc.to_string()),
            }
        };
        if let Some(c) = self.connected.clone() {
            self.connected = remap(&c);
        }
        for g in &mut self.outbounds {
            g.members = g.members.iter().filter_map(|m| remap(m)).collect();
            if let Some(p) = &g.pinned {
                g.pinned = remap(p);
            }
        }
        // 自动组前置（2.5.0）：键是 auto locator、值是前置引用，
        // auto:sub 引用按订阅地址跟随新下标；指向已删订阅的键/值清除
        // （node: 身份引用不受编号移位影响，原样保留）
        let remap_dialer = |v: &str| -> Option<String> {
            if v.starts_with("auto:") {
                remap(v)
            } else {
                Some(v.to_string())
            }
        };
        let old_dialers = std::mem::take(&mut self.auto_dialers);
        for (k, v) in old_dialers {
            if let (Some(nk), Some(nv)) = (remap(&k), remap_dialer(&v)) {
                self.auto_dialers.insert(nk, nv);
            }
        }
    }

    /// 清理早期导入判定 bug 产生的假节点：订阅地址本身被误导入成
    /// http 节点，特征为 protocol=http、name 恰为 "{address}:{port}"、
    /// 且 address 等于某条订阅的 host。返回清理个数；connected 指向被删
    /// 节点时清除，指向其后的独立节点时修正 locator 编号。
    pub fn clean_bogus_subscription_nodes(&mut self) -> usize {
        let hosts: Vec<String> = self
            .subscriptions
            .iter()
            .filter_map(|s| url::Url::parse(&s.address).ok().and_then(|u| u.host_str().map(|h| h.to_string())))
            .collect();
        if hosts.is_empty() {
            return 0;
        }
        let bogus = |n: &Node| {
            n.protocol == crate::node::Protocol::Http
                && n.name == format!("{}:{}", n.address, n.port)
                && hosts.iter().any(|h| h == &n.address)
        };
        let removed_before = |idx: usize, servers: &[Node]| servers[..idx.min(servers.len())].iter().filter(|n| bogus(n)).count();
        if let Some(loc) = self.connected.clone() {
            let parts: Vec<&str> = loc.split(':').collect();
            if let ["server", id] = parts.as_slice() {
                if let Ok(i) = id.parse::<usize>() {
                    if i >= 1 && i <= self.servers.len() {
                        if bogus(&self.servers[i - 1]) {
                            self.connected = None;
                        } else {
                            let shift = removed_before(i - 1, &self.servers);
                            if shift > 0 {
                                self.connected = Some(format!("server:{}", i - shift));
                            }
                        }
                    }
                }
            }
        }
        let before = self.servers.len();
        self.servers.retain(|n| !bogus(n));
        before - self.servers.len()
    }

    /// 替换一条订阅的节点列表并重映射引用：remap[旧下标] = Some(新下标) / None（被移除）。
    /// 延迟数据按组挑一份（真测速表与 TCP 表各自挑：组内先出现且有值者优先）；
    /// 连接指向被移除节点时清除连接；outbound 成员中被移除的剔除、pinned 被移除时清空。
    fn replace_subscription_servers(&mut self, si: usize, kept: Vec<Node>, remap: &[Option<usize>]) {
        let pick = |map: &HashMap<String, String>, group: &[usize]| -> Option<String> {
            group.iter().filter_map(|&oi| map.get(&format!("sub:{}:{}", si + 1, oi + 1))).find(|v| !v.is_empty()).cloned()
        };
        let mut new_http: HashMap<String, String> = HashMap::new();
        let mut new_tcp: HashMap<String, String> = HashMap::new();
        for ni in 0..kept.len() {
            let group: Vec<usize> = remap.iter().enumerate().filter(|(_, m)| **m == Some(ni)).map(|(oi, _)| oi).collect();
            if let Some(v) = pick(&self.http_latencies, &group) {
                new_http.insert(format!("sub:{}:{}", si + 1, ni + 1), v);
            }
            if let Some(v) = pick(&self.latencies, &group) {
                new_tcp.insert(format!("sub:{}:{}", si + 1, ni + 1), v);
            }
        }
        let prefix = format!("sub:{}:", si + 1);
        self.http_latencies.retain(|k, _| !k.starts_with(&prefix));
        self.latencies.retain(|k, _| !k.starts_with(&prefix));
        self.http_latencies.extend(new_http);
        self.latencies.extend(new_tcp);
        // locator 重映射：指向本订阅被移除节点 -> None；指向保留节点 -> 新 locator；其余原样
        let remap_loc = |loc: &str| -> Option<String> {
            let parts: Vec<&str> = loc.split(':').collect();
            if let ["sub", sid, id] = parts.as_slice() {
                if sid.parse::<usize>().ok() == Some(si + 1) {
                    if let Ok(i) = id.parse::<usize>() {
                        return match remap.get(i.wrapping_sub(1)) {
                            Some(Some(ni)) => Some(format!("sub:{}:{}", si + 1, ni + 1)),
                            Some(None) => None,
                            None => Some(loc.to_string()),
                        };
                    }
                }
            }
            Some(loc.to_string())
        };
        if let Some(loc) = self.connected.clone() {
            self.connected = remap_loc(&loc);
        }
        for g in &mut self.outbounds {
            g.members = g.members.iter().filter_map(|m| remap_loc(m)).collect();
            if let Some(p) = &g.pinned {
                g.pinned = remap_loc(p);
            }
        }
        self.subscriptions[si].servers = kept;
    }

    /// 手动去重一条订阅（si 为 0 起下标）：按身份键保留第一个，
    /// 重复组的延迟数据合并到保留节点，连接指向同步重映射。返回去掉的个数。
    pub fn dedupe_subscription(&mut self, si: usize) -> usize {
        let Some(sub) = self.subscriptions.get(si) else { return 0 };
        let mut kept_idx: HashMap<String, usize> = HashMap::new();
        let mut remap: Vec<Option<usize>> = Vec::with_capacity(sub.servers.len());
        let mut kept: Vec<Node> = Vec::new();
        for n in &sub.servers {
            let key = n.identity_key();
            match kept_idx.get(&key) {
                Some(&ni) => remap.push(Some(ni)),
                None => {
                    kept_idx.insert(key, kept.len());
                    remap.push(Some(kept.len()));
                    kept.push(n.clone());
                }
            }
        }
        let removed = sub.servers.len() - kept.len();
        if removed == 0 {
            return 0;
        }
        self.replace_subscription_servers(si, kept, &remap);
        removed
    }

    /// 按该订阅已存的过滤关键词过滤当前节点列表（保存过滤设置时立即应用）。
    /// 返回 (去掉个数, 保留个数)；调用方须在保留为 0 时决定是否回滚（本函数照常应用）。
    pub fn filter_subscription(&mut self, si: usize) -> (usize, usize) {
        let Some(sub) = self.subscriptions.get(si) else { return (0, 0) };
        let (inc, exc) = (sub.filter_include.clone(), sub.filter_exclude.clone());
        let include = crate::subscription::filter_keywords(&inc);
        let exclude = crate::subscription::filter_keywords(&exc);
        if include.is_empty() && exclude.is_empty() {
            return (0, sub.servers.len());
        }
        let mut remap: Vec<Option<usize>> = Vec::with_capacity(sub.servers.len());
        let mut kept: Vec<Node> = Vec::new();
        for n in &sub.servers {
            let name = n.name.to_lowercase();
            let keep = (include.is_empty() || include.iter().any(|k| name.contains(k.as_str())))
                && !exclude.iter().any(|k| name.contains(k.as_str()));
            if keep {
                remap.push(Some(kept.len()));
                kept.push(n.clone());
            } else {
                remap.push(None);
            }
        }
        let removed = sub.servers.len() - kept.len();
        let kept_n = kept.len();
        if removed > 0 {
            self.replace_subscription_servers(si, kept, &remap);
        }
        (removed, kept_n)
    }

    /// 清理超时节点的计划：真测速（http_latencies）为 timeout 的订阅节点为候选；
    /// 手动节点不删、未测速（无记录）不算超时不删；protected_identities 内的
    /// 节点（当前连接节点、自动组当前出口等，由调用方算好）计入 protected 不删。
    /// 返回 (超时总数, 受保护数, 待删 locator 列表)。
    pub fn timeout_cleanup_plan(&self, protected_identities: &std::collections::HashSet<String>) -> (usize, usize, Vec<String>) {
        let mut total = 0usize;
        let mut protected = 0usize;
        let mut removable: Vec<String> = Vec::new();
        for (si, sub) in self.subscriptions.iter().enumerate() {
            for (ni, n) in sub.servers.iter().enumerate() {
                let loc = format!("sub:{}:{}", si + 1, ni + 1);
                if self.http_latencies.get(&loc).map(|v| v == "timeout").unwrap_or(false) {
                    total += 1;
                    if protected_identities.contains(&n.identity_key()) {
                        protected += 1;
                    } else {
                        removable.push(loc);
                    }
                }
            }
        }
        (total, protected, removable)
    }

    /// 执行清理超时节点：逐订阅按 remap 移除候选，延迟与连接/outbound 引用
    /// 经 replace_subscription_servers 同步重映射。返回 (删除数, 受保护数)。
    /// protected_identities 语义同 timeout_cleanup_plan；执行前重算计划，
    /// 避免预览与执行之间状态漂移误删（计划内的身份复核在逐节点时完成）。
    pub fn apply_timeout_cleanup(&mut self, protected_identities: &std::collections::HashSet<String>) -> (usize, usize) {
        let (_, protected, _) = self.timeout_cleanup_plan(protected_identities);
        let mut removed = 0usize;
        for si in 0..self.subscriptions.len() {
            let mut remap: Vec<Option<usize>> = Vec::with_capacity(self.subscriptions[si].servers.len());
            let mut kept: Vec<Node> = Vec::new();
            for (ni, n) in self.subscriptions[si].servers.iter().enumerate() {
                let loc = format!("sub:{}:{}", si + 1, ni + 1);
                let is_timeout = self.http_latencies.get(&loc).map(|v| v == "timeout").unwrap_or(false);
                if is_timeout && !protected_identities.contains(&n.identity_key()) {
                    remap.push(None);
                } else {
                    remap.push(Some(kept.len()));
                    kept.push(n.clone());
                }
            }
            let rm = self.subscriptions[si].servers.len() - kept.len();
            if rm > 0 {
                removed += rm;
                self.replace_subscription_servers(si, kept, &remap);
            }
        }
        (removed, protected)
    }

    pub fn connected_node(&self) -> Option<Node> {
        self.connected.as_deref().and_then(|l| self.resolve(l).ok())
    }

    /// 自动组候选：按已存延迟排名（真测速优先，其次 TCP），双超时剔除，
    /// 未测速排最后；核心家族取排名前 10 中的多数家族（平局跟随最快节点），
    /// 再从全排名取该家族前 10（sing-box 家族与 Xray 家族不混组，避免单个
    /// 孤例最快节点把整组带偏到少数家族）。locator 形如 auto:sub:N / auto:manual。
    /// 返回 (节点 locator, 节点)。
    pub fn auto_candidates(&self, locator: &str) -> Vec<(String, Node)> {
        let parts: Vec<&str> = locator.split(':').collect();
        let nodes: Vec<(String, Node)> = match parts.as_slice() {
            ["auto", "manual"] => self.servers.iter().enumerate().filter(|(_, n)| n.mgroup.is_empty()).map(|(i, n)| (format!("server:{}", i + 1), n.clone())).collect(),
            ["auto", "grp", gid] => {
                let Ok(gi) = gid.parse::<usize>() else { return Vec::new() };
                let gname = if gi == 0 { String::new() } else { match self.manual_groups.get(gi - 1) { Some(g) => g.clone(), None => return Vec::new() } };
                self.servers.iter().enumerate().filter(|(_, n)| n.mgroup == gname).map(|(i, n)| (format!("server:{}", i + 1), n.clone())).collect()
            }
            ["auto", "sub", sid] => {
                let Ok(si) = sid.parse::<usize>() else { return Vec::new() };
                match self.subscriptions.get(si.wrapping_sub(1)) {
                    Some(sub) => sub.servers.iter().enumerate().map(|(i, n)| (format!("sub:{}:{}", si, i + 1), n.clone())).collect(),
                    None => return Vec::new(),
                }
            }
            _ => return Vec::new(),
        };
        let ms = |v: &str| -> Option<u32> { v.trim().trim_end_matches("ms").parse().ok() };
        let mut ranked: Vec<(u32, usize, String, Node)> = Vec::new();
        for (idx, (loc, n)) in nodes.into_iter().enumerate() {
            let http = self.http_latencies.get(&loc).map(|v| v.as_str()).unwrap_or("");
            let tcp = self.latencies.get(&loc).map(|v| v.as_str()).unwrap_or("");
            let score = match (ms(http), ms(tcp)) {
                (Some(h), _) => h,
                (None, Some(t)) => t + 1_000_000,
                (None, None) => {
                    if http == "timeout" && tcp == "timeout" {
                        continue;
                    }
                    2_000_000 + idx as u32
                }
            };
            ranked.push((score, idx, loc, n));
        }
        ranked.sort_by_key(|(score, idx, _, _)| (*score, *idx));
        let Some((_, _, _, best)) = ranked.first() else { return Vec::new() };
        // 家族多数决：排名前 10 中数 sing-box / Xray 两家族，多数胜出，平局跟随最快节点。
        // juicity 家族中立（链式转换后两边都能跑）：不计票、两家族都入候选。
        let top = &ranked[..ranked.len().min(10)];
        let singbox_count = top.iter().filter(|(_, _, _, n)| n.uses_singbox()).count();
        let xray_count = top.iter().filter(|(_, _, _, n)| !n.uses_singbox() && n.protocol != crate::node::Protocol::Juicity).count();
        let singbox_family = if singbox_count > xray_count {
            true
        } else if xray_count > singbox_count {
            false
        } else {
            best.uses_singbox()
        };
        ranked
            .into_iter()
            .filter(|(_, _, _, n)| n.uses_singbox() == singbox_family || n.protocol == crate::node::Protocol::Juicity)
            .take(10)
            .map(|(_, _, loc, n)| (loc, n))
            .collect()
    }

    /// 自动组显示名（touch 的 connectedServer.name 用）
    pub fn auto_label(&self, locator: &str) -> Option<String> {
        let parts: Vec<&str> = locator.split(':').collect();
        match parts.as_slice() {
            ["auto", "manual"] => Some(format!("自动·{}（{} 个候选）", self.manual_group_name, self.auto_candidates(locator).len())),
            ["auto", "grp", gid] => {
                let gi: usize = gid.parse().ok()?;
                let name = if gi == 0 { self.manual_group_name.clone() } else { self.manual_groups.get(gi - 1)?.clone() };
                Some(format!("自动·{name}（{} 个候选）", self.auto_candidates(locator).len()))
            }
            ["auto", "sub", sid] => {
                let si: usize = sid.parse().ok()?;
                let sub = self.subscriptions.get(si.wrapping_sub(1))?;
                let name = if sub.remarks.is_empty() {
                    url::Url::parse(&sub.address).map(|u| u.host_str().unwrap_or("").to_string()).unwrap_or_default()
                } else {
                    sub.remarks.clone()
                };
                Some(format!("自动·{name}（{} 个候选）", self.auto_candidates(locator).len()))
            }
            _ => None,
        }
    }

    /// 托盘节点列表（2.6.0）：自动组（有候选的才列）在前，节点按延迟排序取前 limit。
    /// exit_identity 为自动组当前出口的节点身份（守护推断后传入，标 is_exit）；
    /// current 标记当前连接实体（自动组或单节点 locator 与 connected 相等）。
    pub fn tray_node_list(&self, exit_identity: Option<&str>, limit: usize) -> crate::tray::TrayNodeList {
        let connected = self.connected.as_deref().unwrap_or("");
        let mut autos: Vec<crate::tray::TrayAutoEntry> = Vec::new();
        let mut auto_locs: Vec<String> = (0..=self.manual_groups.len()).map(|i| format!("auto:grp:{i}")).collect();
        auto_locs.extend((1..=self.subscriptions.len()).map(|i| format!("auto:sub:{i}")));
        for loc in auto_locs {
            let cands = self.auto_candidates(&loc);
            if cands.is_empty() {
                continue;
            }
            if let Some(label) = self.auto_label(&loc) {
                autos.push(crate::tray::TrayAutoEntry { current: connected == loc, locator: loc, label, candidates: cands.len() });
            }
        }
        let mut ranked: Vec<(u32, usize, crate::tray::TrayNodeEntry)> = Vec::new();
        let mut idx = 0usize;
        let mut push_node = |loc: String, n: &Node, ranked: &mut Vec<(u32, usize, crate::tray::TrayNodeEntry)>| {
            let http = self.http_latencies.get(&loc).map(|v| v.as_str()).unwrap_or("");
            let tcp = self.latencies.get(&loc).map(|v| v.as_str()).unwrap_or("");
            if let Some(score) = crate::tray::latency_score(http, tcp, idx) {
                ranked.push((
                    score,
                    idx,
                    crate::tray::TrayNodeEntry {
                        current: connected == loc,
                        is_exit: exit_identity.map(|e| e == n.identity_key()).unwrap_or(false),
                        delay_ms: crate::tray::parse_latency_ms(http, tcp),
                        locator: loc,
                        name: n.name.clone(),
                    },
                ));
            }
            idx += 1;
        };
        for (i, n) in self.servers.iter().enumerate() {
            push_node(format!("server:{}", i + 1), n, &mut ranked);
        }
        for (si, sub) in self.subscriptions.iter().enumerate() {
            for (i, n) in sub.servers.iter().enumerate() {
                push_node(format!("sub:{}:{}", si + 1, i + 1), n, &mut ranked);
            }
        }
        ranked.sort_by_key(|(score, i, _)| (*score, *i));
        let nodes = ranked.into_iter().take(limit).map(|(_, _, e)| e).collect();
        crate::tray::TrayNodeList { autos, nodes }
    }

    /// 手动分组操作：create / rename(index 0=默认组) / delete(节点回默认组) / move(手动节点换组)
    pub fn group_op(&mut self, action: &str, index: usize, name: &str, locator: &str, group: &str) -> Result<(), String> {
        let valid_name = |n: &str| -> Result<String, String> {
            let n = n.trim().to_string();
            if n.is_empty() || n.chars().count() > 32 {
                return Err("分组名不能为空且不超过 32 字".into());
            }
            Ok(n)
        };
        match action {
            "create" => {
                let n = valid_name(name)?;
                if n == self.manual_group_name || self.manual_groups.contains(&n) {
                    return Err("分组名已存在".into());
                }
                self.manual_groups.push(n);
                Ok(())
            }
            "rename" => {
                let n = valid_name(name)?;
                if index == 0 {
                    if self.manual_groups.contains(&n) {
                        return Err("分组名已存在".into());
                    }
                    self.manual_group_name = n;
                } else {
                    let old = self.manual_groups.get(index - 1).cloned().ok_or("分组不存在")?;
                    if n == self.manual_group_name || self.manual_groups.iter().any(|g| g == &n && g != &old) {
                        return Err("分组名已存在".into());
                    }
                    self.manual_groups[index - 1] = n.clone();
                    for srv in &mut self.servers {
                        if srv.mgroup == old {
                            srv.mgroup = n.clone();
                        }
                    }
                }
                Ok(())
            }
            "delete" => {
                if index == 0 {
                    return Err("默认分组不能删除".into());
                }
                let old = self.manual_groups.get(index - 1).cloned().ok_or("分组不存在")?;
                self.manual_groups.remove(index - 1);
                for srv in &mut self.servers {
                    if srv.mgroup == old {
                        srv.mgroup.clear();
                    }
                }
                // 分组下标移位：auto:grp:N（N>index）整体前移一位，指向被删组的清除。
                // 只处理自动组前置的键与值（connected 的 grp 引用维持既有行为）
                let remap_grp = |s: &str| -> Option<String> {
                    match s.strip_prefix("auto:grp:").and_then(|n| n.parse::<usize>().ok()) {
                        Some(n) if n == index => None,
                        Some(n) if n > index => Some(format!("auto:grp:{}", n - 1)),
                        _ => Some(s.to_string()),
                    }
                };
                let old_dialers = std::mem::take(&mut self.auto_dialers);
                for (k, v) in old_dialers {
                    if let (Some(nk), Some(nv)) = (remap_grp(&k), remap_grp(&v)) {
                        self.auto_dialers.insert(nk, nv);
                    }
                }
                Ok(())
            }
            "move" => {
                let parts: Vec<&str> = locator.split(':').collect();
                let ["server", sid] = parts.as_slice() else {
                    return Err("只有手动节点可以换分组".into());
                };
                let si: usize = sid.parse().map_err(|_| "节点定位无效")?;
                if !group.is_empty() && !self.manual_groups.contains(&group.to_string()) {
                    return Err("目标分组不存在".into());
                }
                let node = self.servers.get_mut(si.wrapping_sub(1)).ok_or("节点不存在")?;
                node.mgroup = group.to_string();
                Ok(())
            }
            _ => Err("未知分组操作".into()),
        }
    }

    /// 状态树的输出形状
    pub fn touch(&self, running: bool) -> serde_json::Value {
        let server_json = |nodes: &[Node], prefix: &dyn Fn(usize) -> String| -> Vec<serde_json::Value> {
            nodes
                .iter()
                .enumerate()
                .map(|(i, n)| {
                    let loc = prefix(i + 1);
                    let unlock = self.unlock_results.get(&n.identity_key()).map(|u| u.to_json());
                    // 前置链路（2.5.0）：dialer 引用 + 前置显示名 + 链路文案 + 缺失标记
                    let dialer_key = crate::chain::parse_dialer_ref(&n.dialer);
                    let (dialer_name, dialer_missing, chain) = match &dialer_key {
                        Some(k) => (
                            crate::chain::entity_label(self, k),
                            crate::chain::dialer_missing(self, &n.dialer),
                            crate::chain::chain_display_from_state(self, &crate::chain::node_entity_key(n)),
                        ),
                        None => (String::new(), false, String::new()),
                    };
                    serde_json::json!({
                        "name": n.name,
                        "address": format!("{}:{}", n.address, n.port),
                        "port": n.port,
                        "network": n.network,
                        "security": if !n.security.is_empty() { n.security.clone() } else if n.tls { "tls".to_string() } else { String::new() },
                        "net": n.protocol.as_str(),
                        "pingLatency": self.latencies.get(&loc).cloned().unwrap_or_default(),
                        "httpLatency": self.http_latencies.get(&loc).cloned().unwrap_or_default(),
                        "locator": loc,
                        "group": n.mgroup,
                        "unlock": unlock,
                        "dialer": n.dialer,
                        "dialerName": dialer_name,
                        "dialerMissing": dialer_missing,
                        "chain": chain,
                    })
                })
                .collect()
        };
        let servers = server_json(&self.servers, &|i| format!("server:{i}"));
        let subscriptions: Vec<serde_json::Value> = self
            .subscriptions
            .iter()
            .enumerate()
            .map(|(si, s)| {
                let host = url::Url::parse(&s.address).map(|u| u.host_str().unwrap_or("").to_string()).unwrap_or_default();
                // 显示名：用户改名优先，其次 profile-title，最后 host/默认名
                let display_name = if !s.remarks.is_empty() {
                    s.remarks.clone()
                } else if !s.profile_title.is_empty() {
                    s.profile_title.clone()
                } else if !host.is_empty() {
                    host.clone()
                } else {
                    format!("订阅 {}", si + 1)
                };
                let ui = &s.userinfo;
                let userinfo = if ui.upload.is_none() && ui.download.is_none() && ui.total.is_none() && ui.expire.is_none() {
                    serde_json::Value::Null
                } else {
                    serde_json::json!({"upload": ui.upload, "download": ui.download, "total": ui.total, "expire": ui.expire,
                        "used": ui.used(), "remaining": ui.remaining()})
                };
                serde_json::json!({
                    "host": host, "address": s.address,
                    "remarks": s.remarks, "status": s.status, "info": s.info, "autoSelect": s.auto_select, "updatedAt": s.updated_at,
                    "filterInclude": s.filter_include, "filterExclude": s.filter_exclude,
                    "userinfo": userinfo, "profileTitle": s.profile_title, "profileUrl": s.profile_url, "displayName": display_name,
                    "servers": server_json(&s.servers, &|i| format!("sub:{}:{}", si + 1, i)),
                })
            })
            .collect();
        let connected: Vec<serde_json::Value> = self
            .connected
            .as_ref()
            .map(|l| {
                let mut v = serde_json::json!({"locator": l, "running": running});
                if let Some(label) = self.auto_label(l) {
                    v["name"] = serde_json::json!(label);
                    v["autoCandidates"] = serde_json::json!(self.auto_candidates(l).len());
                }
                vec![v]
            })
            .unwrap_or_default();
        // 规则集订阅与自动组前置（2.5.0）：规则页与自动组前置入口渲染用
        let rulesets: Vec<serde_json::Value> = self
            .rulesets
            .iter()
            .map(|r| {
                serde_json::json!({
                    "name": r.name, "url": r.url, "intervalHours": r.interval_hours,
                    "format": r.format, "updatedAt": r.updated_at,
                    "entryCount": r.entry_count, "lastError": r.last_error,
                })
            })
            .collect();
        let mut auto_dialers = serde_json::Map::new();
        for (k, v) in &self.auto_dialers {
            if let Some(dk) = crate::chain::parse_dialer_ref(v) {
                auto_dialers.insert(
                    k.clone(),
                    serde_json::json!({
                        "dialer": v,
                        "dialerName": crate::chain::entity_label(self, &dk),
                        "dialerMissing": crate::chain::dialer_missing(self, v),
                        "chain": crate::chain::chain_display_from_state(self, k),
                    }),
                );
            }
        }
        serde_json::json!({"servers": servers, "subscriptions": subscriptions, "connectedServer": connected, "running": running, "manualGroupName": self.manual_group_name, "manualGroups": self.manual_groups, "rulesets": rulesets, "autoDialers": auto_dialers})
    }
}

pub fn data_dir() -> PathBuf {
    if let Ok(d) = std::env::var("HAPFQ_DATA") {
        return PathBuf::from(d);
    }
    // Windows 没有 HOME，用 USERPROFILE（数据目录 C:\Users\<user>\.hapfq）
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".hapfq")
}




fn open_db(dir: &std::path::Path) -> Result<rusqlite::Connection> {
    std::fs::create_dir_all(dir)?;
    // 数据目录含订阅 token 与节点凭据：unix 下收紧权限（目录 0700、库文件 0600）
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    match open_db_once(dir) {
        Ok(conn) => Ok(conn),
        Err(e) if e.downcast_ref::<rusqlite::Error>().is_some_and(is_db_corruption) => {
            // 库文件损坏（非 SQLite/截断）：改名留证后重建新库，
            // 状态由 db_read_state 的备份回退链恢复，不让守护带病运行
            eprintln!("hapfq: hapfq.db is corrupt ({e}), renaming aside and recreating");
            rename_corrupt_db(dir);
            open_db_once(dir)
        }
        Err(e) => Err(e),
    }
}

fn open_db_once(dir: &std::path::Path) -> Result<rusqlite::Connection> {
    let conn = rusqlite::Connection::open(dir.join("hapfq.db"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir.join("hapfq.db"), std::fs::Permissions::from_mode(0o600));
    }
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA auto_vacuum=INCREMENTAL;
         PRAGMA wal_autocheckpoint=1000;
         PRAGMA synchronous=NORMAL;
         PRAGMA busy_timeout=5000;
         CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY CHECK (id = 1), json TEXT NOT NULL, updated_at INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS traffic_samples (ts INTEGER NOT NULL, node TEXT NOT NULL, name TEXT NOT NULL, up INTEGER NOT NULL, down INTEGER NOT NULL);
         CREATE INDEX IF NOT EXISTS idx_traffic_samples_ts ON traffic_samples(ts);",
    )?;
    Ok(conn)
}

/// 是否库文件级损坏（非 SQLite 文件/镜像损坏），区别于锁冲突等瞬时错误。
fn is_db_corruption(e: &rusqlite::Error) -> bool {
    match e {
        rusqlite::Error::SqliteFailure(f, _) => matches!(
            f.code,
            rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt
        ),
        _ => false,
    }
}

/// 把损坏的库文件（含 WAL/SHM）改名留证，腾出位置给新库。
fn rename_corrupt_db(dir: &std::path::Path) {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    for suffix in ["", "-wal", "-shm"] {
        let from = dir.join(format!("hapfq.db{suffix}"));
        if from.exists() {
            let _ = std::fs::rename(&from, dir.join(format!("hapfq.db.corrupt-{ts}{suffix}")));
        }
    }
    // 损坏留证只留最近一份主文件：旧的 corrupt-* 删掉，避免反复损坏时堆积
    if let Ok(rd) = std::fs::read_dir(dir) {
        let mut olds: Vec<std::path::PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                let n = p.file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default();
                n.starts_with("hapfq.db.corrupt-") && !n.contains(&format!("corrupt-{ts}"))
            })
            .collect();
        olds.sort();
        for p in olds {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// 周期备份：hapfq.db.bak 超过 1 小时未更新时用 VACUUM INTO 原子刷新。
/// 主库损坏时 db_read_state 退回此备份（最多丢 1 小时内的配置变更）。
fn backup_db_if_stale(dir: &std::path::Path, conn: &rusqlite::Connection, max_age_secs: u64) {
    let bak = dir.join("hapfq.db.bak");
    let stale = match std::fs::metadata(&bak).and_then(|m| m.modified()) {
        Ok(t) => t.elapsed().map(|d| d.as_secs() >= max_age_secs).unwrap_or(true),
        Err(_) => true,
    };
    if !stale {
        return;
    }
    let tmp = dir.join("hapfq.db.bak.tmp");
    let _ = std::fs::remove_file(&tmp);
    let tmp_str = tmp.to_string_lossy().replace('\'', "''");
    if conn.execute_batch(&format!("VACUUM INTO '{tmp_str}'")).is_ok() {
        let _ = std::fs::rename(&tmp, &bak);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&bak, std::fs::Permissions::from_mode(0o600));
        }
    }
}

enum DbStateRead {
    Ok(Box<State>),
    /// 库文件不存在或无状态行
    Empty,
    /// 库文件级损坏或 JSON 损坏
    Corrupt,
}

/// 只读打开单个库文件读状态（不建文件、不改名，处置由调用方做）。
fn read_state_from_db_file(path: &std::path::Path) -> DbStateRead {
    if !path.exists() {
        return DbStateRead::Empty;
    }
    let conn = match rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY) {
        Ok(c) => c,
        Err(_) => return DbStateRead::Corrupt,
    };
    let json: String = match conn.query_row("SELECT json FROM state WHERE id = 1", [], |r| r.get(0)) {
        Ok(j) => j,
        Err(rusqlite::Error::QueryReturnedNoRows) => return DbStateRead::Empty,
        Err(e) if is_db_corruption(&e) => return DbStateRead::Corrupt,
        Err(_) => return DbStateRead::Empty,
    };
    match serde_json::from_str(&json) {
        Ok(st) => DbStateRead::Ok(Box::new(st)),
        Err(_) => DbStateRead::Corrupt,
    }
}

fn db_read_state(dir: &std::path::Path) -> Option<State> {
    match read_state_from_db_file(&dir.join("hapfq.db")) {
        DbStateRead::Ok(st) => return Some(*st),
        DbStateRead::Corrupt => {
            // 主库损坏：改名留证，退回周期备份，不静默丢数据
            eprintln!("hapfq: hapfq.db is corrupt, renaming aside and falling back to hapfq.db.bak");
            rename_corrupt_db(dir);
        }
        DbStateRead::Empty => {}
    }
    match read_state_from_db_file(&dir.join("hapfq.db.bak")) {
        DbStateRead::Ok(st) => {
            eprintln!("hapfq: state recovered from hapfq.db.bak");
            Some(*st)
        }
        _ => None,
    }
}

fn db_write_state(dir: &std::path::Path, state: &State) -> Result<()> {
    let mut conn = open_db(dir)?;
    let json = serde_json::to_string(state)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO state (id, json, updated_at) VALUES (1, ?1, ?2)
         ON CONFLICT(id) DO UPDATE SET json = excluded.json, updated_at = excluded.updated_at",
        rusqlite::params![json, now],
    )?;
    tx.execute(
        "INSERT INTO meta (key, value) VALUES ('schema_version', '1')
         ON CONFLICT(key) DO NOTHING",
        [],
    )?;
    tx.commit()?;
    // 周期备份（1 小时节流）：主库损坏时退回 hapfq.db.bak
    backup_db_if_stale(dir, &conn, 3600);
    Ok(())
}

pub fn load_state() -> State {
    load_state_from(&data_dir())
}

/// 只读打开方式（3.0.0-rc.2）：托盘在无守护状态快照时（守护未
/// 起/首份快照未到）据此判定打开入口走窗口还是浏览器。只读主库
/// 与旧 state.json，不做迁移、不改名损坏库（那些是守护 load_state
/// 的事）；读不到回默认窗口（与 Setting 默认一致）。
pub fn read_page_open_mode() -> String {
    read_page_open_mode_from(&data_dir())
}

/// 只读页面端口（3.0.3）：托盘手动运行、rescue、更新探活等守护
/// 之外的入口据此连对端口——读存档 ui_port，读不到用默认 1949。
/// 与 read_page_open_mode 同口径：只读不迁移。
pub fn read_ui_port() -> u16 {
    read_ui_port_from(&data_dir())
}

/// 把页面端口写进数据目录的 ui-port.txt（十进制 + 换行，尽力写，失败静默）。
/// 守护之外的入口（托盘手动运行、rescue、更新探活）在状态库不可读时
/// 靠它连对端口；save_state_to 每次保存时同步刷新。
pub fn write_ui_port_file(dir: &std::path::Path, port: u16) {
    let _ = std::fs::write(dir.join("ui-port.txt"), format!("{port}\n"));
}

fn read_ui_port_from(dir: &std::path::Path) -> u16 {
    if let DbStateRead::Ok(st) = read_state_from_db_file(&dir.join("hapfq.db")) {
        return st.ports.ui_port;
    }
    if let Ok(s) = std::fs::read_to_string(dir.join("state.json")) {
        if let Ok(st) = serde_json::from_str::<State>(&s) {
            return st.ports.ui_port;
        }
    }
    // 状态库读不到时回退 ui-port.txt（保存时同步落盘的页面端口）
    if let Ok(s) = std::fs::read_to_string(dir.join("ui-port.txt")) {
        if let Ok(p) = s.trim().parse::<u16>() {
            if p > 0 {
                return p;
            }
        }
    }
    crate::setting::DEFAULT_UI_PORT
}

fn read_page_open_mode_from(dir: &std::path::Path) -> String {
    if let DbStateRead::Ok(st) = read_state_from_db_file(&dir.join("hapfq.db")) {
        return st.setting.page_open_mode;
    }
    if let Ok(s) = std::fs::read_to_string(dir.join("state.json")) {
        if let Ok(st) = serde_json::from_str::<State>(&s) {
            return st.setting.page_open_mode;
        }
    }
    "window".to_string()
}

fn load_state_from(dir: &std::path::Path) -> State {
    // 优先读 SQLite；库里没有时从旧 state.json 迁移（原文件改名 .bak 留作备份）
    let mut st = match db_read_state(dir) {
        Some(st) => st,
        None => match std::fs::read_to_string(dir.join("state.json"))
            .or_else(|_| std::fs::read_to_string(dir.join("state.json.bak")))
        {
            Ok(s) => {
                let st: State = match serde_json::from_str(&s) {
                    Ok(st) => st,
                    Err(e) => {
                        // 旧 state.json 解析失败：改名留证再归零，不静默丢账号
                        eprintln!("hapfq: state.json parse failed ({e}), renaming aside");
                        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
                        let _ = std::fs::rename(dir.join("state.json"), dir.join(format!("state.json.corrupt-{ts}")));
                        State::new()
                    }
                };
                if db_write_state(dir, &st).is_ok() && dir.join("state.json").exists() {
                    let _ = std::fs::rename(dir.join("state.json"), dir.join("state.json.bak"));
                }
                st
            }
            Err(_) => State::new(),
        },
    };
    // 规则状态归一：rules_text 为空时填默认规则；未知 pac_mode 按现有规则文本
    // 归一（有文本视为自定义，否则回白名单预设），避免旧状态升级后模式失效
    let mut rules_migrated = false;
    if st.rules_text.trim().is_empty() {
        st.rules_text = crate::rules::DEFAULT_RULES.to_string();
        rules_migrated = true;
    }
    if !matches!(st.setting.pac_mode.as_str(), "whitelist" | "blacklist" | "gfwlist" | "global" | "rules") {
        st.setting.pac_mode = if st.rules_text.trim() == crate::rules::DEFAULT_RULES.trim() {
            "whitelist".to_string()
        } else {
            "rules".to_string()
        };
        rules_migrated = true;
    }
    // 旧版本存下的百分号编码节点名在加载时解码一次
    let mut changed = false;
    let mut fix = |name: &mut String| {
        if name.contains('%') {
            let d = crate::link::pct_decode(name);
            if d != *name && !d.contains('\u{fffd}') {
                *name = d;
                changed = true;
            }
        }
    };
    for n in st.servers.iter_mut() {
        fix(&mut n.name);
    }
    for sub in st.subscriptions.iter_mut() {
        fix(&mut sub.remarks);
        for n in sub.servers.iter_mut() {
            fix(&mut n.name);
        }
    }
    if migrate_process_rules(&mut st) {
        rules_migrated = true;
    }
    if changed || rules_migrated {
        let _ = save_state_to(dir, &st);
    }
    st
}

/// 进程规则迁移（3.0.32）：老存档（process_rules 为 None）把两份规则文本里
/// 的 process: 行抽进独立存储并从文本剥离。当前生效文本优先、另一份补充，
/// 同归一化名保留先到者。幂等：已迁移（Some）永不重迁。返回是否变更。
pub fn migrate_process_rules(st: &mut State) -> bool {
    if st.process_rules.is_some() {
        return false;
    }
    let (first, second) = if crate::rules::pac_uses_rules_text(&st.setting.pac_mode) {
        (st.rules_text.clone(), st.custom_rules_text.clone())
    } else {
        (st.custom_rules_text.clone(), st.rules_text.clone())
    };
    let (_, mut list) = crate::rules::extract_process_rules(&first);
    let (_, extra) = crate::rules::extract_process_rules(&second);
    for p in extra {
        let key = crate::rules::normalize_process_name(&p.name);
        if !list.iter().any(|x| crate::rules::normalize_process_name(&x.name) == key) {
            list.push(p);
        }
    }
    st.rules_text = crate::rules::extract_process_rules(&st.rules_text).0;
    st.custom_rules_text = crate::rules::extract_process_rules(&st.custom_rules_text).0;
    if !list.is_empty() {
        let names: Vec<String> = list.iter().map(|p| format!("{} -> {}", p.name, p.outbound)).collect();
        eprintln!("hapfq: 进程规则已迁移为独立存储（所有分流模式生效）: {}", names.join(", "));
    }
    st.process_rules = Some(list);
    true
}

pub fn save_state(state: &State) -> Result<()> {
    save_state_to(&data_dir(), state)
}

/// save_state_to 的失败标记：落盘失败时写 save-error.txt（状态接口读出告警），
/// 成功时删除。46 处 `let _ = save_state` 静默吞错由此统一可观测。
fn note_save_result(dir: &std::path::Path, r: &Result<()>) {
    let marker = dir.join("save-error.txt");
    match r {
        Ok(()) => {
            let _ = std::fs::remove_file(&marker);
        }
        Err(e) => {
            let _ = std::fs::write(&marker, format!("状态保存失败（磁盘满或数据目录不可写？）：{e}"));
        }
    }
}

// ---------- 流量采样（traffic_samples 表，连接与流量页用） ----------

/// 流量采样保留天数：守护每 30 秒写增量行，超期行随写入清理
pub const TRAFFIC_RETENTION_DAYS: i64 = 90;

fn traffic_insert_to(dir: &std::path::Path, rows: &[crate::traffic::TrafficSample]) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let mut conn = open_db(dir)?;
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare("INSERT INTO traffic_samples (ts, node, name, up, down) VALUES (?1, ?2, ?3, ?4, ?5)")?;
        for r in rows {
            stmt.execute(rusqlite::params![r.ts, r.node, r.name, r.up as i64, r.down as i64])?;
        }
    }
    let newest = rows.iter().map(|r| r.ts).max().unwrap_or(0);
    tx.execute(
        "DELETE FROM traffic_samples WHERE ts < ?1",
        rusqlite::params![newest - TRAFFIC_RETENTION_DAYS * 86400],
    )?;
    tx.commit()?;
    // 增量回收空闲页：DELETE 只进 freelist，文件停在高水位；每轮小步回收不卡顿
    let _ = conn.execute_batch("PRAGMA incremental_vacuum(200)");
    Ok(())
}

/// 写入一批增量采样行并清理 90 天前的旧行
pub fn traffic_insert_samples(rows: &[crate::traffic::TrafficSample]) -> Result<()> {
    traffic_insert_to(&data_dir(), rows)
}

#[cfg(test)]
fn traffic_load_from(dir: &std::path::Path, since_ts: i64) -> Vec<crate::traffic::TrafficSample> {
    let Ok(conn) = open_db(dir) else { return Vec::new() };
    let Ok(mut stmt) = conn.prepare("SELECT ts, node, name, up, down FROM traffic_samples WHERE ts >= ?1 ORDER BY ts") else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map(rusqlite::params![since_ts], |r| {
        Ok(crate::traffic::TrafficSample {
            ts: r.get(0)?,
            node: r.get(1)?,
            name: r.get(2)?,
            up: r.get::<_, i64>(3)?.max(0) as u64,
            down: r.get::<_, i64>(4)?.max(0) as u64,
        })
    }) else {
        return Vec::new();
    };
    rows.filter_map(|r| r.ok()).collect()
}


/// SQL 侧聚合流量历史：30 天采样可达数十万行，全量载入内存再聚合会瞬时分配数百 MB。
/// 桶与节点汇总都在 SQLite 内 GROUP BY，只回传聚合结果（形状与 traffic::aggregate 一致）。
pub fn traffic_aggregate(range: crate::traffic::HistoryRange, now: i64, utc_offset_secs: i64) -> crate::traffic::Aggregated {
    traffic_aggregate_from(&data_dir(), range, now, utc_offset_secs)
}

fn traffic_aggregate_from(dir: &std::path::Path, range: crate::traffic::HistoryRange, now: i64, utc_offset_secs: i64) -> crate::traffic::Aggregated {
    let start = crate::traffic::range_start(range, now, utc_offset_secs);
    let bucket_secs: i64 = if range == crate::traffic::HistoryRange::Today { 3600 } else { 86400 };
    let n_buckets = if range == crate::traffic::HistoryRange::Today { 24 } else { range.days() as usize };
    let mut series: Vec<(i64, u64, u64)> = (0..n_buckets).map(|i| (start + i as i64 * bucket_secs, 0, 0)).collect();
    let mut by_node_map: std::collections::HashMap<String, (String, u64, u64)> = std::collections::HashMap::new();
    let (mut total_up, mut total_down) = (0u64, 0u64);
    if let Ok(conn) = open_db(dir) {
        if let Ok(mut stmt) = conn.prepare("SELECT (ts - ?1) / ?2 AS b, COALESCE(SUM(up),0), COALESCE(SUM(down),0) FROM traffic_samples WHERE ts >= ?1 AND ts <= ?3 GROUP BY b") {
            if let Ok(rows) = stmt.query_map(rusqlite::params![start, bucket_secs, now], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?.max(0) as u64, r.get::<_, i64>(2)?.max(0) as u64))
            }) {
                for row in rows.flatten() {
                    let idx = row.0 as usize;
                    if idx < n_buckets {
                        series[idx].1 += row.1;
                        series[idx].2 += row.2;
                        total_up += row.1;
                        total_down += row.2;
                    }
                }
            }
        }
        if let Ok(mut stmt) = conn.prepare("SELECT node, name, COALESCE(SUM(up),0), COALESCE(SUM(down),0) FROM traffic_samples WHERE ts >= ?1 AND ts <= ?2 GROUP BY node, name") {
            if let Ok(rows) = stmt.query_map(rusqlite::params![start, now], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?.max(0) as u64, r.get::<_, i64>(3)?.max(0) as u64))
            }) {
                for row in rows.flatten() {
                    let e = by_node_map.entry(row.0).or_insert((row.1.clone(), 0, 0));
                    e.0 = row.1;
                    e.1 += row.2;
                    e.2 += row.3;
                }
            }
        }
    }
    let mut by_node: Vec<(String, String, u64, u64)> = by_node_map.into_iter().map(|(k, (n, u, d))| (k, n, u, d)).collect();
    by_node.sort_by(|a, b| (b.2 + b.3).cmp(&(a.2 + a.3)).then_with(|| a.1.cmp(&b.1)));
    crate::traffic::Aggregated { total_up, total_down, by_node, series }
}

fn save_state_to(dir: &std::path::Path, state: &State) -> Result<()> {
    let r = db_write_state(dir, state);
    note_save_result(dir, &r);
    r?;
    // ports.txt：当前三端口逐行落盘，供 Windows 卸载/覆盖安装脚本精确识别 HapFQ 的系统代理
    // （只关指向这些端口的，别家本地代理不动）。尽力写，失败不影响状态保存。
    let _ = std::fs::write(
        dir.join("ports.txt"),
        format!("{}\n{}\n{}\n", state.ports.socks5, state.ports.http, state.ports.http_with_pac),
    );
    // ui-port.txt：页面端口同步落盘，供守护之外的入口在状态库不可读时回退连对端口
    write_ui_port_file(dir, state.ports.ui_port);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::{Node, Protocol};

    #[test]
    fn sqlite_roundtrip_and_json_migration() {
        let dir = std::env::temp_dir().join(format!("hapfq-db-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // 旧 state.json 迁移：账号与节点保留，原文件改名 .bak
        let mut st = State::new();
        st.account = Some(Account { username: "u".into(), salt: "s".into(), hash_hex: "h".into(), hash_phc: String::new() });
        st.servers.push(Node { name: "n1".into(), protocol: Protocol::Vless, address: "a.example.com".into(), port: 443, ..Default::default() });
        std::fs::write(dir.join("state.json"), serde_json::to_string(&st).unwrap()).unwrap();
        let loaded = load_state_from(&dir);
        assert_eq!(loaded.account.as_ref().unwrap().username, "u");
        assert_eq!(loaded.servers.len(), 1);
        assert!(dir.join("hapfq.db").exists());
        assert!(dir.join("state.json.bak").exists());
        assert!(!dir.join("state.json").exists());
        // SQLite 往返：改动后保存再读
        let mut st2 = loaded;
        st2.account.as_mut().unwrap().hash_phc = "$argon2id$test".into();
        save_state_to(&dir, &st2).unwrap();
        let loaded2 = load_state_from(&dir);
        assert_eq!(loaded2.account.unwrap().hash_phc, "$argon2id$test");
        // 库损坏回退：把 state 行改成坏 JSON，应改名坏库并从 .bak 恢复
        {
            let conn = open_db(&dir).unwrap();
            conn.execute("UPDATE state SET json = 'not-json' WHERE id = 1", []).unwrap();
        }
        let loaded3 = load_state_from(&dir);
        assert_eq!(loaded3.account.as_ref().unwrap().username, "u");
        assert!(std::fs::read_dir(&dir).unwrap().flatten().any(|e| e.file_name().to_string_lossy().contains("corrupt")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ui_port_file_written_and_read_fallback_chain() {
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(200);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("hapfq-uiport-test-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // 全新目录：新装默认 1949
        assert_eq!(read_ui_port_from(&dir), crate::setting::DEFAULT_UI_PORT);
        // 保存后 ui-port.txt 同步落盘（十进制 + 换行），且库可读时优先读库
        let mut st = State::new();
        st.ports.ui_port = 21017;
        save_state_to(&dir, &st).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("ui-port.txt")).unwrap(), "21017\n");
        assert_eq!(read_ui_port_from(&dir), 21017);
        // 库损坏（不可读）但 ui-port.txt 在：回退读文件
        std::fs::write(dir.join("hapfq.db"), b"not sqlite garbage................").unwrap();
        assert_eq!(read_ui_port_from(&dir), 21017);
        // ui-port.txt 内容非法（0 / 非数字）：回退默认 1949
        std::fs::write(dir.join("ui-port.txt"), "0\n").unwrap();
        assert_eq!(read_ui_port_from(&dir), crate::setting::DEFAULT_UI_PORT);
        std::fs::write(dir.join("ui-port.txt"), "abc\n").unwrap();
        assert_eq!(read_ui_port_from(&dir), crate::setting::DEFAULT_UI_PORT);
        // 无库无 state.json 但有合法 ui-port.txt：读文件值
        let dir2 = std::env::temp_dir().join(format!("hapfq-uiport-test-{}-{}b", std::process::id(), n));
        let _ = std::fs::remove_dir_all(&dir2);
        std::fs::create_dir_all(&dir2).unwrap();
        write_ui_port_file(&dir2, 1949);
        assert_eq!(read_ui_port_from(&dir2), 1949);
        // 只有损坏的 state.json：回退默认 1949
        std::fs::remove_file(dir2.join("ui-port.txt")).unwrap();
        std::fs::write(dir2.join("state.json"), "not json").unwrap();
        assert_eq!(read_ui_port_from(&dir2), crate::setting::DEFAULT_UI_PORT);
        // state.json 可读时读存档端口（优先于 ui-port.txt）
        let mut st2 = State::new();
        st2.ports.ui_port = 8899;
        std::fs::write(dir2.join("state.json"), serde_json::to_string(&st2).unwrap()).unwrap();
        write_ui_port_file(&dir2, 9999);
        assert_eq!(read_ui_port_from(&dir2), 8899);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn corrupt_db_file_recovers_from_periodic_backup() {
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(100);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("hapfq-corrupt-test-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut st = State::new();
        st.account = Some(crate::state::Account { username: "keeper".into(), hash_phc: "$argon2id$x".into(), salt: String::new(), hash_hex: String::new() });
        save_state_to(&dir, &st).unwrap();
        // 首次保存应生成周期备份
        assert!(dir.join("hapfq.db.bak").exists(), "保存后应有 hapfq.db.bak");
        // 主库被写成垃圾（非 SQLite）：应改名留证并从 .bak 恢复账号
        std::fs::write(dir.join("hapfq.db"), b"this is not sqlite at all, just garbage bytes......").unwrap();
        let loaded = load_state_from(&dir);
        assert_eq!(loaded.account.as_ref().unwrap().username, "keeper");
        assert!(std::fs::read_dir(&dir).unwrap().flatten().any(|e| e.file_name().to_string_lossy().contains("corrupt")), "坏库应改名留证");
        // 恢复后保存应落进新库且可再读
        save_state_to(&dir, &loaded).unwrap();
        let loaded2 = load_state_from(&dir);
        assert_eq!(loaded2.account.unwrap().username, "keeper");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn traffic_samples_roundtrip_and_retention() {
        use crate::traffic::TrafficSample;
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("hapfq-traffic-test-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let now = 1_800_000_000i64;
        let old = now - (TRAFFIC_RETENTION_DAYS + 1) * 86400;
        traffic_insert_to(&dir, &[
            TrafficSample { ts: old, node: "n1".into(), name: "节点1".into(), up: 1, down: 2 },
            TrafficSample { ts: now - 60, node: "n1".into(), name: "节点1".into(), up: 10, down: 20 },
            TrafficSample { ts: now, node: "direct".into(), name: "直连".into(), up: 3, down: 4 },
        ]).unwrap();
        // 90 天前的行已被清理
        let rows = traffic_load_from(&dir, 0);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].up, 10);
        assert_eq!(rows[1].node, "direct");
        // since 过滤
        assert_eq!(traffic_load_from(&dir, now).len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clean_bogus_nodes_and_remap_connected() {
        let mut st = State::new();
        st.subscriptions.push(Subscription { address: "https://panel.example.com/api/v1/client/subscribe?token=x".into(), remarks: String::new(), servers: vec![],
            status: String::new(), info: String::new(), auto_select: false, updated_at: 0, ..Default::default() });
        st.servers.push(Node { name: "panel.example.com:8080".into(), protocol: Protocol::Http, address: "panel.example.com".into(), port: 8080, ..Default::default() });
        st.servers.push(Node { name: "myproxy".into(), protocol: Protocol::Http, address: "1.2.3.4".into(), port: 8080, ..Default::default() });
        st.connected = Some("server:2".into());
        assert_eq!(st.clean_bogus_subscription_nodes(), 1);
        assert_eq!(st.servers.len(), 1);
        assert_eq!(st.connected.as_deref(), Some("server:1"));
        st.servers.insert(0, Node { name: "panel.example.com:8080".into(), protocol: Protocol::Http, address: "panel.example.com".into(), port: 8080, ..Default::default() });
        st.connected = Some("server:1".into());
        assert_eq!(st.clean_bogus_subscription_nodes(), 1);
        assert!(st.connected.is_none());
    }

    #[test]
    fn locator_resolve_and_touch() {
        let mut st = State::new();
        st.servers.push(Node { name: "A".into(), protocol: Protocol::Vless, address: "a.com".into(), port: 443, credential: "u".into(), method: String::new(), network: String::new(), tls: false, sni: String::new(), path: String::new(), host: String::new(), group: String::new(), ..Default::default() });
        assert_eq!(st.resolve("server:1").unwrap().name, "A");
        assert!(st.resolve("server:2").is_err());
        let t = st.touch(false);
        assert_eq!(t["servers"][0]["locator"], "server:1");
    }

    #[test]
    fn manual_groups_crud_and_auto() {
        let mut st = State::default();
        let mk = |name: &str| Node { name: name.into(), protocol: Protocol::Vless, address: "1.2.3.4".into(), port: 443, credential: "u".into(), ..Default::default() };
        st.servers = vec![mk("a"), mk("b"), mk("c")];
        st.group_op("create", 0, "常用", "", "").unwrap();
        assert!(st.group_op("create", 0, "常用", "", "").is_err());
        st.group_op("move", 0, "", "server:2", "常用").unwrap();
        assert_eq!(st.servers[1].mgroup, "常用");
        assert!(st.group_op("move", 0, "", "sub:1:1", "常用").is_err());
        // 自动组按组取候选：默认组 a,c；常用组只有 b
        assert_eq!(st.auto_candidates("auto:grp:0").len(), 2);
        assert_eq!(st.auto_candidates("auto:grp:1").len(), 1);
        assert_eq!(st.auto_candidates("auto:manual").len(), 2);
        assert!(st.auto_label("auto:grp:1").unwrap().contains("常用"));
        // 改名同步节点
        st.group_op("rename", 1, "主力", "", "").unwrap();
        assert_eq!(st.servers[1].mgroup, "主力");
        // 默认组改名
        st.group_op("rename", 0, "我的节点", "", "").unwrap();
        assert!(st.auto_label("auto:manual").unwrap().contains("我的节点"));
        // 删组节点回默认
        st.group_op("delete", 1, "", "", "").unwrap();
        assert_eq!(st.servers[1].mgroup, "");
        assert!(st.group_op("delete", 0, "", "", "").is_err());
        // touch 带分组信息
        let t = st.touch(false);
        assert_eq!(t["manualGroupName"], "我的节点");
        assert_eq!(t["servers"][0]["group"], "");
    }

    #[test]
    fn auto_candidates_rank_and_filter() {
        let mut st = State::new();
        let mk = |name: &str, proto: crate::node::Protocol| crate::node::Node { name: name.into(), protocol: proto, address: "1.2.3.4".into(), port: 443, ..Default::default() };
        st.subscriptions.push(Subscription {
            address: "https://example.com/sub".into(), remarks: String::new(), status: String::new(), info: String::new(), auto_select: false, updated_at: 0,
            servers: vec![
                mk("slow", crate::node::Protocol::Vless),
                mk("fast", crate::node::Protocol::Vless),
                mk("dead", crate::node::Protocol::Vless),
                mk("anytls-fast", crate::node::Protocol::Anytls),
                mk("untested", crate::node::Protocol::Vless),
            ],
            ..Default::default()
        });
        st.http_latencies.insert("sub:1:1".into(), "300ms".into());
        st.http_latencies.insert("sub:1:2".into(), "50ms".into());
        st.http_latencies.insert("sub:1:3".into(), "timeout".into());
        st.latencies.insert("sub:1:3".into(), "timeout".into());
        st.http_latencies.insert("sub:1:4".into(), "10ms".into());
        let cands = st.auto_candidates("auto:sub:1");
        // 最快是 anytls(10ms) 孤例，但前 10 中 Xray 家族 3 : sing-box 1 多数决选 Xray
        let names: Vec<&str> = cands.iter().map(|(_, n)| n.name.as_str()).collect();
        assert_eq!(names, vec!["fast", "slow", "untested"]);
        // 去掉 anytls 后结果不变：vless 家族按真测速排序，dead 剔除，untested 最后
        st.http_latencies.insert("sub:1:4".into(), "timeout".into());
        st.latencies.insert("sub:1:4".into(), "timeout".into());
        let cands = st.auto_candidates("auto:sub:1");
        let names: Vec<&str> = cands.iter().map(|(_, n)| n.name.as_str()).collect();
        assert_eq!(names, vec!["fast", "slow", "untested"]);
        assert!(st.auto_label("auto:sub:1").unwrap().contains("3 个候选"));
        assert!(st.auto_candidates("auto:sub:9").is_empty());
    }

    #[test]
    fn tray_node_list_ranking_and_marks() {
        let mk = |name: &str, addr: &str| Node { name: name.into(), protocol: crate::node::Protocol::Vless, address: addr.into(), port: 443, credential: "u1".into(), network: "ws".into(), ..Default::default() };
        let mut st = State::new();
        st.servers.push(mk("手动慢", "m.com"));
        st.subscriptions.push(Subscription {
            address: "https://example.com/sub".into(),
            servers: vec![mk("慢", "a.com"), mk("快", "b.com"), mk("死", "c.com"), mk("未测", "d.com")],
            ..Default::default()
        });
        st.http_latencies.insert("server:1".into(), "800ms".into());
        st.http_latencies.insert("sub:1:1".into(), "300ms".into());
        st.http_latencies.insert("sub:1:2".into(), "50ms".into());
        st.http_latencies.insert("sub:1:3".into(), "timeout".into());
        st.latencies.insert("sub:1:3".into(), "timeout".into());
        st.connected = Some("auto:sub:1".into());
        let exit_id = st.subscriptions[0].servers[1].identity_key();
        let list = st.tray_node_list(Some(&exit_id), 10);
        // 自动组：订阅组有候选且为当前连接；手动组有候选（手动慢）也列出
        assert!(list.autos.iter().any(|a| a.locator == "auto:sub:1" && a.current), "当前自动组打勾");
        assert!(list.autos.iter().any(|a| a.locator == "auto:grp:0" && !a.current));
        // 节点排序：真测速升序，死节点剔除，未测速最后
        let names: Vec<&str> = list.nodes.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, vec!["快", "慢", "手动慢", "未测"]);
        assert_eq!(list.nodes[0].delay_ms, Some(50));
        assert!(list.nodes[0].is_exit, "出口节点标记");
        assert!(!list.nodes[0].current, "连的是自动组，单节点不打勾");
        assert_eq!(list.nodes[3].delay_ms, None);
        // limit 生效
        assert_eq!(st.tray_node_list(None, 2).nodes.len(), 2);
        // 单节点连接时 current 标记落在节点上
        st.connected = Some("sub:1:1".into());
        let list = st.tray_node_list(None, 10);
        assert!(list.nodes.iter().find(|n| n.name == "慢").unwrap().current);
        assert!(list.autos.iter().all(|a| !a.current));
    }

    #[test]
    fn auto_candidates_family_majority_vote() {
        // 最快是孤例 hysteria2，其后 9 个 vless -> 选 Xray 家族，候选为 vless 前 10（即 9 个）
        let mut st = State::new();
        let mut servers = vec![Node { name: "hy2-fast".into(), protocol: crate::node::Protocol::Hysteria2, address: "1.2.3.4".into(), port: 443, ..Default::default() }];
        for i in 1..=9 {
            servers.push(Node { name: format!("vless-{i}"), protocol: crate::node::Protocol::Vless, address: "1.2.3.4".into(), port: 443, ..Default::default() });
        }
        st.subscriptions.push(Subscription { address: "https://example.com/sub".into(), remarks: String::new(), status: String::new(), info: String::new(), auto_select: false, updated_at: 0, servers, ..Default::default() });
        st.http_latencies.insert("sub:1:1".into(), "10ms".into());
        for i in 1..=9 {
            st.http_latencies.insert(format!("sub:1:{}", i + 1), format!("{}ms", 10 + i * 10));
        }
        let cands = st.auto_candidates("auto:sub:1");
        let names: Vec<String> = cands.iter().map(|(_, n)| n.name.clone()).collect();
        assert_eq!(names, (1..=9).map(|i| format!("vless-{i}")).collect::<Vec<_>>());
        assert!(cands.iter().all(|(_, n)| !n.uses_singbox()));
        // 平局（1 hy2 最快 + 1 vless）跟随最快节点 -> sing-box 家族只剩 hy2
        let mut st = State::new();
        st.subscriptions.push(Subscription {
            address: "https://example.com/sub".into(), remarks: String::new(), status: String::new(), info: String::new(), auto_select: false, updated_at: 0,
            servers: vec![
                Node { name: "hy2-fast".into(), protocol: crate::node::Protocol::Hysteria2, address: "1.2.3.4".into(), port: 443, ..Default::default() },
                Node { name: "vless-1".into(), protocol: crate::node::Protocol::Vless, address: "1.2.3.4".into(), port: 443, ..Default::default() },
            ],
            ..Default::default()
        });
        st.http_latencies.insert("sub:1:1".into(), "10ms".into());
        st.http_latencies.insert("sub:1:2".into(), "20ms".into());
        let cands = st.auto_candidates("auto:sub:1");
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].1.name, "hy2-fast");
    }

    #[test]
    fn dedupe_subscription_merges_latency_and_remaps() {
        let mut st = State::new();
        let mk = |name: &str, addr: &str| Node { name: name.into(), protocol: Protocol::Vless, address: addr.into(), port: 443, credential: "u1".into(), network: "ws".into(), ..Default::default() };
        st.subscriptions.push(Subscription {
            address: "https://example.com/sub".into(),
            servers: vec![mk("A", "a.com"), mk("A-副本", "a.com"), mk("B", "b.com")],
            ..Default::default()
        });
        // 副本有真测速、原节点只有 TCP：合并后保留节点应拿到真测速
        st.latencies.insert("sub:1:1".into(), "10ms".into());
        st.http_latencies.insert("sub:1:2".into(), "120ms".into());
        st.http_latencies.insert("sub:1:3".into(), "80ms".into());
        st.connected = Some("sub:1:2".into());
        st.outbounds[0].members = vec!["sub:1:3".into(), "sub:1:2".into()];
        assert_eq!(st.dedupe_subscription(0), 1);
        assert_eq!(st.subscriptions[0].servers.len(), 2);
        assert_eq!(st.subscriptions[0].servers[0].name, "A");
        assert_eq!(st.http_latencies.get("sub:1:1").map(|s| s.as_str()), Some("120ms"));
        assert_eq!(st.latencies.get("sub:1:1").map(|s| s.as_str()), Some("10ms"));
        assert_eq!(st.http_latencies.get("sub:1:2").map(|s| s.as_str()), Some("80ms"));
        // 连接指向副本 -> 重映射到保留节点；成员同步
        assert_eq!(st.connected.as_deref(), Some("sub:1:1"));
        assert_eq!(st.outbounds[0].members, vec!["sub:1:2".to_string(), "sub:1:1".to_string()]);
        // 再去重无重复
        assert_eq!(st.dedupe_subscription(0), 0);
        // touch 带过滤字段
        let t = st.touch(false);
        assert_eq!(t["subscriptions"][0]["filterInclude"], "");
    }

    #[test]
    fn timeout_cleanup_plan_and_apply() {
        let mut st = State::new();
        let mk = |name: &str, addr: &str| Node { name: name.into(), protocol: Protocol::Vless, address: addr.into(), port: 443, credential: "u1".into(), network: "ws".into(), ..Default::default() };
        st.subscriptions.push(Subscription {
            address: "https://example.com/sub".into(),
            servers: vec![mk("死1", "a.com"), mk("活", "b.com"), mk("死2", "c.com"), mk("未测", "d.com"), mk("死但连接中", "e.com")],
            ..Default::default()
        });
        st.servers.push(mk("手动死", "m.com"));
        st.http_latencies.insert("sub:1:1".into(), "timeout".into());
        st.http_latencies.insert("sub:1:2".into(), "80ms".into());
        st.http_latencies.insert("sub:1:3".into(), "timeout".into());
        st.http_latencies.insert("sub:1:5".into(), "timeout".into());
        st.http_latencies.insert("server:1".into(), "timeout".into()); // 手动节点不删
        st.latencies.insert("sub:1:2".into(), "10ms".into());
        st.connected = Some("sub:1:5".into());
        st.outbounds[0].members = vec!["sub:1:1".into(), "sub:1:2".into()];
        // 保护：连接节点 sub:1:5 的身份
        let protected: std::collections::HashSet<String> = [st.subscriptions[0].servers[4].identity_key()].into_iter().collect();
        let (total, prot, removable) = st.timeout_cleanup_plan(&protected);
        assert_eq!(total, 3, "只统计订阅节点");
        assert_eq!(prot, 1);
        assert_eq!(removable, vec!["sub:1:1".to_string(), "sub:1:3".to_string()]);
        let (removed, prot) = st.apply_timeout_cleanup(&protected);
        assert_eq!((removed, prot), (2, 1));
        let names: Vec<&str> = st.subscriptions[0].servers.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, vec!["活", "未测", "死但连接中"]);
        // 连接重映射到新下标；成员里被删的剔除、保留的重映射
        assert_eq!(st.connected.as_deref(), Some("sub:1:3"));
        assert_eq!(st.outbounds[0].members, vec!["sub:1:1".to_string()]);
        // 延迟同步：活节点延迟跟到新 locator；被删节点的延迟清除
        assert_eq!(st.http_latencies.get("sub:1:1").map(|s| s.as_str()), Some("80ms"));
        assert_eq!(st.latencies.get("sub:1:1").map(|s| s.as_str()), Some("10ms"));
        assert_eq!(st.http_latencies.get("sub:1:3").map(|s| s.as_str()), Some("timeout"), "受保护节点保留其超时记录");
        assert_eq!(st.http_latencies.get("server:1").map(|s| s.as_str()), Some("timeout"), "手动节点不动");
        // 再清理：只剩受保护的超时节点
        let (removed, prot) = st.apply_timeout_cleanup(&protected);
        assert_eq!((removed, prot), (0, 1));
    }

    #[test]
    fn touch_subscription_userinfo_and_unlock() {
        let mut st = State::new();
        let mk = |name: &str, addr: &str| Node { name: name.into(), protocol: Protocol::Vless, address: addr.into(), port: 443, credential: "u1".into(), network: "ws".into(), ..Default::default() };
        let mut sub = Subscription {
            address: "https://panel.example.com/sub?token=x".into(),
            servers: vec![mk("A", "a.com")],
            ..Default::default()
        };
        sub.userinfo = crate::subscription::SubUserInfo { upload: Some(100), download: Some(200), total: Some(1000), expire: Some(1893456000) };
        sub.profile_title = "我的机场".into();
        sub.profile_url = "https://panel.example.com/".into();
        st.subscriptions.push(sub);
        st.unlock_results.insert(
            st.subscriptions[0].servers[0].identity_key(),
            crate::unlock::UnlockResult {
                checked_at: 123,
                netflix: crate::unlock::ServiceUnlock { state: "ok".into(), region: "US".into(), detail: String::new() },
                disney: crate::unlock::ServiceUnlock { state: "blocked".into(), region: String::new(), detail: "x".into() },
                chatgpt: crate::unlock::ServiceUnlock { state: "ok".into(), region: "JP".into(), detail: String::new() },
                youtube: crate::unlock::ServiceUnlock { state: "error".into(), region: String::new(), detail: "x".into() },
            },
        );
        let t = st.touch(false);
        let s = &t["subscriptions"][0];
        assert_eq!(s["displayName"], "我的机场", "未改名时 profile-title 优先于 host");
        assert_eq!(s["userinfo"]["used"], 300);
        assert_eq!(s["userinfo"]["remaining"], 700);
        assert_eq!(s["userinfo"]["expire"], 1893456000);
        assert_eq!(s["profileUrl"], "https://panel.example.com/");
        let u = &s["servers"][0]["unlock"];
        assert_eq!(u["checkedAt"], 123);
        assert_eq!(u["netflix"]["region"], "US");
        assert_eq!(u["disney"]["state"], "blocked");
        // 无 userinfo 的订阅：userinfo 为 null、displayName 回退 host
        st.subscriptions.push(Subscription { address: "https://other.example.com/s".into(), servers: vec![], ..Default::default() });
        let t = st.touch(false);
        assert!(t["subscriptions"][1]["userinfo"].is_null());
        assert_eq!(t["subscriptions"][1]["displayName"], "other.example.com");
        assert!(t["subscriptions"][1]["servers"].as_array().unwrap().is_empty());
    }

    #[test]
    fn filter_subscription_remaps_and_clears_connected() {
        let mut st = State::new();
        let mk = |name: &str| Node { name: name.into(), protocol: Protocol::Vless, address: "1.2.3.4".into(), port: 443, credential: name.into(), ..Default::default() };
        st.subscriptions.push(Subscription {
            address: "https://example.com/sub".into(),
            servers: vec![mk("日本-01"), mk("香港-02"), mk("日本-03")],
            filter_include: "日本".into(),
            ..Default::default()
        });
        st.http_latencies.insert("sub:1:3".into(), "66ms".into());
        st.connected = Some("sub:1:3".into());
        let (removed, kept) = st.filter_subscription(0);
        assert_eq!((removed, kept), (1, 2));
        assert_eq!(st.connected.as_deref(), Some("sub:1:2"));
        assert_eq!(st.http_latencies.get("sub:1:2").map(|s| s.as_str()), Some("66ms"));
        // 连接节点被过滤掉 -> 连接清除
        st.subscriptions[0].filter_exclude = "03".into();
        let (removed, kept) = st.filter_subscription(0);
        assert_eq!((removed, kept), (1, 1));
        assert!(st.connected.is_none());
        // 无过滤设置时不动
        st.subscriptions[0].filter_include.clear();
        st.subscriptions[0].filter_exclude.clear();
        assert_eq!(st.filter_subscription(0), (0, 1));
        // 旧 JSON 无过滤字段可加载
        let old = r#"{"account":null,"servers":[],"subscriptions":[{"address":"https://e.com/s","servers":[]}],"connected":null,"outbounds":[],"setting":{},"ports":{},"latencies":{}}"#;
        let st2: State = serde_json::from_str(old).unwrap();
        assert_eq!(st2.subscriptions[0].filter_include, "");
    }

    #[test]
    fn replace_subscription_by_identity_remaps_latency_and_connection() {
        let node = |name: &str, addr: &str| Node { name: name.into(), address: addr.into(), port: 443, protocol: crate::node::Protocol::Vless, credential: "u".into(), ..Default::default() };
        let mut st = State::new();
        st.subscriptions.push(Subscription { address: "https://x/sub".into(), servers: vec![node("A", "a.example.com"), node("B", "b.example.com")], ..Default::default() });
        st.http_latencies.insert("sub:1:1".into(), "100ms".into());
        st.http_latencies.insert("sub:1:2".into(), "200ms".into());
        st.connected = Some("sub:1:2".into());
        // 更新后顺序颠倒且 A 改名（身份不变）：延迟与连接应跟随身份
        st.replace_subscription_by_identity(0, vec![node("B2", "b.example.com"), node("A2", "a.example.com")]);
        assert_eq!(st.http_latencies.get("sub:1:1").map(|s| s.as_str()), Some("200ms"));
        assert_eq!(st.http_latencies.get("sub:1:2").map(|s| s.as_str()), Some("100ms"));
        assert_eq!(st.connected.as_deref(), Some("sub:1:1"));
        // B 消失：其延迟清除、连接清除
        st.replace_subscription_by_identity(0, vec![node("A2", "a.example.com")]);
        assert_eq!(st.http_latencies.get("sub:1:1").map(|s| s.as_str()), Some("100ms"));
        assert_eq!(st.connected, None);
    }

    #[test]
    fn latency_snapshot_survives_locator_shift() {
        let node = |name: &str, addr: &str| Node { name: name.into(), address: addr.into(), port: 443, protocol: crate::node::Protocol::Vless, credential: "u".into(), ..Default::default() };
        let mut st = State::new();
        st.servers = vec![node("A", "a.example.com"), node("B", "b.example.com")];
        st.latencies.insert("server:1".into(), "10ms".into());
        st.latencies.insert("server:2".into(), "20ms".into());
        st.connected = Some("server:2".into());
        let lat = st.latency_snapshot_by_identity();
        let locs = st.locator_identity_snapshot();
        st.servers.remove(0); // B 从 server:2 移到 server:1
        st.remap_locators_by_identity(&locs, &[]);
        st.apply_latency_snapshot(&lat);
        assert_eq!(st.connected.as_deref(), Some("server:1"));
        assert_eq!(st.latencies.get("server:1").map(|s| s.as_str()), Some("20ms"));
        assert_eq!(st.latencies.len(), 1);
    }

    #[test]
    fn old_state_json_still_loads() {
        // 早期 state.json 没有 http_latencies/sys_proxy_*/节点新字段，必须能直接加载
        let old = r#"{"account":null,"servers":[{"name":"HK-01","protocol":"vless","address":"example.com","port":443,"credential":"u1"}],"subscriptions":[],"connected":"server:1","outbounds":[],"setting":{},"ports":{},"legacyRules":"default: proxy\n","latencies":{}}"#;
        let st: State = serde_json::from_str(old).unwrap();
        assert_eq!(st.servers.len(), 1);
        assert_eq!(st.servers[0].obfs, "");
        assert_eq!(st.servers[0].up_mbps, 0);
        assert!(!st.sys_proxy_on);
        assert_eq!(st.sys_proxy_mode, "");
        assert_eq!(st.connected_node().unwrap().name, "HK-01");
        // 已移除的旧字段被忽略，rules_text 缺省为空（加载归一时填默认规则）
        assert_eq!(st.rules_text, "");
    }

    #[test]
    fn old_state_json_without_custom_rules_text_loads() {
        // 1.2.0 及以前的 state.json 没有 custom_rules_text 字段，必须能加载且为空串
        let old = r#"{"account":null,"servers":[],"subscriptions":[],"connected":null,"outbounds":[],"setting":{},"ports":{},"legacyRules":"","rules_text":"suffix:cn -> direct\n","latencies":{}}"#;
        let st: State = serde_json::from_str(old).unwrap();
        assert_eq!(st.custom_rules_text, "");
        assert_eq!(st.rules_text, "suffix:cn -> direct\n");
        // 新字段往返：写入后序列化再读回不丢
        let mut st = State::new();
        st.custom_rules_text = "suffix:corp.example -> direct\n".into();
        let st2: State = serde_json::from_str(&serde_json::to_string(&st).unwrap()).unwrap();
        assert_eq!(st2.custom_rules_text, "suffix:corp.example -> direct\n");
    }

    #[test]
    fn load_normalizes_empty_rules_and_unknown_mode() {
        let dir = std::env::temp_dir().join(format!("hapfq-rules-norm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // 旧状态：无 rules_text、pac_mode 为未知旧值、含已移除的旧字段
        let old = r#"{"account":null,"servers":[],"subscriptions":[],"connected":null,"outbounds":[],"setting":{"pacMode":"legacy-mode"},"ports":{},"legacyRules":"default: proxy\n","latencies":{}}"#;
        std::fs::write(dir.join("state.json"), old).unwrap();
        let st = load_state_from(&dir);
        assert_eq!(st.rules_text, crate::rules::DEFAULT_RULES);
        assert_eq!(st.setting.pac_mode, "whitelist");
        let r = crate::rules::parse_rules(&st.rules_text).unwrap();
        assert_eq!(r.default_outbound, "proxy");
        // 归一结果已落库：再读一次保持一致
        let st2 = load_state_from(&dir);
        assert_eq!(st2.rules_text, st.rules_text);
        assert_eq!(st2.setting.pac_mode, "whitelist");
    }

    #[test]
    fn migrate_process_rules_from_custom_archive() {
        // 办公室场景：白名单生效、cloudflared 直连只在自定义存档里，迁移后独立生效
        let mut st = State::new();
        st.process_rules = None;
        st.setting.pac_mode = "whitelist".into();
        st.rules_text = "suffix:example.com -> proxy\ndefault -> direct\n".into();
        st.custom_rules_text = "process:cloudflared.exe -> direct\nprocess:WeChat -> proxy\ndefault -> proxy\n".into();
        assert!(migrate_process_rules(&mut st));
        let list = st.process_rules.clone().unwrap();
        assert_eq!(list.len(), 2);
        assert!(list.iter().any(|p| p.name == "cloudflared.exe" && p.outbound == "direct"));
        assert!(!st.custom_rules_text.contains("process:"));
        // 幂等：已迁移永不重迁，删空后不复活
        st.process_rules = Some(vec![]);
        st.custom_rules_text = "process:cloudflared.exe -> direct\ndefault -> proxy\n".into();
        assert!(!migrate_process_rules(&mut st));
        assert_eq!(st.process_rules, Some(vec![]));
    }
}
