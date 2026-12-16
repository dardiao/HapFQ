//! HapFQ daemon：axum HTTP 服务 + 核心进程管理。
//! 响应信封：成功 {ok:true, data}，失败 {ok:false, error}。
//! 覆盖主链路：账户/登录、导入、状态、连接、双核心启停
//! （Xray + sing-box 按协议自动选，sing-box 缺失时自动下载）、TCPing/真测速、
//! 设置/端口、分流规则、分组（outbounds）、订阅自动更新、macOS 系统代理、TUN、日志。

use axum::{
    extract::{Query, Request, State as AxState},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use rand::RngCore;
use hapfq_core::{
    core_mgr::{observatory_pick, parse_observatory_log, CoreManager},
    node::{Node, Protocol},
    rules::{pac_is_custom, parse_ext_outbounds, parse_rules, preset_rules},
    setting::{Ports, Setting},
    singbox_gen::{add_tun_inbound, generate_singbox, generate_singbox_auto, generate_singbox_tun_chain, CLASH_API_PORT},
    state::{data_dir, load_state, save_state, Account, OutboundGroup, State, Subscription},
    subscription::{dedupe_nodes, filter_nodes, parse_subscription_report},
    xray_gen::{generate_xray, generate_xray_auto, stats_api_port},
};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::sync::Mutex;

mod helper;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const UI: &str = include_str!("ui.html");

struct App {
    state: Mutex<State>,
    core: Mutex<Option<CoreManager>>,
    logs: Mutex<VecDeque<String>>,
    /// TUN 原生模式（sing-box 家族节点）：核心由特权 helper 以 root 运行，不在 core 里
    tun_native: Mutex<bool>,
    /// TUN 辅助服务安装进度（页面提示实时显示，空串=未在安装）
    install_step: Mutex<String>,
    /// start_core 进行中深度（巡检在此期间跳过，避免误杀启动中的 TUN/核心）
    starting: Mutex<u32>,
    /// 流量统计（本次运行累计 + 历史总量，见 traffic_loop）
    traffic: Mutex<TrafficState>,
    // 系统代理开关状态记在 State.sys_proxy_on/sys_proxy_mode（持久化，停核时据此自动关闭）
}

// ---------- 流量统计 ----------

#[derive(Clone, Copy, PartialEq, Debug)]
enum TrafficSource {
    /// Xray StatsService（statsquery）；TUN 链式也走这里（流量经 Xray socks 入站）
    Xray,
    /// sing-box clash_api /connections（非 TUN 与 TUN 原生模式）
    Singbox,
}

struct TrafficState {
    source: Option<TrafficSource>,
    xray_path: Option<PathBuf>,
    api_port: u16,
    /// 本次运行累计（增量累加：核心重启计数器归零时按新计数续加，不丢不重）
    session_up: u64,
    session_down: u64,
    prev_up: Option<u64>,
    prev_down: Option<u64>,
    prev_at: Option<std::time::Instant>,
    up_rate: u64,
    down_rate: u64,
    /// 历史总量（不含本次 session；停核时并入并落盘 traffic.json）
    total_up: u64,
    total_down: u64,
    samples_since_save: u32,
}

impl TrafficState {
    fn load() -> Self {
        let (mut total_up, mut total_down) = (0u64, 0u64);
        if let Ok(text) = std::fs::read_to_string(data_dir().join("traffic.json")) {
            if let Ok(v) = serde_json::from_str::<Value>(&text) {
                total_up = v["totalUp"].as_u64().unwrap_or(0);
                total_down = v["totalDown"].as_u64().unwrap_or(0);
            }
        }
        Self {
            source: None,
            xray_path: None,
            api_port: 20173,
            session_up: 0,
            session_down: 0,
            prev_up: None,
            prev_down: None,
            prev_at: None,
            up_rate: 0,
            down_rate: 0,
            total_up,
            total_down,
            samples_since_save: 0,
        }
    }

    fn persist(&self) {
        let v = json!({"totalUp": self.total_up + self.session_up, "totalDown": self.total_down + self.session_down});
        let _ = std::fs::write(data_dir().join("traffic.json"), v.to_string());
    }

    /// 停核/换核：本次量并入历史总量并落盘，清空 session
    fn merge_and_clear(&mut self) {
        self.total_up += self.session_up;
        self.total_down += self.session_down;
        self.session_up = 0;
        self.session_down = 0;
        self.prev_up = None;
        self.prev_down = None;
        self.prev_at = None;
        self.up_rate = 0;
        self.down_rate = 0;
        self.source = None;
        self.persist();
    }

    fn apply_sample(&mut self, up: u64, down: u64) {
        let now = std::time::Instant::now();
        if let (Some(pu), Some(pd), Some(pat)) = (self.prev_up, self.prev_down, self.prev_at) {
            // 计数器回退只可能是伪采样（statsquery 偶发全零）：核心真重启时
            // traffic_set_source 已把基线重置为 0。忽略回退采样，避免增量重复累加。
            if up < pu || down < pd {
                return;
            }
            let dt = now.duration_since(pat).as_secs_f64();
            let du = up - pu;
            let dd = down - pd;
            self.session_up += du;
            self.session_down += dd;
            if dt > 0.0 {
                self.up_rate = (du as f64 / dt) as u64;
                self.down_rate = (dd as f64 / dt) as u64;
            }
        }
        self.prev_up = Some(up);
        self.prev_down = Some(down);
        self.prev_at = Some(now);
        self.samples_since_save += 1;
        if self.samples_since_save >= 10 {
            self.samples_since_save = 0;
            self.persist();
        }
    }
}

/// 解析 `xray api statsquery` 输出：优先三入站（socks/http/rule-http）流量求和，
/// 无入站条目时退回 proxy/proxy-* 出站求和。解析不到返回 None（记 0 不报错）。
fn parse_xray_stats(text: &str) -> Option<(u64, u64)> {
    let v: Value = serde_json::from_str(text).ok()?;
    let stats = v["stat"].as_array()?;
    let val = |s: &Value| -> u64 {
        s["value"].as_u64().or_else(|| s["value"].as_str().and_then(|x| x.parse().ok())).unwrap_or(0)
    };
    let (mut in_up, mut in_down, mut has_in) = (0u64, 0u64, false);
    let (mut out_up, mut out_down) = (0u64, 0u64);
    for s in stats {
        let name = s["name"].as_str().unwrap_or("");
        let parts: Vec<&str> = name.split(">>>").collect();
        if parts.len() != 4 || parts[2] != "traffic" {
            continue;
        }
        let (kind, tag, dir) = (parts[0], parts[1], parts[3]);
        match (kind, dir) {
            ("inbound", "uplink") if ["socks", "http", "rule-http"].contains(&tag) => {
                in_up += val(s);
                has_in = true;
            }
            ("inbound", "downlink") if ["socks", "http", "rule-http"].contains(&tag) => {
                in_down += val(s);
                has_in = true;
            }
            ("outbound", "uplink") if tag == "proxy" || tag.starts_with("proxy-") => out_up += val(s),
            ("outbound", "downlink") if tag == "proxy" || tag.starts_with("proxy-") => out_down += val(s),
            _ => {}
        }
    }
    if has_in {
        Some((in_up, in_down))
    } else if out_up > 0 || out_down > 0 {
        Some((out_up, out_down))
    } else {
        None
    }
}

/// 解析 sing-box clash_api /connections：uploadTotal=上行累计，downloadTotal=下行累计
fn parse_clash_connections(v: &Value) -> Option<(u64, u64)> {
    let up = v["uploadTotal"].as_u64()?;
    let down = v["downloadTotal"].as_u64()?;
    Some((up, down))
}

async fn sample_traffic(app: &Shared) {
    let (source, xray_path, api_port) = {
        let t = app.traffic.lock().await;
        (t.source, t.xray_path.clone(), t.api_port)
    };
    let Some(source) = source else { return };
    let sample = match source {
        TrafficSource::Xray => {
            let Some(xray) = xray_path else { return };
            let server = format!("127.0.0.1:{api_port}");
            let fut = tokio::process::Command::new(&xray)
                .args(["api", "statsquery", &format!("--server={server}"), "-pattern", ""])
                .output();
            match tokio::time::timeout(Duration::from_secs(2), fut).await {
                Ok(Ok(out)) if out.status.success() => parse_xray_stats(&String::from_utf8_lossy(&out.stdout)),
                _ => None,
            }
        }
        TrafficSource::Singbox => {
            let url = format!("http://127.0.0.1:{CLASH_API_PORT}/connections");
            let client = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(2)).build();
            match client {
                Ok(c) => match c.get(&url).send().await {
                    Ok(resp) => resp.json::<Value>().await.ok().and_then(|v| parse_clash_connections(&v)),
                    Err(_) => None,
                },
                Err(_) => None,
            }
        }
    };
    if let Some((up, down)) = sample {
        app.traffic.lock().await.apply_sample(up, down);
    }
}

async fn traffic_loop(app: Shared) {
    loop {
        tokio::time::sleep(Duration::from_secs(3)).await;
        sample_traffic(&app).await;
    }
}

/// 核心启动成功后登记采集源（换核前先并入旧 session）
async fn traffic_set_source(app: &Shared, source: TrafficSource, xray_path: Option<PathBuf>, api_port: u16) {
    let mut t = app.traffic.lock().await;
    t.merge_and_clear();
    t.source = Some(source);
    t.xray_path = xray_path;
    t.api_port = api_port;
    // 核心计数器从 0 起：基线置 0，首次采样把启动后头几秒的流量也算进 session
    t.prev_up = Some(0);
    t.prev_down = Some(0);
    t.prev_at = Some(std::time::Instant::now());
}

async fn get_traffic(AxState(app): AxState<Shared>) -> Response {
    let t = app.traffic.lock().await;
    ok(json!({
        "running": t.source.is_some(),
        "up": t.session_up,
        "down": t.session_down,
        "upRate": t.up_rate,
        "downRate": t.down_rate,
        "totalUp": t.total_up + t.session_up,
        "totalDown": t.total_down + t.session_down,
    }))
}

// ---------- 配置备份 / 恢复 ----------

/// 备份格式 v1：不含账号、密码哈希与 token（恢复时保留本机账号与登录态）
fn build_backup(st: &State) -> Value {
    json!({
        "version": 1,
        "exportedAt": now_secs(),
        "nodes": st.servers,
        "subscriptions": st.subscriptions,
        "rulesText": st.rules_text,
        "customRulesText": st.custom_rules_text,
        "setting": st.setting,
        "ports": st.ports,
        "outbounds": st.outbounds,
        "connected": st.connected,
        "manualGroupName": st.manual_group_name,
        "manualGroups": st.manual_groups,
    })
}

struct BackupData {
    nodes: Vec<Node>,
    subscriptions: Vec<Subscription>,
    rules_text: String,
    custom_rules_text: String,
    setting: Setting,
    ports: Ports,
    outbounds: Vec<OutboundGroup>,
    connected: Option<String>,
    manual_group_name: String,
    manual_groups: Vec<String>,
}

/// 校验备份 JSON（纯函数）：任一字段坏掉整体拒绝，不落盘
fn validate_backup(v: &Value) -> Result<BackupData, String> {
    if v["version"].as_i64() != Some(1) {
        return Err("备份版本不支持（需要 version=1）".into());
    }
    let nodes: Vec<Node> = serde_json::from_value(v["nodes"].clone()).map_err(|e| format!("nodes 格式错误: {e}"))?;
    let subscriptions: Vec<Subscription> =
        serde_json::from_value(v["subscriptions"].clone()).map_err(|e| format!("subscriptions 格式错误: {e}"))?;
    let rules_text = v["rulesText"].as_str().ok_or("rulesText 缺失或不是字符串")?.to_string();
    parse_rules(&rules_text).map_err(|e| format!("rulesText 规则校验失败: {e}"))?;
    let custom_rules_text = v["customRulesText"].as_str().unwrap_or("").to_string();
    if !custom_rules_text.trim().is_empty() {
        parse_rules(&custom_rules_text).map_err(|e| format!("customRulesText 规则校验失败: {e}"))?;
    }
    let setting: Setting = serde_json::from_value(v["setting"].clone()).map_err(|e| format!("setting 格式错误: {e}"))?;
    setting.dns_hosts_entries().map_err(|e| format!("备份里的 DNS hosts 不合法: {e}"))?;
    let ports: Ports = serde_json::from_value(v["ports"].clone()).map_err(|e| format!("ports 格式错误: {e}"))?;
    ports.validate().map_err(|e| format!("备份里的端口不合法: {e}"))?;
    let outbounds: Vec<OutboundGroup> =
        serde_json::from_value(v["outbounds"].clone()).map_err(|e| format!("outbounds 格式错误: {e}"))?;
    let connected = v["connected"].as_str().map(|s| s.to_string());
    let manual_group_name = v["manualGroupName"].as_str().unwrap_or("手动节点").to_string();
    let manual_groups: Vec<String> = serde_json::from_value(v["manualGroups"].clone()).unwrap_or_default();
    Ok(BackupData { nodes, subscriptions, rules_text, custom_rules_text, setting, ports, outbounds, connected, manual_group_name, manual_groups })
}

/// 应用备份（纯函数）：替换配置字段，保留账号/token/系统代理与 TUN 偏好；返回 (节点数, 订阅数)
fn apply_backup(st: &mut State, b: BackupData) -> (usize, usize) {
    let counts = (b.nodes.len(), b.subscriptions.len());
    st.servers = b.nodes;
    st.subscriptions = b.subscriptions;
    st.rules_text = b.rules_text;
    st.custom_rules_text = b.custom_rules_text;
    st.setting = b.setting;
    st.ports = b.ports;
    st.outbounds = b.outbounds;
    st.manual_group_name = b.manual_group_name;
    st.manual_groups = b.manual_groups;
    // locator 随节点列表变化：旧延迟表作废；连接选择能解析才保留
    st.latencies.clear();
    st.http_latencies.clear();
    st.connected = b.connected.filter(|loc| st.resolve(loc).is_ok() || loc.starts_with("auto:"));
    counts
}

/// unix 秒 -> YYYYMMDD（UTC，备份文件名用）
fn yyyymmdd(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86400);
    // civil-from-days（Howard Hinnant 算法）
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}{m:02}{d:02}")
}

/// GET /api/backup：直接返回备份 JSON 文件体（带 Content-Disposition），UI 用 fetch 带 token 下载
async fn get_backup(AxState(app): AxState<Shared>) -> Response {
    let backup = build_backup(&*app.state.lock().await);
    let filename = format!("hapfq-backup-{}.json", yyyymmdd(now_secs()));
    (
        [
            (header::CONTENT_TYPE, "application/json".to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{filename}\"")),
        ],
        serde_json::to_string_pretty(&backup).unwrap(),
    )
        .into_response()
}

async fn post_backup_restore(AxState(app): AxState<Shared>, Json(v): Json<Value>) -> Response {
    let data = match validate_backup(&v) {
        Ok(d) => d,
        Err(e) => return fail(e),
    };
    let (nodes, subscriptions) = {
        let mut st = app.state.lock().await;
        let counts = apply_backup(&mut st, data);
        let _ = save_state(&st);
        counts
    };
    log(&app, format!("配置已从备份恢复：{nodes} 个手动节点、{subscriptions} 个订阅")).await;
    restart_if_running(&app).await;
    ok(json!({"nodes": nodes, "subscriptions": subscriptions}))
}

async fn set_install_step(app: &Shared, step: impl Into<String>) {
    *app.install_step.lock().await = step.into();
}

fn now_secs() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

type Shared = Arc<App>;

fn ok(data: Value) -> Response {
    Json(json!({"ok": true, "data": data})).into_response()
}
fn fail(msg: impl Into<String>) -> Response {
    (StatusCode::OK, Json(json!({"ok": false, "error": msg.into()}))).into_response()
}

async fn log(app: &Shared, line: String) {
    let mut logs = app.logs.lock().await;
    logs.push_back(format!("[{}] {}", chrono_like(), line));
    while logs.len() > 500 {
        logs.pop_front();
    }
}
fn chrono_like() -> String {
    // 不引 chrono：用 unix 秒即可，日志只做人读
    let s = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    s.to_string()
}

fn sha256_hex(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    format!("{:x}", h.finalize())
}

/// 旧版密码哈希（加盐 SHA-256）：仅用于旧账号的登录校验与升级
fn legacy_hash_password(salt: &str, password: &str) -> String {
    let mut h = Sha256::new();
    h.update(salt.as_bytes());
    h.update(password.as_bytes());
    hex::encode(h.finalize())
}

/// Argon2id 哈希（PHC 字符串，盐 16 字节随机）
fn argon2_hash(password: &str) -> String {
    use argon2::password_hash::{PasswordHasher, SaltString};
    let mut salt_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes).expect("salt encode");
    argon2::Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .expect("argon2 hash")
        .to_string()
}

/// 校验密码：返回 (是否通过, 是否需要升级哈希)。旧 SHA-256 账号通过后需升级为 Argon2id
fn verify_password(acc: &Account, password: &str) -> (bool, bool) {
    use argon2::password_hash::{PasswordHash, PasswordVerifier};
    if acc.hash_phc.starts_with("$argon2") {
        let ok = PasswordHash::new(&acc.hash_phc)
            .map(|h| argon2::Argon2::default().verify_password(password.as_bytes(), &h).is_ok())
            .unwrap_or(false);
        return (ok, false);
    }
    if !acc.hash_hex.is_empty() && acc.hash_hex == legacy_hash_password(&acc.salt, password) {
        return (true, true);
    }
    (false, false)
}
fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

async fn auth_mw(AxState(app): AxState<Shared>, req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let public = path == "/" || path.starts_with("/api/version") || path.starts_with("/api/account") || path.starts_with("/api/login");
    if public {
        return next.run(req).await;
    }
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("")
        .to_string();
    let token_hash = sha256_hex(&token);
    if !token.is_empty() && app.state.lock().await.token_hashes.contains_key(&token_hash) {
        next.run(req).await
    } else {
        (StatusCode::UNAUTHORIZED, Json(json!({"ok": false, "error": "unauthorized"}))).into_response()
    }
}

// ---------- 账户 ----------
#[derive(Deserialize)]
struct Cred {
    username: String,
    password: String,
}

async fn get_account(AxState(app): AxState<Shared>) -> Response {
    let st = app.state.lock().await;
    ok(json!({"hasAccounts": st.account.is_some()}))
}

async fn post_account(AxState(app): AxState<Shared>, Json(c): Json<Cred>) -> Response {
    if c.password.len() < 6 {
        return fail("password must be at least 6 characters");
    }
    let mut st = app.state.lock().await;
    if st.account.is_some() {
        return fail("an account already exists; sign in instead");
    }
    st.account = Some(Account {
        username: c.username.clone(),
        salt: String::new(),
        hash_hex: String::new(),
        hash_phc: argon2_hash(&c.password),
    });
    if let Err(e) = save_state(&st) {
        return fail(e.to_string());
    }
    ok(json!({}))
}

async fn post_login(AxState(app): AxState<Shared>, Json(c): Json<Cred>) -> Response {
    let mut st = app.state.lock().await;
    let Some(acc) = &st.account else {
        return (StatusCode::UNAUTHORIZED, Json(json!({"ok": false, "error": "no account yet; register first"}))).into_response();
    };
    let (pw_ok, needs_upgrade) = verify_password(acc, &c.password);
    if acc.username != c.username || !pw_ok {
        return fail("wrong username or password");
    }
    // 旧 SHA-256 账号：登录成功后透明升级为 Argon2id 并清空旧哈希
    if needs_upgrade {
        if let Some(a) = st.account.as_mut() {
            a.hash_phc = argon2_hash(&c.password);
            a.salt.clear();
            a.hash_hex.clear();
        }
        log(&app, "账号密码哈希已从 SHA-256 升级为 Argon2id".into()).await;
    }
    let token = random_hex(32);
    st.token_hashes.insert(sha256_hex(&token), c.username.clone());
    // 只保留最近 20 个 token，避免无限增长
    while st.token_hashes.len() > 20 {
        let k = st.token_hashes.keys().next().cloned().unwrap();
        st.token_hashes.remove(&k);
    }
    let _ = save_state(&st);
    ok(json!({"token": token}))
}

async fn get_version(AxState(app): AxState<Shared>) -> Response {
    let st = app.state.lock().await;
    let running = core_running(&app).await;
    ok(json!({
        "version": VERSION, "os": std::env::consts::OS,
        "hasAccounts": st.account.is_some(), "running": running
    }))
}

// ---------- 状态 / 导入 / 连接 ----------
/// 读 core.log 尾部（最后 128KB）：observatory 每 10s 一轮探测，尾部足够覆盖最新一轮。
/// core.log 在每次核心启动时截断，尾部不会串到上一轮配置。
fn read_core_log_tail() -> String {
    use std::io::{Read, Seek, SeekFrom};
    let path = data_dir().join("core.log");
    let Ok(mut f) = std::fs::File::open(&path) else { return String::new() };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(128 * 1024);
    if f.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut buf = Vec::new();
    if f.read_to_end(&mut buf).is_err() {
        return String::new();
    }
    // 尾部截断可能切在多字节字符中间，lossy 解码即可（observatory 行是纯 ASCII）
    String::from_utf8_lossy(&buf).into_owned()
}


/// 状态响应组装：自动组 + 核心运行中 + Xray 家族时，解析 observatory 日志
/// 给 connectedServer[0] 加 autoCurrent（当前出口）；无 alive 时 autoCurrent=null
/// 并带 autoAlive/autoProbed（区分「探测中」与「候选全不可用」）。
/// sing-box 家族不解析（urltest 无等价日志行），UI 只显示候选数，保持现状。
fn state_value(st: &State, running: bool) -> Value {
    let mut v = st.touch(running);
    if !running {
        return v;
    }
    let Some(loc) = st.connected.as_deref().filter(|l| l.starts_with("auto:")) else { return v };
    let cands = st.auto_candidates(loc);
    if cands.is_empty() || cands[0].1.uses_singbox() {
        return v;
    }
    let map = parse_observatory_log(&read_core_log_tail());
    // 只认本组候选序号范围内的探测结果
    let in_range: std::collections::BTreeMap<usize, _> = map.into_iter().filter(|(i, _)| *i >= 1 && *i <= cands.len()).collect();
    let alive = in_range.values().filter(|s| s.alive).count();
    let probed = in_range.len();
    let Some(cs) = v.get_mut("connectedServer").and_then(|c| c.get_mut(0)).and_then(|c| c.as_object_mut()) else { return v };
    match observatory_pick(&in_range) {
        Some(idx) => {
            let (locator, node) = &cands[idx - 1];
            cs.insert(
                "autoCurrent".into(),
                json!({"name": node.name, "locator": locator, "delayMs": in_range[&idx].delay_ms, "alive": alive, "candidates": cands.len()}),
            );
        }
        None => {
            cs.insert("autoCurrent".into(), Value::Null);
            cs.insert("autoAlive".into(), json!(alive));
            cs.insert("autoProbed".into(), json!(probed));
        }
    }
    v
}

async fn get_state(AxState(app): AxState<Shared>) -> Response {
    let st = app.state.lock().await;
    let running = core_running(&app).await;
    ok(state_value(&st, running))
}

#[derive(Deserialize)]
struct ImportBody {
    url: String,
    #[serde(default)]
    kind: String,
}

/// 判定单行 http(s) 输入是订阅地址还是 http 代理节点链接。
/// 机场订阅形如 https://host/api/v1/client/subscribe?token=…（有路径或查询串、无 userinfo）；
/// http 代理链接形如 http://user:pass@host:8080#名字（有 userinfo，或裸 host:port）。
/// 旧判定「能解析出节点就当节点链接」会把订阅地址本身误导入成一个 http 节点，已废弃。
fn is_subscription_url(text: &str) -> bool {
    if text.lines().count() != 1 {
        return false;
    }
    let Ok(u) = url::Url::parse(text) else { return false };
    if !matches!(u.scheme(), "http" | "https") {
        return false;
    }
    if !u.username().is_empty() || u.password().is_some() {
        return false; // 带凭据的是代理链接
    }
    let path = u.path();
    (path != "/" && !path.is_empty()) || u.query().is_some()
}

fn import_response(st: &State, imported: usize, skipped: &[String], kind: &str, cleaned: usize) -> Response {
    import_response_counts(st, imported, skipped, kind, cleaned, 0, 0)
}

fn import_response_counts(st: &State, imported: usize, skipped: &[String], kind: &str, cleaned: usize, deduped: usize, filtered: usize) -> Response {
    let mut v = state_value(st, false);
    if let Some(obj) = v.as_object_mut() {
        obj.insert("imported".into(), json!(imported));
        obj.insert("skipped".into(), json!(skipped.iter().take(10).collect::<Vec<_>>()));
        obj.insert("skippedCount".into(), json!(skipped.len()));
        obj.insert("importKind".into(), json!(kind));
        obj.insert("cleaned".into(), json!(cleaned));
        obj.insert("deduped".into(), json!(deduped));
        obj.insert("filtered".into(), json!(filtered));
    }
    ok(v)
}

/// 订阅节点入库前处理：先去重、再按订阅过滤关键词过滤。
/// 过滤后为 0 而解析结果非空时报错（调用方保留旧列表，避免误操作清仓）。
/// 返回 (入库节点, 去重去掉数, 过滤去掉数)。
fn prepare_subscription_nodes(nodes: Vec<Node>, include: &str, exclude: &str) -> Result<(Vec<Node>, usize, usize), String> {
    let parsed = nodes.len();
    let (nodes, deduped) = dedupe_nodes(nodes);
    let (nodes, filtered) = filter_nodes(nodes, include, exclude);
    if nodes.is_empty() && parsed > 0 {
        return Err(format!(
            "过滤后节点数为 0（解析 {parsed} 个、去重去掉 {deduped} 个、过滤去掉 {filtered} 个），已保留旧节点列表，请检查过滤关键词"
        ));
    }
    Ok((nodes, deduped, filtered))
}

async fn post_import(AxState(app): AxState<Shared>, Json(b): Json<ImportBody>) -> Response {
    do_import(&app, &b.url, &b.kind).await
}

/// 导入主逻辑：文本导入与二维码导入共用。kind="" 自动识别订阅/节点。
async fn do_import(app: &Shared, raw_text: &str, kind: &str) -> Response {
    let text = raw_text.trim().to_string();
    if text.is_empty() {
        return fail("url is empty");
    }
    let as_subscription = kind == "subscription" || (kind.is_empty() && is_subscription_url(&text));
    if as_subscription {
        // 抓取在锁外做：fetch_subscription_routed 内部要读 setting/ports，持锁抓取会死锁，
        // 且网络等待期间不该挡住其他请求
        match fetch_subscription_routed(&app, &text).await {
            Ok((body, userinfo)) => {
                let (nodes, skipped) = parse_subscription_report(&body, &text);
                if nodes.is_empty() {
                    return fail(format!("订阅里没有可解析的节点（跳过 {} 条：{}）", skipped.len(), skipped.first().cloned().unwrap_or_default()));
                }
                let mut st = app.state.lock().await;
                // 已有订阅按其过滤设置处理；新订阅无过滤（去重照常）
                let (inc, exc) = st
                    .subscriptions
                    .iter()
                    .find(|s| s.address == text)
                    .map(|s| (s.filter_include.clone(), s.filter_exclude.clone()))
                    .unwrap_or_default();
                let (nodes, deduped, filtered) = match prepare_subscription_nodes(nodes, &inc, &exc) {
                    Ok(v) => v,
                    Err(e) => return fail(e),
                };
                let n = nodes.len();
                if let Some(existing) = st.subscriptions.iter_mut().find(|s| s.address == text) {
                    existing.servers = nodes;
                    existing.status = "updated".into();
                    existing.updated_at = now_secs();
                    if !userinfo.is_empty() {
                        existing.info = userinfo;
                    }
                } else {
                    st.subscriptions.push(Subscription { address: text.clone(), remarks: String::new(), servers: nodes, status: "updated".into(), info: userinfo, auto_select: false, updated_at: now_secs(), ..Default::default() });
                }
                let cleaned = st.clean_bogus_subscription_nodes();
                let _ = save_state(&st);
                log(&app, format!("import subscription {text}: {n} nodes, {} skipped, {deduped} deduped, {filtered} filtered, {cleaned} bogus cleaned", skipped.len())).await;
                return import_response_counts(&st, n, &skipped, "subscription", cleaned, deduped, filtered);
            }
            Err(e) => return fail(format!("fetch subscription failed: {e}")),
        }
    }
    let mut st = app.state.lock().await;
    // 节点链接（可多行 / base64 / Clash YAML / sing-box JSON 都走订阅解析器，单条失败跳过并报告）
    let (nodes, skipped) = parse_subscription_report(&text, "");
    if nodes.is_empty() {
        return fail(format!("没有可解析的节点链接（vmess/vless/trojan/ss/socks/http/hysteria2/tuic/anytls/juicity；跳过 {} 条：{}）", skipped.len(), skipped.first().cloned().unwrap_or_default()));
    }
    let n = nodes.len();
    st.servers.extend(nodes);
    let _ = save_state(&st);
    log(&app, format!("import {n} server(s), {} skipped", skipped.len())).await;
    import_response(&st, n, &skipped, "server", 0)
}

/// 节点定位只认 locator 字符串：server:N | sub:M:N | sub:M（整条订阅）| auto:...
#[derive(Deserialize)]
struct LocatorBody {
    #[serde(default)]
    locator: String,
}

async fn post_connect(AxState(app): AxState<Shared>, Json(w): Json<LocatorBody>) -> Response {
    let loc = w.locator;
    let mut st = app.state.lock().await;
    if loc.starts_with("auto:") {
        if st.auto_label(&loc).is_none() {
            return fail(format!("自动组不存在 {loc}"));
        }
        if st.auto_candidates(&loc).is_empty() {
            return fail("自动组没有可用节点：先对该组做一次真测速".to_string());
        }
    } else if let Err(e) = st.resolve(&loc) {
        return fail(e.to_string());
    }
    st.connected = Some(loc.clone());
    let _ = save_state(&st);
    drop(st);
    log(&app, format!("connected {loc}")).await;
    // 已在运行则以新节点重载
    if core_running(&app).await {
        if let Err(e) = start_core(&app).await {
            return fail(e);
        }
    }
    get_state(AxState(app)).await
}

async fn delete_connect(AxState(app): AxState<Shared>) -> Response {
    let mut st = app.state.lock().await;
    st.connected = None;
    let _ = save_state(&st);
    drop(st);
    stop_core(&app, true).await;
    get_state(AxState(app)).await
}

async fn delete_nodes(AxState(app): AxState<Shared>, Json(w): Json<LocatorBody>) -> Response {
    // 删除一个节点或订阅：locator = server:N | sub:M:N | sub:M（整条订阅）
    let loc = w.locator;
    let mut st = app.state.lock().await;
    let parts: Vec<&str> = loc.split(':').collect();
    match parts.as_slice() {
        ["server", id] => {
            let i: usize = id.parse().unwrap_or(0);
            if i >= 1 && i <= st.servers.len() {
                st.servers.remove(i - 1);
            }
        }
        ["sub", sid] => {
            let i: usize = sid.parse().unwrap_or(0);
            if i >= 1 && i <= st.subscriptions.len() {
                st.subscriptions.remove(i - 1);
            }
        }
        ["sub", sid, id] => {
            let (s, i): (usize, usize) = (sid.parse().unwrap_or(0), id.parse().unwrap_or(0));
            if let Some(sub) = st.subscriptions.get_mut(s.wrapping_sub(1)) {
                if i >= 1 && i <= sub.servers.len() {
                    sub.servers.remove(i - 1);
                }
            }
        }
        _ => return fail(format!("bad locator {loc}")),
    }
    if st.connected.as_deref() == Some(loc.as_str()) || st.connected.as_deref() == Some(format!("auto:{loc}").as_str()) {
        st.connected = None;
    }
    let _ = save_state(&st);
    ok(state_value(&st, false))
}

#[derive(Deserialize)]
struct RenameBody {
    #[serde(default)]
    locator: String,
    #[serde(default, rename = "subscriptionId")]
    subscription_id: Option<usize>,
    #[serde(default)]
    name: String,
}

/// 改名：手动节点（server:N）改 Node.name；订阅（subscriptionId 或 locator sub:M）改 remarks。
/// 订阅节点（sub:M:N）不允许改名——下次订阅更新会被机场下发的名字覆盖，改了也白改。
fn rename_in_state(st: &mut State, locator: &str, subscription_id: Option<usize>, name: &str) -> Result<(), String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("名称不能为空".into());
    }
    let rename_sub = |st: &mut State, id: usize| -> Result<(), String> {
        let sub = st.subscriptions.get_mut(id.wrapping_sub(1)).filter(|_| id >= 1).ok_or_else(|| format!("subscription {id} not found"))?;
        sub.remarks = name.to_string();
        Ok(())
    };
    if let Some(id) = subscription_id {
        return rename_sub(st, id);
    }
    let parts: Vec<&str> = locator.split(':').collect();
    match parts.as_slice() {
        ["server", id] => {
            let i: usize = id.parse().map_err(|_| format!("bad locator {locator}"))?;
            let node = st.servers.get_mut(i.wrapping_sub(1)).filter(|_| i >= 1).ok_or_else(|| format!("server {i} not found"))?;
            node.name = name.to_string();
            Ok(())
        }
        ["sub", sid] => {
            let i: usize = sid.parse().map_err(|_| format!("bad locator {locator}"))?;
            rename_sub(st, i)
        }
        ["sub", _, _] => Err("订阅节点不能改名：下次更新订阅时会被机场下发的名字覆盖".into()),
        _ => Err(format!("bad locator {locator}")),
    }
}

async fn put_rename(AxState(app): AxState<Shared>, Json(b): Json<RenameBody>) -> Response {
    let mut st = app.state.lock().await;
    if let Err(e) = rename_in_state(&mut st, &b.locator, b.subscription_id, &b.name) {
        return fail(e);
    }
    let _ = save_state(&st);
    ok(state_value(&st, false))
}

#[derive(Deserialize)]
struct GroupBody {
    #[serde(default)]
    action: String,
    #[serde(default)]
    index: usize,
    #[serde(default)]
    name: String,
    #[serde(default)]
    locator: String,
    #[serde(default)]
    group: String,
}

/// 手动分组：create / rename / delete / move（state.group_op 校验与执行）
async fn post_groups(AxState(app): AxState<Shared>, Json(b): Json<GroupBody>) -> Response {
    let mut st = app.state.lock().await;
    if let Err(e) = st.group_op(&b.action, b.index, &b.name, &b.locator, &b.group) {
        return fail(e);
    }
    let _ = save_state(&st);
    ok(state_value(&st, false))
}

// ---------- 核心启停 ----------
fn find_in_path(name: &str) -> Option<PathBuf> {
    // 注意：不能用裸相对路径 exists() 判断——那查的是进程当前目录，
    // 会误报存在而 spawn 时按 PATH 找不到（实测踩过）
    // 打包安装时核心与 hapfq 二进制同目录（/usr/local/hapfq）：
    // 数据目录优先（用户自更新的核心赢），其次 exe 同目录，最后系统目录与 PATH
    let mut dirs = vec![data_dir()];
    if let Some(d) = exe_dir() {
        dirs.push(d);
    }
    dirs.push(PathBuf::from("/usr/local/bin"));
    dirs.push(PathBuf::from("/usr/bin"));
    if let Ok(path) = std::env::var("PATH") {
        dirs.extend(std::env::split_paths(&path));
    }
    for dir in &dirs {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

/// hapfq 二进制所在目录（打包安装的随附核心/规则集与二进制同目录）
fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf()))
}

/// 用户主目录
fn home_dir() -> String {
    std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).unwrap_or_default()
}

/// 核心二进制文件名（Windows 带 .exe）
fn core_bin_name(name: &str) -> String {
    if cfg!(target_os = "windows") {
        format!("{name}.exe")
    } else {
        name.to_string()
    }
}

/// Windows curl 附加参数：schannel 吊销检查在吊销服务器不可达时会误杀下载
/// （CRYPT_E_REVOCATION_OFFLINE），--ssl-revoke-best-effort 只在吊销检查本身
/// 失败时放行，证书校验照常。非 Windows 为空。
fn win_curl_extra() -> Vec<String> {
    if cfg!(target_os = "windows") {
        vec!["--ssl-revoke-best-effort".into()]
    } else {
        Vec::new()
    }
}

/// Xray 核心：setting.corePath → HAPFQ_CORE → 数据目录/PATH
fn find_xray(setting: &Setting) -> Option<PathBuf> {
    if !setting.core_path.is_empty() {
        let p = PathBuf::from(&setting.core_path);
        if p.exists() {
            return Some(p);
        }
    }
    if let Ok(p) = std::env::var("HAPFQ_CORE") {
        let p = PathBuf::from(p);
        if p.exists() {
            return Some(p);
        }
    }
    find_in_path(&core_bin_name("xray"))
}

/// sing-box 核心：数据目录/PATH 中的 sing-box（HAPFQ_CORE 指向 xray，不能混用）
fn find_singbox() -> Option<PathBuf> {
    find_in_path(&core_bin_name("sing-box"))
}

fn rules_dir() -> PathBuf {
    data_dir().join("rules")
}

// ---------- sing-box 自动下载（系统 curl+tar，不加新依赖）----------
/// sing-box 资产平台名（SagerNet/sing-box release 命名）
fn singbox_platform() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Some("darwin-arm64"),
        ("macos", "x86_64") => Some("darwin-amd64"),
        ("linux", "x86_64") => Some("linux-amd64"),
        ("linux", "aarch64") => Some("linux-arm64"),
        ("windows", "x86_64") => Some("windows-amd64"),
        _ => None,
    }
}

async fn run_tool(args: &[&str], timeout: Duration) -> Result<String, String> {
    run_tool_env(args, &[], timeout).await
}

/// run_tool 的带环境变量版（Geo 校验门要用 XRAY_LOCATION_ASSET 指向待验目录）。
/// 失败信息合并 stdout+stderr 尾巴：Xray -test 的失败原因打在 stdout，
/// 只看 stderr 会把真核心校验的报错吞掉。
async fn run_tool_env(args: &[&str], envs: &[(&str, &str)], timeout: Duration) -> Result<String, String> {
    let mut cmd = tokio::process::Command::new(args[0]);
    cmd.args(&args[1..]);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = tokio::time::timeout(timeout, cmd.output())
        .await
        .map_err(|_| format!("{} 执行超时", args[0]))?
        .map_err(|e| format!("{} 执行失败: {e}", args[0]))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        // 错误只保留尾巴：curl 进度等长输出不该刷爆页面提示
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let err = match (stdout.trim(), stderr.trim()) {
            ("", e) => e.to_string(),
            (o, "") => o.to_string(),
            (o, e) => format!("{o}\n{e}"),
        };
        let tail: String = if err.chars().count() > 400 {
            let skip = err.chars().count() - 400;
            format!("…{}", err.chars().skip(skip).collect::<String>())
        } else {
            err
        };
        Err(format!("{} 退出码 {}: {}", args[0], out.status, tail))
    }
}

/// 解析 sing-box 最新稳定版 tag：跟 releases/latest 的重定向（不用 GitHub API，避开未授权限流）
/// 解析 `scutil --proxy` 输出为 curl 可用的代理 URL（SOCKS 优先，其次 HTTPS/HTTP）。
fn parse_scutil_proxy(out: &str) -> Option<String> {
    let get = |k: &str| {
        out.lines().find_map(|l| {
            let l = l.trim();
            l.strip_prefix(k).and_then(|v| v.trim().strip_prefix(':')).map(|v| v.trim().to_string())
        })
    };
    let enabled = |k: &str| get(k).as_deref() == Some("1");
    if enabled("SOCKSEnable") {
        if let (Some(h), Some(p)) = (get("SOCKSProxy"), get("SOCKSPort")) {
            if !h.is_empty() && p.parse::<u16>().is_ok() {
                return Some(format!("socks5h://{h}:{p}"));
            }
        }
    }
    for (en, host, port) in [("HTTPSEnable", "HTTPSProxy", "HTTPSPort"), ("HTTPEnable", "HTTPProxy", "HTTPPort")] {
        if enabled(en) {
            if let (Some(h), Some(p)) = (get(host), get(port)) {
                if !h.is_empty() && p.parse::<u16>().is_ok() {
                    return Some(format!("http://{h}:{p}"));
                }
            }
        }
    }
    None
}

fn is_hapfq_proxy_url(url: &str, ports: &Ports) -> bool {
    let local = url.contains("127.0.0.1") || url.contains("localhost");
    let port = url.rsplit(':').next().and_then(|p| p.parse::<u16>().ok());
    local && matches!(port, Some(p) if p == ports.socks5 || p == ports.http || p == ports.http_with_pac)
}

/// 当前系统代理（可能是用户已开的其他 VPN 的系统代理模式）。
/// 若系统代理指向 HapFQ 自己的端口但核心没运行，那是死端口，跳过。
async fn macos_system_proxy_url(app: &Shared) -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        let enable_out = run_tool(&["reg", "query", WIN_INET_KEY, "/v", "ProxyEnable"], Duration::from_secs(5)).await.ok()?;
        let server_out = run_tool(&["reg", "query", WIN_INET_KEY, "/v", "ProxyServer"], Duration::from_secs(5)).await.ok()?;
        let (enabled, server) = parse_win_proxy(&enable_out, &server_out);
        if !enabled || server.is_empty() {
            return None;
        }
        // ProxyServer 可能是 http=..;https=.. / socks=.. / 裸 host:port，取一个可用的转 URL
        let first = server.split(';').next().unwrap_or("").trim();
        let (scheme, hostport) = match first.split_once('=') {
            Some(("socks", hp)) => ("socks5h", hp),
            Some((_, hp)) => ("http", hp),
            None => ("http", first),
        };
        let url = format!("{scheme}://{hostport}");
        let ports = app.state.lock().await.ports.clone();
        if is_hapfq_proxy_url(&url, &ports) && !core_running(app).await {
            return None;
        }
        return Some(url);
    }
    if !cfg!(target_os = "macos") {
        return None;
    }
    let out = run_tool(&["scutil", "--proxy"], Duration::from_secs(5)).await.ok()?;
    let url = parse_scutil_proxy(&out)?;
    let ports = app.state.lock().await.ports.clone();
    if is_hapfq_proxy_url(&url, &ports) && !core_running(app).await {
        return None;
    }
    Some(url)
}

/// 归一化代理地址为 curl 可用 URL：无 scheme 时按 http 补（环境变量里常见裸 host:port）。
fn normalize_proxy_url(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    if raw.contains("://") {
        Some(raw.to_string())
    } else {
        Some(format!("http://{raw}"))
    }
}

/// 环境变量代理（https_proxy/http_proxy/all_proxy，大小写都认）。
/// 部署脚本与用户终端常靠它出网（如本机代理软件的端口只配在 git/cargo 环境里、
/// 没写进系统代理时），下载路线漏掉它就会在系统代理未开时只剩直连。
fn env_proxy_url() -> Option<String> {
    for key in ["https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"] {
        if let Ok(v) = std::env::var(key) {
            if let Some(url) = normalize_proxy_url(&v) {
                return Some(url);
            }
        }
    }
    None
}

/// 下载路线依次尝试：HapFQ 核心 SOCKS -> 系统代理（已有 VPN）-> 环境变量代理 -> 直连。
/// 直连 GitHub 在国内多半不通，曾让 TUN 安装卡在下载 sing-box、密码框迟迟不弹；
/// 有 HapFQ 核心时不必另开 VPN，下载直接走 HapFQ 自己的节点出口。
async fn download_proxy_attempts(app: &Shared) -> Vec<(String, Vec<String>)> {
    let mut attempts: Vec<(String, Vec<String>)> = Vec::new();
    if core_running(app).await {
        let port = app.state.lock().await.ports.socks5;
        attempts.push(("HapFQ SOCKS".into(), vec!["--proxy".into(), format!("socks5h://127.0.0.1:{port}")]));
    }
    if let Some(url) = macos_system_proxy_url(app).await {
        if !attempts.iter().any(|(_, a)| a.contains(&url)) {
            attempts.push(("系统代理".into(), vec!["--proxy".into(), url]));
        }
    }
    if let Some(url) = env_proxy_url() {
        if !attempts.iter().any(|(_, a)| a.contains(&url)) {
            attempts.push(("环境代理".into(), vec!["--proxy".into(), url]));
        }
    }
    attempts.push(("直连".into(), Vec::new()));
    attempts
}

/// 订阅抓取路线（纯函数，便于单测）。返回 (路线名, 代理 URL)，代理 URL 为 None 表示直连。
/// proxy 模式：HapFQ SOCKS（核心运行中）-> 系统代理 -> 环境代理 -> 直连；
/// direct 模式：直连 -> 系统代理 -> 环境代理（不走 HapFQ SOCKS，机场面板直连可达时更快也更稳）。
fn subscription_attempts(mode: &str, core_on: bool, socks_port: u16, sys_proxy: Option<String>, env_proxy: Option<String>) -> Vec<(String, Option<String>)> {
    let mut out: Vec<(String, Option<String>)> = Vec::new();
    let mut push = |label: &str, url: Option<String>| {
        if let Some(u) = &url {
            if out.iter().any(|(_, x)| x.as_deref() == Some(u.as_str())) {
                return;
            }
        }
        out.push((label.to_string(), url));
    };
    if mode == "direct" {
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
    out
}

/// 按 setting.proxyModeWhenSubscribe 选路线抓取订阅，逐条尝试、首个成功即返回。
/// 返回 (正文, subscription-userinfo 头)，与旧 fetch_subscription 形状一致。
async fn fetch_subscription_routed(app: &Shared, url: &str) -> Result<(String, String), String> {
    let (mode, socks_port) = {
        let st = app.state.lock().await;
        (st.setting.proxy_mode_when_subscribe.clone(), st.ports.socks5)
    };
    let attempts = subscription_attempts(&mode, core_running(app).await, socks_port, macos_system_proxy_url(app).await, env_proxy_url());
    let mut errs: Vec<String> = Vec::new();
    for (label, proxy) in attempts {
        match fetch_subscription_via(url, proxy.as_deref()).await {
            Ok(r) => {
                log(app, format!("subscription fetch via {label}: {url}")).await;
                return Ok(r);
            }
            Err(e) => errs.push(format!("{label}: {e}")),
        }
    }
    Err(errs.join("; "))
}

/// 单条路线抓取：proxy 为 None 时显式 no_proxy（reqwest 默认会读环境变量代理，
/// 直连路线必须关掉它，否则「直连」名不副实）。
async fn fetch_subscription_via(url: &str, proxy: Option<&str>) -> Result<(String, String), String> {
    let mut b = reqwest::Client::builder()
        .user_agent(concat!("hapfq/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(30));
    b = match proxy {
        Some(p) => b.proxy(reqwest::Proxy::all(p).map_err(|e| e.to_string())?),
        None => b.no_proxy(),
    };
    let client = b.build().map_err(|e| e.to_string())?;
    let resp = client.get(url).send().await.map_err(|e| e.to_string())?.error_for_status().map_err(|e| e.to_string())?;
    let userinfo = resp.headers().get("subscription-userinfo").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    Ok((resp.text().await.map_err(|e| e.to_string())?, userinfo))
}

/// 确保 sing-box 二进制就绪：本地包优先，否则分段并行+断点续传下载固定版本到数据目录。
/// 失败时给出含手动放置路径的中文错误。
/// 固定 sing-box 版本：省掉查 latest 的一次网络往返，升级时改这里即可
const SINGBOX_TAG: &str = "v1.14.9";

fn file_size(p: &std::path::Path) -> u64 {
    std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}

// ---------- 文件备份 / 原子替换（Geo 与核心更新的回滚底座）----------

/// 备份路径：dest 全名后加 .bak（geoip.dat -> geoip.dat.bak，sing-box -> sing-box.bak）
fn backup_path(dest: &std::path::Path) -> PathBuf {
    let mut s = dest.as_os_str().to_os_string();
    s.push(".bak");
    PathBuf::from(s)
}

/// staged 临时路径：dest 同目录、全名后加 .tmp-hapfq，rename 到 dest 即完成替换
fn staged_path(dest: &std::path::Path) -> PathBuf {
    let mut s = dest.as_os_str().to_os_string();
    s.push(".tmp-hapfq");
    PathBuf::from(s)
}

/// 备份 dest 到 dest.bak（覆盖旧备份）。dest 不存在或拷贝失败返回 None。
/// 先拷到临时名再 rename：拷贝中途失败（如磁盘满）不会留下截断的 .bak，
/// 否则回滚时会把半截文件当旧版恢复回去。
fn backup_file(dest: &std::path::Path) -> Option<PathBuf> {
    if !dest.exists() {
        return None;
    }
    let bak = backup_path(dest);
    let tmp = staged_path(&bak);
    if std::fs::copy(dest, &tmp).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return None;
    }
    if std::fs::rename(&tmp, &bak).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return None;
    }
    Some(bak)
}

/// 回滚 dest：有备份则把备份 rename 回 dest（消费备份文件）；
/// 无备份（更新前 dest 不存在）则删除 dest，恢复到「更新前没有这个文件」。
/// 返回回滚是否完成。
fn restore_backup(dest: &std::path::Path, bak: Option<&std::path::Path>) -> bool {
    match bak {
        Some(b) if b.exists() => {
            if std::fs::rename(b, dest).is_ok() {
                return true;
            }
            // rename 跨设备等失败时退回拷贝
            let _ = std::fs::remove_file(dest);
            std::fs::copy(b, dest).is_ok()
        }
        _ => {
            let _ = std::fs::remove_file(dest);
            !dest.exists()
        }
    }
}

/// 把 src 原子替换到 dest：先备份旧 dest，再 copy 到同目录 staged 后 rename。
/// 返回备份路径（dest 原本不存在时为 None），供失败回滚。
fn replace_with_backup(src: &std::path::Path, dest: &std::path::Path) -> Result<Option<PathBuf>, String> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {e}"))?;
    }
    let bak = backup_file(dest);
    if dest.exists() && bak.is_none() {
        return Err("旧文件备份失败".into());
    }
    let staged = staged_path(dest);
    std::fs::copy(src, &staged).map_err(|e| format!("写入失败: {e}"))?;
    std::fs::rename(&staged, dest).map_err(|e| {
        let _ = std::fs::remove_file(&staged);
        format!("写入失败: {e}")
    })?;
    Ok(bak)
}

/// 批量回滚已替换文件（逆序恢复）。
fn rollback_files(replaced: &[(PathBuf, Option<PathBuf>)]) {
    for (dest, bak) in replaced.iter().rev() {
        restore_backup(dest, bak.as_deref());
    }
}

/// 清除 macOS 隔离标记：浏览器下载的安装包解压出的二进制带 com.apple.quarantine，
/// Gatekeeper 会拦截未公证二进制执行（os error 35）。curl 下载的没有此标记，清除无副作用。
async fn strip_quarantine(path: &std::path::Path) {
    if cfg!(target_os = "macos") {
        let _ = run_tool(&["xattr", "-dr", "com.apple.quarantine", &path.to_string_lossy()], Duration::from_secs(10)).await;
    }
}

/// HEAD 拿总大小（跟重定向取最后一个 content-length）
async fn remote_size(extra: &[String], url: &str) -> Option<u64> {
    let mut args: Vec<String> = vec!["curl".into(), "-sSIL".into(), "--connect-timeout".into(), "15".into(), "--max-time".into(), "30".into()];
    args.extend(win_curl_extra());
    args.extend(extra.iter().cloned());
    args.push(url.to_string());
    let refs: Vec<&str> = args.iter().map(|a| a.as_str()).collect();
    let out = run_tool(&refs, Duration::from_secs(40)).await.ok()?;
    out.lines().rev().find_map(|l| {
        let l = l.trim().to_ascii_lowercase();
        l.strip_prefix("content-length:").and_then(|v| v.trim().parse::<u64>().ok())
    })
}

/// 单分段下载（断点续传：已下载部分保留，重试只补剩余区间）
async fn download_segment(url: String, extra: Vec<String>, seg_path: PathBuf, start: u64, end: u64) -> Result<(), String> {
    let want = end - start + 1;
    let chunk = seg_path.with_extension("chunk");
    let mut last_err = String::new();
    for _ in 0..5 {
        let cur = file_size(&seg_path);
        if cur >= want {
            return Ok(());
        }
        let range = format!("{}-{}", start + cur, end);
        let mut args: Vec<String> = vec!["curl".into(), "-sS".into(), "-fL".into(), "--connect-timeout".into(), "15".into(), "--max-time".into(), "900".into(), "--speed-time".into(), "60".into(), "--speed-limit".into(), "5120".into()];
        args.extend(win_curl_extra());
        args.extend(extra.iter().cloned());
        args.push("-r".into());
        args.push(range);
        args.push("-o".into());
        args.push(chunk.to_string_lossy().to_string());
        args.push(url.clone());
        let refs: Vec<&str> = args.iter().map(|a| a.as_str()).collect();
        match run_tool(&refs, Duration::from_secs(960)).await {
            Ok(_) => {
                let bytes = std::fs::read(&chunk).map_err(|e| format!("分段读取失败: {e}"))?;
                use std::io::Write;
                let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&seg_path).map_err(|e| format!("分段写入失败: {e}"))?;
                f.write_all(&bytes).map_err(|e| format!("分段写入失败: {e}"))?;
                let _ = std::fs::remove_file(&chunk);
            }
            Err(e) => {
                last_err = e;
                // 失败的 chunk 可能有部分数据，同样并入已下载部分
                if let Ok(bytes) = std::fs::read(&chunk) {
                    if !bytes.is_empty() {
                        use std::io::Write;
                        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&seg_path) {
                            let _ = f.write_all(&bytes);
                        }
                    }
                }
                let _ = std::fs::remove_file(&chunk);
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
    if file_size(&seg_path) >= want {
        Ok(())
    } else {
        Err(format!("分段 {start}-{end} 未下完: {last_err}"))
    }
}

/// 解压 tar 并把 sing-box 装到 target（以二进制是否存在为准，tar 非零退出不算失败）
async fn install_singbox_from_tar(app: &Shared, tar_path: &std::path::Path, ver: &str, platform: &str, target: &std::path::Path, manual: &str) -> Result<(), String> {
    let tmp_dir = data_dir().join(".singbox-dl");
    let _ = std::fs::create_dir_all(&tmp_dir);
    // Windows 自带 bsdtar 能解 zip；Unix 用 GNU tar 解 tar.gz
    let tar_result = if cfg!(target_os = "windows") {
        run_tool(&["tar", "-xf", &tar_path.to_string_lossy(), "-C", &tmp_dir.to_string_lossy()], Duration::from_secs(60)).await
    } else {
        run_tool(&["tar", "--no-same-owner", "-xzf", &tar_path.to_string_lossy(), "-C", &tmp_dir.to_string_lossy()], Duration::from_secs(60)).await
    };
    let extracted = tmp_dir.join(format!("sing-box-{ver}-{platform}")).join(core_bin_name("sing-box"));
    if !extracted.exists() {
        return Err(format!("sing-box 解压失败: {}。{manual}", tar_result.err().unwrap_or_else(|| "解压后没找到二进制".into())));
    }
    // 换前校验：新二进制必须能跑 version 且解析出版本号，否则不动 target
    // （坏包/错架构包覆盖旧版会让核心直接起不来）
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&extracted, std::fs::Permissions::from_mode(0o755));
    }
    let ext_s = extracted.to_string_lossy().to_string();
    match run_tool(&[&ext_s, "version"], Duration::from_secs(10)).await {
        Ok(out) if parse_singbox_version(&out).is_some() => {}
        Ok(_) => return Err(format!("sing-box 新二进制校验失败（version 输出无法解析），已放弃安装。{manual}")),
        Err(e) => return Err(format!("sing-box 新二进制校验失败（version 跑不起来）: {e}。{manual}")),
    }
    // staged 替换：copy 到同目录临时名 -> chmod -> 备份旧版 -> rename（旧版留 .bak 供回滚）
    let staged = staged_path(target);
    std::fs::copy(&extracted, &staged).map_err(|e| format!("sing-box 安装失败: {e}。{manual}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755));
    }
    if target.exists() && backup_file(target).is_none() {
        let _ = std::fs::remove_file(&staged);
        return Err(format!("sing-box 安装失败: 旧版备份失败。{manual}"));
    }
    std::fs::rename(&staged, target).map_err(|e| {
        let _ = std::fs::remove_file(&staged);
        format!("sing-box 安装失败: {e}。{manual}")
    })?;
    strip_quarantine(target).await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
    log(app, format!("sing-box 已安装到 {}", target.display())).await;
    Ok(())
}

async fn ensure_singbox(app: &Shared) -> Result<PathBuf, String> {
    if let Some(p) = find_singbox() {
        strip_quarantine(&p).await;
        return Ok(p);
    }
    let target = data_dir().join(core_bin_name("sing-box"));
    let platform = singbox_platform().ok_or_else(|| {
        format!("当前平台（{}/{}）没有预置的 sing-box 自动下载资产，请手动下载 sing-box 放到 {} 后重试", std::env::consts::OS, std::env::consts::ARCH, target.display())
    })?;
    let tag = SINGBOX_TAG;
    let ver = tag.trim_start_matches('v');
    let asset = format!("sing-box-{ver}-{platform}.{}", if cfg!(target_os = "windows") { "zip" } else { "tar.gz" });
    let url = format!("https://github.com/SagerNet/sing-box/releases/download/{tag}/{asset}");
    let manual = format!("可手动下载 {url}，把 {asset} 放到 ~/Downloads/HapFQ 后重试（会自动用本地包），或解压后把 {} 放到 {}", "sing-box", target.display());
    let tmp_dir = data_dir().join(".singbox-dl");
    std::fs::create_dir_all(&tmp_dir).map_err(|e| format!("创建下载目录失败: {e}。{manual}"))?;
    let tar_path = tmp_dir.join(&asset);
    // 本地安装包优先：数据目录 / Downloads/HapFQ / Downloads 里有完整包就不用联网
    let home = home_dir();
    let local_candidates = [
        data_dir().join(&asset),
        PathBuf::from(format!("{home}/Downloads/HapFQ/{asset}")),
        PathBuf::from(format!("{home}/Downloads/{asset}")),
        tar_path.clone(),
    ];
    for cand in &local_candidates {
        if file_size(cand) > 1_000_000 {
            log(app, format!("发现本地 sing-box 安装包 {}，直接安装", cand.display())).await;
            set_install_step(app, "使用本地 sing-box 安装包…").await;
            match install_singbox_from_tar(app, cand, ver, platform, &target, &manual).await {
                Ok(()) => {
                    set_install_step(app, "").await;
                    return Ok(target);
                }
                Err(e) => log(app, format!("本地包安装失败，改走网络下载: {e}")).await,
            }
        }
    }
    log(app, format!("sing-box 未找到，自动下载 {tag}（{platform}，分段并行+断点续传）…")).await;
    // 依次尝试 HapFQ SOCKS、系统代理、直连；分段文件跨路线保留续传
    let attempts = download_proxy_attempts(app).await;
    let route_names: Vec<&str> = attempts.iter().map(|(n, _)| n.as_str()).collect();
    log(app, format!("sing-box 下载路线依次尝试: {}", route_names.join(" -> "))).await;
    let seg_dir = tmp_dir.join("segs");
    let _ = std::fs::create_dir_all(&seg_dir);
    let mut total: Option<u64> = None;
    let mut last_err = String::new();
    let mut downloaded = false;
    for (label, extra) in &attempts {
        set_install_step(app, format!("下载 sing-box（{label}）…")).await;
        if total.is_none() {
            total = remote_size(extra, &url).await;
        }
        let result: Result<(), String> = match total {
            Some(total_bytes) if total_bytes > 0 => {
                // 6 分段并行
                let nseg: u64 = 6;
                let seg_len = total_bytes.div_ceil(nseg);
                let mut handles = Vec::new();
                let mut seg_paths = Vec::new();
                for i in 0..nseg {
                    let start = i * seg_len;
                    if start >= total_bytes {
                        break;
                    }
                    let end = ((i + 1) * seg_len).min(total_bytes) - 1;
                    let seg_path = seg_dir.join(format!("seg{i}.part"));
                    seg_paths.push(seg_path.clone());
                    handles.push(tokio::spawn(download_segment(url.clone(), extra.clone(), seg_path, start, end)));
                }
                // 进度上报
                let done_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                let progress = {
                    let app2 = app.clone();
                    let seg_paths2 = seg_paths.clone();
                    let label2 = label.clone();
                    let done2 = done_flag.clone();
                    tokio::spawn(async move {
                        while !done2.load(std::sync::atomic::Ordering::Relaxed) {
                            let got: u64 = seg_paths2.iter().map(|p| file_size(p)).sum();
                            set_install_step(&app2, format!("下载 sing-box（{label2}）{:.1}/{:.1} MB", got as f64 / 1e6, total_bytes as f64 / 1e6)).await;
                            tokio::time::sleep(Duration::from_secs(2)).await;
                        }
                    })
                };
                let mut seg_err = String::new();
                for h in handles {
                    match h.await {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => seg_err = e,
                        Err(e) => seg_err = format!("分段任务异常: {e}"),
                    }
                }
                done_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                let _ = progress.await;
                if seg_err.is_empty() {
                    // 拼接分段
                    let concat = (|| -> Result<(), String> {
                        use std::io::Write;
                        let mut out = std::fs::File::create(&tar_path).map_err(|e| format!("拼接失败: {e}"))?;
                        for p in &seg_paths {
                            let bytes = std::fs::read(p).map_err(|e| format!("读取分段失败: {e}"))?;
                            out.write_all(&bytes).map_err(|e| format!("拼接失败: {e}"))?;
                        }
                        Ok(())
                    })();
                    match concat {
                        Ok(()) if file_size(&tar_path) == total_bytes => Ok(()),
                        Ok(()) => Err("拼接后大小不符".into()),
                        Err(e) => Err(e),
                    }
                } else {
                    Err(seg_err)
                }
            }
            _ => {
                // 拿不到总大小：单流断点续传
                let mut args: Vec<String> = vec!["curl".into(), "-sS".into(), "-fL".into(), "-C".into(), "-".into(), "--connect-timeout".into(), "15".into(), "--max-time".into(), "900".into(), "--speed-time".into(), "60".into(), "--speed-limit".into(), "5120".into()];
                args.extend(win_curl_extra());
                args.extend(extra.iter().cloned());
                args.push("-o".into());
                args.push(tar_path.to_string_lossy().to_string());
                args.push(url.clone());
                let refs: Vec<&str> = args.iter().map(|a| a.as_str()).collect();
                run_tool(&refs, Duration::from_secs(960)).await.map(|_| ())
            }
        };
        match result {
            Ok(()) => {
                downloaded = true;
                log(app, format!("sing-box 下载成功（路线: {label}）")).await;
                break;
            }
            Err(e) => {
                last_err = e;
                log(app, format!("sing-box 下载尝试失败（{label}）: {last_err}（已下载部分保留，下次续传）")).await;
            }
        }
    }
    if !downloaded {
        set_install_step(app, "").await;
        return Err(format!("sing-box 下载失败: {last_err}。已下载部分已保留，再点一次安装会续传；也可以把 {asset} 放到 ~/Downloads/HapFQ 后重试。{manual}"));
    }
    install_singbox_from_tar(app, &tar_path, ver, platform, &target, &manual).await?;
    set_install_step(app, "").await;
    Ok(target)
}

/// 规则集 .srs 自动下载（缺哪个下哪个，失败只警告：生成器会降级，不引用缺失文件）。
/// geosite-gfw 上游无此文件，用 SagerNet 的 geosite-geolocation-!cn（境外域名集，语义等价）落地为 geosite-gfw.srs。
async fn ensure_rulesets(app: &Shared) {
    let dir = rules_dir();
    let _ = std::fs::create_dir_all(&dir);
    let jobs: [(&str, &str); 3] = [
        ("geosite-cn.srs", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs"),
        ("geoip-cn.srs", "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs"),
        ("geosite-gfw.srs", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-%21cn.srs"),
    ];
    // 下载路线：核心运行中先经 HapFQ SOCKS（直连 raw.githubusercontent.com 在国内常卡满超时，
    // 三个规则集串行直连能让 TUN 开启干等几分钟），失败再直连；单次上限压到 25 秒。
    // 部署包已自带 rules/*.srs 兜底（deploy 脚本拷入数据目录），这里只是缺失时补下载。
    let socks_port = app.state.lock().await.ports.socks5;
    let via_socks = core_running(app).await;
    for (file, url) in jobs {
        let dest = dir.join(file);
        if hapfq_core::singbox_gen::srs_file_valid(&dest) {
            continue;
        }
        // 打包安装随附规则集（exe 同目录 rules/）：先本地拷贝，免首次联网下载
        if let Some(src) = exe_dir().map(|d| d.join("rules").join(file)) {
            if hapfq_core::singbox_gen::srs_file_valid(&src) && std::fs::copy(&src, &dest).is_ok() {
                continue;
            }
        }
        if dest.exists() {
            // 残缺文件（旧版下载中断留下）必须清掉重下，否则永远被当「已有」跳过
            log(app, format!("规则集 {file} 残缺，重新下载")).await;
            let _ = std::fs::remove_file(&dest);
        }
        let dest_s = dest.to_string_lossy().to_string();
        let mut done = false;
        let mut last_err = String::new();
        if via_socks {
            let proxy = format!("127.0.0.1:{socks_port}");
            let mut cargs: Vec<String> = vec!["curl".into(), "-fL".into(), "--socks5-hostname".into(), proxy.clone(), "--max-time".into(), "25".into(), "-o".into(), dest_s.clone(), url.to_string()];
            cargs.extend(win_curl_extra());
            let crefs: Vec<&str> = cargs.iter().map(|a| a.as_str()).collect();
            match run_tool(&crefs, Duration::from_secs(35)).await {
                Ok(_) => done = true,
                Err(e) => last_err = e,
            }
        }
        if !done {
            let mut cargs: Vec<String> = vec!["curl".into(), "-fL".into(), "--max-time".into(), "25".into(), "-o".into(), dest_s.clone(), url.to_string()];
            cargs.extend(win_curl_extra());
            let crefs: Vec<&str> = cargs.iter().map(|a| a.as_str()).collect();
            match run_tool(&crefs, Duration::from_secs(35)).await {
                Ok(_) => done = true,
                Err(e) => last_err = e,
            }
        }
        if done {
            log(app, format!("规则集 {file} 已下载")).await;
        } else {
            let _ = std::fs::remove_file(&dest);
            log(app, format!("warning: 规则集 {file} 下载失败（{last_err}），规则口将降级运行；可手动下载 {url} 放到 {}", dest.display())).await;
        }
    }
}

/// 用系统 openssl 抓对端证书 SHA256 指纹（Mac 自带 LibreSSL 的 s_client/x509 均支持）
async fn fetch_cert_pin(node: &hapfq_core::Node) -> Option<String> {
    let sni = if node.sni.is_empty() { node.address.clone() } else { node.sni.clone() };
    let target = format!("{}:{}", node.address, node.port);
    let out = tokio::time::timeout(
        Duration::from_secs(8),
        tokio::process::Command::new("openssl")
            .args(["s_client", "-connect", &target, "-servername", &sni, "-showcerts"])
            .stdin(std::process::Stdio::null())
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let start = text.find("-----BEGIN CERTIFICATE-----")?;
    let end = text[start..].find("-----END CERTIFICATE-----")? + start + "-----END CERTIFICATE-----".len();
    let pem = &text[start..end];
    let mut child = tokio::process::Command::new("openssl")
        .args(["x509", "-fingerprint", "-sha256", "-noout"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .ok()?;
    use tokio::io::AsyncWriteExt;
    child.stdin.take()?.write_all(pem.as_bytes()).await.ok()?;
    let out2 = child.wait_with_output().await.ok()?;
    let fp = String::from_utf8_lossy(&out2.stdout);
    let hex: String = fp.split('=').nth(1)?.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() == 64 { Some(hex.to_lowercase()) } else { None }
}

/// skip-cert-verify 节点：抓证书指纹并回写到状态里的对应节点（后续启动/测速复用）
async fn ensure_pin(app: &Shared, locator: &str, node: &mut hapfq_core::Node) {
    if !(node.allow_insecure && node.tls && node.security != "reality" && node.cert_pin.is_empty()) {
        return;
    }
    match fetch_cert_pin(node).await {
        Some(pin) => {
            node.cert_pin = pin.clone();
            let mut st = app.state.lock().await;
            let parts: Vec<&str> = locator.split(':').collect();
            match parts.as_slice() {
                ["server", id] => {
                    if let Ok(i) = id.parse::<usize>() {
                        if let Some(n) = st.servers.get_mut(i.wrapping_sub(1)) { n.cert_pin = pin; }
                    }
                }
                ["sub", sid, id] => {
                    if let (Ok(si), Ok(i)) = (sid.parse::<usize>(), id.parse::<usize>()) {
                        if let Some(n) = st.subscriptions.get_mut(si.wrapping_sub(1)).and_then(|s| s.servers.get_mut(i.wrapping_sub(1))) { n.cert_pin = pin; }
                    }
                }
                _ => {}
            }
            let _ = save_state(&st);
            log(app, format!("cert pinned for {} (skip-cert-verify node)", node.name)).await;
        }
        None => {
            log(app, format!("warning: {} 需要 skip-cert-verify 但证书指纹抓取失败，将按正常校验连接，自签证书节点可能握手失败", node.name)).await;
        }
    }
}

/// 核心是否在运行：TUN 原生模式下核心在特权 helper 里，问 helper；否则看 CoreManager。
async fn core_running(app: &Shared) -> bool {
    if *app.tun_native.lock().await {
        return tokio::task::spawn_blocking(helper::status).await.ok().flatten().unwrap_or(false);
    }
    app.core.lock().await.as_mut().map(|c| c.running()).unwrap_or(false)
}

async fn helper_call<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    tokio::task::spawn_blocking(f).await.ok()
}

/// TUN 自检失败的回滚：停 TUN（路由恢复）、把 tun_enabled 持久化关掉、记日志。
/// 调用方负责决定核心去留（链式保留 Xray 走 socks；原生需重启非 TUN 核心）。
/// 经 helper 启动 TUN sing-box；若被 Gatekeeper 拦截（隔离标记），自动清除标记、
/// 重装辅助服务（会弹管理员密码框）后重试一次，用户不用去系统设置里点「仍要打开」
async fn helper_start_tun(app: &Shared, cfg: serde_json::Value) -> Result<(), String> {
    let cfg_first = cfg.clone();
    let first = helper_call(move || helper::start(cfg_first)).await.ok_or_else(|| "辅助服务无响应".to_string()).and_then(|r| r);
    match first {
        Ok(()) => Ok(()),
        Err(e) => {
            // Gatekeeper 自动修复只对 macOS 有意义；其他错误直接透传
            let gatekeeper = cfg!(target_os = "macos")
                && (e.contains("os error 35") || e.contains("Gatekeeper") || e.contains("安全策略") || e.contains("Resource temporarily unavailable"));
            if !gatekeeper {
                return Err(e);
            }
            log(app, "TUN 启动被 macOS 安全策略拦截：清除 sing-box 隔离标记并重装辅助服务后重试".into()).await;
            if let Some(sb) = find_singbox() {
                strip_quarantine(&sb).await;
            }
            install_helper(app).await.map_err(|ie| format!("{e}；自动重装辅助服务失败: {ie}"))?;
            helper_call(move || helper::start(cfg)).await.ok_or_else(|| "辅助服务无响应".to_string()).and_then(|r| r)
        }
    }
}

async fn tun_rollback(app: &Shared, reason: &str) {
    let _ = helper_call(helper::stop).await;
    *app.tun_native.lock().await = false;
    {
        let mut st = app.state.lock().await;
        st.tun_enabled = false;
        let _ = save_state(&st);
    }
    log(app, format!("warning: TUN 已回滚关闭（{reason}），核心保持 socks 模式可用")).await;
}

/// start_core 入口：标记进行中（巡检跳过），失败时统一回滚系统代理，
/// 避免旧核已停、新核失败后系统代理还指向死端口（重启/切节点/订阅重载同理）
async fn start_core(app: &Shared) -> Result<(), String> {
    *app.starting.lock().await += 1;
    let result = start_core_inner(app).await;
    *app.starting.lock().await -= 1;
    if result.is_err() {
        rollback_sysproxy_if_down(app).await;
    }
    result
}

async fn start_core_inner(app: &Shared) -> Result<(), String> {
    // 旧 TUN 先停：路由恢复后再重配，避免新旧两套路由叠加
    if helper_call(helper::status).await.flatten().unwrap_or(false) {
        let _ = helper_call(helper::stop).await;
    }
    *app.tun_native.lock().await = false;
    let (candidates, node, locator, setting, ports, rules_text, tun_enabled) = {
        let st = app.state.lock().await;
        let locator = st.connected.clone().unwrap_or_default();
        if locator.starts_with("auto:") {
            let cands = st.auto_candidates(&locator);
            if cands.is_empty() {
                return Err("自动组没有可用节点：先对该组做一次真测速".into());
            }
            let first = cands[0].1.clone();
            (cands, first, locator, st.setting.clone(), st.ports.clone(), st.rules_text.clone(), st.tun_enabled)
        } else {
            let node = st.connected_node().ok_or_else(|| "no connected node: connect a node first".to_string())?;
            (vec![(locator.clone(), node.clone())], node, locator, st.setting.clone(), st.ports.clone(), st.rules_text.clone(), st.tun_enabled)
        }
    };
    let rules = parse_rules(&rules_text)?;
    let ext_outbounds = parse_ext_outbounds(&rules_text)?;
    let auto = locator.starts_with("auto:");
    if auto {
        log(app, format!("auto group {locator}: {} candidates, fastest {}", candidates.len(), node.name)).await;
    }
    if node.protocol == Protocol::Juicity {
        return Err("juicity 协议暂不支持（Xray 与 sing-box 均未接入），请换其他节点".into());
    }
    if tun_enabled && !helper_call(helper::installed).await.unwrap_or(false) {
        return Err("TUN 辅助服务未安装：点页面「安装 TUN 辅助服务」后重试".into());
    }
    std::fs::create_dir_all(data_dir()).map_err(|e| e.to_string())?;
    let node_name = node.name.clone();
    // 核心选择：anytls/hysteria2/tuic 走 sing-box，其余走 Xray（xhttp 只有 Xray 支持）
    let singbox_family = node.uses_singbox();
    let (cfg_path, core_path) = if singbox_family {
        let core_path = ensure_singbox(app).await?;
        ensure_rulesets(app).await;
        // sing-box 路径不做证书钉扎：tls.insecure 原生支持 skip-cert-verify
        let cfg = if auto {
            let nodes: Vec<Node> = candidates.iter().map(|(_, n)| n.clone()).collect();
            generate_singbox_auto(&nodes, &setting, &ports, &rules_dir(), &rules, &ext_outbounds).map_err(|e| e.to_string())?
        } else {
            generate_singbox(&node, &setting, &ports, &rules_dir(), &rules, &ext_outbounds).map_err(|e| e.to_string())?
        };
        let cfg_path = data_dir().join("singbox.json");
        if tun_enabled {
            // TUN 原生模式：整套 sing-box 配置（含 TUN 入站）交给特权 helper 以 root 运行
            let cfg = add_tun_inbound(cfg, &setting, &rules_dir(), &rules);
            std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).map_err(|e| e.to_string())?;
            // helper 启动失败（如 TUN 设备创建被拒）不能把核心留在停机状态：
            // 回滚 TUN 并以非 TUN 模式重启核心，socks 照常可用
            match helper_start_tun(app, cfg).await {
                Ok(()) => {}
                Err(e) => {
                    tun_rollback(app, &format!("TUN 启动失败: {e}")).await;
                    return Box::pin(start_core(app)).await;
                }
            }
            *app.tun_native.lock().await = true;
            let deadline = std::time::Instant::now() + Duration::from_secs(8);
            loop {
                if tokio::net::TcpStream::connect(("127.0.0.1", ports.socks5)).await.is_ok() {
                    break;
                }
                if std::time::Instant::now() > deadline {
                    tun_rollback(app, &format!("TUN 核心 socks 端口 {} 8 秒内未就绪", ports.socks5)).await;
                    return Box::pin(start_core(app)).await;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            // TUN 自检：先经 socks 确认节点本身通，再直连确认 TUN 真的在捕获流量。
            // 任一失败都回滚 TUN 并以非 TUN 模式重启核心——宁可退回 socks，也不留断网的 TUN。
            let probe_url = setting.node_probe_url.clone();
            let socks_ok = hapfq_core::speedtest::probe_url_retries(Some(ports.socks5), &probe_url, Duration::from_secs(5), 3, Duration::from_secs(1)).await;
            let tun_ok = socks_ok
                && hapfq_core::speedtest::probe_tun_traffic(&probe_url, Duration::from_secs(5)).await;
            if !tun_ok {
                let reason = if socks_ok { "TUN 流量自检未通过" } else { "节点经 socks 探测不通" };
                tun_rollback(app, reason).await;
                return Box::pin(start_core(app)).await;
            }
            log(app, "TUN self-check passed (traffic captured)".into()).await;
            log(app, format!("core started (TUN native): {} via sing-box helper (socks {})", node_name, ports.socks5)).await;
            traffic_set_source(app, TrafficSource::Singbox, None, CLASH_API_PORT).await;
            return Ok(());
        }
        std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).map_err(|e| e.to_string())?;
        (cfg_path, core_path)
    } else {
        let cfg = if auto {
            let mut nodes: Vec<Node> = Vec::new();
            for (cloc, n) in &candidates {
                let mut n = n.clone();
                ensure_pin(app, cloc, &mut n).await;
                nodes.push(n);
            }
            generate_xray_auto(&nodes, &setting, &ports, &rules, &ext_outbounds).map_err(|e| e.to_string())?
        } else {
            let mut node = node;
            ensure_pin(app, &locator, &mut node).await;
            generate_xray(&node, &setting, &ports, &rules, &ext_outbounds).map_err(|e| e.to_string())?
        };
        let cfg_path = data_dir().join("core.json");
        std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).map_err(|e| e.to_string())?;
        let core_path = find_xray(&setting).ok_or_else(|| {
            format!("core binary not found (looked for xray). Config written to {}. Put xray next to the daemon or set setting.corePath.", cfg_path.display())
        })?;
        (cfg_path, core_path)
    };
    // 先停旧核再起新核：否则新核 bind 20170 失败，而等待循环连上旧核误报成功，旧核成孤儿占着端口
    if let Some(mut old) = app.core.lock().await.take() {
        old.stop().await;
    }
    let mut mgr = CoreManager::new(&core_path, &cfg_path);
    mgr.start().await.map_err(|e| e.to_string())?;
    // 等端口就绪；核心若提前退出，立刻带 core.log 尾巴报错（不再假装运行中）
    let deadline = std::time::Instant::now() + Duration::from_secs(8);
    loop {
        if tokio::net::TcpStream::connect(("127.0.0.1", ports.socks5)).await.is_ok() {
            break;
        }
        if !mgr.running() {
            let tail = mgr.log_tail(20);
            return Err(format!("core exited during startup. core.log tail:\n{tail}"));
        }
        if std::time::Instant::now() > deadline {
            let tail = mgr.log_tail(20);
            return Err(format!("socks port {} not ready in 8s. core.log tail:\n{tail}", ports.socks5));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    *app.core.lock().await = Some(mgr);
    // 流量采集源：Xray 家族（含 TUN 链式，流量经 Xray socks 入站）走 StatsService；sing-box 家族走 clash_api
    if singbox_family {
        traffic_set_source(app, TrafficSource::Singbox, None, CLASH_API_PORT).await;
    } else {
        traffic_set_source(app, TrafficSource::Xray, Some(core_path.clone()), stats_api_port(&ports)).await;
    }
    if tun_enabled {
        // 先经 socks 确认节点本身通：节点不通时开 TUN 只会把全机流量送进死路，
        // 直接跳过 TUN、保留 socks 模式，原因记日志
        let probe_url = setting.node_probe_url.clone();
        let socks_ok = hapfq_core::speedtest::probe_url_retries(Some(ports.socks5), &probe_url, Duration::from_secs(5), 3, Duration::from_secs(1)).await;
        if !socks_ok {
            tun_rollback(app, "节点经 socks 探测不通，未开启 TUN").await;
        } else {
        // TUN 链式模式：sing-box（root）捕获全机流量，分流后经本地 SOCKS 交给 Xray；
        // 节点服务器地址必须直连排除，否则 Xray 拨节点会被 TUN 捕获形成环路
        ensure_rulesets(app).await;
        let mut cidrs: Vec<String> = Vec::new();
        let mut domains: Vec<String> = Vec::new();
        // 节点域名 -> 启动前解析快照：TUN 的 DNS 用它预置应答，不依赖 dns-local 当场解析
        // （个别节点域名经 223.5.5.5 会 NXDOMAIN，Xray 重连时整链断，2026-12-15 Mac 实测）
        let mut node_hosts: Vec<(String, Vec<String>)> = Vec::new();
        for (_, n) in &candidates {
            if n.address.parse::<std::net::IpAddr>().is_ok() {
                let ip = n.address.clone();
                cidrs.push(if ip.contains(':') { format!("{ip}/128") } else { format!("{ip}/32") });
            } else {
                domains.push(n.address.clone());
                if let Ok(addrs) = tokio::net::lookup_host((n.address.as_str(), n.port)).await {
                    let mut ips: Vec<String> = Vec::new();
                    for a in addrs {
                        let ip = a.ip();
                        cidrs.push(if ip.is_ipv6() { format!("{ip}/128") } else { format!("{ip}/32") });
                        ips.push(ip.to_string());
                    }
                    ips.sort();
                    ips.dedup();
                    if !ips.is_empty() {
                        node_hosts.push((n.address.clone(), ips));
                    }
                }
            }
        }
        cidrs.sort();
        cidrs.dedup();
        domains.sort();
        domains.dedup();
        let chain = generate_singbox_tun_chain(&setting, ports.socks5, &cidrs, &domains, &node_hosts, &rules_dir(), &rules, &ext_outbounds);
        match helper_start_tun(app, chain).await {
            Ok(()) => {
                // TUN 自检：守护进程直连探测（流量应被 TUN 捕获经节点出去）。
                // 失败就回滚 TUN、保留 Xray 的 socks 模式，不留断网状态。
                let tun_ok = hapfq_core::speedtest::probe_tun_traffic(&probe_url, Duration::from_secs(5)).await;
                if tun_ok {
                    log(app, format!("TUN chain started ({} node IPs excluded), self-check passed", cidrs.len())).await;
                } else {
                    tun_rollback(app, "TUN 流量自检未通过").await;
                }
            }
            Err(e) => {
                tun_rollback(app, &format!("TUN 启动失败: {e}")).await;
            }
        }
        }
    }
    log(app, format!("core started: {} via {} (socks {})", node_name, core_path.display(), ports.socks5)).await;
    Ok(())
}

/// 同步关系统代理并清状态（停机时用，不能等后台任务）
async fn turn_off_sysproxy_now(app: &Shared) {
    let (state_on, ports) = {
        let st = app.state.lock().await;
        (st.sys_proxy_on, st.ports.clone())
    };
    let sys_on = state_on;
    if !sys_on {
        return;
    }
    match set_system_proxy(false, "global", &ports).await {
        Ok(()) => {
            let mut st = app.state.lock().await;
            st.sys_proxy_on = false;
            let _ = save_state(&st);
            drop(st);
            log(app, "system proxy turned off".into()).await;
        }
        Err(e) => log(app, format!("warning: 关闭系统代理失败: {e}")).await,
    }
}

/// 后台关系统代理：管理员密码框可能要等用户点，不能堵住当前响应
fn turn_off_sysproxy_bg(app: &Shared) {
    let app2 = app.clone();
    tokio::spawn(async move {
        turn_off_sysproxy_now(&app2).await;
    });
}

/// 系统代理回滚判定：系统代理开着但核心不在跑 -> 必须关（防全机指向死端口）
fn sysproxy_needs_rollback(sys_on: bool, core_running: bool) -> bool {
    sys_on && !core_running
}

/// 启动失败/核心死亡后统一回滚：核心不在跑时关系统代理
async fn rollback_sysproxy_if_down(app: &Shared) {
    let sys_on = app.state.lock().await.sys_proxy_on;
    if sysproxy_needs_rollback(sys_on, core_running(app).await) {
        log(app, "核心未运行，自动关系统代理防断网".into()).await;
        turn_off_sysproxy_bg(app);
    }
}

/// 停核心。clear_tun_pref=true 时连 TUN 开关一并关掉（用户点「停止」的语义：
/// 全关，与系统代理停核自动关一致）；TUN 开关切换引起的内部重启传 false 保留新值。
async fn stop_core(app: &Shared, clear_tun_pref: bool) {
    // TUN 先停（sing-box 退出时恢复路由），再停核心
    if helper_call(helper::status).await.flatten().unwrap_or(false) {
        match helper_call(helper::stop).await {
            Some(Ok(())) => log(app, "TUN stopped (routes restored)".into()).await,
            Some(Err(e)) => log(app, format!("warning: TUN 停止失败: {e}")).await,
            None => log(app, "warning: TUN 停止无响应".into()).await,
        }
    }
    *app.tun_native.lock().await = false;
    if clear_tun_pref {
        let mut st = app.state.lock().await;
        if st.tun_enabled {
            st.tun_enabled = false;
            let _ = save_state(&st);
            drop(st);
            log(app, "TUN 开关已随核心停止关闭".into()).await;
        }
    }
    if let Some(mut c) = app.core.lock().await.take() {
        c.stop().await;
    }
    // 流量：本次运行量并入历史总量落盘
    app.traffic.lock().await.merge_and_clear();
    log(app, "core stopped".into()).await;
    // 系统代理是我们打开的：核心停了必须关掉，否则全机流量指向死端口断网（后台关，不堵响应）
    turn_off_sysproxy_bg(app);
}

async fn post_core(AxState(app): AxState<Shared>) -> Response {
    match start_core(&app).await {
        Ok(()) => get_state(AxState(app)).await,
        Err(e) => fail(e),
    }
}
async fn delete_core(AxState(app): AxState<Shared>) -> Response {
    stop_core(&app, true).await;
    get_state(AxState(app)).await
}

// ---------- 测速 ----------
#[derive(Deserialize)]
struct LatencyQuery {
    #[serde(default)]
    locator: String,
    #[serde(default)]
    all: String,
    /// tcp（默认）| http（真测速）
    #[serde(default)]
    method: String,
    /// 只测某条订阅（1 起）；与 all/locator 三选一
    #[serde(default)]
    sub: String,
}

async fn get_latency(AxState(app): AxState<Shared>, Query(q): Query<LatencyQuery>) -> Response {
    let method = if q.method == "http" { "http" } else { "tcp" };
    // 先收集目标并释放锁，测速期间不阻塞其他请求
    let (targets, setting) = {
        let st = app.state.lock().await;
        let locs: Vec<String> = if let Ok(si) = q.sub.parse::<usize>() {
            match st.subscriptions.get(si.wrapping_sub(1)) {
                Some(s) => (1..=s.servers.len()).map(|i| format!("sub:{si}:{i}")).collect(),
                None => return fail("subscription not found"),
            }
        } else if q.all == "1" {
            let mut v: Vec<String> = (1..=st.servers.len()).map(|i| format!("server:{i}")).collect();
            for (si, s) in st.subscriptions.iter().enumerate() {
                v.extend((1..=s.servers.len()).map(|i| format!("sub:{}:{}", si + 1, i)));
            }
            v
        } else if !q.locator.is_empty() {
            vec![q.locator.clone()]
        } else {
            return fail("locator or all=1 required");
        };
        let targets: Vec<(String, hapfq_core::Node)> = locs.into_iter().filter_map(|l| st.resolve(&l).ok().map(|n| (l, n))).collect();
        (targets, st.setting.clone())
    };
    let mut results = Vec::new();
    if method == "tcp" {
        let mut st = app.state.lock().await;
        for (loc, node) in &targets {
            let lat = match hapfq_core::speedtest::tcping(node, Duration::from_secs(5)).await {
                Ok(d) => format!("{}ms", d.as_millis()),
                Err(_) => "timeout".to_string(),
            };
            st.latencies.insert(loc.clone(), lat.clone());
            results.push(json!({"locator": loc, "latency": lat}));
        }
        let _ = save_state(&st);
    } else {
        // 真测速：并发 4 个临时核心实例，经节点发 HTTP 请求计时；按协议选核心（sing-box 节点走 sing-box）
        let xray_path = find_xray(&setting);
        let singbox_path = if targets.iter().any(|(_, n)| n.uses_singbox()) {
            match ensure_singbox(&app).await {
                Ok(p) => Some(p),
                Err(e) => {
                    log(&app, format!("warning: 真测速需要 sing-box 但就绪失败: {e}")).await;
                    None
                }
            }
        } else {
            None
        };
        if xray_path.is_none() && singbox_path.is_none() {
            return fail("core binary not found (looked for xray/sing-box)");
        }
        let test_url = if setting.node_probe_url.is_empty() { "https://www.google.com/generate_204".to_string() } else { setting.node_probe_url.clone() };
        let sem = Arc::new(tokio::sync::Semaphore::new(4));
        let mut handles = Vec::new();
        for (loc, node) in targets {
            let sem = sem.clone();
            let xray_path = xray_path.clone();
            let singbox_path = singbox_path.clone();
            let test_url = test_url.clone();
            let app2 = app.clone();
            handles.push(tokio::spawn(async move {
                let _permit = sem.acquire().await.ok();
                let mut node = node;
                let ping = if node.uses_singbox() {
                    match &singbox_path {
                        Some(p) => hapfq_core::speedtest::http_ping_singbox(&node, p, &test_url, Duration::from_secs(8)).await,
                        None => Err(anyhow::anyhow!("sing-box 未就绪")),
                    }
                } else {
                    ensure_pin(&app2, &loc, &mut node).await;
                    match &xray_path {
                        Some(p) => hapfq_core::speedtest::http_ping(&node, p, &test_url, Duration::from_secs(8)).await,
                        None => Err(anyhow::anyhow!("xray 未就绪")),
                    }
                };
                let lat = match ping {
                    Ok(d) => format!("{}ms", d.as_millis()),
                    Err(e) => {
                        log(&app2, format!("http ping {loc} ({}) failed: {e}", node.name)).await;
                        "timeout".to_string()
                    }
                };
                (loc, lat)
            }));
        }
        let mut st = app.state.lock().await;
        for h in handles {
            if let Ok((loc, lat)) = h.await {
                st.http_latencies.insert(loc.clone(), lat.clone());
                results.push(json!({"locator": loc, "latency": lat}));
            }
        }
        let _ = save_state(&st);
    }
    ok(json!({"results": results, "method": method}))
}

// ---------- 设置 / 端口 / 分流规则 / 分组 ----------
async fn get_settings(AxState(app): AxState<Shared>) -> Response {
    ok(serde_json::to_value(&app.state.lock().await.setting).unwrap())
}
async fn put_settings(AxState(app): AxState<Shared>, Json(s): Json<Setting>) -> Response {
    // DNS hosts 保存前校验：写错的行号直接报给页面，不落盘坏数据
    if let Err(e) = s.dns_hosts_entries() {
        return fail(e);
    }
    let mut st = app.state.lock().await;
    st.setting = s;
    let _ = save_state(&st);
    drop(st);
    // 保存即生效：核心运行中则重启。start_core_inner 每次都重新克隆 setting 并重建
    // xray/sing-box/TUN 配置，故新字段（logLevel/mux/portSharing/tunExcludeProcesses 等）一并覆盖
    restart_if_running(&app).await;
    get_settings(AxState(app)).await
}
async fn get_ports(AxState(app): AxState<Shared>) -> Response {
    ok(serde_json::to_value(&app.state.lock().await.ports).unwrap())
}
/// 端口当前能否绑定（被其他程序占用则 false）。改端口保存前预检，
/// 避免新端口被占时核心起不来、系统代理还被改指向死端口。
fn port_free(port: u16) -> bool {
    std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
}

async fn put_ports(AxState(app): AxState<Shared>, Json(p): Json<Ports>) -> Response {
    if let Err(e) = p.validate() {
        return fail(e);
    }
    let (old, sys_on, sys_mode) = {
        let st = app.state.lock().await;
        (st.ports.clone(), st.sys_proxy_on, st.sys_proxy_mode.clone())
    };
    let running = core_running(&app).await;
    // 预检：核心在跑时现端口是自家核心占着的（重启会释放），跳过；其余新端口被占直接拒绝、不落盘
    let own = [old.socks5, old.http, old.http_with_pac];
    for (name, port) in [("SOCKS 端口", p.socks5), ("HTTP 端口", p.http), ("规则端口", p.http_with_pac)] {
        if running && own.contains(&port) {
            continue;
        }
        if !port_free(port) {
            return fail(format!("{name} {port} 已被其他程序占用，未保存。请换一个空闲端口（避开其他代理软件的端口）。"));
        }
    }
    {
        let mut st = app.state.lock().await;
        st.ports = p.clone();
        let _ = save_state(&st);
    }
    // 核心在跑则以新端口重启；重启失败回滚到原端口并恢复核心，系统代理只在核心确认运行后才重写
    if running {
        if let Err(e) = start_core(&app).await {
            {
                let mut st = app.state.lock().await;
                st.ports = old.clone();
                let _ = save_state(&st);
            }
            let restored = start_core(&app).await;
            if sys_on {
                if restored.is_ok() {
                    let mode = if sys_mode == "rule" { "rule" } else { "global" };
                    let _ = set_system_proxy(true, mode, &old).await;
                }
                // 恢复失败时 start_core 已回滚关系统代理，不再指向死端口
            }
            return fail(format!("新端口启动核心失败（{e}），已恢复原端口（socks {} http {} 规则 {}）。", old.socks5, old.http, old.http_with_pac));
        }
    }
    if sys_on {
        let mode = if sys_mode == "rule" { "rule" } else { "global" };
        match set_system_proxy(true, mode, &p).await {
            Ok(()) => log(&app, format!("ports changed: socks {} http {} rule {}; system proxy rewritten ({mode})", p.socks5, p.http, p.http_with_pac)).await,
            Err(e) => return fail(format!("端口已保存且核心已重启，但系统代理重写失败：{e}")),
        }
    } else {
        log(&app, format!("ports changed: socks {} http {} rule {}", p.socks5, p.http, p.http_with_pac)).await;
    }
    get_ports(AxState(app)).await
}
async fn get_rules(AxState(app): AxState<Shared>) -> Response {
    let (rules, mode) = {
        let st = app.state.lock().await;
        (st.rules_text.clone(), st.setting.pac_mode.clone())
    };
    let gfw = read_meta("gfwlist-meta.json");
    let geo = read_meta("geo-meta.json");
    ok(json!({
        "rules": rules,
        "mode": mode,
        "gfwlistUpdatedAt": gfw.get("updatedAt").cloned().unwrap_or(json!(0)),
        "gfwlistDomainCount": gfw.get("domainCount").cloned().unwrap_or(json!(0)),
        "geoUpdatedAt": geo.get("updatedAt").cloned().unwrap_or(json!(0)),
    }))
}
#[derive(Deserialize)]
struct RulesBody {
    rules: String,
}
async fn put_rules(AxState(app): AxState<Shared>, Json(b): Json<RulesBody>) -> Response {
    // parse_rules 的错误串含行号，直接透传给页面
    if let Err(e) = parse_rules(&b.rules) {
        return fail(e);
    }
    let mut st = app.state.lock().await;
    st.custom_rules_text = b.rules.clone();
    st.rules_text = b.rules;
    st.setting.pac_mode = "rules".into();
    let _ = save_state(&st);
    drop(st);
    restart_if_running(&app).await;
    get_rules(AxState(app)).await
}

// ---------- 分流预设 / GFWList / Geo 与核心更新（1.2.0）----------

/// 数据目录里的元数据 JSON（更新时间、域名数等）：state 之外的最小改动落点，
/// 读不到或损坏一律当空对象，页面显示「尚未更新」。
fn read_meta(name: &str) -> Value {
    std::fs::read_to_string(data_dir().join(name))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}))
}

fn write_meta(name: &str, v: &Value) {
    let _ = std::fs::create_dir_all(data_dir());
    let _ = std::fs::write(data_dir().join(name), serde_json::to_string(v).unwrap_or_default());
}

/// 通用文件下载：依次尝试 download_proxy_attempts 的路线，curl -fL 落临时文件后改名，
/// 避免半截文件被当成品。timeout_secs 为单条路线上限。
async fn download_file(app: &Shared, url: &str, dest: &std::path::Path, timeout_secs: u64) -> Result<u64, String> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {e}"))?;
    }
    let tmp = dest.with_extension("dl-tmp");
    let attempts = download_proxy_attempts(app).await;
    let mut errs: Vec<String> = Vec::new();
    for (label, extra) in &attempts {
        let mut args: Vec<String> = vec!["curl".into(), "-sS".into(), "-fL".into(), "--connect-timeout".into(), "15".into(), "--max-time".into(), timeout_secs.to_string()];
        args.extend(win_curl_extra());
        args.extend(extra.iter().cloned());
        args.push("-o".into());
        args.push(tmp.to_string_lossy().to_string());
        args.push(url.to_string());
        let refs: Vec<&str> = args.iter().map(|a| a.as_str()).collect();
        match run_tool(&refs, Duration::from_secs(timeout_secs + 30)).await {
            Ok(_) => {
                let size = file_size(&tmp);
                if size == 0 {
                    errs.push(format!("{label}: 下载结果为空"));
                    continue;
                }
                std::fs::rename(&tmp, dest).map_err(|e| format!("保存下载文件失败: {e}"))?;
                log(app, format!("download ok via {label}: {url} ({size} B)")).await;
                return Ok(size);
            }
            Err(e) => errs.push(format!("{label}: {e}")),
        }
    }
    let _ = std::fs::remove_file(&tmp);
    Err(errs.join("; "))
}

/// 通用文本抓取（GitHub API 等小响应）：同 download_file 的路线，curl 输出到 stdout。
async fn fetch_text_via_attempts(app: &Shared, url: &str) -> Result<String, String> {
    let attempts = download_proxy_attempts(app).await;
    let mut errs: Vec<String> = Vec::new();
    for (label, extra) in &attempts {
        let mut args: Vec<String> = vec!["curl".into(), "-sS".into(), "-fL".into(), "--connect-timeout".into(), "10".into(), "--max-time".into(), "30".into(), "-H".into(), format!("User-Agent: hapfq/{VERSION}")];
        args.extend(win_curl_extra());
        args.extend(extra.iter().cloned());
        args.push(url.to_string());
        let refs: Vec<&str> = args.iter().map(|a| a.as_str()).collect();
        match run_tool(&refs, Duration::from_secs(40)).await {
            Ok(s) => return Ok(s),
            Err(e) => errs.push(format!("{label}: {e}")),
        }
    }
    Err(errs.join("; "))
}

/// 切离自定义模式前把当前规则文本存进 custom_rules_text，
/// 之后切回「自定义」能原样恢复（预设/GFWList 覆盖不再丢用户规则）。
fn preserve_custom(st: &mut State) {
    if pac_is_custom(&st.setting.pac_mode) {
        st.custom_rules_text = st.rules_text.clone();
    }
}

/// 把预设模式应用到状态（纯状态迁移，便于单测）：写规则文本 + 记模式名。
/// mode=rules 走恢复路径：有存档的自定义文本就恢复它，没有则以当前文本为自定义种子。
/// 其余模式先 preserve_custom 保存自定义，再覆盖为预设文本。
fn apply_preset(st: &mut State, mode: &str) -> Result<String, String> {
    if mode == "rules" {
        let text = if st.custom_rules_text.trim().is_empty() {
            st.rules_text.clone()
        } else {
            st.custom_rules_text.clone()
        };
        parse_rules(&text)?;
        st.custom_rules_text = text.clone();
        st.rules_text = text.clone();
        st.setting.pac_mode = "rules".to_string();
        return Ok(text);
    }
    let text = preset_rules(mode).ok_or_else(|| format!("未知分流模式: {mode}（应为 whitelist/blacklist/gfwlist/global/rules）"))?;
    parse_rules(&text)?;
    preserve_custom(st);
    st.rules_text = text.clone();
    st.setting.pac_mode = mode.to_string();
    Ok(text)
}

#[derive(Deserialize)]
struct PresetBody {
    mode: String,
}

async fn put_rules_preset(AxState(app): AxState<Shared>, Json(b): Json<PresetBody>) -> Response {
    let text = {
        let mut st = app.state.lock().await;
        match apply_preset(&mut st, &b.mode) {
            Ok(t) => {
                let _ = save_state(&st);
                t
            }
            Err(e) => return fail(e),
        }
    };
    log(&app, format!("分流模式切换为 {}", b.mode)).await;
    restart_if_running(&app).await;
    ok(json!({"rules": text, "mode": b.mode}))
}

const GFWLIST_URL: &str = "https://raw.githubusercontent.com/gfwlist/gfwlist/master/gfwlist.txt";
const GFWLIST_MAX_DOMAINS: usize = 20000;

/// 从一行 GFWList 规则提取域名：||domain^、|http://domain/...、.domain、*.domain 等；
/// @@ 白名单、! 注释、[ 头、/正则/ 返回 None（由调用方计数）。
fn gfwlist_extract_domain(line: &str) -> Option<String> {
    let s = line.trim();
    if s.is_empty() || s.starts_with('!') || s.starts_with('[') || s.starts_with("@@") || s.starts_with('/') {
        return None;
    }
    let s = s.strip_prefix("||").or_else(|| s.strip_prefix('|')).unwrap_or(s);
    let s = match s.split_once("://") {
        Some((_, rest)) => rest,
        None => s,
    };
    let s = s.trim_start_matches("*.");
    let end = s.find(|c| matches!(c, '/' | '^' | '*' | ':' | '?' | '#' | ' ')).unwrap_or(s.len());
    let host = s[..end].trim().trim_start_matches("*.").trim_start_matches('.').to_ascii_lowercase();
    if host.is_empty() || !host.contains('.') || host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    if !host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
        return None;
    }
    if host.starts_with('.') || host.ends_with('.') || host.split('.').any(|l| l.is_empty() || l.starts_with('-') || l.ends_with('-')) {
        return None;
    }
    Some(host)
}

struct GfwlistParsed {
    domains: Vec<String>,
    skipped_whitelist: usize,
    skipped_other: usize,
}

/// 解析解码后的 GFWList 全文：提取域名、去重排序、封顶。
fn parse_gfwlist(text: &str) -> GfwlistParsed {
    let mut set = std::collections::BTreeSet::new();
    let mut skipped_whitelist = 0usize;
    let mut skipped_other = 0usize;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("@@") {
            skipped_whitelist += 1;
            continue;
        }
        match gfwlist_extract_domain(t) {
            Some(d) => {
                set.insert(d);
            }
            None => {
                if !t.is_empty() && !t.starts_with('!') && !t.starts_with('[') {
                    skipped_other += 1;
                }
            }
        }
    }
    let mut domains: Vec<String> = set.into_iter().collect();
    domains.truncate(GFWLIST_MAX_DOMAINS);
    GfwlistParsed { domains, skipped_whitelist, skipped_other }
}

fn gfwlist_rules_text(domains: &[String]) -> String {
    let mut s = format!("# GFWList 自动生成（域名 {} 个）；手动编辑保存后转为自定义模式\ngeoip:private -> direct\ngeosite:category-ads-all -> block\n", domains.len());
    for d in domains {
        s.push_str(&format!("suffix:{d} -> proxy\n"));
    }
    s.push_str("default -> direct\n");
    s
}

/// 下载并应用 GFWList：成功返回 (域名数, 跳过白名单数, 跳过其他数)。
async fn update_gfwlist(app: &Shared) -> Result<(usize, usize, usize), String> {
    let tmp = data_dir().join(".gfwlist-dl.txt");
    download_file(app, GFWLIST_URL, &tmp, 120).await?;
    let raw = std::fs::read_to_string(&tmp).map_err(|e| format!("读取 GFWList 失败: {e}"))?;
    let _ = std::fs::remove_file(&tmp);
    // gfwlist.txt 是整份 base64；解码失败则按明文处理（镜像站偶有明文版）
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    let decoded = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .decode(&compact)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or(raw)
    };
    let parsed = parse_gfwlist(&decoded);
    if parsed.domains.is_empty() {
        return Err("GFWList 解析后没有可用域名（下载内容可能异常）".into());
    }
    let text = gfwlist_rules_text(&parsed.domains);
    parse_rules(&text)?;
    let n = parsed.domains.len();
    {
        let mut st = app.state.lock().await;
        preserve_custom(&mut st);
        st.rules_text = text;
        st.setting.pac_mode = "gfwlist".into();
        let _ = save_state(&st);
    }
    write_meta("gfwlist-meta.json", &json!({
        "updatedAt": now_secs(),
        "domainCount": n,
        "skippedWhitelist": parsed.skipped_whitelist,
        "skippedOther": parsed.skipped_other,
    }));
    log(app, format!("GFWList 已更新：{n} 个域名（跳过白名单 {}、其他 {}）", parsed.skipped_whitelist, parsed.skipped_other)).await;
    restart_if_running(app).await;
    Ok((n, parsed.skipped_whitelist, parsed.skipped_other))
}

async fn post_gfwlist_update(AxState(app): AxState<Shared>) -> Response {
    match update_gfwlist(&app).await {
        Ok((n, wl, other)) => ok(json!({
            "domainCount": n,
            "skippedWhitelist": wl,
            "skippedOther": other,
            "updatedAt": now_secs(),
            "mode": "gfwlist",
        })),
        Err(e) => fail(format!("GFWList 更新失败: {e}")),
    }
}

/// GFWList 自动更新：与订阅自动更新同节奏（每分钟检查），仅 gfwlist 模式下执行。
async fn gfwlist_auto_update_loop(app: Shared) {
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let due = {
            let st = app.state.lock().await;
            let enabled = st.setting.pac_mode == "gfwlist"
                && st.setting.pac_auto_update_mode == "autoUpdate"
                && st.setting.pac_auto_update_interval_hour > 0;
            if !enabled {
                false
            } else {
                let last = read_meta("gfwlist-meta.json").get("updatedAt").and_then(|v| v.as_i64()).unwrap_or(0);
                now_secs() - last >= st.setting.pac_auto_update_interval_hour * 3600
            }
        };
        if due {
            match update_gfwlist(&app).await {
                Ok((n, _, _)) => log(&app, format!("auto-update GFWList: {n} domains")).await,
                Err(e) => log(&app, format!("auto-update GFWList failed: {e}")).await,
            }
        }
    }
}

/// Geo 真核心校验门（Xray）：用待验目录里的 .dat 跑一次 `xray run -test`，
/// 配置引用 geosite:cn / geolocation-!cn / geoip:cn 三个类别，.dat 损坏或类别缺失都会被拦下。
/// 本机没有 Xray 二进制时跳过该门（只剩大小校验）。
async fn geo_xray_gate(app: &Shared, dl_dir: &std::path::Path) -> Result<(), String> {
    let setting = app.state.lock().await.setting.clone();
    let Some(xray) = find_xray(&setting) else { return Ok(()) };
    let cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1", "port": 18080, "protocol": "socks", "settings": {"udp": true}}],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIP", "finalRules": [{"action": "allow"}]}},
            {"tag": "block", "protocol": "blackhole"}
        ],
        "routing": {"domainStrategy": "AsIs", "rules": [
            {"type": "field", "domain": ["geosite:cn"], "outboundTag": "direct"},
            {"type": "field", "domain": ["geosite:geolocation-!cn"], "outboundTag": "block"},
            {"type": "field", "ip": ["geoip:cn"], "outboundTag": "direct"}
        ]}
    });
    let cfg_path = dl_dir.join(".xray-gate.json");
    std::fs::write(&cfg_path, cfg.to_string()).map_err(|e| format!("写 Xray 校验配置失败: {e}"))?;
    let xray_s = xray.to_string_lossy().to_string();
    let cfg_s = cfg_path.to_string_lossy().to_string();
    let asset = dl_dir.to_string_lossy().to_string();
    run_tool_env(&[&xray_s, "run", "-test", "-c", &cfg_s], &[("XRAY_LOCATION_ASSET", &asset)], Duration::from_secs(30))
        .await
        .map(|_| ())
        .map_err(|e| format!("新 Geo 数据未通过 Xray 真核心校验: {e}"))
}

/// Geo 真核心校验门（sing-box）：三个 .srs 以 local rule_set 引用跑 `sing-box check`，
/// 魔数对但内容残缺的 .srs 会在这里被拦下。本机没有 sing-box 二进制时跳过该门。
async fn geo_singbox_gate(dl_dir: &std::path::Path) -> Result<(), String> {
    let Some(sb) = find_singbox() else { return Ok(()) };
    let rs = |tag: &str, file: &str| json!({"type": "local", "tag": tag, "format": "binary", "path": dl_dir.join(file).to_string_lossy()});
    let cfg = json!({
        "log": {"level": "warn"},
        "dns": {"servers": [{"type": "local", "tag": "dns-local"}], "final": "dns-local"},
        "outbounds": [
            {"type": "direct", "tag": "direct"},
            {"type": "block", "tag": "block"}
        ],
        "route": {
            "rule_set": [
                rs("geosite-cn", "geosite-cn.srs"),
                rs("geoip-cn", "geoip-cn.srs"),
                rs("geosite-gfw", "geosite-gfw.srs")
            ],
            "rules": [{"rule_set": "geosite-cn", "action": "route", "outbound": "direct"}],
            "final": "direct",
            "default_domain_resolver": "dns-local"
        }
    });
    let cfg_path = dl_dir.join(".singbox-gate.json");
    std::fs::write(&cfg_path, cfg.to_string()).map_err(|e| format!("写 sing-box 校验配置失败: {e}"))?;
    let sb_s = sb.to_string_lossy().to_string();
    let cfg_s = cfg_path.to_string_lossy().to_string();
    run_tool(&[&sb_s, "check", "-c", &cfg_s], Duration::from_secs(30))
        .await
        .map(|_| ())
        .map_err(|e| format!("新 Geo 数据未通过 sing-box 真核心校验: {e}"))
}

/// Geo 数据更新：Xray 的 geoip/geosite .dat（Loyalsoldier 规则库）+ sing-box 三个 .srs。
/// geosite-gfw.srs 的实际来源是 SagerNet sing-geosite 的 geolocation-!cn 规则集
/// （与 ensure_rulesets 的随附兜底一致，SagerNet 未单独发布 geosite-gfw 资产）。
///
/// 流程：5 个文件先全部下载到 .geo-dl -> 基础校验（.srs 魔数 / .dat 大小）
/// -> 真核心校验门（Xray -test + sing-box check，有二进制才跑）
/// -> 逐个备份 .bak 后 staged 原子替换 -> 核心运行中则重启，重启失败回滚全部文件再重启。
/// 任一阶段失败都不动（或恢复）目标文件，不会留下新旧混杂的半套数据。
async fn post_geo_update(AxState(app): AxState<Shared>) -> Response {
    let dl_dir = data_dir().join(".geo-dl");
    let _ = std::fs::remove_dir_all(&dl_dir);
    let _ = std::fs::create_dir_all(&dl_dir);
    // (文件名, URL, 是否 .srs)
    let jobs: [(&str, &str, bool); 5] = [
        ("geoip.dat", "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat", false),
        ("geosite.dat", "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat", false),
        ("geosite-cn.srs", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs", true),
        ("geoip-cn.srs", "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs", true),
        ("geosite-gfw.srs", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-%21cn.srs", true),
    ];
    // 阶段一：全部下载。任一失败直接收工，目标文件一个不动
    for (name, url, _) in jobs {
        let tmp = dl_dir.join(name);
        if let Err(e) = download_file(&app, url, &tmp, 300).await {
            let _ = std::fs::remove_dir_all(&dl_dir);
            return fail(format!("Geo 更新失败（{name}）: {e}"));
        }
    }
    // 阶段二：基础校验
    let mut files: Vec<Value> = Vec::new();
    for (name, url, is_srs) in jobs {
        let tmp = dl_dir.join(name);
        let size = file_size(&tmp);
        let valid = if is_srs {
            hapfq_core::singbox_gen::srs_file_valid(&tmp)
        } else {
            size > 100_000
        };
        if !valid {
            let _ = std::fs::remove_dir_all(&dl_dir);
            return fail(format!("Geo 更新失败（{name}）: 下载内容校验不通过（{size} B）"));
        }
        files.push(json!({"name": name, "size": size, "url": url}));
    }
    // 阶段三：真核心校验门
    if let Err(e) = geo_xray_gate(&app, &dl_dir).await {
        let _ = std::fs::remove_dir_all(&dl_dir);
        return fail(format!("Geo 更新失败: {e}"));
    }
    if let Err(e) = geo_singbox_gate(&dl_dir).await {
        let _ = std::fs::remove_dir_all(&dl_dir);
        return fail(format!("Geo 更新失败: {e}"));
    }
    // 阶段四：备份 + staged 原子替换；中途失败回滚已替换的文件
    let mut replaced: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    for (name, _, is_srs) in jobs {
        let src = dl_dir.join(name);
        let dest = if is_srs { rules_dir().join(name) } else { data_dir().join(name) };
        match replace_with_backup(&src, &dest) {
            Ok(bak) => replaced.push((dest, bak)),
            Err(e) => {
                rollback_files(&replaced);
                let _ = std::fs::remove_dir_all(&dl_dir);
                return fail(format!("Geo 更新失败（{name}）: {e}（已回滚）"));
            }
        }
    }
    // 阶段五：重启核心让新数据生效；重启失败回滚全部文件并再重启一次
    if core_running(&app).await {
        if let Err(e) = start_core(&app).await {
            rollback_files(&replaced);
            let _ = std::fs::remove_dir_all(&dl_dir);
            return match start_core(&app).await {
                Ok(()) => {
                    log(&app, format!("Geo 更新后核心重启失败，已回滚旧数据: {e}")).await;
                    fail(format!("Geo 更新后核心重启失败，已回滚旧数据: {e}"))
                }
                Err(e2) => fail(format!("Geo 更新后核心重启失败且回滚后仍无法启动: {e}; 回滚后: {e2}")),
            };
        }
    }
    let _ = std::fs::remove_dir_all(&dl_dir);
    let updated_at = now_secs();
    write_meta("geo-meta.json", &json!({"updatedAt": updated_at, "files": files}));
    log(&app, "Geo 数据已更新（geoip/geosite .dat + 3 个 .srs）".into()).await;
    ok(json!({"files": files, "updatedAt": updated_at}))
}

/// 解析 `xray version` 输出首行版本（形如 "Xray 26.11.9 (Xray, Penetrates Everything.) ..."）
fn parse_xray_version(out: &str) -> Option<String> {
    let line = out.lines().next()?;
    let mut it = line.split_whitespace();
    it.next()?; // "Xray"
    it.next().map(|s| s.to_string())
}

/// 解析 `sing-box version` 输出（形如 "sing-box version 1.14.9"）
fn parse_singbox_version(out: &str) -> Option<String> {
    let line = out.lines().next()?;
    line.split_whitespace().last().map(|s| s.to_string())
}

async fn binary_version(path: &std::path::Path, args: &[&str], parse: fn(&str) -> Option<String>) -> String {
    let p = path.to_string_lossy().to_string();
    let mut full: Vec<&str> = vec![&p];
    full.extend(args.iter().copied());
    match run_tool(&full, Duration::from_secs(10)).await {
        Ok(out) => parse(&out).unwrap_or_else(|| "unknown".into()),
        Err(_) => "unknown".into(),
    }
}

/// 查 GitHub releases/latest 的 tag_name；失败返回 None（页面显示「查询失败」，不阻塞）。
async fn latest_github_tag(app: &Shared, repo: &str) -> Option<String> {
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let text = fetch_text_via_attempts(app, &url).await.ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    v.get("tag_name")?.as_str().map(|s| s.to_string())
}

/// TUN 特权 helper 内的 sing-box 固定副本：安装脚本把它复制到
/// /Library/PrivilegedHelperTools/hapfq-sing-box，helper 以同目录副本运行 TUN 核心。
/// 在线更新只换数据目录副本，这份不跟着变——重装辅助服务时才刷新。
fn tun_singbox_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        let base = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into());
        return PathBuf::from(base).join("HapFQ").join("hapfq-sing-box.exe");
    }
    #[cfg(not(target_os = "windows"))]
    PathBuf::from("/Library/PrivilegedHelperTools/hapfq-sing-box")
}

async fn get_core_updates(AxState(app): AxState<Shared>) -> Response {
    let setting = app.state.lock().await.setting.clone();
    let xray_path = find_xray(&setting);
    let sb_path = find_singbox();
    let xray_current = match &xray_path {
        Some(p) => binary_version(p, &["version"], parse_xray_version).await,
        None => "unknown".into(),
    };
    let sb_current = match &sb_path {
        Some(p) => binary_version(p, &["version"], parse_singbox_version).await,
        None => "unknown".into(),
    };
    // TUN helper 副本的实际版本（文件不存在或跑不出 version 时为 null）
    let tun_sb = tun_singbox_path();
    let tun_current: Value = if tun_sb.exists() {
        let p = tun_sb.to_string_lossy().to_string();
        match run_tool(&[&p, "version"], Duration::from_secs(10)).await {
            Ok(out) => parse_singbox_version(&out).map(Value::String).unwrap_or(Value::Null),
            Err(_) => Value::Null,
        }
    } else {
        Value::Null
    };
    let xray_latest = latest_github_tag(&app, "XTLS/Xray-core").await;
    let sb_latest = latest_github_tag(&app, "SagerNet/sing-box").await;
    let recorded = read_meta("core-versions.json");
    ok(json!({
        "xray": {
            "current": xray_current,
            "latest": xray_latest,
            "path": xray_path.map(|p| p.to_string_lossy().to_string()),
            "recorded": recorded.get("xray").cloned().unwrap_or(json!(null)),
        },
        "singbox": {
            "current": sb_current,
            "latest": sb_latest,
            "path": sb_path.map(|p| p.to_string_lossy().to_string()),
            "recorded": recorded.get("singbox").cloned().unwrap_or(json!(null)),
        },
        "tunSingbox": {"current": tun_current},
        "geoUpdatedAt": read_meta("geo-meta.json").get("updatedAt").cloned().unwrap_or(json!(0)),
        "gfwlistUpdatedAt": read_meta("gfwlist-meta.json").get("updatedAt").cloned().unwrap_or(json!(0)),
    }))
}

fn xray_asset_name() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Some("Xray-macos-arm64-v8a.zip"),
        ("macos", "x86_64") => Some("Xray-macos-64.zip"),
        ("linux", "x86_64") => Some("Xray-linux-64.zip"),
        ("linux", "aarch64") => Some("Xray-linux-arm64-v8a.zip"),
        ("windows", "x86_64") => Some("Xray-windows-64.zip"),
        _ => None,
    }
}

fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// 下载并安装最新 Xray：官方 .dgst 校验 SHA-256 后解压，装到数据目录（find 顺序最前）。
async fn update_xray_binary(app: &Shared) -> Result<String, String> {
    let tag = latest_github_tag(app, "XTLS/Xray-core").await.ok_or("查不到 Xray 最新版（GitHub API 不可达）")?;
    let asset = xray_asset_name().ok_or_else(|| format!("当前平台（{}/{}）没有预置的 Xray 资产", std::env::consts::OS, std::env::consts::ARCH))?;
    let base = format!("https://github.com/XTLS/Xray-core/releases/download/{tag}");
    let dl_dir = data_dir().join(".core-dl");
    let _ = std::fs::create_dir_all(&dl_dir);
    let zip_path = dl_dir.join(asset);
    download_file(app, &format!("{base}/{asset}"), &zip_path, 600).await?;
    let dgst_path = dl_dir.join(format!("{asset}.dgst"));
    download_file(app, &format!("{base}/{asset}.dgst"), &dgst_path, 120).await?;
    let dgst = std::fs::read_to_string(&dgst_path).map_err(|e| format!("读取 dgst 失败: {e}"))?;
    let expected = dgst
        .lines()
        .find_map(|l| l.trim().strip_prefix("SHA2-256="))
        .map(|s| s.trim().to_ascii_lowercase())
        .ok_or("dgst 里没有 SHA2-256 行")?;
    let bytes = std::fs::read(&zip_path).map_err(|e| format!("读取 Xray 包失败: {e}"))?;
    if sha256_hex_bytes(&bytes) != expected {
        return Err("Xray 包 SHA-256 校验不通过，已放弃安装".into());
    }
    let xdir = dl_dir.join("xrayx");
    let _ = std::fs::remove_dir_all(&xdir);
    let _ = std::fs::create_dir_all(&xdir);
    let zip_s = zip_path.to_string_lossy().to_string();
    let xdir_s = xdir.to_string_lossy().to_string();
    // Windows 自带 bsdtar 解 zip；Unix 先 unzip 后 python3 兜底
    if cfg!(target_os = "windows") {
        run_tool(&["tar", "-xf", &zip_s, "-C", &xdir_s], Duration::from_secs(120)).await.map_err(|e| format!("Xray 解压失败: {e}"))?;
    } else if run_tool(&["unzip", "-o", "-q", &zip_s, "-d", &xdir_s], Duration::from_secs(120)).await.is_err() {
        run_tool(&["python3", "-m", "zipfile", "-e", &zip_s, &xdir_s], Duration::from_secs(120)).await.map_err(|e| format!("Xray 解压失败: {e}"))?;
    }
    let bin = xdir.join(core_bin_name("xray"));
    if !bin.exists() {
        return Err("Xray 解压后没找到二进制".into());
    }
    // 换前校验：新二进制必须能跑 version 且解析出版本号，否则不动 target
    {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755));
        }
    }
    let bin_s = bin.to_string_lossy().to_string();
    match run_tool(&[&bin_s, "version"], Duration::from_secs(10)).await {
        Ok(out) if parse_xray_version(&out).is_some() => {}
        Ok(_) => return Err("Xray 新二进制校验失败（version 输出无法解析），已放弃安装".into()),
        Err(e) => return Err(format!("Xray 新二进制校验失败（version 跑不起来）: {e}")),
    }
    let target = data_dir().join(core_bin_name("xray"));
    let staged = data_dir().join(".xray-new");
    std::fs::copy(&bin, &staged).map_err(|e| format!("Xray 安装失败: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755));
    }
    // 旧版留 .bak：新版若启动失败，post_core_update 据此回滚
    if target.exists() && backup_file(&target).is_none() {
        let _ = std::fs::remove_file(&staged);
        return Err("Xray 安装失败: 旧版备份失败".into());
    }
    std::fs::rename(&staged, &target).map_err(|e| {
        let _ = std::fs::remove_file(&staged);
        format!("Xray 安装失败: {e}")
    })?;
    strip_quarantine(&target).await;
    // 顺带同步包内的 geo 数据（与新核心同源）；但用户经 Geo 更新装过 Loyalsoldier 数据时
    // 不覆盖——官方包内 geo 会把用户选的规则库换掉，Geo 更新的成果就白做了
    let geo_updated = read_meta("geo-meta.json").get("updatedAt").and_then(|v| v.as_i64()).unwrap_or(0);
    if geo_updated > 0 {
        log(app, "Xray 包内 geo 数据未同步：保留用户经 Geo 更新安装的数据".into()).await;
    } else {
        for f in ["geoip.dat", "geosite.dat"] {
            let src = xdir.join(f);
            if file_size(&src) > 100_000 {
                let _ = std::fs::copy(&src, data_dir().join(f));
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dl_dir);
    Ok(tag.trim_start_matches('v').to_string())
}

/// 下载并安装最新 sing-box（复用 install_singbox_from_tar）。
async fn update_singbox_binary(app: &Shared) -> Result<String, String> {
    let tag = latest_github_tag(app, "SagerNet/sing-box").await.ok_or("查不到 sing-box 最新版（GitHub API 不可达）")?;
    let platform = singbox_platform().ok_or_else(|| format!("当前平台（{}/{}）没有预置的 sing-box 资产", std::env::consts::OS, std::env::consts::ARCH))?;
    let ver = tag.trim_start_matches('v');
    let asset = format!("sing-box-{ver}-{platform}.{}", if cfg!(target_os = "windows") { "zip" } else { "tar.gz" });
    let url = format!("https://github.com/SagerNet/sing-box/releases/download/{tag}/{asset}");
    let dl_dir = data_dir().join(".core-dl");
    let _ = std::fs::create_dir_all(&dl_dir);
    let tar_path = dl_dir.join(&asset);
    download_file(app, &url, &tar_path, 600).await?;
    let target = data_dir().join(core_bin_name("sing-box"));
    install_singbox_from_tar(app, &tar_path, ver, platform, &target, "可手动下载后把 sing-box 放到数据目录").await?;
    let _ = std::fs::remove_dir_all(&dl_dir);
    Ok(ver.to_string())
}

/// 把核心二进制回滚到更新前备份（xray.bak / sing-box.bak，更新时由 backup_file 留下）。
/// 备份不存在返回 false（调用方如实提示无可回滚）。
fn restore_core_backup(core: &str) -> bool {
    let target = match core {
        "xray" => data_dir().join(core_bin_name("xray")),
        "sing-box" => data_dir().join(core_bin_name("sing-box")),
        _ => return false,
    };
    let bak = backup_path(&target);
    if !bak.exists() {
        return false;
    }
    restore_backup(&target, Some(&bak))
}

#[derive(Deserialize)]
struct CoreUpdateBody {
    core: String,
}

async fn post_core_update(AxState(app): AxState<Shared>, Json(b): Json<CoreUpdateBody>) -> Response {
    if !matches!(b.core.as_str(), "xray" | "sing-box") {
        return fail("core 应为 xray 或 sing-box");
    }
    let was_running = core_running(&app).await;
    if was_running {
        // 先停后换：运行中的二进制不能原地覆盖；保留 TUN 开关，换完按原状态重启
        stop_core(&app, false).await;
    }
    let result = if b.core == "xray" {
        update_xray_binary(&app).await
    } else {
        update_singbox_binary(&app).await
    };
    match result {
        Ok(version) => {
            let key = if b.core == "xray" { "xray" } else { "singbox" };
            let mut rec = read_meta("core-versions.json");
            rec[key] = json!({"version": version, "updatedAt": now_secs()});
            write_meta("core-versions.json", &rec);
            log(&app, format!("{} 已更新到 {version}", b.core)).await;
            if was_running {
                if let Err(e) = start_core(&app).await {
                    // 新版启动失败：回滚旧版二进制再启动，不能把用户留在核心起不来的状态
                    if restore_core_backup(&b.core) {
                        return match start_core(&app).await {
                            Ok(()) => {
                                log(&app, format!("{} 新版 {version} 启动失败，已回滚旧版: {e}", b.core)).await;
                                fail(format!("{} 已更新到 {version}，但新版启动失败，已回滚旧版并恢复运行: {e}", b.core))
                            }
                            Err(e2) => fail(format!("{} 已更新到 {version}，新版启动失败且回滚旧版后仍无法启动: {e}; 回滚后: {e2}", b.core)),
                        };
                    }
                    return fail(format!("{} 已更新到 {version}，但核心重启失败（无旧版备份可回滚）: {e}", b.core));
                }
            }
            let mut data = json!({"core": b.core, "version": version, "restarted": was_running});
            // TUN 的 sing-box 是 helper 里的固定副本，在线更新换不到它——必须明说
            if b.core == "sing-box" && tun_singbox_path().exists() {
                data["tunHelperNote"] = json!("TUN 辅助服务内的 sing-box 副本仍是旧版，在 TUN 卡片点「重装辅助服务」后 TUN 才用新版");
            }
            ok(data)
        }
        Err(e) => {
            if was_running {
                let _ = start_core(&app).await;
            }
            fail(format!("{} 更新失败: {e}", b.core))
        }
    }
}

async fn restart_if_running(app: &Shared) {
    if core_running(&app).await {
        let _ = start_core(app).await;
    }
}

async fn get_outbounds(AxState(app): AxState<Shared>) -> Response {
    ok(json!({"outbounds": app.state.lock().await.outbounds}))
}
async fn post_outbound(AxState(app): AxState<Shared>, Json(g): Json<OutboundGroup>) -> Response {
    let mut st = app.state.lock().await;
    if st.outbounds.iter().any(|o| o.name == g.name) {
        return fail(format!("outbound {} already exists", g.name));
    }
    st.outbounds.push(g);
    let _ = save_state(&st);
    ok(json!({"outbounds": st.outbounds}))
}
async fn put_outbound(AxState(app): AxState<Shared>, Json(g): Json<OutboundGroup>) -> Response {
    let mut st = app.state.lock().await;
    if let Some(o) = st.outbounds.iter_mut().find(|o| o.name == g.name) {
        *o = g;
    } else {
        st.outbounds.push(g);
    }
    let _ = save_state(&st);
    ok(json!({"outbounds": st.outbounds}))
}
#[derive(Deserialize)]
struct DeleteOutbound {
    name: String,
}
async fn delete_outbound(AxState(app): AxState<Shared>, Json(b): Json<DeleteOutbound>) -> Response {
    let mut st = app.state.lock().await;
    st.outbounds.retain(|o| o.name != b.name);
    let _ = save_state(&st);
    ok(json!({"outbounds": st.outbounds}))
}

#[derive(Deserialize)]
struct SubscriptionBody {
    address: String,
}

/// 更新一条订阅：拉取 -> 解析 -> 替换节点；连接中的节点按 (name,address,port,protocol)
/// 在新列表中找回并修正 locator，找不到则断开连接并停核；核心在跑且节点还在则以新参数重载。
async fn update_subscription(app: &Shared, address: &str) -> Result<usize, String> {
    let (body, userinfo) = fetch_subscription_routed(app, address).await?;
    let (nodes, skipped) = parse_subscription_report(&body, address);
    if nodes.is_empty() {
        return Err(format!("订阅里没有可解析的节点（跳过 {} 条）", skipped.len()));
    }
    // 去重 + 按该订阅的过滤设置过滤；过滤为 0 时报错且保留旧列表（不进下面的替换）
    let (inc, exc) = {
        let st = app.state.lock().await;
        st.subscriptions
            .iter()
            .find(|s| s.address == address)
            .map(|s| (s.filter_include.clone(), s.filter_exclude.clone()))
            .unwrap_or_default()
    };
    let (nodes, deduped, filtered) = prepare_subscription_nodes(nodes, &inc, &exc)?;
    let n = nodes.len();
    let mut reload = false;
    let mut stop = false;
    {
        let mut st = app.state.lock().await;
        let Some(si) = st.subscriptions.iter().position(|s| s.address == address) else {
            st.subscriptions.push(Subscription { address: address.to_string(), remarks: String::new(), servers: nodes, status: "updated".into(), info: userinfo, auto_select: false, updated_at: now_secs(), ..Default::default() });
            let _ = save_state(&st);
            return Ok(n);
        };
        // 连接节点保活：先记下旧节点身份（名字四元组 + 身份键；去重后保留的可能是
        // 同身份的另一个名字，四元组对不上时用身份键兜底找回）
        let connected_identity = st.connected.as_deref().and_then(|loc| {
            let parts: Vec<&str> = loc.split(':').collect();
            if let ["sub", sid, id] = parts.as_slice() {
                if sid.parse::<usize>().ok() == Some(si + 1) {
                    if let Ok(i) = id.parse::<usize>() {
                        return st.subscriptions[si]
                            .servers
                            .get(i.wrapping_sub(1))
                            .map(|n| (n.name.clone(), n.address.clone(), n.port, n.protocol, n.identity_key()));
                    }
                }
            }
            None
        });
        st.subscriptions[si].servers = nodes;
        st.subscriptions[si].status = "updated".into();
        st.subscriptions[si].updated_at = now_secs();
        if !userinfo.is_empty() {
            st.subscriptions[si].info = userinfo;
        }
        if st.connected.as_deref() == Some(format!("auto:sub:{}", si + 1).as_str()) {
            reload = true;
        }
        if let Some((name, addr, port, proto, idkey)) = connected_identity {
            match st.subscriptions[si]
                .servers
                .iter()
                .position(|x| x.name == name && x.address == addr && x.port == port && x.protocol == proto)
                .or_else(|| st.subscriptions[si].servers.iter().position(|x| x.identity_key() == idkey))
            {
                Some(idx) => {
                    st.connected = Some(format!("sub:{}:{}", si + 1, idx + 1));
                    reload = true;
                }
                None => {
                    st.connected = None;
                    stop = true;
                }
            }
        }
        let _ = save_state(&st);
    }
    if stop {
        stop_core(app, true).await;
        log(app, format!("subscription {address} updated: connected node disappeared, core stopped")).await;
    } else if reload && core_running(&app).await {
        match start_core(app).await {
            Ok(()) => log(app, format!("subscription {address} updated: {n} nodes ({deduped} deduped, {filtered} filtered), core reloaded")).await,
            Err(e) => log(app, format!("subscription {address} updated but core reload failed: {e}")).await,
        }
    } else {
        log(app, format!("subscription {address} updated: {n} nodes ({deduped} deduped, {filtered} filtered)")).await;
    }
    Ok(n)
}

async fn put_subscription(AxState(app): AxState<Shared>, Json(b): Json<SubscriptionBody>) -> Response {
    // 更新一条订阅
    match update_subscription(&app, &b.address).await {
        Ok(_) => get_state(AxState(app)).await,
        Err(e) => fail(e),
    }
}

#[derive(Deserialize)]
struct SubIdBody {
    #[serde(default, rename = "subscriptionId")]
    subscription_id: usize,
}

/// 手动去重一条订阅：按节点身份合并重复节点，延迟与连接指向同步重映射。
async fn post_subscription_dedupe(AxState(app): AxState<Shared>, Json(b): Json<SubIdBody>) -> Response {
    if b.subscription_id == 0 {
        return fail("subscriptionId 不合法");
    }
    let (removed, remaining) = {
        let mut st = app.state.lock().await;
        if b.subscription_id > st.subscriptions.len() {
            return fail("订阅不存在");
        }
        let removed = st.dedupe_subscription(b.subscription_id - 1);
        let remaining = st.subscriptions[b.subscription_id - 1].servers.len();
        let _ = save_state(&st);
        (removed, remaining)
    };
    log(&app, format!("subscription {} dedupe: {removed} removed, {remaining} remain", b.subscription_id)).await;
    let mut v = { let st = app.state.lock().await; state_value(&st, false) };
    if let Some(obj) = v.as_object_mut() {
        obj.insert("deduped".into(), json!(removed));
        obj.insert("remaining".into(), json!(remaining));
    }
    ok(v)
}

#[derive(Deserialize)]
struct SubFilterBody {
    #[serde(default, rename = "subscriptionId")]
    subscription_id: usize,
    #[serde(default)]
    include: String,
    #[serde(default)]
    exclude: String,
}

/// 保存订阅过滤关键词并立即应用到当前节点列表。
/// 若过滤后为 0：过滤设置照常保存，但当前列表保留不动并明确警告（下次更新订阅时
/// 若仍为 0 将报错保留旧列表），避免一次误填清仓。连接节点被过滤掉时停核。
async fn put_subscription_filter(AxState(app): AxState<Shared>, Json(b): Json<SubFilterBody>) -> Response {
    if b.subscription_id == 0 {
        return fail("subscriptionId 不合法");
    }
    let si = b.subscription_id - 1;
    let (applied, removed, remaining, stop) = {
        let mut st = app.state.lock().await;
        if si >= st.subscriptions.len() {
            return fail("订阅不存在");
        }
        let connected_before = st.connected.clone();
        // 先试算：过滤后为 0 且现列表非空 -> 只存设置不应用
        let (would_keep, _) = filter_nodes(st.subscriptions[si].servers.clone(), &b.include, &b.exclude);
        st.subscriptions[si].filter_include = b.include.clone();
        st.subscriptions[si].filter_exclude = b.exclude.clone();
        if would_keep.is_empty() && !st.subscriptions[si].servers.is_empty() {
            let remaining = st.subscriptions[si].servers.len();
            let _ = save_state(&st);
            (false, 0, remaining, false)
        } else {
            let (removed, remaining) = st.filter_subscription(si);
            let stop = connected_before.is_some() && st.connected.is_none();
            let _ = save_state(&st);
            (true, removed, remaining, stop)
        }
    };
    if stop {
        stop_core(&app, true).await;
        log(&app, format!("subscription {} filter removed the connected node, core stopped", b.subscription_id)).await;
    }
    log(&app, format!("subscription {} filter saved (include={:?} exclude={:?}): applied={applied} removed={removed} remain={remaining}", b.subscription_id, b.include, b.exclude)).await;
    let mut v = { let st = app.state.lock().await; state_value(&st, false) };
    if let Some(obj) = v.as_object_mut() {
        obj.insert("filterApplied".into(), json!(applied));
        obj.insert("filtered".into(), json!(removed));
        obj.insert("remaining".into(), json!(remaining));
        if !applied {
            obj.insert("filterWarning".into(), json!("过滤关键词已保存，但当前节点会被全部过滤掉，已保留现有列表；更新订阅时若仍为 0 将报错并保留旧列表，请检查关键词"));
        }
    }
    ok(v)
}

async fn post_update_all_subscriptions(AxState(app): AxState<Shared>) -> Response {
    let addresses: Vec<String> = app.state.lock().await.subscriptions.iter().map(|s| s.address.clone()).collect();
    let mut results = Vec::new();
    for addr in addresses {
        match update_subscription(&app, &addr).await {
            Ok(n) => results.push(json!({"address": addr, "ok": true, "nodes": n})),
            Err(e) => results.push(json!({"address": addr, "ok": false, "error": e})),
        }
    }
    ok(json!({"results": results}))
}

/// 后台自动更新：每分钟检查一次，到期的订阅依次更新
/// 巡检判定：核心在册但已死、且不在启动中 -> 立即清理（停 TUN/关系统代理）
fn should_cleanup_dead_core(core_present: bool, core_alive: bool, starting: bool) -> bool {
    core_present && !core_alive && !starting
}

/// TUN 显示「运行中」的双查判定：helper 在跑，且（原生模式或链式核心活着）
fn tun_display_running(helper_running: bool, tun_native: bool, core_alive: bool) -> bool {
    helper_running && (tun_native || core_alive)
}

/// 核心存活巡检（5 秒）：核心运行中死亡时自动停 TUN、关系统代理、关 TUN 开关，
/// 避免 TUN 继续捕获流量转发到死端口造成全机黑洞；残留 TUN（核心不在册）同样清理
async fn core_watchdog_loop(app: Shared) {
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        if *app.starting.lock().await > 0 {
            continue;
        }
        // 核心死亡
        let (core_present, core_alive) = {
            let mut c = app.core.lock().await;
            match c.as_mut() {
                Some(cm) => (true, cm.running()),
                None => (false, false),
            }
        };
        if should_cleanup_dead_core(core_present, core_alive, false) {
            let _ = app.core.lock().await.take();
            log(&app, "核心进程已退出（异常）：自动停 TUN、关系统代理".into()).await;
            let _ = helper_call(helper::stop).await;
            *app.tun_native.lock().await = false;
            {
                let mut st = app.state.lock().await;
                if st.tun_enabled {
                    st.tun_enabled = false;
                    let _ = save_state(&st);
                }
            }
            rollback_sysproxy_if_down(&app).await;
            continue;
        }
        // 原生 TUN 的 sing-box 死亡 / 残留 TUN（helper 在跑但核心不在册）
        let helper_running = helper_call(helper::status).await.flatten().unwrap_or(false);
        if helper_running {
            let native = *app.tun_native.lock().await;
            let core_present = app.core.lock().await.is_some();
            if !native && !core_present && *app.starting.lock().await == 0 {
                log(&app, "检测到残留 TUN（核心未运行）：自动停止".into()).await;
                let _ = helper_call(helper::stop).await;
            }
        } else if *app.tun_native.lock().await {
            *app.tun_native.lock().await = false;
            log(&app, "TUN sing-box 已退出（异常）：TUN 开关已关闭".into()).await;
            let mut st = app.state.lock().await;
            if st.tun_enabled {
                st.tun_enabled = false;
                let _ = save_state(&st);
            }
        }
    }
}

/// 启动对账：清掉上一守护进程留下的孤儿——残留 TUN 停掉、
/// 按配置文件路径杀掉孤儿核心进程、系统代理状态与核心存活对齐
async fn startup_reconcile(app: &Shared) {
    if helper_call(helper::status).await.flatten().unwrap_or(false) {
        let _ = helper_call(helper::stop).await;
        log(app, "启动对账：已停止残留 TUN".into()).await;
    }
    for cfg in ["core.json", "singbox.json"] {
        let path = data_dir().join(cfg).display().to_string();
        #[cfg(target_os = "windows")]
        {
            // Windows 按命令行含配置路径精确匹配（CIM 查询），不误杀其他 xray/sing-box
            let script = format!(
                "Get-CimInstance Win32_Process | Where-Object {{ $_.CommandLine -like '*{path}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}"
            );
            if run_tool(&["powershell", "-NoProfile", "-NonInteractive", "-Command", &script], Duration::from_secs(10)).await.is_ok() {
                log(app, format!("启动对账：已终止孤儿核心进程（{cfg}）")).await;
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            // pkill 找到并杀掉进程时退出码 0（run_tool 把非零退出当错误返回）
            if run_tool(&["pkill", "-f", &path], Duration::from_secs(5)).await.is_ok() {
                log(app, format!("启动对账：已终止孤儿核心进程（{cfg}）")).await;
            }
        }
    }
    rollback_sysproxy_if_down(app).await;
}

/// 停机信号：Ctrl-C 或 SIGTERM（launchd bootout 发 SIGTERM）
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn subscription_auto_update_loop(app: Shared) {
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let (enabled, interval_secs, due) = {
            let st = app.state.lock().await;
            let enabled = st.setting.subscription_auto_update_mode == "autoUpdate" && st.setting.subscription_auto_update_interval_hour > 0;
            let interval_secs = st.setting.subscription_auto_update_interval_hour * 3600;
            let now = now_secs();
            let due: Vec<String> = if enabled {
                st.subscriptions.iter().filter(|s| now - s.updated_at >= interval_secs).map(|s| s.address.clone()).collect()
            } else {
                Vec::new()
            };
            (enabled, interval_secs, due)
        };
        let _ = (enabled, interval_secs);
        for addr in due {
            match update_subscription(&app, &addr).await {
                Ok(n) => log(&app, format!("auto-update subscription {addr}: {n} nodes")).await,
                Err(e) => log(&app, format!("auto-update subscription {addr} failed: {e}")).await,
            }
        }
    }
}

// ---------- TUN 透明代理 ----------

/// TUN 辅助服务是否旧于守护版本：已安装但自报版本与守护不一致（旧 helper 无版本字段也算旧）
fn helper_outdated(installed: bool, helper_version: Option<&str>, daemon_version: &str) -> bool {
    installed && helper_version != Some(daemon_version)
}

async fn get_tun(AxState(app): AxState<Shared>) -> Response {
    let enabled = app.state.lock().await.tun_enabled;
    let installed = helper_call(helper::installed).await.unwrap_or(false);
    let helper_running = helper_call(helper::status).await.flatten().unwrap_or(false);
    // 链式模式双查：helper 在跑且核心活着才算运行中（核心死了不显示运行中）
    let native = *app.tun_native.lock().await;
    let core_alive = app.core.lock().await.as_mut().map(|c| c.running()).unwrap_or(false);
    let running = tun_display_running(helper_running, native, core_alive);
    let install_step = app.install_step.lock().await.clone();
    // 守护升级只换 bin 里的守护进程，特权目录里的 helper 副本仍是装它时的版本；
    // 不查版本就会新守护配旧 helper 长期混跑，协议一变就静默失效
    let helper_version = if installed { helper_call(helper::version).await.flatten() } else { None };
    let outdated = helper_outdated(installed, helper_version.as_deref(), env!("CARGO_PKG_VERSION"));
    // TUN 运行中其他软件又把系统代理打开时浏览器会双重代理：
    // 把外部代理状态一并报给页面，在 TUN 卡片上直接警告
    let sp = system_proxy_status(&app).await;
    let external_on = sp.get("externalOn").and_then(|v| v.as_bool()).unwrap_or(false);
    let external_server = sp.get("externalServer").and_then(|v| v.as_str()).unwrap_or("").to_string();
    ok(json!({"enabled": enabled, "installed": installed, "running": running, "installStep": install_step,
        "helperVersion": helper_version, "helperOutdated": outdated,
        "externalProxyOn": external_on, "externalProxyServer": external_server}))
}

#[derive(Deserialize)]
struct TunReq {
    on: bool,
}

async fn post_tun(AxState(app): AxState<Shared>, Json(req): Json<TunReq>) -> Response {
    if req.on && !helper_call(helper::installed).await.unwrap_or(false) {
        return fail("TUN 辅助服务未安装：先点「安装 TUN 辅助服务」");
    }
    // 旧版辅助服务不许开 TUN：守护升级后旧 helper 仍在（Windows 上旧任务还没普通用户
    // 运行权限），直接开只会撞上含糊的启动失败；先重新安装更新到当前版本
    if req.on {
        let hv = helper_call(helper::version).await.flatten();
        if helper_outdated(true, hv.as_deref(), env!("CARGO_PKG_VERSION")) {
            return fail("TUN 辅助服务是旧版本：先点「重新安装 TUN 辅助服务」更新，再开 TUN");
        }
    }
    {
        let mut st = app.state.lock().await;
        st.tun_enabled = req.on;
        if let Err(e) = save_state(&st) {
            return fail(e.to_string());
        }
    }
    // TUN 与系统代理互斥：开 TUN 时关系统代理（TUN 已覆盖全机流量）
    if req.on {
        let (sys_on, ports) = {
            let st = app.state.lock().await;
            (st.sys_proxy_on, st.ports.clone())
        };
        if sys_on {
            match set_system_proxy(false, "global", &ports).await {
                Ok(()) => {
                    let mut st = app.state.lock().await;
                    st.sys_proxy_on = false;
                    let _ = save_state(&st);
                    log(&app, "system proxy turned off (TUN on)".into()).await;
                }
                Err(e) => log(&app, format!("warning: 开 TUN 时关系统代理失败: {e}")).await,
            }
        }
    }
    // 核心运行中则重启应用新模式
    if core_running(&app).await {
        stop_core(&app, false).await;
        if let Err(e) = start_core(&app).await {
            return fail(e);
        }
    }
    get_tun(AxState(app)).await
}

fn build_install_script(exe: &std::path::Path, singbox: &std::path::Path) -> String {
    // 脚本写成文件再以管理员权限执行：把多行脚本塞进 osascript 字符串转义极易出错
    // （早期 bug：\\n 字面量让整段脚本变成一行乱码，什么都没装上）
    format!(
        "#!/bin/sh\nset -e\nexec >>/tmp/hapfq-tun-install.log 2>&1\necho \"== hapfq tun install $(date) ==\"\nmkdir -p /Library/PrivilegedHelperTools\ncp '{exe}' /Library/PrivilegedHelperTools/com.hapfq.helper\ncp '{singbox}' /Library/PrivilegedHelperTools/hapfq-sing-box\nchmod 755 /Library/PrivilegedHelperTools/com.hapfq.helper /Library/PrivilegedHelperTools/hapfq-sing-box\nxattr -dr com.apple.quarantine /Library/PrivilegedHelperTools/hapfq-sing-box /Library/PrivilegedHelperTools/com.hapfq.helper 2>/dev/null || true\n/Library/PrivilegedHelperTools/hapfq-sing-box version >/dev/null 2>&1 && echo \"sing-box version ok\" || echo \"WARN: sing-box version check failed\"\ncat > /Library/LaunchDaemons/com.hapfq.helper.plist <<'PLIST'\n<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n<key>Label</key><string>com.hapfq.helper</string>\n<key>ProgramArguments</key><array><string>/Library/PrivilegedHelperTools/com.hapfq.helper</string><string>tun-helper</string></array>\n<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>\n<key>StandardOutPath</key><string>/var/log/hapfq-helper.log</string>\n<key>StandardErrorPath</key><string>/var/log/hapfq-helper.log</string>\n</dict></plist>\nPLIST\nlaunchctl bootout system/com.hapfq.helper 2>/dev/null || true\nlaunchctl bootstrap system /Library/LaunchDaemons/com.hapfq.helper.plist\nfor i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25; do\n  [ -S /var/run/hapfq-helper.sock ] && break\n  sleep 0.2\ndone\nif [ -S /var/run/hapfq-helper.sock ]; then\n  echo \"INSTALL_OK\"\nelse\n  echo \"INSTALL_FAIL: socket not ready\"\n  tail -20 /var/log/hapfq-helper.log 2>/dev/null || true\n  exit 1\nfi\n",
        exe = exe.display(),
        singbox = singbox.display()
    )
}

fn tail_file(path: &str, max_chars: usize) -> String {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let tail: String = text.chars().rev().take(max_chars).collect::<String>().chars().rev().collect();
    tail.trim().to_string()
}

async fn install_helper(app: &Shared) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        return install_helper_win(app).await;
    }
    if !cfg!(target_os = "macos") {
        return Err("TUN 辅助服务不支持当前系统".into());
    }
    log(app, "TUN install step 1/3: prepare sing-box".into()).await;
    set_install_step(app, "准备 sing-box…").await;
    if find_singbox().is_none() {
        if core_running(app).await {
            log(app, "sing-box missing: download via HapFQ SOCKS first (no extra VPN needed)".into()).await;
        } else {
            log(app, "sing-box missing and core stopped: try system proxy/direct; if download fails, start HapFQ core or keep existing VPN/system proxy on".into()).await;
        }
    }
    let singbox = ensure_singbox(app).await?;
    // 规则集在安装阶段就备好：TUN 开启时不再现下载，分流（国内直连）一开就全
    ensure_rulesets(app).await;
    log(app, "TUN install step 2/3: run admin install script (password dialog)".into()).await;
    set_install_step(app, "等待管理员密码（弹框）…").await;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let script_path = data_dir().join("tun-install-gen.sh");
    std::fs::write(&script_path, build_install_script(&exe, &singbox)).map_err(|e| e.to_string())?;
    let osa = format!("do shell script \"/bin/sh '{}'\" with administrator privileges", script_path.display());
    let admin_result = run_cmd_timeout(&["osascript".into(), "-e".into(), osa], Duration::from_secs(120)).await;
    if let Err(e) = &admin_result {
        // 密码框没弹出来/被取消：改开终端窗口跑 sudo（终端是图形应用，密码提示一定可见）
        log(app, format!("TUN install: admin dialog failed ({e}), falling back to Terminal")).await;
        let term_osa = format!(
            "tell application \"Terminal\" to do script \"sudo /bin/sh '{}'\"",
            script_path.display()
        );
        let _ = run_cmd_timeout(&["osascript".into(), "-e".into(), term_osa, "-e".into(), "tell application \"Terminal\" to activate".into()], Duration::from_secs(30)).await;
        log(app, "TUN install step 3/3: waiting for Terminal sudo install".into()).await;
        set_install_step(app, "已打开终端窗口，请在终端输入密码…").await;
        for _ in 0..180 {
            if helper_call(helper::installed).await.unwrap_or(false) {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let log_tail = tail_file("/tmp/hapfq-tun-install.log", 500);
        return Err(format!("已打开终端窗口，请在终端输入密码完成安装；若终端没出现，检查安装日志: {log_tail}"));
    }
    log(app, "TUN install step 3/3: waiting for helper socket".into()).await;
    set_install_step(app, "等待辅助服务就绪…").await;
    for _ in 0..25 {
        if helper_call(helper::installed).await.unwrap_or(false) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let log_tail = tail_file("/tmp/hapfq-tun-install.log", 500);
    let helper_tail = tail_file("/var/log/hapfq-helper.log", 300);
    Err(format!("辅助服务未响应。安装日志: {log_tail}；helper 日志: {helper_tail}"))
}


/// Windows TUN 安装脚本（纯函数，可测）：以管理员权限运行的 PowerShell。
/// 建 %ProgramData%\HapFQ（Users 可写配置）、复制 sing-box + wintun.dll、
/// 写 helper-version.txt、创建计划任务 HapFQTun（SYSTEM、最高权限、远期触发只手动 /Run）。
/// 任务用 XML 创建：schtasks /TR 的引号与 /SD 日期格式都受区域设置影响（中文 Windows 上
/// /SD 01/01/2099 可能被拒、单引号路径会建出无法启动的任务），XML 的 ISO 日期与
/// Command 元素无此问题；ExecutionTimeLimit PT0S 取消默认 72 小时上限（tun-run 常驻）。
fn build_install_script_win(exe: &std::path::Path, singbox: &std::path::Path, wintun: &std::path::Path) -> String {
    format!(
        "$ErrorActionPreference='Stop'\r\n         $dir = Join-Path $env:ProgramData 'HapFQ'\r\n         New-Item -ItemType Directory -Force -Path $dir | Out-Null\r\n         Copy-Item '{singbox}' (Join-Path $dir 'hapfq-sing-box.exe') -Force\r\n         Copy-Item '{wintun}' (Join-Path $dir 'wintun.dll') -Force\r\n         icacls $dir /grant 'Users:(OI)(CI)M' | Out-Null\r\n         if ($LASTEXITCODE -ne 0) {{ throw \"icacls failed: $LASTEXITCODE\" }}\r\n         $exeEsc = [System.Security.SecurityElement]::Escape('{exe}')\r\n         $workEsc = [System.Security.SecurityElement]::Escape('{workdir}')\r\n         $xml = \"<?xml version=`\"1.0`\" encoding=`\"UTF-16`\"?>`r`n<Task version=`\"1.2`\" xmlns=`\"http://schemas.microsoft.com/windows/2004/02/mit/task`\">`r`n<RegistrationInfo><Description>HapFQ TUN helper</Description><SecurityDescriptor>D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;AU)</SecurityDescriptor></RegistrationInfo>`r`n<Triggers><TimeTrigger><StartBoundary>2099-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers>`r`n<Principals><Principal id=`\"Author`\"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>`r`n<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowHardTerminate>true</AllowHardTerminate><StartWhenAvailable>false</StartWhenAvailable><RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><Hidden>false</Hidden><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>7</Priority></Settings>`r`n<Actions Context=`\"Author`\"><Exec><Command>$exeEsc</Command><Arguments>tun-run</Arguments><WorkingDirectory>$workEsc</WorkingDirectory></Exec></Actions>`r`n</Task>\"\r\n         Set-Content -Path (Join-Path $dir 'task.xml') -Value $xml -Encoding Unicode\r\n         schtasks /Create /TN HapFQTun /XML (Join-Path $dir 'task.xml') /F | Out-Null\r\n         if ($LASTEXITCODE -ne 0) {{ throw \"schtasks create failed: $LASTEXITCODE\" }}\r\n         Set-Content -Path (Join-Path $dir 'helper-version.txt') -Value '{version}' -Encoding ASCII\r\n         Write-Output 'INSTALL_OK'\r\n",
        exe = exe.display(),
        workdir = exe.parent().map(|p| p.display().to_string()).unwrap_or_default(),
        singbox = singbox.display(),
        wintun = wintun.display(),
        version = env!("CARGO_PKG_VERSION")
    )
}

#[cfg(target_os = "windows")]
async fn install_helper_win(app: &Shared) -> Result<(), String> {
    log(app, "TUN install (win) step 1/3: prepare sing-box + wintun".into()).await;
    set_install_step(app, "准备 sing-box 与 wintun…").await;
    let singbox = ensure_singbox(app).await?;
    ensure_rulesets(app).await;
    let wintun = ensure_wintun(app).await?;
    log(app, "TUN install (win) step 2/3: elevated install script (UAC)".into()).await;
    set_install_step(app, "等待管理员授权（UAC）…").await;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    // 先清版本标记：验证认「标记被本次脚本重写为当前版本」，不清的话 UAC 被取消
    // 也会拿旧标记误判成功（升级机上 sing-box 与标记本就存在）
    helper::win_clear_version_marker();
    let script_path = data_dir().join("tun-install-gen.ps1");
    // PowerShell 5.1 对无 BOM 的 UTF-8 按 ANSI 解码，中文必乱码：脚本必须带 UTF-8 BOM
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend(build_install_script_win(&exe, &singbox, &wintun).as_bytes());
    std::fs::write(&script_path, bytes).map_err(|e| e.to_string())?;
    let ps = format!(
        "Start-Process powershell -Verb RunAs -Wait -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','{}'",
        script_path.display()
    );
    run_cmd_timeout(&["powershell".into(), "-NoProfile".into(), "-Command".into(), ps], Duration::from_secs(180))
        .await
        .map_err(|e| format!("管理员安装失败（UAC 被取消？）: {e}"))?;
    log(app, "TUN install (win) step 3/3: verify task".into()).await;
    set_install_step(app, "验证计划任务…").await;
    // 验证等足 60 秒：UAC 批准慢时脚本完成晚，旧 5 秒窗口会误报失败。
    // 成功判定认版本标记 == 当前版本（标记在任务建好后才写、安装前已清掉），
    // 只看文件存在会在升级机上误判（旧文件一直在）
    for _ in 0..300 {
        let v = helper_call(helper::version).await.flatten();
        if v.as_deref() == Some(env!("CARGO_PKG_VERSION")) && helper_call(helper::installed).await.unwrap_or(false) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Err("计划任务 HapFQTun 未就绪：请确认 UAC 已批准，或以管理员身份运行安装包修复".into())
}

/// 确保 wintun.dll 就绪：exe 同目录（安装包随附）-> 数据目录 -> 官方包下载（wintun.net）。
#[cfg(target_os = "windows")]
async fn ensure_wintun(app: &Shared) -> Result<PathBuf, String> {
    if let Some(d) = exe_dir() {
        let p = d.join("wintun.dll");
        if p.exists() {
            return Ok(p);
        }
    }
    let target = data_dir().join("wintun.dll");
    if target.exists() {
        return Ok(target);
    }
    let url = "https://www.wintun.net/builds/wintun-0.14.1.zip";
    let zip_path = data_dir().join("wintun-0.14.1.zip");
    download_file(app, url, &zip_path, 300).await?;
    let tmp_dir = data_dir().join(".wintun-dl");
    let _ = std::fs::create_dir_all(&tmp_dir);
    run_tool(&["tar", "-xf", &zip_path.to_string_lossy(), "-C", &tmp_dir.to_string_lossy()], Duration::from_secs(60)).await?;
    let src = tmp_dir.join("wintun").join("bin").join("amd64").join("wintun.dll");
    if !src.exists() {
        return Err(format!("wintun 解压后没找到 amd64 wintun.dll，可手动下载 {url} 解压后把 wintun.dll 放到 {}", target.display()));
    }
    std::fs::copy(&src, &target).map_err(|e| format!("wintun 安装失败: {e}"))?;
    Ok(target)
}

async fn post_tun_install(AxState(app): AxState<Shared>) -> Response {
    let result = install_helper(&app).await;
    set_install_step(&app, "").await;
    match result {
        Ok(()) => {
            log(&app, "TUN helper installed".into()).await;
            get_tun(AxState(app)).await
        }
        Err(e) => {
            log(&app, format!("TUN helper install failed: {e}")).await;
            fail(format!("安装 TUN 辅助服务失败: {e}"))
        }
    }
}

async fn get_logs(AxState(app): AxState<Shared>) -> Response {
    let logs = app.logs.lock().await;
    let core_lines: Vec<String> = std::fs::read_to_string(data_dir().join("core.log"))
        .map(|s| {
            let all: Vec<&str> = s.lines().collect();
            all[all.len().saturating_sub(100)..].iter().map(|l| l.to_string()).collect()
        })
        .unwrap_or_default();
    ok(json!({"lines": logs.iter().cloned().collect::<Vec<_>>(), "coreLines": core_lines}))
}

async fn get_share(AxState(app): AxState<Shared>) -> Response {
    let st = app.state.lock().await;
    match st.connected_node() {
        Some(n) => ok(json!({"link": hapfq_core::to_link(&n)})),
        None => ok(json!({"link": ""})),
    }
}

// ---------- 节点分享（链接 + 二维码）----------

#[derive(Deserialize)]
struct LocatorQuery {
    #[serde(default)]
    locator: String,
}

/// locator → 节点（手动 server:N 与订阅 sub:M:N 均可；auto: 组不是单个节点，明确报错）
fn resolve_share_node(st: &State, locator: &str) -> Result<Node, String> {
    if locator.starts_with("auto:") {
        return Err("自动组没有单个分享链接，请分享组内的具体节点".into());
    }
    st.resolve(locator).map_err(|e| e.to_string())
}

async fn get_node_link(AxState(app): AxState<Shared>, Query(q): Query<LocatorQuery>) -> Response {
    let st = app.state.lock().await;
    let node = match resolve_share_node(&st, &q.locator) {
        Ok(n) => n,
        Err(e) => return fail(e),
    };
    match hapfq_core::node_to_link(&node) {
        Some(link) => ok(json!({"link": link, "name": node.name, "protocol": node.protocol.as_str()})),
        None => fail(format!("协议 {} 暂不支持生成分享链接", node.protocol.as_str())),
    }
}

/// 链接 → 二维码 SVG 文本（纯函数，可测）。链接过长超出二维码容量时报错。
fn qr_svg(text: &str) -> Result<String, String> {
    let code = qrcode::QrCode::new(text.as_bytes()).map_err(|e| format!("生成二维码失败（链接可能过长）: {e}"))?;
    Ok(code
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(240, 240)
        .quiet_zone(true)
        .build())
}

async fn get_node_qr(AxState(app): AxState<Shared>, Query(q): Query<LocatorQuery>) -> Response {
    let st = app.state.lock().await;
    let node = match resolve_share_node(&st, &q.locator) {
        Ok(n) => n,
        Err(e) => return fail(e),
    };
    let Some(link) = hapfq_core::node_to_link(&node) else {
        return fail(format!("协议 {} 暂不支持生成分享链接", node.protocol.as_str()));
    };
    match qr_svg(&link) {
        Ok(svg) => ok(json!({"svg": svg, "link": link, "name": node.name})),
        Err(e) => fail(e),
    }
}

#[derive(Deserialize)]
struct ImportQrBody {
    /// 图片字节的 base64（可带 data:image/...;base64, 前缀）
    image: String,
}

/// 图片字节 → 二维码文本（纯函数，可测）。支持 PNG/JPEG。
fn decode_qr_image(bytes: &[u8]) -> Result<String, String> {
    let img = image::load_from_memory(bytes).map_err(|e| format!("图片解码失败（只支持 PNG/JPEG）: {e}"))?;
    let gray = img.to_luma8();
    let mut prepared = rqrr::PreparedImage::prepare(gray);
    let grids = prepared.detect_grids();
    if grids.is_empty() {
        return Err("图片里没有检测到二维码".into());
    }
    let mut last_err = String::new();
    for grid in &grids {
        match grid.decode() {
            Ok((_, content)) => {
                let content = content.trim().to_string();
                if !content.is_empty() {
                    return Ok(content);
                }
            }
            Err(e) => last_err = format!("{e:?}"),
        }
    }
    Err(format!("二维码解码失败: {last_err}"))
}

async fn post_import_qr(AxState(app): AxState<Shared>, Json(b): Json<ImportQrBody>) -> Response {
    use base64::Engine as _;
    let b64 = b.image.trim().split(",").last().unwrap_or("").trim();
    let bytes = match base64::engine::general_purpose::STANDARD.decode(b64) {
        Ok(v) => v,
        Err(e) => return fail(format!("图片 base64 解码失败: {e}")),
    };
    if bytes.len() > 8 * 1024 * 1024 {
        return fail("图片过大（上限 8MB）");
    }
    let text = match decode_qr_image(&bytes) {
        Ok(t) => t,
        Err(e) => return fail(e),
    };
    log(&app, format!("qr import decoded: {} chars", text.len())).await;
    // 二维码内容可能是节点链接或订阅 URL，走与文本导入完全相同的逻辑
    do_import(&app, &text, "").await
}

// ---------- 系统代理（macOS networksetup）----------
/// 构造 networksetup 命令序列（纯函数，可测）。
/// mode="global"：socks 指向 socks 口并开启，web/secureweb 关闭（全机走全局代理）；
/// mode="rule"：web/secureweb 指向规则口并开启，socks 关闭（全机走规则分流）；
/// on=false：三者全关。端口取 state.ports，不写死。
fn sysproxy_commands(services: &[String], ports: &Ports, on: bool, mode: &str) -> Vec<Vec<String>> {
    let ns = |args: Vec<String>| -> Vec<String> { std::iter::once("networksetup".to_string()).chain(args).collect() };
    let mut cmds = Vec::new();
    for svc in services {
        if !on {
            cmds.push(ns(vec!["-setsocksfirewallproxystate".into(), svc.clone(), "off".into()]));
            cmds.push(ns(vec!["-setwebproxystate".into(), svc.clone(), "off".into()]));
            cmds.push(ns(vec!["-setsecurewebproxystate".into(), svc.clone(), "off".into()]));
        } else if mode == "rule" {
            let rule = ports.http_with_pac.to_string();
            cmds.push(ns(vec!["-setwebproxy".into(), svc.clone(), "127.0.0.1".into(), rule.clone()]));
            cmds.push(ns(vec!["-setwebproxystate".into(), svc.clone(), "on".into()]));
            cmds.push(ns(vec!["-setsecurewebproxy".into(), svc.clone(), "127.0.0.1".into(), rule]));
            cmds.push(ns(vec!["-setsecurewebproxystate".into(), svc.clone(), "on".into()]));
            cmds.push(ns(vec!["-setsocksfirewallproxystate".into(), svc.clone(), "off".into()]));
        } else {
            cmds.push(ns(vec!["-setsocksfirewallproxy".into(), svc.clone(), "127.0.0.1".into(), ports.socks5.to_string()]));
            cmds.push(ns(vec!["-setsocksfirewallproxystate".into(), svc.clone(), "on".into()]));
            cmds.push(ns(vec!["-setwebproxystate".into(), svc.clone(), "off".into()]));
            cmds.push(ns(vec!["-setsecurewebproxystate".into(), svc.clone(), "off".into()]));
        }
    }
    cmds
}

// ---------- 系统代理（Windows 注册表）----------
/// Windows 系统代理注册表键（WinINet 按用户设置）
const WIN_INET_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
/// 本地/内网绕过列表（ProxyOverride）
const WIN_PROXY_OVERRIDE: &str = "<local>;localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*";

/// 构造 Windows 系统代理命令序列（纯函数，可测）：reg add 写注册表 + PowerShell 广播
/// WinINet 设置变更（InternetSetOption 39/37），让已打开的浏览器立即生效。
/// mode="rule"：ProxyServer=http=规则口;https=规则口；mode="global"：socks= socks 口；
/// on=false：ProxyEnable=0（保留 ProxyServer 值，与系统设置关代理一致）。
fn win_sysproxy_commands(ports: &Ports, on: bool, mode: &str) -> Vec<Vec<String>> {
    let reg = |args: Vec<String>| -> Vec<String> { std::iter::once("reg".to_string()).chain(args).collect() };
    let mut cmds = Vec::new();
    if on {
        let server = if mode == "rule" {
            format!("http=127.0.0.1:{};https=127.0.0.1:{}", ports.http_with_pac, ports.http_with_pac)
        } else {
            format!("socks=127.0.0.1:{}", ports.socks5)
        };
        cmds.push(reg(vec!["add".into(), WIN_INET_KEY.into(), "/v".into(), "ProxyServer".into(), "/t".into(), "REG_SZ".into(), "/d".into(), server, "/f".into()]));
        cmds.push(reg(vec!["add".into(), WIN_INET_KEY.into(), "/v".into(), "ProxyOverride".into(), "/t".into(), "REG_SZ".into(), "/d".into(), WIN_PROXY_OVERRIDE.into(), "/f".into()]));
        cmds.push(reg(vec!["add".into(), WIN_INET_KEY.into(), "/v".into(), "ProxyEnable".into(), "/t".into(), "REG_DWORD".into(), "/d".into(), "1".into(), "/f".into()]));
    } else {
        cmds.push(reg(vec!["add".into(), WIN_INET_KEY.into(), "/v".into(), "ProxyEnable".into(), "/t".into(), "REG_DWORD".into(), "/d".into(), "0".into(), "/f".into()]));
    }
    cmds.push(win_wininet_refresh_command());
    cmds
}

/// WinINet 刷新命令（纯函数）：广播设置变更，浏览器无需重启即生效
fn win_wininet_refresh_command() -> Vec<String> {
    let script = "Add-Type -Namespace WinINet -Name Native -MemberDefinition '[DllImport(\"wininet.dll\")] public static extern bool InternetSetOption(IntPtr h, int o, IntPtr b, int l);'; [WinINet.Native]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0) | Out-Null; [WinINet.Native]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0) | Out-Null";
    vec!["powershell".into(), "-NoProfile".into(), "-NonInteractive".into(), "-Command".into(), script.into()]
}

/// 解析 `reg query ... /v ProxyEnable` 与 `/v ProxyServer` 输出（纯函数，可测）。
/// 返回 (是否启用, ProxyServer 原值)。端口必须精确等于 HapFQ 的才算 HapFQ 开启，
/// 别软件写的本机代理（如 127.0.0.1:3067）归 external。
fn parse_win_proxy(enable_out: &str, server_out: &str) -> (bool, String) {
    let enabled = enable_out.lines().any(|l| {
        let l = l.trim();
        l.starts_with("ProxyEnable") && (l.ends_with("0x1") || l.ends_with("1"))
    });
    let server = server_out
        .lines()
        .find_map(|l| {
            let l = l.trim();
            l.strip_prefix("ProxyServer").map(|rest| {
                rest.trim().strip_prefix("REG_SZ").map(|v| v.trim().to_string()).unwrap_or_else(|| rest.trim().to_string())
            })
        })
        .unwrap_or_default();
    (enabled, server)
}

/// 由 ProxyServer 值判定 HapFQ 模式（纯函数）：rule/global/None（非 HapFQ 或未启用）
fn win_proxy_mode(enabled: bool, server: &str, ports: &Ports) -> Option<&'static str> {
    if !enabled {
        return None;
    }
    let s = server.replace(' ', "");
    if s == format!("http=127.0.0.1:{};https=127.0.0.1:{}", ports.http_with_pac, ports.http_with_pac) {
        Some("rule")
    } else if s == format!("socks=127.0.0.1:{}", ports.socks5) {
        Some("global")
    } else {
        None
    }
}

async fn run_cmd(args: &[String]) -> Result<String, String> {
    run_cmd_timeout(args, Duration::from_secs(10)).await
}

async fn run_cmd_timeout(args: &[String], timeout: Duration) -> Result<String, String> {
    // 无超时会挂死：osascript 管理员密码框没人点时 output() 永远等下去，
    // 曾经让「停止核心」请求永不返回、页面毫无反馈
    let out = tokio::time::timeout(timeout, tokio::process::Command::new(&args[0]).args(&args[1..]).output())
        .await
        .map_err(|_| format!("命令超时（{} 秒未完成）: {}", timeout.as_secs(), args[0]))?
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let out_s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Err(if err.is_empty() { out_s } else { err })
    }
}

/// 列出全部网络服务（跳过首行说明与 * 开头的禁用服务）
async fn list_network_services() -> Result<Vec<String>, String> {
    let out = run_cmd(&["networksetup".into(), "-listallnetworkservices".into()]).await?;
    Ok(out
        .lines()
        .skip(1)
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty() && !l.starts_with('*'))
        .collect())
}

async fn set_system_proxy(on: bool, mode: &str, ports: &Ports) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        for cmd in win_sysproxy_commands(ports, on, mode) {
            run_cmd(&cmd).await.map_err(|e| format!("写 Windows 系统代理失败: {e}"))?;
        }
        return Ok(());
    }
    if !cfg!(target_os = "macos") {
        return Err(format!("系统代理开关不支持当前系统（{}）", std::env::consts::OS));
    }
    let services = list_network_services().await?;
    if services.is_empty() {
        return Err("找不到可用的网络服务（Wi-Fi/以太网）".into());
    }
    let cmds = sysproxy_commands(&services, ports, on, mode);
    for cmd in &cmds {
        if let Err(e) = run_cmd(cmd).await {
            // 直接执行可能需要管理员权限：退到 osascript 弹 macOS 密码框（密码只进系统对话框，不经聊天）
            let joined = cmds.iter().map(|c| c.iter().map(|a| format!("'{a}'")).collect::<Vec<_>>().join(" ")).collect::<Vec<_>>().join(" && ");
            let script = format!("do shell script \"{joined}\" with administrator privileges");
            return run_cmd_timeout(&["osascript".into(), "-e".into(), script], Duration::from_secs(120)).await.map(|_| ()).map_err(|e2| {
                format!("networksetup 执行失败: {e}；管理员方式也失败: {e2}。可改用包内 system-proxy.sh 以 sudo 运行，或手动在系统设置里填写代理")
            });
        }
    }
    Ok(())
}

async fn system_proxy_status(app: &Shared) -> Value {
    let (state_on, state_mode) = {
        let st = app.state.lock().await;
        (st.sys_proxy_on, if st.sys_proxy_mode.is_empty() { "global".to_string() } else { st.sys_proxy_mode.clone() })
    };
    #[cfg(target_os = "windows")]
    {
        let ports = app.state.lock().await.ports.clone();
        let enable_out = run_cmd(&["reg".into(), "query".into(), WIN_INET_KEY.into(), "/v".into(), "ProxyEnable".into()]).await.unwrap_or_default();
        let server_out = run_cmd(&["reg".into(), "query".into(), WIN_INET_KEY.into(), "/v".into(), "ProxyServer".into()]).await.unwrap_or_default();
        let (enabled, server) = parse_win_proxy(&enable_out, &server_out);
        return match win_proxy_mode(enabled, &server, &ports) {
            Some(m) => json!({"supported": true, "on": true, "enabled": true, "mode": m, "externalOn": false, "externalServer": ""}),
            None => json!({"supported": true, "on": false, "enabled": false, "mode": state_mode,
                "externalOn": enabled && !server.is_empty(), "externalServer": if enabled { server } else { String::new() }}),
        };
    }
    if !cfg!(target_os = "macos") {
        return json!({"supported": false, "on": state_on, "enabled": state_on, "mode": state_mode});
    }
    // 实读第一个服务的 socks/web 状态推导当前模式，读不到时回退到 State 记录
    let services = list_network_services().await.unwrap_or_default();
    if let Some(svc) = services.first() {
        let ports = app.state.lock().await.ports.clone();
        // 端口必须精确等于 HapFQ 的，别的软件写的本机代理不算 HapFQ 开启
        let parse_enabled = |out: &str, expected_port: u16| -> bool {
            let get = |k: &str| out.lines().find_map(|l| l.strip_prefix(k).map(|v| v.trim().to_string())).unwrap_or_default();
            get("Enabled:") == "Yes" && get("Server:") == "127.0.0.1" && get("Port:") == expected_port.to_string()
        };
        let socks = run_cmd(&["networksetup".into(), "-getsocksfirewallproxy".into(), svc.clone()]).await.unwrap_or_default();
        let web = run_cmd(&["networksetup".into(), "-getwebproxy".into(), svc.clone()]).await.unwrap_or_default();
        let (on, mode) = if parse_enabled(&socks, ports.socks5) {
            (true, "global")
        } else if parse_enabled(&web, ports.http_with_pac) {
            (true, "rule")
        } else {
            (false, state_mode.as_str())
        };
        return json!({"supported": true, "on": on, "enabled": on, "mode": mode, "service": svc, "services": services});
    }
    json!({"supported": true, "on": state_on, "enabled": state_on, "mode": state_mode, "services": services})
}

async fn get_sysproxy(AxState(app): AxState<Shared>) -> Response {
    ok(system_proxy_status(&app).await)
}

#[derive(Deserialize)]
struct SysproxyBody {
    #[serde(default)]
    on: Option<bool>,
    /// 兼容旧版 UI 的 {enabled} 形状
    #[serde(default)]
    enabled: Option<bool>,
    /// "global" | "rule"，缺省用 State 里记住的模式
    #[serde(default)]
    mode: String,
}

async fn apply_system_proxy(app: &Shared, on: bool, mode: &str) -> Response {
    if !cfg!(any(target_os = "macos", target_os = "windows")) {
        return fail(format!("系统代理开关不支持当前系统（{}）", std::env::consts::OS));
    }
    if on && !core_running(&app).await {
        return fail("先启动核心再开系统代理，否则全机流量会指向未运行的代理端口而断网");
    }
    // TUN 与系统代理互斥（双向）：TUN 已捕获全机流量，再开系统代理只会多一层重复分流
    if on && helper_call(helper::status).await.flatten().unwrap_or(false) {
        return fail("TUN 运行中，无需开系统代理（全机流量已由 TUN 捕获）；如需用系统代理，先关闭 TUN");
    }
    let mode = if mode == "rule" { "rule" } else { "global" };
    let ports = app.state.lock().await.ports.clone();
    match set_system_proxy(on, mode, &ports).await {
        Ok(()) => {
            {
                let mut st = app.state.lock().await;
                st.sys_proxy_on = on;
                if on {
                    st.sys_proxy_mode = mode.to_string();
                }
                let _ = save_state(&st);
            }
            log(app, format!("system proxy {} ({mode})", if on { "enabled" } else { "disabled" })).await;
            ok(system_proxy_status(app).await)
        }
        Err(e) => fail(e),
    }
}

async fn post_sysproxy(AxState(app): AxState<Shared>, Json(b): Json<SysproxyBody>) -> Response {
    let on = b.on.or(b.enabled).unwrap_or(false);
    let mode = if b.mode.is_empty() {
        let m = app.state.lock().await.sys_proxy_mode.clone();
        if m.is_empty() { "global".to_string() } else { m }
    } else {
        b.mode.clone()
    };
    apply_system_proxy(&app, on, &mode).await
}

async fn put_sysproxy(AxState(app): AxState<Shared>, Json(b): Json<SysproxyBody>) -> Response {
    post_sysproxy(AxState(app), Json(b)).await
}

fn router(app: Shared) -> Router {
    Router::new()
        .route("/", get(|| async { Html(UI) }))
        .route("/api/version", get(get_version))
        .route("/api/account", get(get_account).post(post_account))
        .route("/api/login", post(post_login))
        .route("/api/state", get(get_state))
        .route("/api/nodes", axum::routing::delete(delete_nodes))
        .route("/api/rename", axum::routing::put(put_rename))
        .route("/api/groups", axum::routing::post(post_groups))
        .route("/api/nodes/import", post(post_import))
        .route("/api/nodes/link", get(get_node_link))
        .route("/api/nodes/qr", get(get_node_qr))
        .route("/api/nodes/import-qr", post(post_import_qr).layer(axum::extract::DefaultBodyLimit::max(12 * 1024 * 1024)))
        .route("/api/connect", post(post_connect).delete(delete_connect))
        .route("/api/core", post(post_core).delete(delete_core))
        .route("/api/latency", get(get_latency))
        .route("/api/settings", get(get_settings).put(put_settings))
        .route("/api/ports", get(get_ports).put(put_ports))
        .route("/api/rules", get(get_rules).put(put_rules))
        .route("/api/rules/preset", axum::routing::put(put_rules_preset))
        .route("/api/rules/gfwlist/update", post(post_gfwlist_update))
        .route("/api/geo/update", post(post_geo_update))
        .route("/api/core/updates", get(get_core_updates))
        .route("/api/core/update", post(post_core_update))
        .route("/api/outbounds", get(get_outbounds))
        .route("/api/outbound", post(post_outbound).put(put_outbound).delete(delete_outbound))
        .route("/api/subscriptions", axum::routing::put(put_subscription))
        .route("/api/subscriptions/dedupe", post(post_subscription_dedupe))
        .route("/api/subscriptions/filter", axum::routing::put(put_subscription_filter))
        .route("/api/subscriptions/update-all", post(post_update_all_subscriptions))
        .route("/api/sysproxy", get(get_sysproxy).post(post_sysproxy).put(put_sysproxy))
        .route("/api/tun", get(get_tun).post(post_tun))
        .route("/api/tun/install", post(post_tun_install))
        .route("/api/logs", get(get_logs))
        .route("/api/share", get(get_share))
        .route("/api/traffic", get(get_traffic))
        .route("/api/backup", get(get_backup))
        .route("/api/backup/restore", post(post_backup_restore))
        .layer(middleware::from_fn_with_state(app.clone(), auth_mw))
        .layer(tower_http::cors::CorsLayer::permissive())
        .with_state(app)
}


/// 紧急恢复（`hapfq rescue`）：页面打不开时命令行一键停 TUN、停核心、关系统代理，恢复直连。
/// 每步都验证后再报结果，不无条件打 ✓。
fn rescue() {
    #[cfg(target_os = "windows")]
    {
        rescue_win();
        return;
    }
    #[cfg(not(target_os = "windows"))]
    rescue_unix();
}

/// Windows 紧急恢复：停 TUN 任务与 sing-box、停核心、注册表关代理、curl.exe 自检。
#[cfg(target_os = "windows")]
fn rescue_win() {
    fn tasklist_has(image: &str) -> bool {
        std::process::Command::new("tasklist")
            .args(["/FI", &format!("IMAGENAME eq {image}"), "/NH"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains(image))
            .unwrap_or(false)
    }
    fn taskkill(image: &str) {
        let _ = std::process::Command::new("taskkill").args(["/IM", image, "/T", "/F"]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
    }
    println!("HapFQ 紧急恢复：停 TUN / 停核心 / 关系统代理");
    // 1) TUN：helper stop（写停止标志 + 结束任务 + 终止 sing-box），复查进程
    let _ = helper::stop();
    std::thread::sleep(std::time::Duration::from_millis(800));
    if tasklist_has("hapfq-sing-box.exe") {
        println!("· TUN sing-box 仍在运行（可能需要管理员权限终止）…");
        taskkill("hapfq-sing-box.exe");
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    if tasklist_has("hapfq-sing-box.exe") {
        println!("✗ TUN sing-box 仍在：请以管理员身份运行本命令，或手动 taskkill /IM hapfq-sing-box.exe /F");
    } else {
        println!("✓ TUN 已停（进程复查通过）");
    }
    // 2) 核心进程（xray.exe / sing-box.exe；hapfq-sing-box.exe 已在上一步处理）
    taskkill("xray.exe");
    taskkill("sing-box.exe");
    std::thread::sleep(std::time::Duration::from_millis(300));
    if tasklist_has("xray.exe") || tasklist_has("sing-box.exe") {
        println!("✗ 核心进程仍在：请手动 taskkill /IM xray.exe /F");
    } else {
        println!("✓ 核心进程已清理（复查通过）");
    }
    // 3) 系统代理：注册表关闭后读回确认
    let ports = Ports::default();
    for cmd in win_sysproxy_commands(&ports, false, "rule") {
        let _ = std::process::Command::new(&cmd[0]).args(&cmd[1..]).status();
    }
    let enable_out = std::process::Command::new("reg").args(["query", WIN_INET_KEY, "/v", "ProxyEnable"]).output().map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
    let (still_on, _) = parse_win_proxy(&enable_out, "");
    if still_on {
        println!("✗ 系统代理仍开启：请在 Windows 设置→网络和 Internet→代理 里手动关闭");
    } else {
        println!("✓ 系统代理已关（注册表读回确认）");
    }
    // 4) 连通自检
    std::thread::sleep(std::time::Duration::from_secs(2));
    let code = std::process::Command::new("curl.exe").args(["-s", "--ssl-revoke-best-effort", "--max-time", "5", "https://www.baidu.com", "-o", "NUL", "-w", "%{http_code}"]).output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    if code == "200" {
        println!("✓ 直连自检：百度 200，网络已恢复");
    } else {
        println!("✗ 直连自检未通（百度返回 {code}）：检查网线/Wi-Fi，或重启电脑后再试");
    }
    // 5) 确守护在跑并打开页面
    let ver = | | std::process::Command::new("curl.exe").args(["-s", "--max-time", "2", "http://127.0.0.1:2017/api/version"]).output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
    if !ver().contains("\"version\"") {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let _ = std::process::Command::new("wscript.exe").arg(dir.join("run-hidden.vbs")).spawn();
            }
        }
        for _ in 0..20 {
            std::thread::sleep(std::time::Duration::from_millis(500));
            if ver().contains("\"version\"") { break; }
        }
    }
    if ver().contains("\"version\"") {
        println!("✓ 守护已运行，正在打开页面…");
        let _ = std::process::Command::new("cmd").args(["/C", "start", "", "http://127.0.0.1:2017"]).status();
    } else {
        println!("✗ 守护仍未起来：请双击 HapFQ 快捷方式，或重装安装包");
    }
    // 快捷方式启动时窗口一闪而过看不到结果：停住等回车（HAPFQ_NO_PAUSE=1 跳过）
    if std::env::var("HAPFQ_NO_PAUSE").is_err() {
        println!("按回车关闭窗口…");
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
    }
}

#[cfg(not(target_os = "windows"))]
fn rescue_unix() {
    fn pgrep(pat: &str) -> bool {
        std::process::Command::new("pgrep").args(["-f", pat]).stdout(std::process::Stdio::null()).status().map(|s| s.success()).unwrap_or(false)
    }
    println!("HapFQ 紧急恢复：停 TUN / 停核心 / 关系统代理");
    // 1) TUN：先经 helper 正规停；复查 root 的 sing-box 还在则 sudo 终止
    let _ = helper::stop();
    std::thread::sleep(std::time::Duration::from_millis(500));
    if pgrep("hapfq-sing-box") {
        println!("· TUN sing-box 仍在运行（helper 可能已死），用 sudo 终止…");
        let _ = std::process::Command::new("sudo").args(["pkill", "-f", "hapfq-sing-box"]).status();
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    if pgrep("hapfq-sing-box") {
        println!("✗ TUN sing-box 仍在：请手动执行 sudo pkill -9 -f hapfq-sing-box");
    } else {
        println!("✓ TUN 已停（进程复查通过）");
    }
    // 2) 核心进程
    for pat in [".hapfq/xray", ".hapfq/sing-box"] {
        let _ = std::process::Command::new("pkill").args(["-f", pat]).status();
    }
    std::thread::sleep(std::time::Duration::from_millis(300));
    if pgrep(".hapfq/xray") || pgrep(".hapfq/sing-box") {
        println!("✗ 核心进程仍在：请手动 pkill -9 -f .hapfq/xray");
    } else {
        println!("✓ 核心进程已清理（复查通过）");
    }
    // 3) 系统代理：关完读回确认
    let services = std::process::Command::new("networksetup").arg("-listallnetworkservices").output()
        .map(|o| String::from_utf8_lossy(&o.stdout).lines().skip(1).map(|l| l.trim().trim_start_matches('*').trim().to_string()).filter(|l| !l.is_empty()).collect::<Vec<_>>())
        .unwrap_or_default();
    let ports = Ports::default();
    for cmd in sysproxy_commands(&services, &ports, false, "rule") {
        let _ = std::process::Command::new(&cmd[0]).args(&cmd[1..]).status();
    }
    let still_on = services.iter().any(|svc| {
        std::process::Command::new("networksetup").args(["-getsocksfirewallproxy", svc]).output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("Enabled: Yes")).unwrap_or(false)
    });
    if still_on {
        println!("✗ 系统代理仍开启（可能需要管理员权限）：请在系统设置里手动关闭，或 sudo 运行本命令");
    } else {
        println!("✓ 系统代理已关（读回确认，{} 个网络服务）", services.len());
    }
    // 4) 连通自检（等守护看门狗对账后再测）
    std::thread::sleep(std::time::Duration::from_secs(2));
    let code = std::process::Command::new("curl").args(["-s", "--max-time", "5", "https://www.baidu.com", "-o", "/dev/null", "-w", "%{http_code}"]).output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    if code == "200" {
        println!("✓ 直连自检：百度 200，网络已恢复");
    } else {
        println!("✗ 直连自检未通（百度返回 {code}）：检查 Wi-Fi/网线，或重启 Mac 后再试");
    }
    // 5) 确守护在跑：页面打不开多半是守护没起来，rescue 一并拉起并打开页面
    let ver = | | std::process::Command::new("curl").args(["-s", "--max-time", "2", "http://127.0.0.1:2017/api/version"]).output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
    if !ver().contains("\"version\"") {
        let uid = std::process::Command::new("id").arg("-u").output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
        let out = std::process::Command::new("launchctl").args(["bootstrap", &format!("gui/{uid}"), "/Library/LaunchAgents/com.hapfq.plist"]).output();
        if let Ok(o) = &out {
            if !o.status.success() {
                // 任务还挂在 launchd 里但进程没监听时 bootstrap 会失败：kickstart 强制重启兜底
                let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                println!("· bootstrap 未成功（{err}），改用 kickstart 强制重启守护…");
                let _ = std::process::Command::new("launchctl").args(["kickstart", "-k", &format!("gui/{uid}/com.hapfq")]).status();
            }
        }
        for _ in 0..20 {
            std::thread::sleep(std::time::Duration::from_millis(500));
            if ver().contains("\"version\"") { break; }
        }
        if !ver().contains("\"version\"") {
            let _ = std::process::Command::new("launchctl").args(["kickstart", "-k", &format!("gui/{uid}/com.hapfq")]).status();
            for _ in 0..10 {
                std::thread::sleep(std::time::Duration::from_millis(500));
                if ver().contains("\"version\"") { break; }
            }
        }
    }
    let v = ver();
    if v.contains("\"version\"") {
        println!("✓ 守护已运行，正在打开页面…");
        let _ = std::process::Command::new("open").arg("http://127.0.0.1:2017").status();
    } else {
        println!("✗ 守护仍未起来：请执行 launchctl bootstrap gui/$(id -u) /Library/LaunchAgents/com.hapfq.plist，或重装安装包");
    }
}

#[tokio::main]
async fn main() {
    if std::env::args().nth(1).as_deref() == Some("rescue") {
        rescue();
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("tun-run") {
        #[cfg(target_os = "windows")]
        {
            helper::run_tun_run().expect("tun-run failed");
        }
        #[cfg(not(target_os = "windows"))]
        {
            eprintln!("tun-run 仅 Windows 使用（计划任务 HapFQTun 调用）");
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("tun-helper") {
        helper::run_helper().expect("tun-helper failed");
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("tun-watchdog") {
        let a: Vec<String> = std::env::args().collect();
        if a.len() >= 4 {
            helper::run_watchdog(&a[2], &a[3]);
        }
        return;
    }
    let addr = std::env::var("HAPFQ_ADDR").unwrap_or_else(|_| "0.0.0.0:2017".into());
    let mut initial_state = load_state();
    // 0.2 迁移：旧版默认「不自动更新 + 间隔 0」视为未配置，启用自动更新（24h）
    if initial_state.setting.subscription_auto_update_interval_hour == 0 {
        initial_state.setting.subscription_auto_update_mode = "autoUpdate".into();
        initial_state.setting.subscription_auto_update_interval_hour = 24;
        let _ = save_state(&initial_state);
    }
    let cleaned = initial_state.clean_bogus_subscription_nodes();
    if cleaned > 0 {
        let _ = save_state(&initial_state);
        println!("cleaned {cleaned} bogus node(s) left by the old import bug");
    }
    let app = Arc::new(App {
        state: Mutex::new(initial_state),
        core: Mutex::new(None),
        logs: Mutex::new(VecDeque::new()),
        tun_native: Mutex::new(false),
        install_step: Mutex::new(String::new()),
        starting: Mutex::new(0),
        traffic: Mutex::new(TrafficState::load()),
    });
    log(&app, format!("hapfq {VERSION} listening on {addr}, data {}", data_dir().display())).await;
    println!("hapfq {VERSION} listening on http://{addr}  data={}", data_dir().display());
    startup_reconcile(&app).await;
    tokio::spawn(subscription_auto_update_loop(app.clone()));
    tokio::spawn(gfwlist_auto_update_loop(app.clone()));
    tokio::spawn(core_watchdog_loop(app.clone()));
    tokio::spawn(traffic_loop(app.clone()));
    let listener = tokio::net::TcpListener::bind(&addr).await.expect("bind failed");
    tokio::select! {
        r = axum::serve(listener, router(app.clone())) => {
            r.expect("serve failed");
        }
        _ = shutdown_signal() => {
            // 优雅停机：停核心/TUN/系统代理后再退出，升级 bootout 不再留孤儿
            log(&app, "收到停机信号，优雅停机：停核心、停 TUN、关系统代理".into()).await;
            stop_core(&app, true).await;
            turn_off_sysproxy_now(&app).await;
            log(&app, "hapfq 已停机".into()).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_subscription_url;
    use super::{should_cleanup_dead_core, sysproxy_needs_rollback, tun_display_running};

    #[test]
    fn scutil_proxy_parse_prefers_socks() {
        let out = "<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 7890\n  HTTPProxy : 127.0.0.1\n  SOCKSEnable : 1\n  SOCKSPort : 7891\n  SOCKSProxy : 127.0.0.1\n}";
        assert_eq!(super::parse_scutil_proxy(out).as_deref(), Some("socks5h://127.0.0.1:7891"));
        let http_only = "HTTPSEnable : 1\nHTTPSPort : 8080\nHTTPSProxy : proxy.local\nSOCKSEnable : 0";
        assert_eq!(super::parse_scutil_proxy(http_only).as_deref(), Some("http://proxy.local:8080"));
        assert_eq!(super::parse_scutil_proxy("HTTPEnable : 0\nSOCKSEnable : 0"), None);
        let ports = hapfq_core::setting::Ports::default();
        assert!(super::is_hapfq_proxy_url("socks5h://127.0.0.1:20170", &ports));
        assert!(!super::is_hapfq_proxy_url("socks5h://127.0.0.1:7891", &ports));
    }

    #[test]
    fn port_free_detects_occupied() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let taken = listener.local_addr().unwrap().port();
        assert!(!super::port_free(taken));
        drop(listener);
        assert!(super::port_free(taken));
    }

    #[test]
    fn env_proxy_url_normalization() {
        assert_eq!(super::normalize_proxy_url("http://127.0.0.1:3067").as_deref(), Some("http://127.0.0.1:3067"));
        assert_eq!(super::normalize_proxy_url("127.0.0.1:3067").as_deref(), Some("http://127.0.0.1:3067"));
        assert_eq!(super::normalize_proxy_url("socks5h://127.0.0.1:1080").as_deref(), Some("socks5h://127.0.0.1:1080"));
        assert_eq!(super::normalize_proxy_url("  "), None);
        assert_eq!(super::normalize_proxy_url(""), None);
    }

    #[test]
    fn argon2_and_legacy_password_verify() {
        use hapfq_core::state::Account;
        // Argon2id 新账号：正确密码过、错误密码拒、无需升级
        let acc = Account { username: "u".into(), salt: String::new(), hash_hex: String::new(), hash_phc: super::argon2_hash("pw123456") };
        assert!(acc.hash_phc.starts_with("$argon2id$"));
        assert_eq!(super::verify_password(&acc, "pw123456"), (true, false));
        assert_eq!(super::verify_password(&acc, "wrong"), (false, false));
        // 旧 SHA-256 账号：正确密码过且标记升级，错误密码拒
        let legacy = Account { username: "u".into(), salt: "abcd".into(), hash_hex: super::legacy_hash_password("abcd", "pw123456"), hash_phc: String::new() };
        assert_eq!(super::verify_password(&legacy, "pw123456"), (true, true));
        assert_eq!(super::verify_password(&legacy, "wrong"), (false, false));
    }

    #[test]
    fn watchdog_and_rollback_decisions() {
        // 核心在册已死且不在启动中 -> 清理；启动中不误杀；没核心不清理
        assert!(should_cleanup_dead_core(true, false, false));
        assert!(!should_cleanup_dead_core(true, false, true));
        assert!(!should_cleanup_dead_core(true, true, false));
        assert!(!should_cleanup_dead_core(false, false, false));
        // 系统代理开着且核心不在跑 -> 回滚
        assert!(sysproxy_needs_rollback(true, false));
        assert!(!sysproxy_needs_rollback(true, true));
        assert!(!sysproxy_needs_rollback(false, false));
        // TUN 显示运行中：helper 在跑且（原生或核心活着）
        assert!(tun_display_running(true, true, false));
        assert!(tun_display_running(true, false, true));
        assert!(!tun_display_running(true, false, false));
        assert!(!tun_display_running(false, true, true));
        // helper 版本判定：同版不旧；旧版、无版本字段（旧 helper）都算旧；未安装不算旧
        assert!(!super::helper_outdated(true, Some("1.5.0"), "1.5.0"));
        assert!(super::helper_outdated(true, Some("1.4.0"), "1.5.0"));
        assert!(super::helper_outdated(true, None, "1.5.0"));
        assert!(!super::helper_outdated(false, None, "1.5.0"));
    }

    #[test]
    fn win_install_script_shape() {
        let script = super::build_install_script_win(
            std::path::Path::new(r"C:\Program Files\HapFQ\hapfq.exe"),
            std::path::Path::new(r"C:\Users\7\.hapfq\sing-box.exe"),
            std::path::Path::new(r"C:\Program Files\HapFQ\wintun.dll"),
        );
        assert!(script.contains("schtasks /Create /TN HapFQTun /XML"), "必须用 XML 创建计划任务: {script}");
        assert!(script.contains("S-1-5-18") && script.contains("HighestAvailable"), "任务须 SYSTEM 最高权限");
        assert!(script.contains("2099-01-01T00:00:00") && script.contains("PT0S"), "远期触发 + 无执行时限");
        assert!(!script.contains("/SD "), "不允许区域相关日期格式 /SD");
        assert!(!script.contains("'{exe}'") && !script.contains("/TR"), "不允许 /TR 单引号路径");
        assert!(script.contains("tun-run"), "任务须运行 tun-run 子命令");
        assert!(script.contains("hapfq-sing-box.exe") && script.contains("wintun.dll"), "须复制 sing-box 与 wintun");
        // 安全描述符：SYSTEM 建的任务默认拒绝普通用户查询/运行，须给 Authenticated Users 读+执行
        assert!(script.contains("<SecurityDescriptor>D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;AU)</SecurityDescriptor>"), "任务须带普通用户可运行的安全描述符");
        // 原生命令失败不抛错：schtasks/icacls 后必须查 $LASTEXITCODE，否则建任务失败也报 INSTALL_OK
        assert!(script.contains("schtasks create failed"), "schtasks 失败必须抛错");
        assert!(script.contains("icacls failed"), "icacls 失败必须抛错");
        // 版本标记必须在任务建好后才写：安装验证认标记，写早了建任务失败也会误判成功
        let create_at = script.find("schtasks /Create").expect("须有 schtasks /Create");
        let version_at = script.find("helper-version.txt").expect("须写版本标记");
        assert!(version_at > create_at, "版本标记须在任务创建之后写");
        assert!(script.contains("INSTALL_OK"));
        assert!(!script.contains("{{") && !script.contains("}}"), "不允许 format 花括号残留");
    }

    #[test]
    fn install_script_has_real_newlines() {
        let script = super::build_install_script(std::path::Path::new("/tmp/hapfq"), std::path::Path::new("/tmp/sing-box"));
        assert!(script.contains("\nmkdir -p /Library/PrivilegedHelperTools\n"), "脚本必须含真实换行");
        assert!(!script.contains("\\\\n"), "不允许 \\n 字面量残留");
        assert!(script.contains("<<'PLIST'"));
        assert!(script.contains("launchctl bootstrap system /Library/LaunchDaemons/com.hapfq.helper.plist"));
        assert!(script.contains("INSTALL_OK"));
        assert!(script.contains("xattr -dr com.apple.quarantine"), "安装脚本必须清除隔离标记防 Gatekeeper 拦截");
        assert!(script.starts_with("#!/bin/sh\n"));
    }


    #[test]
    fn win_sysproxy_commands_shape() {
        let ports = hapfq_core::setting::Ports::default();
        // rule：ProxyServer=http=20172;https=20172 + ProxyOverride + ProxyEnable=1 + WinINet 刷新
        let rule = super::win_sysproxy_commands(&ports, true, "rule");
        assert_eq!(rule.len(), 4);
        assert_eq!(rule[0][0], "reg");
        assert!(rule[0].contains(&"http=127.0.0.1:20172;https=127.0.0.1:20172".to_string()));
        assert!(rule[1].contains(&"ProxyOverride".to_string()));
        assert!(rule[2].contains(&"ProxyEnable".to_string()) && rule[2].contains(&"1".to_string()));
        assert_eq!(rule[3][0], "powershell");
        assert!(rule[3].iter().any(|a| a.contains("InternetSetOption")));
        // global：socks=20170
        let global = super::win_sysproxy_commands(&ports, true, "global");
        assert!(global[0].contains(&"socks=127.0.0.1:20170".to_string()));
        // off：只关 ProxyEnable + 刷新
        let off = super::win_sysproxy_commands(&ports, false, "rule");
        assert_eq!(off.len(), 2);
        assert!(off[0].contains(&"ProxyEnable".to_string()) && off[0].contains(&"0".to_string()));
        // 端口取 state.ports
        let custom = hapfq_core::setting::Ports { socks5: 21070, http: 21071, http_with_pac: 21072, api: 0 };
        let c = super::win_sysproxy_commands(&custom, true, "global");
        assert!(c[0].contains(&"socks=127.0.0.1:21070".to_string()));
    }

    #[test]
    fn win_proxy_parse_and_mode() {
        let ports = hapfq_core::setting::Ports::default();
        let en = "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\r\n    ProxyEnable    REG_DWORD    0x1\r\n";
        let sv = "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\r\n    ProxyServer    REG_SZ    http=127.0.0.1:20172;https=127.0.0.1:20172\r\n";
        let (enabled, server) = super::parse_win_proxy(en, sv);
        assert!(enabled);
        assert_eq!(server, "http=127.0.0.1:20172;https=127.0.0.1:20172");
        assert_eq!(super::win_proxy_mode(enabled, &server, &ports), Some("rule"));
        // 别软件的代理（3067）不算 HapFQ
        assert_eq!(super::win_proxy_mode(true, "127.0.0.1:3067", &ports), None);
        // 未启用一律 None
        assert_eq!(super::win_proxy_mode(false, "socks=127.0.0.1:20170", &ports), None);
        assert_eq!(super::win_proxy_mode(true, "socks=127.0.0.1:20170", &ports), Some("global"));
    }

    #[test]
    fn sysproxy_commands_shape() {
        let ports = hapfq_core::setting::Ports::default();
        let services = vec!["Wi-Fi".to_string(), "Ethernet".to_string()];
        // global：socks 指向 20170 并 on，web/secureweb off；每个服务 4 条
        let on = super::sysproxy_commands(&services, &ports, true, "global");
        assert_eq!(on.len(), 8);
        assert_eq!(on[0], vec!["networksetup", "-setsocksfirewallproxy", "Wi-Fi", "127.0.0.1", "20170"]);
        assert_eq!(on[4][2], "Ethernet");
        // rule：web/secureweb 指向规则口 20172 并 on，socks off；每个服务 5 条
        let rule = super::sysproxy_commands(&services, &ports, true, "rule");
        assert_eq!(rule.len(), 10);
        assert_eq!(rule[0], vec!["networksetup", "-setwebproxy", "Wi-Fi", "127.0.0.1", "20172"]);
        assert_eq!(rule[2][1], "-setsecurewebproxy");
        assert_eq!(rule[4], vec!["networksetup", "-setsocksfirewallproxystate", "Wi-Fi", "off"]);
        // off：三者全 off
        let off = super::sysproxy_commands(&services, &ports, false, "global");
        assert_eq!(off.len(), 6);
        assert!(off.iter().all(|c| c[3] == "off"));
        // 端口取 state.ports，不写死
        let custom = hapfq_core::setting::Ports { socks5: 21070, http: 21071, http_with_pac: 21072, api: 0 };
        let c = super::sysproxy_commands(&services[..1], &custom, true, "rule");
        assert_eq!(c[0][4], "21072");
    }

    #[test]
    fn subscription_url_classification() {
        assert!(is_subscription_url("https://airport.example.com/api/v1/client/subscribe?token=abc"));
        assert!(is_subscription_url("https://sub.example.com/link/xyz"));
        assert!(!is_subscription_url("http://user:pass@1.2.3.4:8080#proxy"));
        assert!(!is_subscription_url("http://1.2.3.4:8080"));
        assert!(!is_subscription_url("vless://u1@example.com:443#HK"));
    }

    #[test]
    fn subscription_attempts_ordering() {
        let sys = Some("http://127.0.0.1:7890".to_string());
        let env = Some("http://127.0.0.1:3067".to_string());
        fn labels(v: &[(String, Option<String>)]) -> Vec<&str> {
            v.iter().map(|(l, _)| l.as_str()).collect()
        }
        // proxy 模式 + 核心运行中：HapFQ SOCKS 第一，直连兜底
        let a = super::subscription_attempts("proxy", true, 20170, sys.clone(), env.clone());
        assert_eq!(labels(&a), ["HapFQ SOCKS", "系统代理", "环境代理", "直连"]);
        assert_eq!(a[0].1.as_deref(), Some("socks5h://127.0.0.1:20170"));
        assert_eq!(a[3].1, None);
        // proxy 模式 + 核心未运行：没有 SOCKS 可走
        let a = super::subscription_attempts("proxy", false, 20170, sys.clone(), env.clone());
        assert_eq!(labels(&a), ["系统代理", "环境代理", "直连"]);
        // direct 模式：直连第一，且核心运行中也不走 HapFQ SOCKS
        let a = super::subscription_attempts("direct", true, 20170, sys.clone(), env.clone());
        assert_eq!(labels(&a), ["直连", "系统代理", "环境代理"]);
        assert_eq!(a[0].1, None);
        assert!(a.iter().all(|(_, u)| u.as_deref() != Some("socks5h://127.0.0.1:20170")));
        // 系统代理与环境代理同址时去重
        let a = super::subscription_attempts("proxy", false, 20170, sys.clone(), sys.clone());
        assert_eq!(labels(&a), ["系统代理", "直连"]);
    }

    #[test]
    fn prepare_subscription_nodes_dedupe_filter_and_zero_guard() {
        let mk = |name: &str, addr: &str| super::Node {
            name: name.into(), protocol: super::Protocol::Vless, address: addr.into(), port: 443,
            credential: "u1".into(), network: "ws".into(), ..Default::default()
        };
        let nodes = vec![mk("日本-01", "a.com"), mk("日本-01副本", "a.com"), mk("香港-02", "b.com")];
        // 去重 + 过滤计数
        let (out, deduped, filtered) = super::prepare_subscription_nodes(nodes.clone(), "日本", "").unwrap();
        assert_eq!((out.len(), deduped, filtered), (1, 1, 1));
        assert_eq!(out[0].name, "日本-01");
        // 无过滤：只去重
        let (out, deduped, filtered) = super::prepare_subscription_nodes(nodes.clone(), "", "").unwrap();
        assert_eq!((out.len(), deduped, filtered), (2, 1, 0));
        // 过滤为 0 -> 报错（调用方保留旧列表）
        let e = super::prepare_subscription_nodes(nodes, "火星", "").unwrap_err();
        assert!(e.contains("过滤后节点数为 0"), "{e}");
        assert!(e.contains("已保留旧节点列表"), "{e}");
    }

    #[test]
    fn rename_manual_node_and_subscription() {
        let mut st = super::State::default();
        st.servers.push(super::Node { name: "old".into(), ..Default::default() });
        st.subscriptions.push(super::Subscription {
            address: "https://airport.example.com/sub".into(),
            remarks: "机场".into(),
            servers: vec![super::Node { name: "HK-01".into(), ..Default::default() }],
            status: String::new(),
            info: String::new(),
            auto_select: false,
            updated_at: 0,
            ..Default::default()
        });
        // 手动节点改名
        super::rename_in_state(&mut st, "server:1", None, " 新名 ").unwrap();
        assert_eq!(st.servers[0].name, "新名");
        // 订阅改 remarks（subscriptionId 与 locator sub:M 两条路）
        super::rename_in_state(&mut st, "", Some(1), "我的机场").unwrap();
        assert_eq!(st.subscriptions[0].remarks, "我的机场");
        super::rename_in_state(&mut st, "sub:1", None, "机场2").unwrap();
        assert_eq!(st.subscriptions[0].remarks, "机场2");
        // 订阅节点拒绝改名
        let e = super::rename_in_state(&mut st, "sub:1:1", None, "x").unwrap_err();
        assert!(e.contains("订阅节点不能改名"), "{e}");
        assert_eq!(st.subscriptions[0].servers[0].name, "HK-01");
        // 空名、越界、坏 locator 拒绝
        assert!(super::rename_in_state(&mut st, "server:1", None, "  ").is_err());
        assert!(super::rename_in_state(&mut st, "server:9", None, "x").is_err());
        assert!(super::rename_in_state(&mut st, "", Some(9), "x").is_err());
        assert!(super::rename_in_state(&mut st, "auto:manual", None, "x").is_err());
    }

    #[test]
    fn gfwlist_parse_extracts_and_skips() {
        let text = "[AutoProxy 0.2.9]\n! Checksum: abc\n||google.com^\n||*.youtube.com^\n|http://example.org/path\n.icloud.com\n@@||allowed.example.com^\n/regex.*/\n||google.com^\nplain-domain\n||bad_domain!.com^\n||sub.twitter.com:443^\n";
        let p = super::parse_gfwlist(text);
        assert_eq!(p.domains, ["example.org", "google.com", "icloud.com", "sub.twitter.com", "youtube.com"]);
        assert_eq!(p.skipped_whitelist, 1);
        assert!(p.skipped_other >= 2);
        let rules = super::gfwlist_rules_text(&p.domains);
        assert!(rules.contains("suffix:google.com -> proxy"));
        assert!(rules.contains("default -> direct"));
        super::parse_rules(&rules).unwrap();
    }

    #[test]
    fn preset_state_transitions() {
        let mut st = super::State::default();
        // 切 blacklist：文本含 geolocation-!cn，模式记录为 blacklist
        let text = super::apply_preset(&mut st, "blacklist").unwrap();
        assert!(text.contains("geolocation-!cn"));
        assert_eq!(st.setting.pac_mode, "blacklist");
        assert_eq!(st.rules_text, text);
        // 切 global
        super::apply_preset(&mut st, "global").unwrap();
        assert_eq!(st.setting.pac_mode, "global");
        assert!(st.rules_text.contains("default -> proxy"));
        // 未知模式拒绝且不改状态
        assert!(super::apply_preset(&mut st, "bogus").is_err());
        assert_eq!(st.setting.pac_mode, "global");
        // 手动保存规则的语义（put_rules 同款迁移）：pac_mode 转 rules
        st.rules_text = "default -> direct\n".into();
        st.setting.pac_mode = "rules".into();
        assert_eq!(st.setting.pac_mode, "rules");
    }

    #[test]
    fn custom_rules_roundtrip_through_presets() {
        // 自定义规则切预设再切回，原文必须完好（put_rules 保存时同步 custom_rules_text）
        let custom = "# 我的规则\nsuffix:example.com -> direct\ndefault -> proxy\n";
        let mut st = super::State::default();
        st.setting.pac_mode = "rules".into();
        st.rules_text = custom.into();
        st.custom_rules_text = custom.into();
        super::apply_preset(&mut st, "blacklist").unwrap();
        assert_eq!(st.custom_rules_text, custom, "切到 blacklist 后自定义已保存");
        assert_ne!(st.rules_text, custom);
        let back = super::apply_preset(&mut st, "rules").unwrap();
        assert_eq!(back, custom);
        assert_eq!(st.rules_text, custom);
        assert_eq!(st.setting.pac_mode, "rules");
        // 再往返一轮仍完好
        super::apply_preset(&mut st, "whitelist").unwrap();
        super::apply_preset(&mut st, "rules").unwrap();
        assert_eq!(st.rules_text, custom);
    }

    #[test]
    fn custom_rules_seed_when_never_saved() {
        // 从未保存过自定义：切 rules 以当前文本为种子，之后往返不丢
        let mut st = super::State::default();
        super::apply_preset(&mut st, "blacklist").unwrap();
        let seed = st.rules_text.clone();
        assert!(st.custom_rules_text.is_empty());
        let back = super::apply_preset(&mut st, "rules").unwrap();
        assert_eq!(back, seed);
        assert_eq!(st.custom_rules_text, seed);
        super::apply_preset(&mut st, "global").unwrap();
        super::apply_preset(&mut st, "rules").unwrap();
        assert_eq!(st.rules_text, seed);
    }

    #[test]
    fn preserve_custom_only_in_custom_mode() {
        let mut st = super::State::default();
        st.custom_rules_text = "旧自定义\n".into();
        st.rules_text = "新文本\n".into();
        // 非自定义模式：不覆盖已有自定义存档
        st.setting.pac_mode = "whitelist".into();
        super::preserve_custom(&mut st);
        assert_eq!(st.custom_rules_text, "旧自定义\n");
        // 自定义模式：保存当前文本
        st.setting.pac_mode = "rules".into();
        super::preserve_custom(&mut st);
        assert_eq!(st.custom_rules_text, "新文本\n");
    }

    #[test]
    fn backup_and_restore_file() {
        let dir = std::env::temp_dir().join(format!("hapfq-bak-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("geoip.dat");
        // dest 不存在：备份返回 None
        assert!(super::backup_file(&dest).is_none());
        std::fs::write(&dest, b"old").unwrap();
        let bak = super::backup_file(&dest).expect("dest 存在时应有备份");
        assert_eq!(bak, dir.join("geoip.dat.bak"));
        assert_eq!(std::fs::read(&bak).unwrap(), b"old");
        // 改 dest 后回滚：内容还原
        std::fs::write(&dest, b"new").unwrap();
        assert!(super::restore_backup(&dest, Some(&bak)));
        assert_eq!(std::fs::read(&dest).unwrap(), b"old");
        // 无备份回滚（更新前 dest 不存在）：删 dest
        std::fs::write(&dest, b"new2").unwrap();
        assert!(super::restore_backup(&dest, None));
        assert!(!dest.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn core_version_parsing() {
        assert_eq!(super::parse_xray_version("Xray 26.11.9 (Xray, Penetrates Everything.) Custom\nA unified platform").as_deref(), Some("26.11.9"));
        assert_eq!(super::parse_singbox_version("sing-box version 1.14.9\n\nEnvironment: go1.25").as_deref(), Some("1.14.9"));
        assert!(super::parse_xray_version("").is_none());
    }

    #[test]
    fn xray_stats_parsing() {
        // statsquery 真实形状：value 为字符串；三入站求和，api 入站不计
        let text = r#"{"stat":[
            {"name":"inbound>>>socks>>>traffic>>>uplink","value":"1000"},
            {"name":"inbound>>>socks>>>traffic>>>downlink","value":"5000"},
            {"name":"inbound>>>http>>>traffic>>>uplink","value":200},
            {"name":"inbound>>>rule-http>>>traffic>>>downlink","value":"300"},
            {"name":"inbound>>>api>>>traffic>>>uplink","value":"99999"},
            {"name":"outbound>>>proxy>>>traffic>>>uplink","value":"1100"},
            {"name":"outbound>>>direct>>>traffic>>>downlink","value":"400"}
        ]}"#;
        assert_eq!(super::parse_xray_stats(text), Some((1200, 5300)));
        // 无入站条目时退回 proxy/proxy-* 出站求和（auto 组）
        let text2 = r#"{"stat":[
            {"name":"outbound>>>proxy-1>>>traffic>>>uplink","value":"10"},
            {"name":"outbound>>>proxy-2>>>traffic>>>uplink","value":"20"},
            {"name":"outbound>>>proxy-1>>>traffic>>>downlink","value":"30"},
            {"name":"outbound>>>direct>>>traffic>>>uplink","value":"999"}
        ]}"#;
        assert_eq!(super::parse_xray_stats(text2), Some((30, 30)));
        // 空/坏数据记 None 不报错
        assert_eq!(super::parse_xray_stats("{}"), None);
        assert_eq!(super::parse_xray_stats("not json"), None);
        assert_eq!(super::parse_xray_stats(r#"{"stat":[]}"#), None);
    }

    #[test]
    fn clash_connections_parsing() {
        let v = serde_json::json!({"downloadTotal": 2048, "uploadTotal": 1024, "connections": []});
        assert_eq!(super::parse_clash_connections(&v), Some((1024, 2048)));
        assert_eq!(super::parse_clash_connections(&serde_json::json!({})), None);
    }

    #[test]
    fn traffic_delta_and_reset() {
        let mut t = super::TrafficState {
            source: Some(super::TrafficSource::Xray),
            xray_path: None,
            api_port: 20173,
            session_up: 0,
            session_down: 0,
            prev_up: None,
            prev_down: None,
            prev_at: None,
            up_rate: 0,
            down_rate: 0,
            total_up: 100,
            total_down: 200,
            samples_since_save: 0,
        };
        t.apply_sample(1000, 2000); // 无基线时首采样只立基线
        assert_eq!((t.session_up, t.session_down), (0, 0));
        t.apply_sample(1500, 2600);
        assert_eq!((t.session_up, t.session_down), (500, 600));
        // traffic_set_source 把基线置 0：首采样全额计入
        t.prev_up = Some(0);
        t.prev_down = Some(0);
        t.prev_at = Some(std::time::Instant::now());
        t.apply_sample(50, 80);
        assert_eq!((t.session_up, t.session_down), (550, 680));
        // 伪采样（计数回退/全零）被忽略，不重复累加
        t.apply_sample(0, 0);
        t.apply_sample(30, 80);
        assert_eq!((t.session_up, t.session_down), (550, 680));
        t.apply_sample(100, 300); // 核心重启计数器归零：按新计数续加
        assert_eq!((t.session_up, t.session_down), (600, 900));
        t.merge_and_clear();
        assert_eq!((t.total_up, t.total_down), (700, 1100));
        assert_eq!((t.session_up, t.session_down), (0, 0));
        assert!(t.source.is_none());
    }

    #[test]
    fn backup_export_excludes_account_and_restore_validates() {
        let mut st = hapfq_core::state::State::new();
        st.account = Some(hapfq_core::state::Account {
            username: "u".into(),
            salt: "s".into(),
            hash_hex: "deadbeef".into(),
            hash_phc: "$argon2id$secret".into(),
        });
        st.token_hashes.insert("tokhash".into(), "u".into());
        let node = hapfq_core::parse_link("vless://uuid-1@example.com:443?security=tls#HK-01").unwrap();
        st.servers.push(node);
        st.connected = Some("server:1".into());
        let backup = super::build_backup(&st);
        let text = backup.to_string();
        assert!(!text.contains("hash_phc") && !text.contains("argon2id") && !text.contains("tokhash") && !text.contains("deadbeef"), "备份不得含账号/哈希/token: {text}");
        assert_eq!(backup["version"], 1);
        assert_eq!(backup["nodes"].as_array().unwrap().len(), 1);
        // 合法备份可校验并应用：改名后恢复，名字回来；账号与 token 保留
        let data = super::validate_backup(&backup).unwrap();
        st.servers[0].name = "改过名".into();
        let (n, s) = super::apply_backup(&mut st, data);
        assert_eq!((n, s), (1, 0));
        assert_eq!(st.servers[0].name, "HK-01");
        assert_eq!(st.connected.as_deref(), Some("server:1"));
        assert!(st.account.is_some() && st.token_hashes.contains_key("tokhash"));
        // 坏数据整体拒绝
        assert!(super::validate_backup(&serde_json::json!({"version": 2})).is_err());
        let mut bad = backup.clone();
        bad["nodes"] = serde_json::json!([{"bogus": true}]);
        assert!(super::validate_backup(&bad).is_err());
        let mut bad2 = backup.clone();
        bad2["rulesText"] = serde_json::json!("这不是规则");
        assert!(super::validate_backup(&bad2).is_err());
        let mut bad3 = backup.clone();
        bad3["ports"] = serde_json::json!({"socks5": "abc"});
        assert!(super::validate_backup(&bad3).is_err());
    }

    #[test]
    fn yyyymmdd_conversion() {
        assert_eq!(super::yyyymmdd(0), "19700101");
        assert_eq!(super::yyyymmdd(1797338721), "20261215");
    }

    #[test]
    fn qr_svg_and_image_decode_roundtrip() {
        let link = "vless://uuid-1@example.com:443?type=ws&security=tls&sni=example.com&path=%2Fws#HK-01";
        // SVG 生成非空且是 svg 文档
        let svg = super::qr_svg(link).unwrap();
        assert!(svg.contains("<svg"), "svg 应含 <svg 标签");
        assert!(svg.len() > 200);
        // 把二维码渲染成 PNG 字节，再走 decode_qr_image 解回原文（导入链路的解码半程）
        let code = qrcode::QrCode::new(link.as_bytes()).unwrap();
        let colors = code.to_colors();
        let modules = (colors.len() as f64).sqrt() as u32;
        let scale = 8u32;
        let quiet = 4u32;
        let size = (modules + quiet * 2) * scale;
        let mut img = image::GrayImage::from_pixel(size, size, image::Luma([255u8]));
        for y in 0..modules {
            for x in 0..modules {
                if colors[(y * modules + x) as usize] == qrcode::Color::Dark {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            img.put_pixel((x + quiet) * scale + dx, (y + quiet) * scale + dy, image::Luma([0u8]));
                        }
                    }
                }
            }
        }
        let mut png: Vec<u8> = Vec::new();
        use image::ImageEncoder as _;
        image::codecs::png::PngEncoder::new(&mut png)
            .write_image(&img, size, size, image::ExtendedColorType::L8)
            .unwrap();
        let decoded = super::decode_qr_image(&png).unwrap();
        assert_eq!(decoded, link);
        // 非图片字节明确报错
        assert!(super::decode_qr_image(b"not an image").is_err());
    }

    #[test]
    fn resolve_share_node_rejects_auto() {
        let st = hapfq_core::state::State::new();
        assert!(super::resolve_share_node(&st, "auto:sub:1").is_err());
        assert!(super::resolve_share_node(&st, "server:1").is_err());
    }
}
