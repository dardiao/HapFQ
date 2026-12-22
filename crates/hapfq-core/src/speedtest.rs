//! 测速：TCPing（连地址:端口计时）+ 真测速（起临时核心实例，经节点发 HTTP 请求计时）。
//! 真测速：临时 socks 入站 + 节点出站，
//! 请求 generate_204，测完整链路（拨号+握手+转发）延迟，而不是只测 TCP 连通。

use crate::node::Node;
use crate::setting::Setting;
use crate::xray_gen::outbound_json;
use anyhow::{anyhow, Result};
use std::path::Path;
use std::time::{Duration, Instant};

/// 备用探测目标：主目标（setting.node_probe_url，默认 google 204）不通时换它再探。
/// 单目标会被单域名 DNS 污染/节点对单站点的握手问题误伤，双目标任一通即算通。
pub const FALLBACK_PROBE_URL: &str = "https://www.gstatic.com/generate_204";

/// 探测失败分类：TUN 恢复重试要把「为什么没通」如实报给用户，笼统的 false 不够。
#[derive(Clone, Debug, PartialEq)]
pub enum ProbeFail {
    /// DNS 解析失败（域名解析不到 IP：本地 DNS 污染/未就绪，或 TUN DNS 未接管）
    Dns(String),
    /// TCP/TLS 连接失败（节点握手失败、出口未就绪等）
    Connect(String),
    /// 超时（链路太慢或黑洞）
    Timeout,
    /// 拿到了 HTTP 响应但状态码 ≥400
    Http(u16),
    /// 其他（代理配置错误等）
    Other(String),
}

impl ProbeFail {
    pub fn describe(&self) -> String {
        match self {
            ProbeFail::Dns(m) => format!("DNS 解析失败（{m}）"),
            ProbeFail::Connect(m) => format!("连接失败（{m}）"),
            ProbeFail::Timeout => "探测超时".into(),
            ProbeFail::Http(c) => format!("HTTP {c}"),
            ProbeFail::Other(m) => m.clone(),
        }
    }
}

/// 把 reqwest 错误归类（纯函数，便于单测）：超时优先，其次连接类里再分 DNS。
pub fn classify_probe_error(is_timeout: bool, is_connect: bool, msg: &str) -> ProbeFail {
    if is_timeout {
        return ProbeFail::Timeout;
    }
    let lower = msg.to_ascii_lowercase();
    let dns_markers = ["dns", "failed to lookup", "name or service not known", "nodename", "no such host", "temporary failure in name resolution"];
    if dns_markers.iter().any(|m| lower.contains(m)) {
        return ProbeFail::Dns(msg.to_string());
    }
    if is_connect {
        return ProbeFail::Connect(msg.to_string());
    }
    ProbeFail::Other(msg.to_string())
}

fn probe_error_chain(e: &reqwest::Error) -> String {
    let mut chain = e.to_string();
    let mut src = std::error::Error::source(e);
    while let Some(s) = src {
        chain.push_str(&format!(" <- {s}"));
        src = s.source();
    }
    chain
}

/// 探测一个 URL 是否可达（带失败分类版）：via_socks=Some(port) 时经本地 socks 代理，
/// None 时直连（TUN 开启后「直连」实际走 TUN 捕获，守护进程用它做 TUN 流量自检）。
/// generate_204 类 URL 返回 204/200/3xx 均算通；任何错误或 4xx/5xx 算不通。
pub async fn probe_url_detail(via_socks: Option<u16>, url: &str, timeout: Duration) -> Result<(), ProbeFail> {
    let mut builder = reqwest::Client::builder().no_proxy().timeout(timeout);
    if let Some(port) = via_socks {
        match reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}")) {
            Ok(proxy) => builder = builder.proxy(proxy),
            Err(e) => return Err(ProbeFail::Other(format!("代理配置错误: {e}"))),
        }
    }
    let client = builder.build().map_err(|e| ProbeFail::Other(format!("探测客户端构建失败: {e}")))?;
    match client.get(url).send().await {
        Ok(resp) => {
            let code = resp.status().as_u16();
            if code < 400 {
                Ok(())
            } else {
                Err(ProbeFail::Http(code))
            }
        }
        Err(e) => Err(classify_probe_error(e.is_timeout(), e.is_connect(), &probe_error_chain(&e))),
    }
}

/// 探测一个 URL 是否可达（布尔版，兼容既有调用方）。
pub async fn probe_url(via_socks: Option<u16>, url: &str, timeout: Duration) -> bool {
    probe_url_detail(via_socks, url, timeout).await.is_ok()
}

/// 双目标探测：每轮先探主目标、再探备用目标（主目标即备用时只探一次），
/// 任一通即算通；rounds 轮全败返回带两路最后错误摘要的 Err。
/// TUN 开启前的 socks 探测用它：单目标失败可能只是单域名问题，不该误判节点不通。
pub async fn probe_urls_dual(via_socks: Option<u16>, primary: &str, timeout: Duration, rounds: u32, interval: Duration) -> Result<(), String> {
    let mut last_primary = String::new();
    let mut last_fallback = String::new();
    for i in 0..rounds.max(1) {
        match probe_url_detail(via_socks, primary, timeout).await {
            Ok(()) => return Ok(()),
            Err(e) => last_primary = e.describe(),
        }
        if primary != FALLBACK_PROBE_URL {
            match probe_url_detail(via_socks, FALLBACK_PROBE_URL, timeout).await {
                Ok(()) => return Ok(()),
                Err(e) => last_fallback = e.describe(),
            }
        }
        if i + 1 < rounds {
            tokio::time::sleep(interval).await;
        }
    }
    if primary == FALLBACK_PROBE_URL {
        Err(format!("探测目标不通：{last_primary}"))
    } else {
        Err(format!("主探测目标不通（{last_primary}）；备用目标不通（{last_fallback}）"))
    }
}

/// 从 URL 里取主机名（纯函数；自检失败时拿它做 DNS 归因）。
pub fn probe_host(url: &str) -> Option<String> {
    let rest = url.split("://").nth(1)?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?;
    let host = if let Some(stripped) = host.strip_prefix('[') {
        stripped.split(']').next()?
    } else {
        host.split(':').next()?
    };
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

/// TUN 流量自检（窗口版）：helper 启动后路由/DNS 接管需要几秒才稳，
/// 在 window 内每 2 秒双目标探一次，任一通即算 TUN 在捕获流量。
/// 全败时区分归因：探测域名本机解析都失败 → DNS 问题；解析正常但流量不通 → 捕获/转发问题。
pub async fn probe_tun_traffic_window(primary_url: &str, window: Duration) -> Result<(), String> {
    let deadline = Instant::now() + window;
    let mut last_err: String;
    loop {
        match probe_urls_dual(None, primary_url, Duration::from_secs(3), 1, Duration::ZERO).await {
            Ok(()) => return Ok(()),
            Err(e) => last_err = e,
        }
        if Instant::now() + Duration::from_secs(2) > deadline {
            break;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    // 归因：先看探测域名在本机能不能解析（TUN DNS 未接管/污染时这里先失败）
    if let Some(host) = probe_host(primary_url) {
        if tokio::net::lookup_host((host.as_str(), 443)).await.is_err() {
            return Err(format!("TUN 自检未通过：DNS 解析失败（{host} 本机解析不到，TUN 的 DNS 接管可能未生效）"));
        }
    }
    Err(format!("TUN 自检未通过：流量不通（{last_err}）"))
}

/// TUN 流量自检（兼容版）：主探测 URL 不通时再试备用主机，任一通即算 TUN 在捕获流量。
pub async fn probe_tun_traffic(primary_url: &str, timeout: Duration) -> bool {
    probe_urls_dual(None, primary_url, timeout, 3, Duration::from_millis(1200)).await.is_ok()
}

/// 带重试的探测：attempts 次、间隔 interval，任一成功即返回 true。
pub async fn probe_url_retries(via_socks: Option<u16>, url: &str, timeout: Duration, attempts: u32, interval: Duration) -> bool {
    for i in 0..attempts.max(1) {
        if probe_url(via_socks, url, timeout).await {
            return true;
        }
        if i + 1 < attempts {
            tokio::time::sleep(interval).await;
        }
    }
    false
}

pub async fn tcping(node: &Node, timeout: Duration) -> Result<Duration> {
    let start = Instant::now();
    tokio::time::timeout(timeout, tokio::net::TcpStream::connect((node.address.as_str(), node.port))).await??;
    Ok(start.elapsed())
}

/// TCP 测速并发上限：TCP 握手无临时核心开销，可比真测速（4）宽松；
/// 500 节点全超时最坏约 500/16×5s ≈ 156 秒（串行是 42 分钟）。
pub const TCPING_CONCURRENCY: usize = 16;

/// 并发 TCP 测速：Semaphore 限流 + JoinSet 收集，结果按输入顺序返回。
pub async fn tcping_all(nodes: &[Node], timeout: Duration) -> Vec<(String, Option<Duration>)> {
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(TCPING_CONCURRENCY));
    let mut set = tokio::task::JoinSet::new();
    for (i, n) in nodes.iter().enumerate() {
        let sem = std::sync::Arc::clone(&sem);
        let node = n.clone();
        set.spawn(async move {
            let _permit = sem.acquire().await.ok();
            (i, tcping(&node, timeout).await.ok())
        });
    }
    let mut out: Vec<(String, Option<Duration>)> = nodes.iter().map(|n| (n.name.clone(), None)).collect();
    while let Some(joined) = set.join_next().await {
        if let Ok((i, lat)) = joined {
            out[i].1 = lat;
        }
    }
    out
}

pub fn free_port() -> Result<u16> {
    let l = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    Ok(l.local_addr()?.port())
}

/// 临时目录守卫（3.0.5）：drop 时整目录删除。Juicity 临时配置含密码，
/// 落在数据目录的 0700 子目录里，守卫保证函数结束/句柄 drop 时清理干净。
pub struct TempDirGuard(std::path::PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// 在 base 下建 Juicity 测速临时目录 `.juicity-ping-<pid>-<随机>`（unix 0700）。
fn make_juicity_temp_dir(base: &Path) -> Result<(std::path::PathBuf, TempDirGuard)> {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let dir = base.join(format!(".juicity-ping-{}-{nanos}-{seq}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok((dir.clone(), TempDirGuard(dir)))
}

/// Juicity 临时目录（数据目录下，3.0.5）：含密码的配置不再落系统临时目录。
fn juicity_temp_dir() -> Result<(std::path::PathBuf, TempDirGuard)> {
    make_juicity_temp_dir(&crate::state::data_dir())
}

/// 临时核心守卫：拉起单节点出口的临时 SOCKS（真测速与解锁检测共用）。
/// stop() 杀进程并清临时文件；句柄被 drop 时子进程 kill_on_drop 兜底，
/// dirs 中的目录守卫随句柄 drop 一并删除（含密码的 Juicity 配置目录）。
pub struct TempSocks {
    pub port: u16,
    child: tokio::process::Child,
    /// 附加子进程（juicity-client / 跨家族 provider 核心），stop 时一并杀
    extra: Vec<tokio::process::Child>,
    files: Vec<std::path::PathBuf>,
    /// 临时目录守卫（Juicity 配置目录）：stop/drop 时整目录删除
    dirs: Vec<TempDirGuard>,
    log_path: std::path::PathBuf,
}

impl TempSocks {
    /// 核心日志尾部（出错时拼进错误信息帮定位）
    pub fn log_tail(&self) -> String {
        let tail = std::fs::read_to_string(&self.log_path).unwrap_or_default();
        let lines: Vec<&str> = tail.lines().rev().take(5).collect();
        lines.into_iter().rev().collect::<Vec<_>>().join(" / ")
    }
    pub async fn stop(mut self) {
        let _ = self.child.kill().await;
        for extra in &mut self.extra {
            let _ = extra.kill().await;
        }
        for f in &self.files {
            let _ = std::fs::remove_file(f);
        }
        // dirs 守卫随 self 在函数末尾 drop 时删目录（进程已杀，顺序安全）
    }
}

/// 等临时核心的 socks 端口监听就绪（5s 上限）；核心提前退出立即报错。
async fn wait_listen(child: &mut tokio::process::Child, port: u16, what: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return Ok(());
        }
        if let Ok(Some(status)) = child.try_wait() {
            return Err(anyhow!("{what}提前退出: {status}"));
        }
        if Instant::now() > deadline {
            return Err(anyhow!("{what} 5s 未就绪"));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// 拉起临时核心（xray 与 sing-box 都是 `run -c`）并等 socks 就绪。
async fn spawn_temp_core(cfg: serde_json::Value, core_path: &Path, port: u16) -> Result<TempSocks> {
    // 临时文件名带随机后缀：free_port 释放后可能被并发任务复用同端口，
    // 只按端口命名会让两个临时核心互相覆盖配置/日志
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let uniq = format!("{}-{}-{}", std::process::id(), nanos, seq);
    let cfg_path = std::env::temp_dir().join(format!("hapfq-ping-{port}-{uniq}.json"));
    let log_path = std::env::temp_dir().join(format!("hapfq-ping-{port}-{uniq}.log"));
    std::fs::write(&cfg_path, cfg.to_string())?;
    let log_file = std::fs::File::create(&log_path)?;
    let mut cmd = tokio::process::Command::new(core_path);
    cmd.args(["run", "-c"])
        .arg(&cfg_path)
        .stdout(std::process::Stdio::null())
        .stderr(log_file)
        // 任务被取消时临时核心随句柄一起死，不留孤儿占端口
        .kill_on_drop(true);
    crate::no_window_tokio(&mut cmd);
    let child = cmd.spawn()?;
    let mut ts = TempSocks { port, child, extra: Vec::new(), files: vec![cfg_path, log_path.clone()], dirs: Vec::new(), log_path };
    if let Err(e) = wait_listen(&mut ts.child, port, "临时核心").await {
        let tail = ts.log_tail();
        ts.stop().await;
        return Err(anyhow!("{e} | core: {tail}"));
    }
    Ok(ts)
}

/// Xray 临时出口：node 应已完成 cert_pin 钉扎（skip-cert-verify 节点由调用方处理）。
pub async fn start_temp_socks_xray(node: &Node, core_path: &Path) -> Result<TempSocks> {
    let port = free_port()?;
    let cfg = serde_json::json!({
        "log": {"loglevel": "info"},
        "inbounds": [{"tag": "socks", "port": port, "listen": "127.0.0.1", "protocol": "socks", "settings": {"auth": "noauth", "udp": false}}],
        "outbounds": [outbound_json(node, "proxy")?, {"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}],
        "routing": {"domainStrategy": "AsIs", "rules": []}
    });
    spawn_temp_core(cfg, core_path, port).await
}

/// sing-box 临时测速配置（3.0.5 纯函数）：DNS 与主配置同源
/// （sb_dns_servers(setting, false)），route final 仍 proxy、
/// default_domain_resolver 用其 final tag。
fn singbox_temp_config(node: &Node, port: u16, setting: &Setting) -> Result<serde_json::Value> {
    let (dns_servers, dns_final) = crate::singbox_gen::sb_dns_servers(setting, false);
    Ok(serde_json::json!({
        "log": {"level": "warning"},
        "dns": {"servers": dns_servers, "final": dns_final},
        "inbounds": [{"type": "socks", "tag": "socks", "listen": "127.0.0.1", "listen_port": port}],
        "outbounds": [crate::singbox_gen::outbound_json(node, "proxy")?, {"type": "direct", "tag": "direct"}, {"type": "block", "tag": "block"}],
        "route": {"final": "proxy", "default_domain_resolver": dns_final}
    }))
}

/// sing-box 临时出口（anytls/hysteria2/tuic 节点走这条；skip-cert-verify 由
/// sing-box 的 tls.insecure 原生处理，不需要 cert_pin）。
/// setting 供临时配置 DNS 与主配置同源（3.0.5 新签名）。
pub async fn start_temp_socks_singbox(node: &Node, core_path: &Path, setting: &Setting) -> Result<TempSocks> {
    let port = free_port()?;
    let cfg = singbox_temp_config(node, port, setting)?;
    spawn_temp_core(cfg, core_path, port).await
}

/// Juicity 临时出口：juicity-client 本地 socks + 链式 Xray socks。
/// server_addr 由调用方预解析（域名解析失败时传原域名）。
pub async fn start_temp_socks_juicity(node: &Node, juicity_path: &Path, xray_path: &Path, server_addr: &str) -> Result<TempSocks> {
    let chain_port = free_port()?;
    let cfg = crate::juicity::juicity_client_config(node, chain_port, server_addr);
    // 含密码的配置落数据目录 0700 子目录（3.0.5），守卫负责清理
    let (dir, guard) = juicity_temp_dir()?;
    let cfg_path = dir.join("juicity.json");
    let log_path = dir.join("juicity.log");
    std::fs::write(&cfg_path, cfg.to_string())?;
    let log_file = std::fs::File::create(&log_path)?;
    let mut cmd = tokio::process::Command::new(juicity_path);
    cmd.args(["run", "-c"])
        .arg(&cfg_path)
        .stdout(std::process::Stdio::null())
        .stderr(log_file)
        .kill_on_drop(true);
    crate::no_window_tokio(&mut cmd);
    let mut client = cmd.spawn()?;
    // 等 juicity 本地 socks 就绪（QUIC 握手在首个连接时才发生，这里只等监听）
    if let Err(e) = wait_listen(&mut client, chain_port, "juicity-client").await {
        let tail = std::fs::read_to_string(&log_path).unwrap_or_default();
        let _ = client.kill().await;
        return Err(anyhow!("{e} | {tail}")); // guard 随返回 drop，目录被删
    }
    let chained = Node {
        name: node.name.clone(),
        protocol: crate::node::Protocol::Socks,
        address: "127.0.0.1".into(),
        port: chain_port,
        ..Default::default()
    };
    match start_temp_socks_xray(&chained, xray_path).await {
        Ok(mut ts) => {
            ts.extra.push(client);
            ts.dirs.push(guard);
            Ok(ts)
        }
        Err(e) => {
            let _ = client.kill().await;
            Err(e) // guard 随返回 drop，目录被删
        }
    }
}

/// 链式临时核心所需的核心二进制（按链路实际用到的家族提供，缺失时报错明说）。
pub struct ChainTempCores<'a> {
    pub xray: Option<&'a Path>,
    pub singbox: Option<&'a Path>,
    pub juicity: Option<&'a Path>,
}

/// 拉起一个 juicity-client 临时进程并等其本地 SOCKS 就绪（链式测速共用）。
/// 返回进程与配置目录守卫（3.0.5：含密码配置落数据目录，守卫 drop 时删目录）。
async fn spawn_juicity_client(node: &Node, juicity_path: &Path, port: u16, server_addr: &str) -> Result<(tokio::process::Child, TempDirGuard)> {
    let cfg = crate::juicity::juicity_client_config(node, port, server_addr);
    let (dir, guard) = juicity_temp_dir()?;
    let cfg_path = dir.join("juicity.json");
    let log_path = dir.join("juicity.log");
    std::fs::write(&cfg_path, cfg.to_string())?;
    let log_file = std::fs::File::create(&log_path)?;
    let mut cmd = tokio::process::Command::new(juicity_path);
    cmd.args(["run", "-c"])
        .arg(&cfg_path)
        .stdout(std::process::Stdio::null())
        .stderr(log_file)
        .kill_on_drop(true);
    crate::no_window_tokio(&mut cmd);
    let mut client = cmd.spawn()?;
    if let Err(e) = wait_listen(&mut client, port, "juicity-client").await {
        let tail = std::fs::read_to_string(&log_path).unwrap_or_default();
        let _ = client.kill().await;
        return Err(anyhow!("{e} | {tail}")); // guard 随返回 drop，目录被删
    }
    Ok((client, guard))
}

/// 链式临时出口（2.5.0）：按实体图拉起 juicity-client（juicity_pairs:
/// 原节点/链式口/预解析地址）+ 跨家族 provider 核心 + 主临时核心，
/// 返回主 SOCKS 口。真测速与 TCPing 整链、解锁检测共用。
/// ctx.graph 须已做 juicity 变换（juicity 节点已替换为 socks 节点）。
pub async fn start_temp_socks_chain(
    ctx: &crate::chain::ChainContext,
    setting: &crate::setting::Setting,
    cores: &ChainTempCores<'_>,
    juicity_pairs: &[(Node, u16, String)],
) -> Result<TempSocks> {
    use crate::chain::Family;
    let mut extras: Vec<tokio::process::Child> = Vec::new();
    let mut files: Vec<std::path::PathBuf> = Vec::new();
    let mut dirs: Vec<TempDirGuard> = Vec::new();
    let cleanup = |extras: &mut Vec<tokio::process::Child>, files: &Vec<std::path::PathBuf>, dirs: &mut Vec<TempDirGuard>| {
        for c in extras.iter_mut() {
            let _ = c.start_kill();
        }
        for f in files {
            let _ = std::fs::remove_file(f);
        }
        dirs.clear(); // 守卫 drop 即删目录
    };
    // 1) juicity-client（链路含 juicity 节点时）
    if !juicity_pairs.is_empty() {
        let Some(jpath) = cores.juicity else {
            return Err(anyhow!("链路含 Juicity 节点但 juicity-client 未就绪"));
        };
        for (node, port, addr) in juicity_pairs {
            match spawn_juicity_client(node, jpath, *port, addr).await {
                Ok((child, guard)) => {
                    extras.push(child);
                    dirs.push(guard);
                }
                Err(e) => {
                    cleanup(&mut extras, &files, &mut dirs);
                    return Err(e);
                }
            }
        }
    }
    // 2) 跨家族 provider 核心
    for (key, port) in &ctx.provider_ports {
        let Some(entity) = ctx.graph.entities.get(key) else { continue };
        let spawned = match entity.family {
            Family::Xray => match cores.xray {
                Some(p) => crate::xray_gen::build_xray_provider(ctx, key, *port, setting).map(|cfg| (cfg, p.to_path_buf(), *port)),
                None => Err(anyhow!("链路需要 Xray provider 但 xray 核心未就绪")),
            },
            Family::Singbox => match cores.singbox {
                Some(p) => crate::singbox_gen::build_singbox_provider(ctx, key, *port, setting).map(|cfg| (cfg, p.to_path_buf(), *port)),
                None => Err(anyhow!("链路需要 sing-box provider 但 sing-box 未就绪")),
            },
            Family::Juicity => continue,
        };
        let (cfg, path, port) = match spawned {
            Ok(v) => v,
            Err(e) => {
                cleanup(&mut extras, &files, &mut dirs);
                return Err(e);
            }
        };
        match spawn_temp_core(cfg, &path, port).await {
            Ok(mut ts) => {
                extras.push(ts.child);
                extras.extend(ts.extra.drain(..));
                files.extend(ts.files.drain(..));
                dirs.extend(ts.dirs.drain(..));
            }
            Err(e) => {
                cleanup(&mut extras, &files, &mut dirs);
                return Err(e);
            }
        }
    }
    // 3) 主临时核心
    let port = free_port()?;
    let main = match crate::chain::main_family(&ctx.graph) {
        Family::Singbox => match cores.singbox {
            Some(p) => crate::singbox_gen::build_singbox_temp_chain(ctx, port, setting).map(|cfg| (cfg, p.to_path_buf())),
            None => Err(anyhow!("sing-box 未就绪，无法测速该链路")),
        },
        _ => match cores.xray {
            Some(p) => crate::xray_gen::build_xray_temp_chain(ctx, port, setting).map(|cfg| (cfg, p.to_path_buf())),
            None => Err(anyhow!("xray 核心未就绪，无法测速该链路")),
        },
    };
    let (cfg, path) = match main {
        Ok(v) => v,
        Err(e) => {
            cleanup(&mut extras, &files, &mut dirs);
            return Err(e);
        }
    };
    match spawn_temp_core(cfg, &path, port).await {
        Ok(mut ts) => {
            ts.extra.extend(extras);
            ts.files.extend(files);
            ts.dirs.extend(dirs);
            Ok(ts)
        }
        Err(e) => {
            cleanup(&mut extras, &files, &mut dirs);
            Err(e)
        }
    }
}

/// 链式真测速：整链 HTTP 延迟。
pub async fn http_ping_chain(
    ctx: &crate::chain::ChainContext,
    setting: &crate::setting::Setting,
    cores: &ChainTempCores<'_>,
    juicity_pairs: &[(Node, u16, String)],
    test_url: &str,
    timeout: Duration,
) -> Result<Duration> {
    let ts = start_temp_socks_chain(ctx, setting, cores, juicity_pairs).await?;
    let result = http_ping_via(ts.port, test_url, timeout).await;
    finish_temp(ts, result).await
}

/// 经本地 SOCKS5 口 CONNECT 到 host:port 并计时（链式 TCPing 整链：
/// socks 口是前置链临时出口，测的是「前置链 + 到本节点服务器的 TCP 握手」）。
pub async fn tcping_via_socks(socks_port: u16, host: &str, port: u16, timeout: Duration) -> Result<Duration> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let start = Instant::now();
    let run = async {
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", socks_port)).await?;
        s.write_all(&[5u8, 1, 0]).await?;
        let mut greet = [0u8; 2];
        s.read_exact(&mut greet).await?;
        if greet != [5, 0] {
            return Err(anyhow!("SOCKS5 握手失败"));
        }
        let mut req: Vec<u8> = vec![5, 1, 0];
        match host.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(a)) => {
                req.push(1);
                req.extend_from_slice(&a.octets());
            }
            Ok(std::net::IpAddr::V6(a)) => {
                req.push(4);
                req.extend_from_slice(&a.octets());
            }
            Err(_) => {
                let hb = host.as_bytes();
                if hb.is_empty() || hb.len() > 255 {
                    return Err(anyhow!("目标主机名非法"));
                }
                req.push(3);
                req.push(hb.len() as u8);
                req.extend_from_slice(hb);
            }
        }
        req.extend_from_slice(&port.to_be_bytes());
        s.write_all(&req).await?;
        let mut head = [0u8; 4];
        s.read_exact(&mut head).await?;
        if head[0] != 5 || head[1] != 0 {
            return Err(anyhow!("SOCKS5 CONNECT 被拒（rep={}）", head[1]));
        }
        // 读完绑定地址（ATYP 决定长度）后即视为连接建立
        match head[3] {
            1 => {
                let mut rest = [0u8; 6];
                s.read_exact(&mut rest).await?;
            }
            3 => {
                let mut len = [0u8; 1];
                s.read_exact(&mut len).await?;
                let mut rest = vec![0u8; len[0] as usize + 2];
                s.read_exact(&mut rest).await?;
            }
            4 => {
                let mut rest = [0u8; 18];
                s.read_exact(&mut rest).await?;
            }
            other => return Err(anyhow!("SOCKS5 应答 ATYP 非法: {other}")),
        }
        Ok::<(), anyhow::Error>(())
    };
    tokio::time::timeout(timeout, run).await??;
    Ok(start.elapsed())
}

/// sing-box 版真测速。setting 供临时配置 DNS 与主配置同源（3.0.5 新签名）。
pub async fn http_ping_singbox(node: &Node, core_path: &Path, setting: &Setting, test_url: &str, timeout: Duration) -> Result<Duration> {
    let ts = start_temp_socks_singbox(node, core_path, setting).await?;
    let result = http_ping_via(ts.port, test_url, timeout).await;
    finish_temp(ts, result).await
}

/// 经节点发一次 HTTP 请求并计时。需要外部核心二进制（xray）。
/// node 应已完成 cert_pin 钉扎（skip-cert-verify 节点由调用方处理）。
pub async fn http_ping(node: &Node, core_path: &Path, test_url: &str, timeout: Duration) -> Result<Duration> {
    let ts = start_temp_socks_xray(node, core_path).await?;
    let result = http_ping_via(ts.port, test_url, timeout).await;
    finish_temp(ts, result).await
}

/// 测速收尾：失败时把核心日志尾部拼进错误，停掉临时核心。
async fn finish_temp(ts: TempSocks, result: Result<Duration>) -> Result<Duration> {
    let result = match result {
        Ok(d) => Ok(d),
        Err(e) => Err(anyhow!("{e} | core: {}", ts.log_tail())),
    };
    ts.stop().await;
    result
}

/// Juicity 真测速：临时 juicity-client + 链式 Xray 测完整链路。
/// server_addr 由调用方预解析（域名解析失败时传原域名）。
pub async fn http_ping_juicity(node: &Node, juicity_path: &Path, xray_path: &Path, server_addr: &str, test_url: &str, timeout: Duration) -> Result<Duration> {
    let ts = start_temp_socks_juicity(node, juicity_path, xray_path, server_addr).await?;
    let result = http_ping_via(ts.port, test_url, timeout).await;
    finish_temp(ts, result).await
}

/// 经临时 socks 口发一次测速请求并计时。
async fn http_ping_via(port: u16, test_url: &str, timeout: Duration) -> Result<Duration> {
    let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}"))?;
    let client = reqwest::Client::builder().no_proxy().proxy(proxy).timeout(timeout).build()?; // no_proxy: 禁用环境变量代理，测速必须只经节点
    let start = Instant::now();
    let resp = client.get(test_url).send().await.map_err(|e| {
        let mut chain = e.to_string();
        let mut src = std::error::Error::source(&e);
        while let Some(s) = src {
            chain.push_str(&format!(" <- {s}"));
            src = s.source();
        }
        anyhow!(chain)
    })?;
    let elapsed = start.elapsed();
    if resp.status().as_u16() >= 400 {
        return Err(anyhow!("测速请求返回 {}", resp.status()));
    }
    Ok(elapsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::Protocol;

    #[tokio::test]
    async fn tcping_dead_node_times_out() {
        let node = Node { name: "dead".into(), protocol: Protocol::Vless, address: "127.0.0.1".into(), port: 1, ..Default::default() };
        assert!(tcping(&node, Duration::from_millis(500)).await.is_err());
    }

    #[tokio::test]
    async fn tcping_all_concurrent_preserves_order() {
        // 本地监听一个端口做活节点，其余死节点：结果顺序与输入一致，活节点有延迟
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let _ = listener.accept().await;
            }
        });
        let mk = |name: &str, port: u16| Node { name: name.into(), protocol: Protocol::Vless, address: "127.0.0.1".into(), port, ..Default::default() };
        let nodes = vec![mk("dead1", 1), mk("live", live_port), mk("dead2", 2)];
        let out = tcping_all(&nodes, Duration::from_millis(800)).await;
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].0, "dead1");
        assert!(out[0].1.is_none());
        assert_eq!(out[1].0, "live");
        assert!(out[1].1.is_some(), "活节点应有延迟: {:?}", out[1]);
        assert_eq!(out[2].0, "dead2");
        assert!(out[2].1.is_none());
    }

    #[test]
    fn singbox_temp_config_dns_follows_setting() {
        let node = Node { name: "n".into(), protocol: Protocol::Anytls, address: "1.2.3.4".into(), port: 443, credential: "pw".into(), sni: "example.com".into(), ..Default::default() };
        // custom DNS：临时配置用自定义服务器，final/default_domain_resolver 同指其 tag
        let s = Setting { dns_mode: "custom".into(), dns_servers: "119.29.29.29".into(), ..Default::default() };
        let cfg = singbox_temp_config(&node, 21080, &s).unwrap();
        assert_eq!(cfg["dns"]["servers"][0]["server"], "119.29.29.29");
        assert_eq!(cfg["dns"]["final"], "dns-local");
        assert_eq!(cfg["route"]["final"], "proxy");
        assert_eq!(cfg["route"]["default_domain_resolver"], "dns-local");
        assert_eq!(cfg["inbounds"][0]["listen_port"], 21080);
        // remote：final 为 dns-remote，default_domain_resolver 同步
        let s2 = Setting { dns_mode: "remote".into(), ..Default::default() };
        let cfg2 = singbox_temp_config(&node, 21080, &s2).unwrap();
        assert_eq!(cfg2["dns"]["final"], "dns-remote");
        assert_eq!(cfg2["route"]["default_domain_resolver"], "dns-remote");
    }

    #[test]
    fn juicity_temp_dir_guard_cleans_up() {
        let base = std::env::temp_dir().join(format!("hapfq-juicity-dir-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let (dir, guard) = make_juicity_temp_dir(&base).unwrap();
        assert!(dir.is_dir());
        assert!(dir.file_name().unwrap().to_string_lossy().starts_with(".juicity-ping-"));
        assert!(dir.starts_with(&base));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "含密码配置目录须 0700");
        }
        std::fs::write(dir.join("juicity.json"), "{}").unwrap();
        drop(guard);
        assert!(!dir.exists(), "守卫 drop 后目录须被删");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn classify_probe_errors() {
        assert_eq!(classify_probe_error(true, false, "operation timed out"), ProbeFail::Timeout);
        assert!(matches!(classify_probe_error(false, true, "dns error: failed to lookup address information"), ProbeFail::Dns(_)));
        assert!(matches!(classify_probe_error(false, true, "tcp connect error: Connection refused"), ProbeFail::Connect(_)));
        assert!(matches!(classify_probe_error(false, false, "builder error"), ProbeFail::Other(_)));
        // 超时优先于 DNS 字样（reqwest 超时链里可能带 dns 字样）
        assert_eq!(classify_probe_error(true, true, "dns lookup timed out"), ProbeFail::Timeout);
    }

    #[test]
    fn probe_host_extraction() {
        assert_eq!(probe_host("https://www.google.com/generate_204").as_deref(), Some("www.google.com"));
        assert_eq!(probe_host("https://www.gstatic.com:443/generate_204").as_deref(), Some("www.gstatic.com"));
        assert_eq!(probe_host("http://127.0.0.1:8080/x").as_deref(), Some("127.0.0.1"));
        assert_eq!(probe_host("https://[::1]:443/x").as_deref(), Some("::1"));
        assert_eq!(probe_host("not a url"), None);
    }

    #[tokio::test]
    async fn http_ping_unsupported_protocol_errors_before_spawn() {
        let node = Node { name: "at".into(), protocol: Protocol::Anytls, address: "127.0.0.1".into(), port: 443, credential: "p".into(), ..Default::default() };
        let r = http_ping(&node, Path::new("/nonexistent/xray"), "http://127.0.0.1/generate_204", Duration::from_secs(2)).await;
        assert!(r.is_err());
        assert!(r.unwrap_err().to_string().contains("sing-box"));
    }
}
