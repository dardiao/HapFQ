//! 测速：TCPing（连地址:端口计时）+ 真测速（起临时核心实例，经节点发 HTTP 请求计时）。
//! 真测速：临时 socks 入站 + 节点出站，
//! 请求 generate_204，测完整链路（拨号+握手+转发）延迟，而不是只测 TCP 连通。

use crate::node::Node;
use crate::xray_gen::outbound_json;
use anyhow::{anyhow, Result};
use std::path::Path;
use std::time::{Duration, Instant};

/// 探测一个 URL 是否可达：via_socks=Some(port) 时经本地 socks 代理，None 时直连
/// （TUN 开启后「直连」实际走 TUN 捕获，守护进程用它做 TUN 流量自检）。
/// generate_204 类 URL 返回 204/200/3xx 均算通；任何错误或 4xx/5xx 算不通。
pub async fn probe_url(via_socks: Option<u16>, url: &str, timeout: Duration) -> bool {
    let mut builder = reqwest::Client::builder().no_proxy().timeout(timeout);
    if let Some(port) = via_socks {
        match reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}")) {
            Ok(proxy) => builder = builder.proxy(proxy),
            Err(_) => return false,
        }
    }
    let Ok(client) = builder.build() else { return false };
    match client.get(url).send().await {
        Ok(resp) => resp.status().as_u16() < 400,
        Err(_) => false,
    }
}

/// TUN 流量自检：主探测 URL 不通时再试备用主机，任一通即算 TUN 在捕获流量。
/// 单主机探测会被本机 DNS 缓存误伤（TUN 开启前缓存的污染解析结果会让探测打到错 IP，
/// TUN 明明在工作却被判失败回滚）；备用主机换一个域名，缓存污染概率低得多。
pub async fn probe_tun_traffic(primary_url: &str, timeout: Duration) -> bool {
    if probe_url_retries(None, primary_url, timeout, 3, Duration::from_millis(1200)).await {
        return true;
    }
    const FALLBACK: &str = "https://www.gstatic.com/generate_204";
    if primary_url != FALLBACK {
        return probe_url_retries(None, FALLBACK, timeout, 3, Duration::from_millis(1200)).await;
    }
    false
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

pub async fn tcping_all(nodes: &[Node], timeout: Duration) -> Vec<(String, Option<Duration>)> {
    let mut out = Vec::new();
    for n in nodes {
        out.push((n.name.clone(), tcping(n, timeout).await.ok()));
    }
    out
}

fn free_port() -> Result<u16> {
    let l = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    Ok(l.local_addr()?.port())
}

/// sing-box 版真测速：临时 socks 入站 + sing-box 出站（anytls/hysteria2/tuic 节点走这条）。
/// skip-cert-verify 由 sing-box 的 tls.insecure 原生处理，不需要 cert_pin。
pub async fn http_ping_singbox(node: &Node, core_path: &Path, test_url: &str, timeout: Duration) -> Result<Duration> {
    let port = free_port()?;
    let cfg = serde_json::json!({
        "log": {"level": "warning"},
        "dns": {"servers": [
            {"type": "udp", "tag": "dns-local", "server": "223.5.5.5"},
            {"type": "tcp", "tag": "dns-remote", "server": "8.8.8.8", "detour": "proxy"}
        ], "final": "dns-remote"},
        "inbounds": [{"type": "socks", "tag": "socks", "listen": "127.0.0.1", "listen_port": port}],
        "outbounds": [crate::singbox_gen::outbound_json(node, "proxy")?, {"type": "direct", "tag": "direct"}, {"type": "block", "tag": "block"}],
        "route": {"final": "proxy", "default_domain_resolver": "dns-local"}
    });
    run_temp_core(cfg, core_path, port, test_url, timeout).await
}

/// 经节点发一次 HTTP 请求并计时。需要外部核心二进制（xray）。
/// node 应已完成 cert_pin 钉扎（skip-cert-verify 节点由调用方处理）。
pub async fn http_ping(node: &Node, core_path: &Path, test_url: &str, timeout: Duration) -> Result<Duration> {
    let port = free_port()?;
    let cfg = serde_json::json!({
        "log": {"loglevel": "info"},
        "inbounds": [{"tag": "socks", "port": port, "listen": "127.0.0.1", "protocol": "socks", "settings": {"auth": "noauth", "udp": false}}],
        "outbounds": [outbound_json(node, "proxy")?, {"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}],
        "routing": {"domainStrategy": "AsIs", "rules": []}
    });
    run_temp_core(cfg, core_path, port, test_url, timeout).await
}

/// Juicity 真测速：先拉临时 juicity-client（本地 socks），再经链式 socks 节点
/// 用临时 Xray 测完整链路。server_addr 由调用方预解析（域名解析失败时传原域名）。
pub async fn http_ping_juicity(node: &Node, juicity_path: &Path, xray_path: &Path, server_addr: &str, test_url: &str, timeout: Duration) -> Result<Duration> {
    let chain_port = free_port()?;
    let cfg = crate::juicity::juicity_client_config(node, chain_port, server_addr);
    let cfg_path = std::env::temp_dir().join(format!("hapfq-juicity-ping-{chain_port}.json"));
    let log_path = std::env::temp_dir().join(format!("hapfq-juicity-ping-{chain_port}.log"));
    std::fs::write(&cfg_path, cfg.to_string())?;
    let log_file = std::fs::File::create(&log_path)?;
    let mut client = tokio::process::Command::new(juicity_path)
        .args(["run", "-c"])
        .arg(&cfg_path)
        .stdout(std::process::Stdio::null())
        .stderr(log_file)
        .spawn()?;
    // 等 juicity 本地 socks 就绪（QUIC 握手在首个连接时才发生，这里只等监听）
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut ready = false;
    loop {
        if tokio::net::TcpStream::connect(("127.0.0.1", chain_port)).await.is_ok() {
            ready = true;
            break;
        }
        if let Ok(Some(status)) = client.try_wait() {
            let tail = std::fs::read_to_string(&log_path).unwrap_or_default();
            let _ = std::fs::remove_file(&cfg_path);
            let _ = std::fs::remove_file(&log_path);
            return Err(anyhow!("juicity-client 提前退出: {status} | {tail}"));
        }
        if Instant::now() > deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let result = if ready {
        let chained = Node {
            name: node.name.clone(),
            protocol: crate::node::Protocol::Socks,
            address: "127.0.0.1".into(),
            port: chain_port,
            ..Default::default()
        };
        http_ping(&chained, xray_path, test_url, timeout).await
    } else {
        Err(anyhow!("juicity-client 本地 socks 5s 未就绪"))
    };
    let _ = client.kill().await;
    let _ = std::fs::remove_file(&cfg_path);
    let _ = std::fs::remove_file(&log_path);
    result
}

/// 拉起临时核心（xray 与 sing-box 都是 `run -c`）测一次延迟，测完杀掉并清临时文件
async fn run_temp_core(cfg: serde_json::Value, core_path: &Path, port: u16, test_url: &str, timeout: Duration) -> Result<Duration> {
    // 临时文件名带随机后缀：free_port 释放后可能被并发测速复用同端口，
    // 只按端口命名会让两个临时核心互相覆盖配置/日志
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let uniq = format!("{}-{}-{}", std::process::id(), nanos, seq);
    let cfg_path = std::env::temp_dir().join(format!("hapfq-ping-{port}-{uniq}.json"));
    let log_path = std::env::temp_dir().join(format!("hapfq-ping-{port}-{uniq}.log"));
    std::fs::write(&cfg_path, cfg.to_string())?;
    let log_file = std::fs::File::create(&log_path)?;
    let mut child = tokio::process::Command::new(core_path)
        .args(["run", "-c"])
        .arg(&cfg_path)
        .stdout(std::process::Stdio::null())
        .stderr(log_file)
        // 测速任务被取消时临时核心随句柄一起死，不留孤儿占端口
        .kill_on_drop(true)
        .spawn()?;
    let result = http_ping_inner(&mut child, port, test_url, timeout).await;
    let _ = child.kill().await;
    let result = match result {
        Ok(d) => Ok(d),
        Err(e) => {
            let tail = std::fs::read_to_string(&log_path).unwrap_or_default();
            let tail: Vec<&str> = tail.lines().rev().take(5).collect();
            let tail: Vec<&str> = tail.into_iter().rev().collect();
            Err(anyhow!("{e} | core: {}", tail.join(" / ")))
        }
    };
    let _ = std::fs::remove_file(&cfg_path);
    let _ = std::fs::remove_file(&log_path);
    result
}

async fn http_ping_inner(child: &mut tokio::process::Child, port: u16, test_url: &str, timeout: Duration) -> Result<Duration> {
    // 等临时核心监听就绪
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            break;
        }
        if let Ok(Some(status)) = child.try_wait() {
            return Err(anyhow!("临时核心提前退出: {status}"));
        }
        if Instant::now() > deadline {
            return Err(anyhow!("临时核心 5s 未就绪"));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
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
    async fn http_ping_unsupported_protocol_errors_before_spawn() {
        let node = Node { name: "at".into(), protocol: Protocol::Anytls, address: "127.0.0.1".into(), port: 443, credential: "p".into(), ..Default::default() };
        let r = http_ping(&node, Path::new("/nonexistent/xray"), "http://127.0.0.1/generate_204", Duration::from_secs(2)).await;
        assert!(r.is_err());
        assert!(r.unwrap_err().to_string().contains("sing-box"));
    }
}
