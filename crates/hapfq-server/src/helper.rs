//! TUN 特权 helper：以管理员权限运行（macOS LaunchDaemon），
//! 只做一件事——按守护进程给的 sing-box 配置启停 TUN 核心。TUN 需要管理员权限，
//! 守护进程本身以普通用户运行，所以经这个 helper 提权。
//!
//! 协议：一行一个 JSON 请求、一行一个 JSON 响应。
//!   {"cmd":"start","config":{...sing-box 配置...}} -> {"ok":true,"running":true}
//!   {"cmd":"stop"}  -> {"ok":true,"running":false}
//!   {"cmd":"status"} -> {"ok":true,"running":bool,"pid":123,"caps":["gateway","update"]}
//!   {"cmd":"update","pkg":"<数据目录>/updates/*.pkg"} -> {"ok":true,"started":true}
//!     （macOS 本体在线更新：root 运行 installer；路径须过 validate_installer_path，
//!      旧版 helper 无此命令且 status 不带 caps，守护据此提示先手动装一次）
//!
//! 传输：Unix socket（0660 root:admin）。
//!
//! 安全边界：sing-box 二进制固定为 helper 同目录的 hapfq-sing-box（安装时复制，
//! 普通用户改不了）；配置必须含 tun 入站且入站类型只允许 tun/socks/http/mixed；
//! 启动前先跑 sing-box check。

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

#[cfg(unix)]
pub fn sock_path() -> PathBuf {
    std::env::var("HAPFQ_HELPER_SOCK").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("/var/run/hapfq-helper.sock"))
}

fn helper_dir() -> PathBuf {
    if let Ok(d) = std::env::var("HAPFQ_HELPER_DIR") {
        return PathBuf::from(d);
    }
    #[cfg(target_os = "windows")]
    {
        // Windows：%ProgramData%\HapFQ（安装器创建并给 Users 修改权限，守护以普通用户写配置、SYSTEM 的 tun-run 读）
        let base = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into());
        PathBuf::from(base).join("HapFQ")
    }
    #[cfg(not(target_os = "windows"))]
    PathBuf::from("/var/root/hapfq-helper")
}

/// 把裸 OS 错误翻译成用户能照做的指引
#[cfg_attr(target_os = "windows", allow(dead_code))]
fn exec_hint(e: &std::io::Error) -> String {
    #[cfg(target_os = "macos")]
    {
        // Gatekeeper 拦截隔离区二进制时 exec 返回 EAGAIN(35)/EACCES(13)/EPERM(1)
        if matches!(e.raw_os_error(), Some(35) | Some(13) | Some(1)) {
            return format!(
                "sing-box 被 macOS 安全策略拦截（Gatekeeper，{e}）：请在 系统设置→隐私与安全性 点「仍要打开」，或在 HapFQ 页面重新安装 TUN 辅助服务"
            );
        }
    }
    format!("{e}")
}

fn singbox_path() -> PathBuf {
    if let Ok(p) = std::env::var("HAPFQ_HELPER_SINGBOX") {
        return PathBuf::from(p);
    }
    let name = if cfg!(target_os = "windows") { "hapfq-sing-box.exe" } else { "hapfq-sing-box" };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let p = dir.join(name);
            if p.exists() {
                return p;
            }
        }
    }
    let p = helper_dir().join(name);
    if p.exists() {
        return p;
    }
    PathBuf::from("sing-box")
}

fn validate_config(cfg: &Value) -> Result<(), String> {
    let inbounds = cfg.get("inbounds").and_then(|v| v.as_array()).ok_or("配置缺少 inbounds")?;
    let mut has_tun = false;
    for ib in inbounds {
        match ib.get("type").and_then(|v| v.as_str()) {
            Some("tun") => has_tun = true,
            Some("socks") | Some("http") | Some("mixed") => {}
            other => return Err(format!("不允许的入站类型: {:?}", other)),
        }
    }
    if !has_tun {
        return Err("配置缺少 tun 入站".into());
    }
    Ok(())
}

/// 终止进程（先温和、超时强杀）：Unix SIGTERM->SIGKILL；Windows taskkill /T -> /F
fn terminate_pid(pid: u32) {
    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("taskkill").args(["/PID", &pid.to_string(), "/T"]).stdout(Stdio::null()).stderr(Stdio::null()).status();
        for _ in 0..30 {
            if !pid_alive(&pid.to_string()) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = Command::new("taskkill").args(["/PID", &pid.to_string(), "/T", "/F"]).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = Command::new("kill").args(["-TERM", &pid.to_string()]).status();
        for _ in 0..30 {
            if !pid_alive(&pid.to_string()) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = Command::new("kill").args(["-KILL", &pid.to_string()]).status();
    }
}

fn pid_alive(pid: &str) -> bool {
    #[cfg(target_os = "windows")]
    {
        // tasklist 按 PID 过滤：输出含该 PID 才算活着（无匹配时输出提示行）
        Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains(pid))
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "windows"))]
    {
        Command::new("kill").args(["-0", pid]).stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false)
    }
}

// ---------- IP 转发网关模式（helper 侧执行） ----------
// 网关 = 开系统 IP 转发 + 在局域网 IP 的 53 端口跑 DNS 转发服务。
// LAN 设备把网关/DNS 填本机局域网 IP 后，流量经内核转发进 TUN 走既有分流；
// DNS 查询由转发服务发出（本机流量，进 TUN 被 hijack-dns 按 DNS 规则应答，
// 与本机解析语义一致）。sing-box v1.14.9 没有 DNS server 入站类型，故转发服务
// 在 helper 内实现 UDP 中继（选型说明见 2.0.0 报告）。

/// DNS 转发上游：中继把查询发往这里；包从本机发出后进 TUN 被 hijack-dns 接管，
/// 实际应答由 sing-box 的 DNS 规则决定，上游地址只作 TUN 未劫持时的兜底直连目标。
fn dns_upstream() -> SocketAddr {
    std::env::var("HAPFQ_GATEWAY_DNS_UPSTREAM")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| SocketAddr::from(([223, 5, 5, 5], 53)))
}

/// 应答校验：ID 与查询一致且 QR 位为应答，防串话与伪造应答
fn dns_response_matches(query: &[u8], resp: &[u8]) -> bool {
    query.len() >= 12 && resp.len() >= 12 && query[0] == resp[0] && query[1] == resp[1] && (resp[2] & 0x80) != 0
}

/// 一次 DNS 中继交换：把查询发给上游，收应答并校验（不匹配的包丢弃继续等，最多等满超时）
fn dns_exchange(query: &[u8], upstream: SocketAddr, timeout: Duration) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    sock.connect(upstream).ok()?;
    sock.send(query).ok()?;
    let deadline = std::time::Instant::now() + timeout;
    let mut buf = [0u8; 4096];
    loop {
        let remain = deadline.checked_duration_since(std::time::Instant::now())?;
        sock.set_read_timeout(Some(remain)).ok()?;
        match sock.recv(&mut buf) {
            Ok(n) if dns_response_matches(query, &buf[..n]) => return Some(buf[..n].to_vec()),
            Ok(_) => continue,
            Err(_) => return None,
        }
    }
}

/// DNS 中继主循环：每查询一线程（局域网量级足够），stop 置位后 500ms 内退出
fn run_dns_relay(sock: UdpSocket, upstream: SocketAddr, stop: Arc<AtomicBool>) {
    let sock = Arc::new(sock);
    let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
    let mut buf = [0u8; 4096];
    while !stop.load(Ordering::Relaxed) {
        match sock.recv_from(&mut buf) {
            Ok((n, client)) => {
                let query = buf[..n].to_vec();
                let sock2 = Arc::clone(&sock);
                std::thread::spawn(move || {
                    if let Some(resp) = dns_exchange(&query, upstream, Duration::from_secs(5)) {
                        let _ = sock2.send_to(&resp, client);
                    }
                });
            }
            Err(_) => continue,
        }
    }
}

#[cfg_attr(target_os = "windows", allow(dead_code))]
struct GatewayRuntime {
    dns_stop: Arc<AtomicBool>,
    dns_thread: Option<std::thread::JoinHandle<()>>,
    lan_ip: String,
}

impl GatewayRuntime {
    fn dns_running(&self) -> bool {
        !self.dns_stop.load(Ordering::Relaxed)
            && self.dns_thread.as_ref().map(|t| !t.is_finished()).unwrap_or(false)
    }

    fn stop_dns(&mut self) {
        self.dns_stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.dns_thread.take() {
            let _ = t.join();
        }
    }
}

/// IP 转发 sysctl 键（macOS / Linux；Windows 走 netsh，见 tun-run）
#[cfg(not(target_os = "windows"))]
fn forwarding_key() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "net.inet.ip.forwarding"
    }
    #[cfg(not(target_os = "macos"))]
    {
        "net.ipv4.ip_forward"
    }
}

/// 解析 sysctl 输出里的转发值：`sysctl -n key` 只回 "1"；`sysctl key` 回 "key: 1" / "key = 1"
#[cfg_attr(target_os = "windows", allow(dead_code))]
fn parse_sysctl_forwarding(out: &str) -> Option<bool> {
    let v = out.trim().rsplit([':', '=']).next()?.trim();
    match v {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

/// 读回 IP 转发状态（Unix：sysctl -n）
#[cfg(not(target_os = "windows"))]
fn forwarding_readback() -> Option<bool> {
    let out = Command::new("sysctl").args(["-n", forwarding_key()]).output().ok()?;
    parse_sysctl_forwarding(&String::from_utf8_lossy(&out.stdout))
}

/// 设置 IP 转发并读回验证：读回与目标不一致即报错（不假装成功）
#[cfg(not(target_os = "windows"))]
fn set_forwarding(on: bool) -> Result<bool, String> {
    let arg = format!("{}={}", forwarding_key(), if on { 1 } else { 0 });
    let out = Command::new("sysctl").args(["-w", &arg]).output().map_err(|e| format!("sysctl 执行失败: {e}"))?;
    let readback = forwarding_readback();
    if readback == Some(on) {
        Ok(on)
    } else {
        let msg = format!("{} {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        Err(format!(
            "IP 转发{}后读回为 {}（sysctl 输出：{}）",
            if on { "开启" } else { "关闭" },
            match readback {
                Some(true) => "开",
                Some(false) => "关",
                None => "无法读取",
            },
            msg.trim()
        ))
    }
}

#[cfg_attr(target_os = "windows", allow(dead_code))]
struct HelperState {
    child: Option<Child>,
    gateway: Option<GatewayRuntime>,
}

#[cfg_attr(target_os = "windows", allow(dead_code))]
impl HelperState {
    fn running(&mut self) -> bool {
        match &mut self.child {
            Some(c) => matches!(c.try_wait(), Ok(None)),
            None => false,
        }
    }

    fn gateway_json(&mut self) -> Value {
        #[cfg(not(target_os = "windows"))]
        let forwarding = forwarding_readback();
        #[cfg(target_os = "windows")]
        let forwarding: Option<bool> = None;
        match &self.gateway {
            Some(g) => json!({
                "active": true,
                "forwarding": forwarding,
                "dnsRunning": g.dns_running(),
                "lanIp": g.lan_ip,
            }),
            None => json!({"active": false, "forwarding": forwarding, "dnsRunning": false, "lanIp": Value::Null}),
        }
    }

    /// 开网关：先开 IP 转发（读回验证），再绑 DNS 中继；任一步失败回滚已开的部分
    #[cfg(not(target_os = "windows"))]
    fn gateway_on(&mut self, lan_ip: &str) -> Result<Value, String> {
        if !self.running() {
            return Err("TUN 未运行：网关模式靠 TUN 分流，先开 TUN 再开网关".into());
        }
        if let Some(g) = &self.gateway {
            if g.lan_ip == lan_ip && g.dns_running() {
                return Ok(self.gateway_json());
            }
            let _ = self.gateway_off();
        }
        let ip: Ipv4Addr = lan_ip.parse().map_err(|_| format!("局域网 IP 不合法: {lan_ip}"))?;
        set_forwarding(true)?;
        let sock = match UdpSocket::bind((ip, 53)) {
            Ok(s) => s,
            Err(e) => {
                let _ = set_forwarding(false);
                return Err(format!("DNS 转发服务绑定 {lan_ip}:53 失败（{e}）：53 端口可能被其他服务占用，已回滚 IP 转发"));
            }
        };
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::clone(&stop);
        let upstream = dns_upstream();
        let thread = std::thread::spawn(move || run_dns_relay(sock, upstream, stop2));
        self.gateway = Some(GatewayRuntime { dns_stop: stop, dns_thread: Some(thread), lan_ip: lan_ip.to_string() });
        Ok(self.gateway_json())
    }

    /// 关网关：按 GATEWAY_STOP_ORDER 先停 DNS 转发再关 IP 转发（读回验证）
    fn gateway_off(&mut self) -> Result<Value, String> {
        if let Some(mut g) = self.gateway.take() {
            g.stop_dns();
        }
        #[cfg(not(target_os = "windows"))]
        set_forwarding(false)?;
        Ok(self.gateway_json())
    }

    fn stop(&mut self) {
        // TUN 停止即网关停止：先恢复网关（DNS+转发），再停 sing-box 恢复路由
        let _ = self.gateway_off();
        if let Some(mut c) = self.child.take() {
            terminate_pid(c.id());
            let _ = c.wait();
        }
    }

    fn start(&mut self, cfg: &Value) -> Result<(), String> {
        validate_config(cfg)?;
        let dir = helper_dir();
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let cfg_path = dir.join("tun.json");
        let text = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
        std::fs::write(&cfg_path, &text).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600));
        }
        let bin = singbox_path();
        let check = Command::new(&bin)
            .args(["check", "-c"])
            .arg(&cfg_path)
            .output()
            .map_err(|e| format!("sing-box 不可用: {}", exec_hint(&e)))?;
        if !check.status.success() {
            let err = String::from_utf8_lossy(&check.stderr);
            let tail: String = err.chars().rev().take(400).collect::<String>().chars().rev().collect();
            return Err(format!("配置校验失败: {}", tail.trim()));
        }
        self.stop();
        let log_path = dir.join("tun.log");
        let log = std::fs::File::create(&log_path).map_err(|e| e.to_string())?;
        let log2 = log.try_clone().map_err(|e| e.to_string())?;
        let mut child = Command::new(&bin)
            .args(["run", "-c"])
            .arg(&cfg_path)
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log2))
            .spawn()
            .map_err(|e| format!("启动 sing-box 失败: {}", exec_hint(&e)))?;
        // 就绪等待：最多 3 秒。进程提前退出立刻报错；日志出现 TUN started 提前成功；
        // 3 秒后仍存活也算成功（路由设置慢的机器不误报，守护进程侧还有流量自检兜底）
        let mut ready = false;
        for _ in 0..30 {
            if let Ok(Some(status)) = child.try_wait() {
                let tail = std::fs::read_to_string(&log_path).unwrap_or_default();
                let tail: String = tail.chars().rev().take(400).collect::<String>().chars().rev().collect();
                return Err(format!("sing-box 启动后退出 ({}): {}", status, tail.trim()));
            }
            let log_text = std::fs::read_to_string(&log_path).unwrap_or_default();
            // 只认整体启动完成行：socks 入站的 "started at" 在 TUN 创建失败前也会出现，
            // 拿它当就绪会把 FATAL 退出误报成功
            if log_text.contains("sing-box started") {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = ready;
        let child_pid = child.id();
        self.child = Some(child);
        // 看门狗：helper 若被强杀/崩溃，sing-box 子进程会成孤儿占着路由；
        // 看门狗发现 helper 不在了就终止 sing-box 让它恢复路由后退出
        // 看门狗起不来就宁可报错停掉子进程：无看门狗裸奔时 helper 一死 sing-box 成孤儿占路由
        let exe = std::env::current_exe().map_err(|e| format!("看门狗启动失败（取自身路径）: {e}"))?;
        if let Err(e) = Command::new(exe)
            .args(["tun-watchdog", &child_pid.to_string(), &std::process::id().to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            self.stop();
            return Err(format!("看门狗启动失败，已停 TUN: {e}"));
        }
        Ok(())
    }
}

/// macOS 本体在线更新：以 root 运行系统 installer 安装守护已下载校验好的 .pkg。
/// 路径先过 validate_installer_path（只接受数据目录 updates/ 下的 .pkg，防路径注入）。
/// installer 以忽略 SIGTERM 的方式脱离启动：postinstall 会 bootout 本 helper，
/// 若 installer 随 helper 一起被终止，安装会半途而废。日志写 helper 目录 update.log；
/// 安装结果由守护/页面探活新守护版本判定，这里只负责把 installer 拉起来。
#[cfg_attr(target_os = "windows", allow(dead_code))]
fn run_pkg_installer(pkg: &str) -> Result<(), String> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = pkg;
        Err("当前系统不支持经 helper 安装（仅 macOS）".into())
    }
    #[cfg(target_os = "macos")]
    {
        let override_dir = std::env::var("HAPFQ_UPDATE_DIR").ok().map(PathBuf::from);
        let canon = hapfq_core::selfupdate::validate_installer_path(std::path::Path::new(pkg), "pkg", override_dir.as_deref())?;
        let log_path = helper_dir().join("update.log");
        let _ = std::fs::create_dir_all(helper_dir());
        // sh 单引号转义：' -> '\''
        let pkg_s = canon.display().to_string().replace('\'', "'\\''");
        let log_s = log_path.display().to_string().replace('\'', "'\\''");
        let script = format!("trap '' TERM; exec /usr/sbin/installer -pkg '{pkg_s}' -target / >>'{log_s}' 2>&1");
        Command::new("/bin/sh")
            .args(["-c", &script])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("启动 installer 失败: {e}"))?;
        Ok(())
    }
}

#[cfg_attr(target_os = "windows", allow(dead_code))]
fn handle(state: &Arc<Mutex<HelperState>>, req: &Value) -> Value {
    let mut st = state.lock().unwrap();
    match req.get("cmd").and_then(|v| v.as_str()) {
        Some("start") => match req.get("config") {
            Some(cfg) => match st.start(cfg) {
                Ok(()) => json!({"ok": true, "running": true}),
                Err(e) => json!({"ok": false, "running": st.running(), "error": e}),
            },
            None => json!({"ok": false, "error": "缺少 config"}),
        },
        Some("stop") => {
            st.stop();
            json!({"ok": true, "running": false})
        }
        Some("gateway") => {
            let on = req.get("on").and_then(|v| v.as_bool()).unwrap_or(false);
            if on {
                let lan_ip = req.get("lanIp").and_then(|v| v.as_str()).unwrap_or("");
                #[cfg(target_os = "windows")]
                let _ = lan_ip; // Windows 网关走计划任务通道，不用 lan_ip
                #[cfg(not(target_os = "windows"))]
                match st.gateway_on(lan_ip) {
                    Ok(g) => json!({"ok": true, "gateway": g}),
                    Err(e) => json!({"ok": false, "gateway": st.gateway_json(), "error": e}),
                }
                #[cfg(target_os = "windows")]
                json!({"ok": false, "error": "Windows 网关由计划任务通道处理"})
            } else {
                match st.gateway_off() {
                    Ok(g) => json!({"ok": true, "gateway": g}),
                    Err(e) => json!({"ok": false, "gateway": st.gateway_json(), "error": e}),
                }
            }
        }
        Some("update") => {
            let pkg = req.get("pkg").and_then(|v| v.as_str()).unwrap_or("");
            match run_pkg_installer(pkg) {
                Ok(()) => json!({"ok": true, "started": true}),
                Err(e) => json!({"ok": false, "error": e}),
            }
        }
        Some("status") => {
            let running = st.running();
            let pid = st.child.as_ref().map(|c| c.id());
            // 带上 helper 自身版本：守护升级后特权目录里的 helper 副本不会自动更新，
            // 守护靠这个字段发现版本不一致并提示重新安装（旧 helper 无此字段同样视为旧版）。
            // caps 列出本 helper 支持的扩展命令：在线更新要求 "update"，
            // 旧 helper 无 caps 字段，守护据此提示先手动装一次新版包。
            json!({"ok": true, "running": running, "pid": pid, "version": env!("CARGO_PKG_VERSION"), "caps": ["gateway", "update"], "gateway": st.gateway_json()})
        }
        _ => json!({"ok": false, "error": "未知命令"}),
    }
}

#[cfg_attr(target_os = "windows", allow(dead_code))]
fn serve_stream<S: Read + Write>(stream: S, state: Arc<Mutex<HelperState>>) {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if reader.read_line(&mut line).is_ok() && !line.trim().is_empty() {
        let resp = match serde_json::from_str::<Value>(line.trim()) {
            Ok(req) => handle(&state, &req),
            Err(e) => json!({"ok": false, "error": format!("请求解析失败: {}", e)}),
        };
        let mut w = reader.into_inner();
        let _ = w.write_all(resp.to_string().as_bytes());
        let _ = w.write_all(b"\n");
    }
}

/// helper 主循环（由 `hapfq tun-helper` 子命令进入，以管理员权限运行）。
#[allow(unreachable_code)] // cfg 分支提前 return 后其余平台代码在本平台不可达，属平台门控形态
pub fn run_helper() -> anyhow::Result<()> {
    let state = Arc::new(Mutex::new(HelperState { child: None, gateway: None }));
    #[cfg(unix)]
    {
        let sock = sock_path();
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock)?;
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o660));
            let _ = Command::new("chown").args(["root:admin"]).arg(&sock).status();
        }
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let state = Arc::clone(&state);
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
                serve_stream(stream, state);
            });
        }
    }
    #[cfg(not(unix))]
    {
        let _ = state;
        anyhow::bail!("Windows 的 TUN 由计划任务运行 `hapfq tun-run`，不使用 tun-helper 常驻服务");
    }
    Ok(())
}

/// 看门狗进程：helper 死了就终止 sing-box（恢复路由）；sing-box 先死了就自己退出。
pub fn run_watchdog(singbox_pid: &str, helper_pid: &str) {
    loop {
        if !pid_alive(singbox_pid) {
            return;
        }
        if !pid_alive(helper_pid) {
            if let Ok(pid) = singbox_pid.parse::<u32>() {
                terminate_pid(pid);
            }
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

// ---------- 守护进程侧客户端 ----------

#[allow(unreachable_code)] // cfg 分支提前 return 后其余平台代码在本平台不可达，属平台门控形态
fn call(req: Value) -> Result<Value, String> {
    #[cfg(target_os = "windows")]
    {
        return win_call(req);
    }
    #[cfg(unix)]
    {
        let sock = sock_path();
        let mut stream = UnixStream::connect(&sock).map_err(|_| "TUN 辅助服务未安装或未运行".to_string())?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        stream.write_all(req.to_string().as_bytes()).map_err(|e| e.to_string())?;
        stream.write_all(b"\n").map_err(|e| e.to_string())?;
        let mut buf = String::new();
        stream.read_to_string(&mut buf).map_err(|e| e.to_string())?;
        let v: Value = serde_json::from_str(buf.trim()).map_err(|e| format!("辅助服务响应异常: {}", e))?;
        Ok(v)
    }
    #[cfg(not(unix))]
    {
        let _ = req;
        Err("TUN 辅助服务不支持当前系统".into())
    }
}

// ---------- Windows：计划任务 HapFQTun + tun-run 子命令 ----------
// 守护（普通用户）把配置写到 %ProgramData%\HapFQ\tun.json，schtasks /Run 触发
// 以 SYSTEM 最高权限运行的 `hapfq tun-run`；tun-run 拉起 sing-box 并写 tun-state.json，
// 守护靠状态文件 + 进程存活对账。停止：写 tun-stop 标志 + schtasks /End，tun-run 见标志后
// 终止 sing-box（路由由 sing-box 退出时恢复）。

#[cfg(target_os = "windows")]
pub const TUN_TASK: &str = "HapFQTun";

#[cfg(target_os = "windows")]
fn win_state_path() -> PathBuf {
    helper_dir().join("tun-state.json")
}

#[cfg(target_os = "windows")]
fn win_stop_flag() -> PathBuf {
    helper_dir().join("tun-stop")
}

#[cfg(target_os = "windows")]
fn win_read_state_pid() -> Option<u32> {
    let text = std::fs::read_to_string(win_state_path()).ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    v.get("pid").and_then(|p| p.as_u64()).map(|p| p as u32)
}

#[cfg(target_os = "windows")]
fn win_running() -> bool {
    win_read_state_pid().map(|pid| pid_alive(&pid.to_string())).unwrap_or(false)
}

// ---------- Windows 网关：守护写 gateway.json 期望，tun-run（SYSTEM）执行并写 gateway-state.json ----------

#[cfg(target_os = "windows")]
fn win_gateway_desired_path() -> PathBuf {
    helper_dir().join("gateway.json")
}

#[cfg(target_os = "windows")]
fn win_gateway_state_path() -> PathBuf {
    helper_dir().join("gateway-state.json")
}

/// 解析 `netsh interface ipv4 show interfaces`：每行 Idx Met MTU 状态 名称（名称可含空格）
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn parse_netsh_interfaces(out: &str) -> Vec<(u32, String)> {
    let mut v = Vec::new();
    for line in out.lines() {
        let mut parts = line.split_whitespace();
        let Some(idx) = parts.next().and_then(|s| s.parse::<u32>().ok()) else { continue };
        let rest: Vec<&str> = parts.collect();
        if rest.len() < 3 {
            continue;
        }
        // rest = [Met, MTU, 状态, 名称...]
        let name = rest[3..].join(" ");
        v.push((idx, name));
    }
    v
}

/// 解析 `netsh interface ipv4 show interface <idx>` 的转发状态（英文/中文 Windows 都认）
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn parse_netsh_forwarding(out: &str) -> Option<bool> {
    for line in out.lines() {
        let lower = line.to_lowercase();
        if lower.contains("forwarding") || line.contains("转发") {
            if lower.contains("enabled") || line.contains("启用") {
                return Some(true);
            }
            if lower.contains("disabled") || line.contains("禁用") {
                return Some(false);
            }
        }
    }
    None
}

/// Windows 转发读回：任一非回环接口转发开着即 true（普通用户也能跑 netsh show）
#[cfg(target_os = "windows")]
fn win_forwarding_readback() -> Option<bool> {
    let out = Command::new("netsh").args(["interface", "ipv4", "show", "interfaces"]).output().ok()?;
    let ifaces = parse_netsh_interfaces(&String::from_utf8_lossy(&out.stdout));
    let mut any = false;
    for (idx, name) in ifaces {
        if name.to_lowercase().contains("loopback") || name.contains("回环") {
            continue;
        }
        let o = Command::new("netsh").args(["interface", "ipv4", "show", "interface", &idx.to_string()]).output().ok()?;
        if parse_netsh_forwarding(&String::from_utf8_lossy(&o.stdout)) == Some(true) {
            any = true;
        }
    }
    Some(any)
}

/// Windows 网关状态：优先读 tun-run 写的 gateway-state.json；TUN 没在跑时以 netsh 读回为准
#[cfg(target_os = "windows")]
fn win_gateway_json() -> Value {
    if win_running() {
        if let Ok(text) = std::fs::read_to_string(win_gateway_state_path()) {
            if let Ok(v) = serde_json::from_str::<Value>(&text) {
                return v;
            }
        }
        return json!({"active": false, "forwarding": win_forwarding_readback(), "dnsRunning": false, "lanIp": Value::Null});
    }
    json!({"active": false, "forwarding": win_forwarding_readback(), "dnsRunning": false, "lanIp": Value::Null})
}

#[cfg(target_os = "windows")]
fn win_call(req: Value) -> Result<Value, String> {
    match req.get("cmd").and_then(|v| v.as_str()) {
        Some("status") => {
            let running = win_running();
            let version = std::fs::read_to_string(helper_dir().join("helper-version.txt")).ok().map(|t| t.trim().to_string());
            Ok(json!({"ok": true, "running": running, "pid": win_read_state_pid(), "version": version, "gateway": win_gateway_json()}))
        }
        Some("gateway") => {
            let on = req.get("on").and_then(|v| v.as_bool()).unwrap_or(false);
            let lan_ip = req.get("lanIp").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if on && !win_running() {
                return Err("TUN 未运行：网关模式靠 TUN 分流，先开 TUN 再开网关".into());
            }
            let dir = helper_dir();
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            std::fs::write(win_gateway_desired_path(), json!({"on": on, "lanIp": lan_ip}).to_string())
                .map_err(|e| format!("写网关期望状态失败: {e}"))?;
            if !win_running() {
                // TUN 没在跑：tun-run 退出时已恢复转发与 DNS，这里只落期望文件
                return Ok(json!({"ok": true, "gateway": win_gateway_json()}));
            }
            // 等 tun-run 执行并写回状态（最多 8 秒）
            for _ in 0..40 {
                let g = win_gateway_json();
                let active = g.get("active").and_then(|v| v.as_bool()).unwrap_or(false);
                if on && active && g.get("forwarding").and_then(|v| v.as_bool()) == Some(true) && g.get("dnsRunning").and_then(|v| v.as_bool()) == Some(true) {
                    return Ok(json!({"ok": true, "gateway": g}));
                }
                if !on && !active {
                    return Ok(json!({"ok": true, "gateway": g}));
                }
                if let Some(err) = g.get("error").and_then(|v| v.as_str()) {
                    if !err.is_empty() {
                        return Err(err.to_string());
                    }
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            Err("网关状态未在 8 秒内生效：请查看 %ProgramData%\\HapFQ\\gateway-state.json 与 tun.log".into())
        }
        Some("start") => {
            let cfg = req.get("config").ok_or("缺少 config")?;
            validate_config(cfg)?;
            let dir = helper_dir();
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            // 已有 tun-run 在跑时先停旧实例再起新配置：任务 MultipleInstancesPolicy=IgnoreNew，
            // 直接 /Run 不会替换正在跑的旧实例，新配置不会生效。
            // 停旧实例先写停止标志等 tun-run 自行收尾 sing-box（干净恢复路由），
            // 不能标志与 /End 同时发：/End 硬杀 tun-run 会让 sing-box 成孤儿占着路由；
            // 等不到干净退出才 /End + 终止兜底，等满仍活着就报错而不是带病 /Run
            if win_running() {
                let _ = std::fs::write(win_stop_flag(), "stop");
                let mut stopped = false;
                for _ in 0..20 {
                    if !win_running() {
                        stopped = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                if !stopped {
                    let _ = Command::new("schtasks").args(["/End", "/TN", TUN_TASK]).stdout(Stdio::null()).stderr(Stdio::null()).status();
                    if let Some(pid) = win_read_state_pid() {
                        terminate_pid(pid);
                    }
                    for _ in 0..10 {
                        if !win_running() {
                            stopped = true;
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
                if !stopped {
                    return Err("旧 TUN 未能停止：请先在页面关 TUN，或运行 hapfq rescue 后重试".into());
                }
                let _ = std::fs::remove_file(win_state_path());
            }
            let text = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
            std::fs::write(dir.join("tun.json"), text).map_err(|e| format!("写 TUN 配置失败: {e}"))?;
            let _ = std::fs::remove_file(win_stop_flag());
            let _ = std::fs::remove_file(dir.join("tun-error.txt"));
            let out = Command::new("schtasks").args(["/Run", "/TN", TUN_TASK]).output().map_err(|e| e.to_string())?;
            if !out.status.success() {
                // schtasks 的错误信息在 stdout 还是 stderr 随版本而变，两边都带上免得报空错
                let msg = format!("{} {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
                let msg = msg.trim();
                return Err(format!("启动 TUN 计划任务失败: {}", if msg.is_empty() { "schtasks 无输出" } else { msg }));
            }
            // 等 tun-run 写状态并确认 sing-box 活着（最多 10 秒）；tun-run 失败会写 tun-error.txt
            for _ in 0..50 {
                if win_running() {
                    return Ok(json!({"ok": true, "running": true}));
                }
                if let Ok(err) = std::fs::read_to_string(dir.join("tun-error.txt")) {
                    if !err.trim().is_empty() {
                        return Err(err.trim().to_string());
                    }
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            Err("TUN 启动超时：sing-box 未在 10 秒内就绪，请查看 %ProgramData%\\HapFQ\\tun.log".into())
        }
        Some("stop") => {
            // 网关期望一并关掉：tun-run 退出时恢复转发；守护在 TUN 重新启动后
            // 按偏好重新发 gateway on，不靠残留期望文件擅自恢复
            let _ = std::fs::write(win_gateway_desired_path(), json!({"on": false, "lanIp": ""}).to_string());
            // 先写停止标志等 tun-run 自行终止 sing-box 并删状态文件（路由干净恢复），
            // /End 只作等不到干净退出时的兜底：/End 硬杀 tun-run 会让 sing-box 成孤儿占路由
            let _ = std::fs::write(win_stop_flag(), "stop");
            let mut stopped = !win_running();
            for _ in 0..20 {
                if stopped {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
                stopped = !win_running();
            }
            if !stopped {
                let _ = Command::new("schtasks").args(["/End", "/TN", TUN_TASK]).stdout(Stdio::null()).stderr(Stdio::null()).status();
                if let Some(pid) = win_read_state_pid() {
                    terminate_pid(pid);
                }
                for _ in 0..10 {
                    if !win_running() {
                        stopped = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
            if !stopped {
                // 状态文件保留：守护须如实显示 TUN 仍在运行，不能删了状态假装已停
                return Err("TUN 未能停止：sing-box 仍在运行，请运行 hapfq rescue（可能需管理员终端）".into());
            }
            let _ = std::fs::remove_file(win_state_path());
            Ok(json!({"ok": true, "running": false}))
        }
        _ => Err("未知命令".into()),
    }
}

/// Windows TUN 执行体（由计划任务 HapFQTun 以 SYSTEM 最高权限运行）：
/// 读 tun.json -> sing-box check -> 拉起 sing-box -> 写状态文件 -> 盯停止标志/子进程退出。
#[cfg(target_os = "windows")]
pub fn run_tun_run() -> anyhow::Result<()> {
    let dir = helper_dir();
    std::fs::create_dir_all(&dir)?;
    let cfg_path = dir.join("tun.json");
    let err_path = dir.join("tun-error.txt");
    let fail = |msg: String| -> anyhow::Result<()> {
        let _ = std::fs::write(&err_path, &msg);
        anyhow::bail!(msg)
    };
    let text = match std::fs::read_to_string(&cfg_path) {
        Ok(t) => t,
        Err(e) => return fail(format!("读取 TUN 配置失败: {e}")),
    };
    let cfg: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => return fail(format!("TUN 配置解析失败: {e}")),
    };
    if let Err(e) = validate_config(&cfg) {
        return fail(e);
    }
    let bin = singbox_path();
    let check = Command::new(&bin).args(["check", "-c"]).arg(&cfg_path).output();
    match check {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr);
            let tail: String = err.chars().rev().take(400).collect::<String>().chars().rev().collect();
            return fail(format!("配置校验失败: {}", tail.trim()));
        }
        Err(e) => return fail(format!("sing-box 不可用: {e}")),
    }
    let log_path = dir.join("tun.log");
    let log = std::fs::File::create(&log_path)?;
    let log2 = log.try_clone()?;
    let mut child = match Command::new(&bin).args(["run", "-c"]).arg(&cfg_path).stdout(Stdio::from(log)).stderr(Stdio::from(log2)).spawn() {
        Ok(c) => c,
        Err(e) => return fail(format!("启动 sing-box 失败: {e}")),
    };
    let _ = std::fs::write(dir.join("helper-version.txt"), env!("CARGO_PKG_VERSION"));
    let _ = std::fs::write(
        win_state_path(),
        json!({"pid": child.id(), "version": env!("CARGO_PKG_VERSION")}).to_string(),
    );
    let mut gateway = WinGateway::default();
    gateway.write_state();
    loop {
        if win_stop_flag().exists() {
            // 先恢复网关（DNS+转发），再停 sing-box 恢复路由
            gateway.restore();
            terminate_pid(child.id());
            let _ = child.wait();
            let _ = std::fs::remove_file(win_state_path());
            return Ok(());
        }
        gateway.poll();
        match child.try_wait() {
            Ok(Some(status)) => {
                gateway.restore();
                let tail = std::fs::read_to_string(&log_path).unwrap_or_default();
                let tail: String = tail.chars().rev().take(400).collect::<String>().chars().rev().collect();
                let _ = std::fs::remove_file(win_state_path());
                return fail(format!("sing-box 启动后退出 ({status}): {}", tail.trim()));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(300)),
            Err(e) => {
                gateway.restore();
                return fail(format!("sing-box 状态检查失败: {e}"));
            }
        }
    }
}

/// Windows 网关执行体（tun-run 内，SYSTEM 权限）：按 gateway.json 期望开/关
/// netsh 接口转发 + DNS 中继，状态写 gateway-state.json 供守护读回。
/// 只恢复自己开过的接口（开之前已是 enabled 的接口不动）。
#[cfg(target_os = "windows")]
#[derive(Default)]
struct WinGateway {
    active: bool,
    lan_ip: String,
    dns: Option<GatewayRuntime>,
    /// 本次开启时由我们从 disabled 改成 enabled 的接口 idx（恢复时只关这些）
    enabled_idx: Vec<u32>,
    error: String,
}

#[cfg(target_os = "windows")]
impl WinGateway {
    fn write_state(&self) {
        let v = json!({
            "active": self.active,
            "forwarding": if self.active { win_forwarding_readback() } else { Some(false) },
            "dnsRunning": self.dns.as_ref().map(|d| d.dns_running()).unwrap_or(false),
            "lanIp": if self.lan_ip.is_empty() { Value::Null } else { json!(self.lan_ip) },
            "error": self.error,
        });
        let _ = std::fs::write(win_gateway_state_path(), v.to_string());
    }

    fn desired() -> (bool, String) {
        let Ok(text) = std::fs::read_to_string(win_gateway_desired_path()) else { return (false, String::new()) };
        let Ok(v) = serde_json::from_str::<Value>(&text) else { return (false, String::new()) };
        (
            v.get("on").and_then(|x| x.as_bool()).unwrap_or(false),
            v.get("lanIp").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        )
    }

    fn poll(&mut self) {
        let (on, lan_ip) = Self::desired();
        if on && (!self.active || self.lan_ip != lan_ip) {
            self.apply(&lan_ip);
        } else if !on && self.active {
            self.restore();
        }
    }

    fn apply(&mut self, lan_ip: &str) {
        self.restore();
        self.error.clear();
        let ip: Ipv4Addr = match lan_ip.parse() {
            Ok(ip) => ip,
            Err(_) => {
                self.error = format!("局域网 IP 不合法: {lan_ip}");
                self.write_state();
                return;
            }
        };
        // 接口转发：逐个非回环接口读状态，disabled 的改 enabled 并记账
        let out = Command::new("netsh").args(["interface", "ipv4", "show", "interfaces"]).output();
        let ifaces = match out {
            Ok(o) => parse_netsh_interfaces(&String::from_utf8_lossy(&o.stdout)),
            Err(e) => {
                self.error = format!("netsh 列接口失败: {e}");
                self.write_state();
                return;
            }
        };
        let mut enabled_idx: Vec<u32> = Vec::new();
        for (idx, name) in ifaces {
            if name.to_lowercase().contains("loopback") || name.contains("回环") {
                continue;
            }
            let show = Command::new("netsh").args(["interface", "ipv4", "show", "interface", &idx.to_string()]).output();
            let cur = show.ok().and_then(|o| parse_netsh_forwarding(&String::from_utf8_lossy(&o.stdout)));
            if cur == Some(true) {
                continue;
            }
            let set = Command::new("netsh")
                .args(["interface", "ipv4", "set", "interface", &idx.to_string(), "forwarding=enabled"])
                .output();
            match set {
                Ok(o) if o.status.success() => enabled_idx.push(idx),
                Ok(o) => {
                    self.error = format!("接口 {name} 开转发失败: {}", String::from_utf8_lossy(&o.stdout).trim());
                    self.enabled_idx = enabled_idx;
                    self.restore();
                    self.write_state();
                    return;
                }
                Err(e) => {
                    self.error = format!("接口 {name} 开转发失败: {e}");
                    self.enabled_idx = enabled_idx;
                    self.restore();
                    self.write_state();
                    return;
                }
            }
        }
        if win_forwarding_readback() != Some(true) {
            self.error = "IP 转发开启后读回仍为关（netsh 未生效）".into();
            self.enabled_idx = enabled_idx;
            self.restore();
            self.write_state();
            return;
        }
        // DNS 中继
        let sock = match UdpSocket::bind((ip, 53)) {
            Ok(s) => s,
            Err(e) => {
                self.error = format!("DNS 转发服务绑定 {lan_ip}:53 失败（{e}）：53 端口可能被其他服务占用，已回滚 IP 转发");
                self.enabled_idx = enabled_idx;
                self.restore();
                self.write_state();
                return;
            }
        };
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::clone(&stop);
        let upstream = dns_upstream();
        let thread = std::thread::spawn(move || run_dns_relay(sock, upstream, stop2));
        self.dns = Some(GatewayRuntime { dns_stop: stop, dns_thread: Some(thread), lan_ip: lan_ip.to_string() });
        self.enabled_idx = enabled_idx;
        self.lan_ip = lan_ip.to_string();
        self.active = true;
        self.write_state();
    }

    /// 恢复：先停 DNS 再关自己开过的接口转发（GATEWAY_STOP_ORDER）
    fn restore(&mut self) {
        if let Some(mut d) = self.dns.take() {
            d.stop_dns();
        }
        for idx in self.enabled_idx.drain(..) {
            let _ = Command::new("netsh")
                .args(["interface", "ipv4", "set", "interface", &idx.to_string(), "forwarding=disabled"])
                .output();
        }
        self.active = false;
        self.lan_ip.clear();
        self.write_state();
    }
}

/// Windows TUN 任务是否存在（守护侧 installed 判定）
#[cfg(target_os = "windows")]
pub fn win_installed() -> bool {
    // 不能靠 schtasks /Query 判断：SYSTEM 建的任务默认安全描述符拒绝普通用户查询
    // （守护以普通用户运行，查到的是「拒绝访问」，会误判未安装）。改查安装脚本
    // 落盘的文件；任务本身的可运行性由任务 XML 的 SecurityDescriptor 保证。
    helper_dir().join("helper-version.txt").exists() && singbox_path().exists()
}

/// 安装前清掉版本标记：安装验证靠「标记被本次脚本重写为当前版本」判定成功，
/// 旧标记不清掉的话 UAC 被取消时也会误判安装成功（升级机上文件本就存在）
#[cfg(target_os = "windows")]
pub fn win_clear_version_marker() {
    let _ = std::fs::remove_file(helper_dir().join("helper-version.txt"));
}

// ---------- Windows 本体在线更新：计划任务 HapFQUpdate + update-run 子命令 ----------
// 与 TUN 同模式：任务以 SYSTEM 运行 `hapfq.exe update-run`，XML 带安全描述符
// （AU 可运行）；守护（普通用户）把请求写到 %ProgramData%\HapFQ\update-request.json
// 再 schtasks /Run 触发；update-run 校验安装包路径后静默运行 setup.exe 并写状态文件。
// 任务由 tun-setup.ps1 / 页面安装 TUN 辅助服务时一并创建，标记 update-task.txt
// 在任务建好后才写（守护靠它判定通道可用，不靠 schtasks 查询）。

#[cfg(target_os = "windows")]
pub const UPDATE_TASK: &str = "HapFQUpdate";

#[cfg(target_os = "windows")]
fn win_update_request_path() -> PathBuf {
    helper_dir().join("update-request.json")
}

#[cfg(target_os = "windows")]
fn win_update_state_path() -> PathBuf {
    helper_dir().join("update-state.json")
}

/// 更新任务通道是否可用（标记文件存在 = 任务已由安装脚本建好）
#[cfg(target_os = "windows")]
pub fn win_update_task_ready() -> bool {
    helper_dir().join("update-task.txt").exists()
}

/// 守护侧触发在线更新：写请求文件 + schtasks /Run（普通用户靠任务 SD 的 AU GRGX 可运行）
#[cfg(target_os = "windows")]
pub fn win_request_update(setup: &str, target_version: &str) -> Result<(), String> {
    std::fs::write(win_update_request_path(), json!({"setup": setup, "targetVersion": target_version, "at": 0}).to_string())
        .map_err(|e| format!("写更新请求失败: {e}"))?;
    let out = Command::new("schtasks").args(["/Run", "/TN", UPDATE_TASK]).output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        let msg = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(format!("触发更新任务失败: {}{}", msg, if err.is_empty() { String::new() } else { format!(" {err}") }))
    }
}

/// 守护在 2017 上以期望版本应答 /api/version 才算就绪。
/// 只查 TCP 监听会误判：旧守护没被杀掉、或错身份（SYSTEM）守护占着端口，
/// 端口都通但跑的不是新守护（2026-12-17 审计）。版本以安装目录 VERSION 文件为准。
#[cfg(target_os = "windows")]
fn daemon_ready() -> bool {
    use std::io::{Read, Write};
    let want = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|d| d.join("VERSION")))
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let addr: std::net::SocketAddr = "127.0.0.1:2017".parse().unwrap();
    let mut stream = match std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(500)) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(1500)));
    if stream
        .write_all(b"GET /api/version HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut body = String::new();
    if stream.read_to_string(&mut body).is_err() {
        return false;
    }
    if want.is_empty() {
        return body.contains("\"version\"");
    }
    body.contains(&format!("\"version\":\"{want}\"")) || body.contains(&format!("\"version\": \"{want}\""))
}

/// 等守护以新版本就绪
#[cfg(target_os = "windows")]
fn wait_daemon_ready(secs: u64) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    loop {
        if daemon_ready() {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

/// 在用户会话拉起守护。update-run 以 SYSTEM 运行，直接 wscript 拉起的守护也是
/// SYSTEM 身份：USERPROFILE 指向系统账户 profile，数据目录、HKCU 系统代理全错位
/// （2026-12-17 审计）。正路是触发 HapFQLaunch 任务（交互用户、最低权限）；
/// 任务缺失时跑安装目录的 launch-daemon.ps1，它会现场建任务再触发。
#[cfg(target_os = "windows")]
fn relaunch_daemon() {
    let ran = Command::new("schtasks")
        .args(["/Run", "/TN", "HapFQLaunch"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if ran {
        return;
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let ps1 = dir.join("launch-daemon.ps1");
            if ps1.exists() {
                let _ = Command::new("powershell.exe")
                    .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File"])
                    .arg(&ps1)
                    .current_dir(dir)
                    .status();
            }
        }
    }
}

/// update-run 主体（SYSTEM 运行）：读请求、校验路径、静默运行 setup.exe、写状态。
/// setup.exe 的 PrepareToInstall 会杀掉守护与核心并覆盖安装，装完由安装器拉起新守护。
#[cfg(target_os = "windows")]
pub fn run_update_run() -> anyhow::Result<()> {
    let write_state = |state: &str, code: Option<i32>, err: &str| {
        let _ = std::fs::write(win_update_state_path(), json!({"state": state, "exitCode": code, "error": err}).to_string());
    };
    let text = std::fs::read_to_string(win_update_request_path()).map_err(|e| anyhow::anyhow!("读更新请求失败: {e}"))?;
    let req: Value = serde_json::from_str(&text).map_err(|e| anyhow::anyhow!("更新请求解析失败: {e}"))?;
    let setup = req.get("setup").and_then(|v| v.as_str()).unwrap_or("");
    let override_dir = std::env::var("HAPFQ_UPDATE_DIR").ok().map(PathBuf::from);
    let canon = match hapfq_core::selfupdate::validate_installer_path(std::path::Path::new(setup), "exe", override_dir.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            write_state("failed", None, &e);
            return Err(anyhow::anyhow!(e));
        }
    };
    write_state("running", None, "");
    let log_path = helper_dir().join("update-install.log");
    let status = Command::new(&canon)
        .args(["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"])
        .arg(format!("/LOG={}", log_path.display()))
        .status();
    match status {
        Ok(s) if s.success() => {
            // 装完必须确认新守护真的在监听：安装器 [Run] 拉起守护若失败，
            // 页面会一直连不上且无人兜底（2026-12-17 真机：安装中断后守护未起）。
            // 60 秒内没监听就经 run-hidden.vbs 再拉一次并复查，仍不行如实写 failed。
            if wait_daemon_ready(60) {
                write_state("done", s.code(), "");
                return Ok(());
            }
            relaunch_daemon();
            if wait_daemon_ready(30) {
                write_state("done", s.code(), "安装器未拉起守护，已由更新任务补拉");
                return Ok(());
            }
            let e = "setup.exe 已完成但新守护未在 90 秒内以新版本应答 2017：请双击桌面「HapFQ 紧急恢复」".to_string();
            write_state("failed", s.code(), &e);
            Err(anyhow::anyhow!(e))
        }
        Ok(s) => {
            // setup 失败时守护可能已被 PrepareToInstall 杀掉：尝试把（旧）守护拉回来，
            // 不让用户停在页面连不上的状态
            relaunch_daemon();
            let e = format!("setup.exe 退出码 {:?}", s.code());
            write_state("failed", s.code(), &e);
            Err(anyhow::anyhow!(e))
        }
        Err(e) => {
            let msg = format!("运行 setup.exe 失败: {e}");
            write_state("failed", None, &msg);
            Err(anyhow::anyhow!(msg))
        }
    }
}

#[allow(unreachable_code)] // cfg 分支提前 return 后其余平台代码在本平台不可达，属平台门控形态
pub fn installed() -> bool {
    #[cfg(target_os = "windows")]
    {
        return win_installed();
    }
    #[cfg(unix)]
    {
        sock_path().exists() && call(json!({"cmd": "status"})).is_ok()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

pub fn status() -> Option<bool> {
    call(json!({"cmd": "status"})).ok().and_then(|v| v.get("running").and_then(|r| r.as_bool()))
}

/// status 全量响应（含 gateway 字段；旧 helper 无 gateway 字段时返回 None 部分）
pub fn status_full() -> Option<Value> {
    call(json!({"cmd": "status"})).ok()
}

/// 网关开关：返回 helper 读回的 gateway 对象（active/forwarding/dnsRunning/lanIp）
pub fn gateway(on: bool, lan_ip: &str) -> Result<Value, String> {
    let v = call(json!({"cmd": "gateway", "on": on, "lanIp": lan_ip}))?;
    if v.get("ok").and_then(|o| o.as_bool()) == Some(true) {
        Ok(v.get("gateway").cloned().unwrap_or_else(|| json!({"active": false})))
    } else {
        Err(v.get("error").and_then(|e| e.as_str()).unwrap_or("网关操作失败").to_string())
    }
}

/// helper 自报版本；旧版 helper 的 status 不带 version 字段，返回 None（按旧版处理）
pub fn version() -> Option<String> {
    call(json!({"cmd": "status"})).ok().and_then(|v| v.get("version").and_then(|r| r.as_str()).map(|s| s.to_string()))
}

pub fn start(config: Value) -> Result<(), String> {
    let v = call(json!({"cmd": "start", "config": config}))?;
    if v.get("ok").and_then(|o| o.as_bool()) == Some(true) {
        Ok(())
    } else {
        Err(v.get("error").and_then(|e| e.as_str()).unwrap_or("TUN 启动失败").to_string())
    }
}

pub fn stop() -> Result<(), String> {
    let v = call(json!({"cmd": "stop"}))?;
    if v.get("ok").and_then(|o| o.as_bool()) == Some(true) {
        Ok(())
    } else {
        Err(v.get("error").and_then(|e| e.as_str()).unwrap_or("TUN 停止失败").to_string())
    }
}

/// helper 支持的扩展命令列表（status 的 caps 字段）；旧版 helper 无此字段返回空
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn caps() -> Vec<String> {
    status_full()
        .and_then(|v| v.get("caps").and_then(|c| c.as_array()).cloned())
        .map(|arr| arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default()
}

/// macOS 在线更新：请 helper 以 root 运行 installer 安装已下载校验好的 .pkg
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn update(pkg: &str) -> Result<(), String> {
    let v = call(json!({"cmd": "update", "pkg": pkg}))?;
    if v.get("ok").and_then(|o| o.as_bool()) == Some(true) {
        Ok(())
    } else {
        Err(v.get("error").and_then(|e| e.as_str()).unwrap_or("在线安装启动失败").to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sysctl_forwarding_parse() {
        assert_eq!(parse_sysctl_forwarding("1\n"), Some(true));
        assert_eq!(parse_sysctl_forwarding("0"), Some(false));
        assert_eq!(parse_sysctl_forwarding("net.inet.ip.forwarding: 1"), Some(true));
        assert_eq!(parse_sysctl_forwarding("net.ipv4.ip_forward = 0"), Some(false));
        assert_eq!(parse_sysctl_forwarding("garbage"), None);
    }

    #[test]
    fn netsh_parse() {
        let ifaces = parse_netsh_interfaces(
            "\nIdx     Met         MTU          State                Name\n---  ----------  ----------  ------------  ---------------------------\n  1          75  4294967295  connected     Loopback Pseudo-Interface 1\n 12          25        1500  connected     Ethernet\n 15          35        1500  disconnected  Wi-Fi\n",
        );
        assert_eq!(ifaces.len(), 3);
        assert_eq!(ifaces[1], (12, "Ethernet".to_string()));
        assert_eq!(ifaces[0].1, "Loopback Pseudo-Interface 1");
        // 英文与中文转发状态
        assert_eq!(parse_netsh_forwarding("Forwarding                : enabled"), Some(true));
        assert_eq!(parse_netsh_forwarding("Forwarding                : disabled"), Some(false));
        assert_eq!(parse_netsh_forwarding("转发                        : 已启用"), Some(true));
        assert_eq!(parse_netsh_forwarding("转发                        : 已禁用"), Some(false));
        assert_eq!(parse_netsh_forwarding("MTU : 1500"), None);
    }

    #[test]
    fn dns_response_matching() {
        let mut q = vec![0u8; 12];
        q[0] = 0x12;
        q[1] = 0x34;
        let mut r = q.clone();
        r[2] = 0x81; // QR=1
        assert!(dns_response_matches(&q, &r));
        // ID 不符
        let mut bad = r.clone();
        bad[1] = 0x35;
        assert!(!dns_response_matches(&q, &bad));
        // QR 未置位（是查询不是应答）
        let mut bad2 = r.clone();
        bad2[2] = 0x01;
        assert!(!dns_response_matches(&q, &bad2));
        // 截断包
        assert!(!dns_response_matches(&q, &r[..8]));
    }
}
