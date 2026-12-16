//! TUN 特权 helper：以管理员权限运行（macOS LaunchDaemon），
//! 只做一件事——按守护进程给的 sing-box 配置启停 TUN 核心。TUN 需要管理员权限，
//! 守护进程本身以普通用户运行，所以经这个 helper 提权。
//!
//! 协议：一行一个 JSON 请求、一行一个 JSON 响应。
//!   {"cmd":"start","config":{...sing-box 配置...}} -> {"ok":true,"running":true}
//!   {"cmd":"stop"}  -> {"ok":true,"running":false}
//!   {"cmd":"status"} -> {"ok":true,"running":bool,"pid":123}
//!
//! 传输：Unix socket（0660 root:admin）。
//!
//! 安全边界：sing-box 二进制固定为 helper 同目录的 hapfq-sing-box（安装时复制，
//! 普通用户改不了）；配置必须含 tun 入站且入站类型只允许 tun/socks/http/mixed；
//! 启动前先跑 sing-box check。

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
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
    PathBuf::from("/var/root/hapfq-helper")
}

/// 把裸 OS 错误翻译成用户能照做的指引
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
    let name = "hapfq-sing-box";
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

/// 终止进程（先温和、超时强杀）：SIGTERM -> SIGKILL
fn terminate_pid(pid: u32) {
    let _ = Command::new("kill").args(["-TERM", &pid.to_string()]).status();
    for _ in 0..30 {
        if !pid_alive(&pid.to_string()) {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = Command::new("kill").args(["-KILL", &pid.to_string()]).status();
}

fn pid_alive(pid: &str) -> bool {
    Command::new("kill").args(["-0", pid]).stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false)
}

struct HelperState {
    child: Option<Child>,
}

impl HelperState {
    fn running(&mut self) -> bool {
        match &mut self.child {
            Some(c) => matches!(c.try_wait(), Ok(None)),
            None => false,
        }
    }

    fn stop(&mut self) {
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
        Some("status") => {
            let running = st.running();
            let pid = st.child.as_ref().map(|c| c.id());
            // 带上 helper 自身版本：守护升级后特权目录里的 helper 副本不会自动更新，
            // 守护靠这个字段发现版本不一致并提示重新安装（旧 helper 无此字段同样视为旧版）
            json!({"ok": true, "running": running, "pid": pid, "version": env!("CARGO_PKG_VERSION")})
        }
        _ => json!({"ok": false, "error": "未知命令"}),
    }
}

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
pub fn run_helper() -> anyhow::Result<()> {
    let state = Arc::new(Mutex::new(HelperState { child: None }));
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
        anyhow::bail!("TUN helper 不支持当前系统");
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

fn call(req: Value) -> Result<Value, String> {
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

pub fn installed() -> bool {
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
