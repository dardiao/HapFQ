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
    #[cfg(target_os = "windows")]
    {
        // Windows：%ProgramData%\HapFQ（安装器创建并给 Users 修改权限，守护以普通用户写配置、SYSTEM 的 tun-run 读）
        let base = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into());
        return PathBuf::from(base).join("HapFQ");
    }
    #[cfg(not(target_os = "windows"))]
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

#[cfg(target_os = "windows")]
fn win_call(req: Value) -> Result<Value, String> {
    match req.get("cmd").and_then(|v| v.as_str()) {
        Some("status") => {
            let running = win_running();
            let version = std::fs::read_to_string(helper_dir().join("helper-version.txt")).ok().map(|t| t.trim().to_string());
            Ok(json!({"ok": true, "running": running, "pid": win_read_state_pid(), "version": version}))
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
    loop {
        if win_stop_flag().exists() {
            terminate_pid(child.id());
            let _ = child.wait();
            let _ = std::fs::remove_file(win_state_path());
            return Ok(());
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let tail = std::fs::read_to_string(&log_path).unwrap_or_default();
                let tail: String = tail.chars().rev().take(400).collect::<String>().chars().rev().collect();
                let _ = std::fs::remove_file(win_state_path());
                return fail(format!("sing-box 启动后退出 ({status}): {}", tail.trim()));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(300)),
            Err(e) => return fail(format!("sing-box 状态检查失败: {e}")),
        }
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

pub fn installed() -> bool {
    #[cfg(target_os = "windows")]
    {
        return win_installed();
    }
    #[cfg(unix)]
    {
        return sock_path().exists() && call(json!({"cmd": "status"})).is_ok();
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
