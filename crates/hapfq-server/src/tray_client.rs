//! 托盘快捷控制客户端（2.6.0）：`hapfq tray` 子命令，独立进程。
//!
//! 守护按设置开关拉起/终止本进程；本进程只与守护的 /api/tray/* 接口通信
//! （回环 + 数据目录 tray-token 文件）。事件循环在主线程（tao），网络请求
//! 在 worker 线程（极简回环 HTTP 客户端），菜单在主线程重建。
//!
//! 平台：macOS 菜单栏（accessory 激活策略，不占 Dock）、Windows 系统托盘；
//! Linux 无托盘实现，子命令打印提示后退出（守护也不会拉起）。

#[cfg(any(target_os = "macos", target_os = "windows"))]
use hapfq_core::tray::{core_dot, current_mode, tray_icon_state, tray_status_line, CoreDot, MenuRefreshGate, TrayIconState, TrayMode, TrayNodeList, TrayStatus};
#[cfg(any(target_os = "macos", target_os = "windows"))]
use hapfq_core::tray::{core_dot_icon_rgba, core_item_title, CORE_DOT_ICON_SIZE};
#[cfg(target_os = "macos")]
use hapfq_core::tray::core_menu_checked;

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn run() {
    eprintln!("托盘快捷控制仅支持 macOS / Windows");
}

/// 守护地址：守护 spawn 时经 HAPFQ_TRAY_ADDR 传入（回环 + 实际端口）；
/// 手动运行 `hapfq tray` 时 host 取 HAPFQ_ADDR 的 host 部分
/// （3.0.5：守护以非回环地址监听时托盘连得上；通配地址
/// 0.0.0.0/:: 不是可连接目标，回退 127.0.0.1），端口读存档
/// 页面口（3.0.3：用户改过页面口也连得上；读不到存档
/// 回退默认 1949）。
#[cfg_attr(not(any(target_os = "macos", target_os = "windows")), allow(dead_code))]
fn daemon_base() -> String {
    match std::env::var("HAPFQ_TRAY_ADDR") {
        Ok(a) if !a.trim().is_empty() => format!("http://{}", a.trim()),
        _ => format!("http://{}:{}", daemon_host(), hapfq_core::state::read_ui_port()),
    }
}

/// 守护连接 host（3.0.5）：HAPFQ_ADDR 的 host 部分；未设置/
/// 通配地址（0.0.0.0、::）时回退 127.0.0.1。
#[cfg_attr(not(any(target_os = "macos", target_os = "windows")), allow(dead_code))]
fn daemon_host() -> String {
    std::env::var("HAPFQ_ADDR")
        .ok()
        .and_then(|a| host_from_bind_addr(&a))
        .unwrap_or_else(|| "127.0.0.1".to_string())
}

/// 从监听地址（host:port / [v6]:port / 纯 host）取可连接
/// host（纯函数）：通配地址不是可连接目标返回 None；
/// IPv6 字面量保留方括号（拼 URL/连接地址用）。
#[cfg_attr(not(any(target_os = "macos", target_os = "windows")), allow(dead_code))]
fn host_from_bind_addr(addr: &str) -> Option<String> {
    let a = addr.trim();
    let a = a.strip_prefix("http://").or_else(|| a.strip_prefix("https://")).unwrap_or(a);
    let a = a.split('/').next().unwrap_or(a);
    if a.is_empty() {
        return None;
    }
    let host = if let Some(rest) = a.strip_prefix('[') {
        let (h, _) = rest.split_once(']')?;
        format!("[{h}]")
    } else {
        match a.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => h.to_string(),
            _ => a.to_string(),
        }
    };
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() || bare == "0.0.0.0" || bare == "::" {
        None
    } else {
        Some(host)
    }
}

/// chunked 传输编码字节级解码（纯函数，3.0.5）：按字节切
/// chunk，大小行容忍 `;ext` 扩展；UTF-8 多字节字符跨
/// chunk 边界时先拼字节再解码，不再整包失败（旧实现按
/// &str 切片，跨块中文直接让整个响应作废）。尾部 trailer
/// 头忽略；格式损坏返回 None。
#[cfg_attr(not(any(target_os = "macos", target_os = "windows")), allow(dead_code))]
fn decode_chunked_body(body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let line_end = rest.windows(2).position(|w| w == b"\r\n")?;
        let size_line = std::str::from_utf8(&rest[..line_end]).ok()?;
        let size_str = size_line.split(';').next()?.trim();
        let size = usize::from_str_radix(size_str, 16).ok()?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        if size.checked_add(2).map(|need| rest.len() < need).unwrap_or(true) {
            return None;
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

/// 数据目录：与守护一致（HAPFQ_DATA 或 ~/.hapfq）
#[cfg_attr(not(any(target_os = "macos", target_os = "windows")), allow(dead_code))]
fn data_dir() -> std::path::PathBuf {
    if let Ok(d) = std::env::var("HAPFQ_DATA") {
        if !d.trim().is_empty() {
            return std::path::PathBuf::from(d);
        }
    }
    let home = std::env::var("HOME")
        .ok()
        .or_else(|| std::env::var("USERPROFILE").ok())
        .unwrap_or_else(|| ".".into());
    std::path::PathBuf::from(home).join(".hapfq")
}

#[cfg_attr(not(any(target_os = "macos", target_os = "windows")), allow(dead_code))]
fn read_token() -> String {
    std::fs::read_to_string(data_dir().join("tray-token")).map(|s| s.trim().to_string()).unwrap_or_default()
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
mod imp {
    use super::*;
    use std::collections::HashMap;
    use std::sync::mpsc::{channel, Receiver, Sender};
    use std::time::Duration;
    use tao::event_loop::{ControlFlow, EventLoopBuilder};
    use tray_icon::menu::{CheckMenuItem, IconMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
    use tray_icon::menu::Icon as MenuIcon;
    use tray_icon::{Icon, TrayIconBuilder, TrayIconEvent};

    const ICON_GRAY: &[u8] = include_bytes!("../../../assets/tray-gray.png");
    const ICON_BLUE: &[u8] = include_bytes!("../../../assets/tray-blue.png");
    const ICON_GREEN: &[u8] = include_bytes!("../../../assets/tray-green.png");
    const ICON_YELLOW: &[u8] = include_bytes!("../../../assets/tray-yellow.png");

    /// 主线程 → worker 的命令
    enum Cmd {
        Refresh,
        /// 核心开关切换（3.0.5）：方向由 worker 派发前拉新
        /// 快照计算，主线程不再按菜单打开时的旧快照取反
        CoreToggle,
        /// 模式单选切换（2.6.5）：守护一键停旧模式、启新模式，失败回滚
        Mode(TrayMode),
        Connect(String),
        RestartDaemon,
        Quit,
        /// 显示应用窗口（3.0.0-alpha）：置守护 show_window 待办，
        /// 守护停着时先拉起守护再置（窗口本地已先显示加载页）
        ShowWindow,
        /// 窗口确认回执：已显示/创建失败（桌面入口凭此决定是否回退浏览器）；
        /// 失败带原始原因，守护日志留痕并向页面明示（3.0.0-rc.1）
        WindowAck(bool, String),
        /// 窗口显隐上报（3.0.0-rc.1）：守护据此在更新/重启接管后恢复窗口
        WindowVisibility(bool),
    }

    /// worker → 主线程的快照
    #[derive(Clone)]
    struct Snapshot {
        status: Option<TrayStatus>,
        nodes: Option<TrayNodeList>,
        acting: bool,
    }

    fn decode_icon(png: &[u8]) -> Option<Icon> {
        let img = image::load_from_memory(png).ok()?.into_rgba8();
        let (w, h) = img.dimensions();
        Icon::from_rgba(img.into_raw(), w, h).ok()
    }

    fn epoch_ms_now() -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
    }

    /// 浏览器打开防抖（3.0.0-rc.6）：上次打开时刻落盘
    /// ~/.hapfq/open-page-last.json，托盘与桌面入口
    /// （open_page_cmd）共用同一文件同一判定
    /// （hapfq_core::tray::open_page_debounced），连点不重复
    /// 堆标签。允许打开时先写时刻再开（并发触发只放行一个）。
    fn open_page_debounce_allows() -> bool {
        let path = data_dir().join("open-page-last.json");
        let last = std::fs::read_to_string(&path)
            .ok()
            .and_then(|raw| {
                let key = "\"at\":";
                let start = raw.find(key)? + key.len();
                raw[start..].chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse::<u64>().ok()
            })
            .unwrap_or(0);
        let now = epoch_ms_now();
        if hapfq_core::tray::open_page_debounced(last, now) {
            log_window("open-page debounced");
            return false;
        }
        let _ = std::fs::write(&path, format!("{{\"at\":{now}}}"));
        true
    }

    fn open_page() {
        if !open_page_debounce_allows() {
            return;
        }
        open_url(&daemon_base());
    }

    fn open_url(url: &str) {
        // 外链 scheme 白名单（alpha.3 D6）：订阅 profileUrl 等可控
        // 字符串不能借外链入口触发任意本地协议；守护同源页面
        // （open_page 的回环 http）同样在白名单内
        if !hapfq_core::tray::external_url_allowed(url) {
            log_window("external-blocked scheme-not-allowed");
            return;
        }
        #[cfg(target_os = "macos")]
        {
            let _ = std::process::Command::new("open").arg(url).spawn();
        }
        #[cfg(target_os = "windows")]
        {
            // 不经 cmd /C start：含 & 无空格的 URL 会被 cmd 截断；
            // rundll32 以 URL 为单个参数传递，不走 shell 解析
            let mut cmd = std::process::Command::new("rundll32.exe");
            cmd.args(["url.dll,FileProtocolHandler", url]);
            hapfq_core::no_window(&mut cmd);
            let _ = cmd.spawn();
        }
    }

    /// 守护不可达时本地拉起守护：macOS 走 LaunchAgent，Windows 直接 spawn 同 exe。
    fn start_daemon_local() {
        #[cfg(target_os = "macos")]
        {
            // 安装器把 plist 装到 /Library/LaunchAgents 并删用户目录旧
            // plist（alpha.3 顺手修）：优先系统路径，旧用户路径必然
            // bootstrap 失败、只剩 kickstart 兜底
            let plist = {
                let home = std::env::var("HOME").unwrap_or_default();
                let library_exists = std::path::Path::new("/Library/LaunchAgents/com.hapfq.plist").exists();
                hapfq_core::tray::macos_launch_agent_plist_path(&home, library_exists)
            };
            let uid = std::process::Command::new("id").arg("-u").output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
            let domain = format!("gui/{uid}");
            let bootstrapped = std::process::Command::new("launchctl").args(["bootstrap", &domain, &plist]).status().map(|s| s.success()).unwrap_or(false);
            if !bootstrapped {
                let _ = std::process::Command::new("launchctl").args(["kickstart", &format!("{domain}/com.hapfq")]).status();
            }
        }
        #[cfg(target_os = "windows")]
        {
            if let Ok(exe) = std::env::current_exe() {
                use std::os::windows::process::CommandExt;
                let _ = std::process::Command::new(exe).creation_flags(0x0800_0000).spawn();
            }
        }
    }

    /// 极简回环 HTTP 客户端：托盘只与本机守护的明文接口通信，
    /// 用 TcpStream 手写 HTTP/1.1 避免在 GUI 进程里再起一套异步运行时。
    struct Client {
        addr: String,
        token: String,
    }

    impl Client {
        fn new() -> Self {
            let addr = daemon_base().trim_start_matches("http://").to_string();
            Self { addr, token: read_token() }
        }

        fn request(&self, method: &str, path: &str, body: Option<&str>, timeout: Duration) -> Option<(u16, String)> {
            use std::io::{Read, Write};
            use std::net::ToSocketAddrs;
            // 连接也受超时约束（3.0.5）：动作新鲜度拉取的
            // 1.5 秒预算包含建连，守护不在时不挂满系统超时
            let sock = self.addr.to_socket_addrs().ok()?.next()?;
            let mut stream = std::net::TcpStream::connect_timeout(&sock, timeout).ok()?;
            let _ = stream.set_read_timeout(Some(timeout));
            let _ = stream.set_write_timeout(Some(timeout));
            let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {}\r\nX-HapFQ-Tray-Token: {}\r\nConnection: close\r\n", self.addr, self.token);
            if let Some(b) = body {
                req.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", b.len()));
            }
            req.push_str("\r\n");
            if let Some(b) = body {
                req.push_str(b);
            }
            stream.write_all(req.as_bytes()).ok()?;
            // 字节级读响应（3.0.5）：chunked 按字节解码后
            // 再做 UTF-8 解码，中文跨 chunk 边界不再整包失败
            let mut raw: Vec<u8> = Vec::new();
            stream.read_to_end(&mut raw).ok()?;
            let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
            let head = String::from_utf8_lossy(&raw[..split]).into_owned();
            let body_bytes = &raw[split + 4..];
            let code: u16 = head.split_whitespace().nth(1)?.parse().ok()?;
            // axum Json 响应带 Content-Length；若为 chunked 则逐块拼回
            let text = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
                String::from_utf8(decode_chunked_body(body_bytes)?).ok()?
            } else {
                String::from_utf8(body_bytes.to_vec()).ok()?
            };
            Some((code, text))
        }

        fn get<T: serde::de::DeserializeOwned>(&mut self, path: &str) -> Option<T> {
            self.get_timeout(path, Duration::from_secs(5))
        }

        fn get_timeout<T: serde::de::DeserializeOwned>(&mut self, path: &str, timeout: Duration) -> Option<T> {
            for attempt in 0..2 {
                let (code, text) = self.request("GET", path, None, timeout)?;
                if code == 401 && attempt == 0 {
                    // 守护重启轮换了 token：重读文件再试一次
                    self.token = read_token();
                    continue;
                }
                if code != 200 {
                    return None;
                }
                let v: serde_json::Value = serde_json::from_str(&text).ok()?;
                if v.get("ok").and_then(|o| o.as_bool()) != Some(true) {
                    return None;
                }
                return serde_json::from_value(v.get("data")?.clone()).ok();
            }
            None
        }

        /// 动作接口调用（3.0.5 改 Result）：失败带回错误文本
        /// 供托盘日志留痕，不再静默丢弃（此前点了没反应无从取证）。
        fn post(&mut self, path: &str, body: serde_json::Value) -> Result<(), String> {
            let payload = body.to_string();
            for attempt in 0..2 {
                // 动作接口等核心启停/TUN 落定才返回，读超时放宽到 20 秒；
                // 超时不等于动作失败（守护侧继续执行），快轮询会跟上真实状态
                let Some((code, text)) = self.request("POST", path, Some(&payload), Duration::from_secs(20)) else {
                    return Err("连接守护失败（守护未运行或响应超时）".to_string());
                };
                if code == 401 && attempt == 0 {
                    self.token = read_token();
                    continue;
                }
                let parsed = serde_json::from_str::<serde_json::Value>(&text).ok();
                let ok = parsed.as_ref().and_then(|v| v.get("ok")).and_then(|o| o.as_bool()) == Some(true);
                if code == 200 && ok {
                    return Ok(());
                }
                let detail = parsed
                    .as_ref()
                    .and_then(|v| v.get("error"))
                    .and_then(|e| e.as_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| text.chars().take(200).collect());
                return Err(format!("HTTP {code}: {detail}"));
            }
            Err("守护鉴权失败（token 已轮换且重试未通过）".to_string())
        }

        fn status(&mut self) -> Option<TrayStatus> {
            self.get("/api/tray/status")
        }

        /// 动作派发前同步拉最新状态（3.0.5）：1.5 秒超时
        /// （含建连），拉不到返回 None 由调用方回退 last_status。
        fn refresh_status_blocking(&mut self) -> Option<TrayStatus> {
            self.get_timeout("/api/tray/status", Duration::from_millis(1500))
        }

        fn nodes(&mut self) -> Option<TrayNodeList> {
            self.get("/api/tray/nodes")
        }
    }

    fn worker(cmd_rx: Receiver<Cmd>, snap_tx: Sender<Snapshot>, quit_tx: Sender<()>) {
        let mut client = Client::new();
        // worker 侧上一份好状态：动作新鲜度拉取失败时回退用
        let mut last_status: Option<TrayStatus> = None;
        fn push_snapshot(client: &mut Client, snap_tx: &Sender<Snapshot>, acting: bool, last_status: &mut Option<TrayStatus>) {
            let status = client.status();
            if status.is_some() {
                *last_status = status.clone();
            }
            let nodes = if status.is_some() { client.nodes() } else { None };
            let _ = snap_tx.send(Snapshot { status, nodes, acting });
        }
        // 动作后快轮询：立即拉快照不等 2 秒轮询，守护 busy 未清时
        // 每 500ms 跟进一轮（上限约 30 秒），菜单项在状态落定后
        // 1 轮内由灰变白；acting 随守护 busy 走，不靠本地猜测。
        // 3.0.5：连续 3 轮拉不到状态（守护不在≠busy）即退出
        // settle 并发 acting=false 快照，不再等满 60×500ms
        // 把菜单冻在 acting 态。
        fn settle(client: &mut Client, snap_tx: &Sender<Snapshot>, last_status: &mut Option<TrayStatus>) {
            let mut none_streak: u32 = 0;
            for _ in 0..60 {
                let status = client.status();
                if status.is_some() {
                    *last_status = status.clone();
                    none_streak = 0;
                } else {
                    none_streak = none_streak.saturating_add(1);
                }
                let busy = status.as_ref().map(|s| s.busy).unwrap_or(true);
                let nodes = if status.is_some() { client.nodes() } else { None };
                let _ = snap_tx.send(Snapshot { status, nodes, acting: busy });
                if !busy {
                    return;
                }
                if none_streak >= 3 {
                    let _ = snap_tx.send(Snapshot { status: None, nodes: None, acting: false });
                    return;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            push_snapshot(client, snap_tx, false, last_status);
        }
        // 动作新鲜度（3.0.5）：Core/Mode/Connect 派发前同步
        // 拉最新状态（1.5 秒），用新快照算方向/守卫；拉取
        // 失败回退 last_status。菜单打开期间状态可能已变
        // （页面操作/恢复完成），按旧快照取反会把核心关反。
        fn fresh_effective(client: &mut Client, snap_tx: &Sender<Snapshot>, last_status: &mut Option<TrayStatus>) -> Option<TrayStatus> {
            let fresh = client.refresh_status_blocking();
            if fresh.is_some() {
                *last_status = fresh.clone();
            }
            let effective = fresh.clone().or_else(|| last_status.clone());
            let nodes = if fresh.is_some() { client.nodes() } else { None };
            let _ = snap_tx.send(Snapshot { status: fresh, nodes, acting: true });
            effective
        }
        push_snapshot(&mut client, &snap_tx, false, &mut last_status);
        loop {
            match cmd_rx.recv_timeout(Duration::from_secs(2)) {
                Ok(Cmd::Refresh) => push_snapshot(&mut client, &snap_tx, false, &mut last_status),
                Ok(Cmd::CoreToggle) => {
                    match fresh_effective(&mut client, &snap_tx, &mut last_status) {
                        Some(st) => {
                            if let Err(e) = client.post("/api/tray/core", serde_json::json!({"on": !st.core_running})) {
                                log_action_error("core", &e);
                            }
                        }
                        None => log_action_error("core", "守护状态拉取失败且无上一份状态，跳过核心开关"),
                    }
                    settle(&mut client, &snap_tx, &mut last_status);
                }
                Ok(Cmd::Mode(mode)) => {
                    let effective = fresh_effective(&mut client, &snap_tx, &mut last_status);
                    if effective.as_ref().map(|st| current_mode(st)) == Some(Some(mode)) {
                        // 新快照显示已是目标模式：跳过派发，直接对齐菜单
                        push_snapshot(&mut client, &snap_tx, false, &mut last_status);
                    } else {
                        if let Err(e) = client.post("/api/tray/mode", serde_json::json!({"mode": mode})) {
                            log_action_error("mode", &e);
                        }
                        settle(&mut client, &snap_tx, &mut last_status);
                    }
                }
                Ok(Cmd::Connect(loc)) => {
                    let effective = fresh_effective(&mut client, &snap_tx, &mut last_status);
                    let already = effective
                        .as_ref()
                        .and_then(|st| st.connected.as_ref())
                        .map(|c| c.locator == loc)
                        .unwrap_or(false);
                    if already {
                        push_snapshot(&mut client, &snap_tx, false, &mut last_status);
                    } else {
                        if let Err(e) = client.post("/api/tray/connect", serde_json::json!({"locator": loc})) {
                            log_action_error("connect", &e);
                        }
                        settle(&mut client, &snap_tx, &mut last_status);
                    }
                }
                Ok(Cmd::RestartDaemon) => {
                    match client.status() {
                        Some(st) => {
                            last_status = Some(st);
                            if let Err(e) = client.post("/api/tray/daemon/restart", serde_json::json!({})) {
                                log_action_error("daemon-restart", &e);
                            }
                        }
                        None => start_daemon_local(),
                    }
                    std::thread::sleep(Duration::from_millis(800));
                    push_snapshot(&mut client, &snap_tx, false, &mut last_status);
                }
                Ok(Cmd::Quit) => {
                    // 退出托盘 = 关设置开关（守护看护循环也会终止本进程）
                    if let Err(e) = client.post("/api/tray/quit", serde_json::json!({})) {
                        log_action_error("quit", &e);
                    }
                    let _ = quit_tx.send(());
                    return;
                }
                Ok(Cmd::ShowWindow) => {
                    if let Err(e) = client.post("/api/tray/show-window", serde_json::json!({})) {
                        log_action_error("show-window", &e);
                        // 守护停着：本地拉起后重试置待办（窗口已在本地显示加载页）
                        start_daemon_local();
                        std::thread::sleep(Duration::from_millis(800));
                        if let Err(e2) = client.post("/api/tray/show-window", serde_json::json!({})) {
                            log_action_error("show-window-retry", &e2);
                        }
                    }
                    push_snapshot(&mut client, &snap_tx, false, &mut last_status);
                }
                Ok(Cmd::WindowAck(shown, reason)) => {
                    if let Err(e) = client.post("/api/tray/window-ack", serde_json::json!({"shown": shown, "reason": reason})) {
                        log_action_error("window-ack", &e);
                    }
                }
                Ok(Cmd::WindowVisibility(visible)) => {
                    if let Err(e) = client.post("/api/tray/window-visibility", serde_json::json!({"visible": visible})) {
                        log_action_error("window-visibility", &e);
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => push_snapshot(&mut client, &snap_tx, false, &mut last_status),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
            }
        }
    }

    struct MenuIds {
        open: String,
        core: String,
        tun: String,
        sysproxy: String,
        restart: String,
        quit: String,
        connect: HashMap<String, String>, // menu id -> locator
    }

    /// 活菜单项句柄：状态字段变化时原地更新（set_text/set_checked/
    /// set_enabled/set_icon），不整表重建——菜单打开期间也实时跟随，
    /// 不会冻结在旧快照（2.6.2 真机缺陷：页面核心运行中、托盘显示已停止）。
    struct MenuHandles {
        status: MenuItem,
        core: CoreHandle,
        tun: CheckMenuItem,
        sysproxy: CheckMenuItem,
        restart: MenuItem,
        nodes_sub: Submenu,
        /// 「切换节点」子菜单全部子项（自动组+节点）：活更新时逐项
        /// set_enabled 与父项同判据（2.6.7 真机缺陷：只更新父项，
        /// 子项在 en.nodes=false 时构建后永远灰着）。
        node_items: Vec<CheckMenuItem>,
    }

    /// 「核心」菜单项句柄：macOS 状态列实验走 CheckMenuItem（状态图
    /// 圆点与 TUN 的 ✓ 同列），其余路径走 IconMenuItem（图片列圆点，
    /// Windows 恒定、macOS 回退形态）。
    enum CoreHandle {
        #[cfg(target_os = "macos")]
        Check(CheckMenuItem),
        Icon(IconMenuItem),
    }

    impl CoreHandle {
        fn set_enabled(&self, enabled: bool) {
            match self {
                #[cfg(target_os = "macos")]
                CoreHandle::Check(item) => item.set_enabled(enabled),
                CoreHandle::Icon(item) => item.set_enabled(enabled),
            }
        }
    }

    /// macOS 状态列圆点（3.0.0-alpha.4 用户拍板与勾选列同列，
    /// alpha.5 真机成立）：true 时「核心」改 CheckMenuItem + setState
    /// swizzle 注入状态图（图片列空置）；false 回图片列路径。setState
    /// 交换装不上时同样回图片列（见 core_state_column_active）。
    /// emoji 圆点变通已于 3.0.0-rc.1 删除，不再保留。
    #[cfg(target_os = "macos")]
    const DOT_IN_STATE_COLUMN: bool = true;

    fn core_state_column_active() -> bool {
        #[cfg(target_os = "macos")]
        {
            DOT_IN_STATE_COLUMN && crate::menu_imgvis::state_column_installed() && crate::menu_imgvis::state_images_ready()
        }
        #[cfg(not(target_os = "macos"))]
        {
            false
        }
    }

    /// 核心圆点呈现（建项与原地更新共用）：颜色跟随托盘图标四态
    /// （灰/蓝/黄/绿）。状态列路径先写全局上下文再 set_checked，
    /// setState swizzle 据此补状态图；图片列路径设 RGBA 图标。
    fn set_core_dot(item: &CoreHandle, core_running: bool, icon_state: TrayIconState) {
        #[cfg(not(target_os = "macos"))]
        let _ = core_running;
        match item {
            #[cfg(target_os = "macos")]
            CoreHandle::Check(check) => {
                crate::menu_imgvis::set_core_state_context(icon_state, core_running);
                check.set_text(core_item_title());
                check.set_checked(core_menu_checked(core_running));
            }
            CoreHandle::Icon(icon_item) => {
                icon_item.set_text(core_item_title());
                let icon = MenuIcon::from_rgba(core_dot_icon_rgba(icon_state), CORE_DOT_ICON_SIZE, CORE_DOT_ICON_SIZE).ok();
                icon_item.set_icon(icon);
            }
        }
    }

    /// 图片列「核心」项（Windows 恒定、macOS 回退形态）：建项传入后
    /// append 完成再 set 一次（走活 NSMenuItem/HMENU 更新路径），双保险。
    fn build_core_icon_item(menu: &Menu, id: &str, enabled: bool, core_running: bool, icon_state: TrayIconState) -> CoreHandle {
        let icon = MenuIcon::from_rgba(core_dot_icon_rgba(icon_state), CORE_DOT_ICON_SIZE, CORE_DOT_ICON_SIZE).ok();
        let item = IconMenuItem::with_id(id, core_item_title(), enabled, icon.clone(), None);
        let _ = menu.append(&item);
        let handle = CoreHandle::Icon(item);
        set_core_dot(&handle, core_running, icon_state);
        handle
    }

    fn build_menu(snap: &Snapshot) -> (Menu, MenuIds, Option<MenuHandles>) {
        let menu = Menu::new();
        let mut ids = MenuIds {
            open: "open".into(),
            core: "core".into(),
            tun: "tun".into(),
            sysproxy: "sysproxy".into(),
            restart: "restart".into(),
            quit: "quit".into(),
            connect: HashMap::new(),
        };
        let Some(st) = &snap.status else {
            // 守护不可达：只留打开页面/重启守护/退出，并明说守护未运行
            let _ = menu.append(&MenuItem::with_id("status", "守护连接中断（重试中…；打开页面或启动守护恢复）", false, None));
            let _ = menu.append(&PredefinedMenuItem::separator());
            let _ = menu.append(&MenuItem::with_id(&ids.open, "打开 HapFQ 页面", true, None));
            let _ = menu.append(&MenuItem::with_id(&ids.restart, "启动守护", true, None));
            let _ = menu.append(&PredefinedMenuItem::separator());
            let _ = menu.append(&MenuItem::with_id(&ids.quit, "退出托盘", true, None));
            return (menu, ids, None);
        };
        // 可用态按状态置灰：核心未开时 TUN/系统代理/切换节点不可点；
        // 核心开着时 TUN 与系统代理是模式单选、都可点一键切换（2.6.5）
        let en = hapfq_core::tray::menu_enable(st, snap.acting);
        let enabled = en.nodes;
        let status_item = MenuItem::with_id("status", tray_status_line(st), false, None);
        let _ = menu.append(&status_item);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&MenuItem::with_id(&ids.open, "打开 HapFQ 页面", true, None));
        // 勾选按当前模式单选（2.6.5）：与守护切换判定同一 current_mode，
        // TUN 待启动且系统代理兜底开着时只勾系统代理，不两项同勾
        let mode = current_mode(st);
        let tun_item = CheckMenuItem::with_id(&ids.tun, hapfq_core::tray::tun_menu_label(st.tun_state), en.tun, mode == Some(TrayMode::Tun), None);
        let _ = menu.append(&tun_item);
        let sysproxy_item = CheckMenuItem::with_id(&ids.sysproxy, "系统代理", en.sysproxy, mode == Some(TrayMode::SysProxy), None);
        let _ = menu.append(&sysproxy_item);
        // 切换节点子菜单：自动组在前、节点按延迟前 10、当前打勾。
        // 子项句柄全部留存（node_items），活更新时逐项 set_enabled
        // 跟随 en.nodes——只动父项会让子项停在建菜单时的可用态（2.6.7）。
        let sub = Submenu::with_id("nodes", "切换节点", enabled);
        let mut node_items: Vec<CheckMenuItem> = Vec::new();
        if let Some(nodes) = &snap.nodes {
            for a in &nodes.autos {
                let id = format!("connect:{}", a.locator);
                let label = format!("{} · {} 个候选", a.label, a.candidates);
                let item = CheckMenuItem::with_id(&id, label, enabled, a.current, None);
                let _ = sub.append(&item);
                node_items.push(item);
                ids.connect.insert(id, a.locator.clone());
            }
            if !nodes.autos.is_empty() && !nodes.nodes.is_empty() {
                let _ = sub.append(&PredefinedMenuItem::separator());
            }
            for n in &nodes.nodes {
                let id = format!("connect:{}", n.locator);
                let delay = n.delay_ms.map(|d| format!("{d}ms")).unwrap_or_else(|| "未测速".into());
                let exit_mark = if n.is_exit && !n.current { " · 出口" } else { "" };
                let label = format!("{} · {delay}{exit_mark}", n.name);
                let item = CheckMenuItem::with_id(&id, label, enabled, n.current, None);
                let _ = sub.append(&item);
                node_items.push(item);
                ids.connect.insert(id, n.locator.clone());
            }
            if nodes.autos.is_empty() && nodes.nodes.is_empty() {
                let _ = sub.append(&MenuItem::with_id("nodes-empty", "暂无节点（先在页面导入订阅）", false, None));
            }
        } else {
            let _ = sub.append(&MenuItem::with_id("nodes-loading", "读取中…", false, None));
        }
        let _ = menu.append(&sub);
        let _ = menu.append(&PredefinedMenuItem::separator());
        // 「核心」在分隔线下、重启守护上方（2.6.1 真机标注调整）；状态用圆点
        // 表达，不用勾选；点击仍按守护状态取反。圆点跟随托盘图标四态同色
        // （灰/蓝/黄/绿）。macOS 状态列实验（alpha.4）：CheckMenuItem +
        // setState swizzle 状态图，圆点与 TUN 的 ✓ 同列、图片列空置；
        // 交换装不上或常量关闭时回图片列（swizzle 正道修复）。
        let icon_state = tray_icon_state(st.core_running, st.tun_state);
        let dot = core_dot(icon_state);
        #[cfg(target_os = "macos")]
        let core_item = if core_state_column_active() {
            // 建项前先写上下文：checked=true 时建项即触发 setState，
            // swizzle 需当场拿到当前颜色；append 后再 set 一次覆盖
            // checked=false 建项不触发 setState 的情形（灰点靠这次补上）
            crate::menu_imgvis::set_core_state_context(icon_state, st.core_running);
            let item = CheckMenuItem::with_id(&ids.core, core_item_title(), en.core, core_menu_checked(st.core_running), None);
            let _ = menu.append(&item);
            let handle = CoreHandle::Check(item);
            set_core_dot(&handle, st.core_running, icon_state);
            handle
        } else {
            build_core_icon_item(&menu, &ids.core, en.core, st.core_running, icon_state)
        };
        #[cfg(not(target_os = "macos"))]
        let core_item = build_core_icon_item(&menu, &ids.core, en.core, st.core_running, icon_state);
        log_menu_build(st.core_running, icon_state, dot);
        let restart_item = MenuItem::with_id(&ids.restart, "重启守护", en.restart, None);
        let _ = menu.append(&restart_item);
        let _ = menu.append(&MenuItem::with_id(&ids.quit, "退出托盘", true, None));
        let handles = MenuHandles {
            status: status_item,
            core: core_item,
            tun: tun_item,
            sysproxy: sysproxy_item,
            restart: restart_item,
            nodes_sub: sub,
            node_items,
        };
        (menu, ids, Some(handles))
    }

    /// 状态字段原地更新：不重建菜单、不打断正在显示的菜单。
    /// status_suffix 非空时拼在状态行后（如同步中降级标记）。
    fn update_in_place(handles: &MenuHandles, st: &TrayStatus, acting: bool, status_suffix: &str) {
        // 可用态与建菜单同一判定（2.6.4 置灰矩阵），活更新同步置灰
        let en = hapfq_core::tray::menu_enable(st, acting);
        handles.status.set_text(format!("{}{}", tray_status_line(st), status_suffix));
        handles.tun.set_text(hapfq_core::tray::tun_menu_label(st.tun_state));
        let mode = current_mode(st);
        handles.tun.set_checked(mode == Some(TrayMode::Tun));
        handles.tun.set_enabled(en.tun);
        handles.sysproxy.set_checked(mode == Some(TrayMode::SysProxy));
        handles.sysproxy.set_enabled(en.sysproxy);
        set_core_dot(&handles.core, st.core_running, tray_icon_state(st.core_running, st.tun_state));
        handles.core.set_enabled(en.core);
        handles.restart.set_enabled(en.restart);
        // 节点子菜单父子同判据逐项跟随（2.6.7）：只动父项会让子项
        // 停在建菜单时的可用态——核心开后能展开却点不动。
        let child_enabled = hapfq_core::tray::node_child_enabled(&en);
        handles.nodes_sub.set_enabled(child_enabled);
        for item in &handles.node_items {
            item.set_enabled(child_enabled);
        }
    }

    /// 菜单构建诊断日志（2.6.2）：托盘 stderr 被守护丢弃，圆点不显示时无从
    /// 取证；每次重建菜单往数据目录追加一行（刷新门保证重建稀少），
    /// 记录核心状态、圆点种类与本平台选图路径，供真机复验时核对。
    fn log_menu_build(core_running: bool, icon_state: TrayIconState, dot: CoreDot) {
        use std::io::Write;
        let path_desc = match (core_state_column_active(), dot) {
            (true, CoreDot::Gray) => "state:gray",
            (true, CoreDot::Blue) => "state:blue",
            (true, CoreDot::Yellow) => "state:yellow",
            (true, CoreDot::Green) => "state:green",
            (false, CoreDot::Gray) => "rgba:gray",
            (false, CoreDot::Blue) => "rgba:blue",
            (false, CoreDot::Yellow) => "rgba:yellow",
            (false, CoreDot::Green) => "rgba:green",
        };
        let line = format!(
            "menu-build version={} core_running={} icon_state={:?} dot={:?} icon={}{}\n",
            env!("CARGO_PKG_VERSION"),
            core_running,
            icon_state,
            dot,
            path_desc,
            imgvis_marker()
        );
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(data_dir().join("tray-menu.log")) {
            let _ = f.write_all(line.as_bytes());
        }
    }

    /// 菜单图片正道修复标记（仅 macOS 进日志行）：imgvis=visible 表示
    /// setImage swizzle 已装上；stateimg=on 表示状态列圆点实验生效
    /// （含「核心」目标已命中），stateimg=off 表示回退图片列，
    /// stateimg=failed 表示 setState 交换没装上、状态图生成失败或
    /// 目标从未命中。圆点空白时先看 stateimg 区分实验没生效还是
    /// 系统隐藏状态图（后者 stateimg=on 但截图无点）。
    fn imgvis_marker() -> String {
        #[cfg(target_os = "macos")]
        {
            format!(" {} {}", crate::menu_imgvis::marker(), crate::menu_imgvis::state_marker(DOT_IN_STATE_COLUMN))
        }
        #[cfg(not(target_os = "macos"))]
        {
            String::new()
        }
    }

    /// 同步视图变化诊断日志：拉取失败降级/恢复各记一行，
    /// 与菜单构建日志同文件，真机脱节时可核对失败轮数与恢复时刻。
    fn log_sync(view: hapfq_core::tray::SyncView, failures: u32) {
        use std::io::Write;
        let line = format!("sync view={view:?} failures={failures}\n");
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(data_dir().join("tray-menu.log")) {
            let _ = f.write_all(line.as_bytes());
        }
    }

    /// 托盘动作错误留痕（3.0.5）：动作接口返回 Err/非 ok
    /// 时把错误文本带时间戳写 tray-menu.log，不再静默丢弃
    /// （此前托盘点了没反应无从取证，只能靠猜）。
    fn log_action_error(action: &str, error: &str) {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(data_dir().join("tray-menu.log")) {
            let _ = writeln!(f, "action-error ts={} action={} error={}", epoch_ms_now(), action, error);
        }
    }

    /// 菜单重建用的有效快照（3.0.5）：与结构签名同一口径
    /// ——Down 按守护断开形态（status=None）；其余喂
    /// status.or(last_good_status)，Stale 期重建不再把菜单
    /// 打回「守护连接中断」形态与签名打架；Stale 期动作项
    /// 禁用（acting=true，与原地更新口径一致）。
    fn effective_snapshot(snap: &Snapshot, last_good: Option<&TrayStatus>, view: hapfq_core::tray::SyncView) -> Snapshot {
        match view {
            hapfq_core::tray::SyncView::Down => Snapshot { status: None, nodes: None, acting: false },
            _ => Snapshot {
                status: snap.status.clone().or_else(|| last_good.cloned()),
                nodes: snap.nodes.clone(),
                acting: snap.acting || view == hapfq_core::tray::SyncView::Stale,
            },
        }
    }

    fn rebuild_menu(tray: &tray_icon::TrayIcon, snap: &Snapshot, ids: &mut Option<MenuIds>, handles: &mut Option<MenuHandles>) {
        let (menu, new_ids, new_handles) = build_menu(snap);
        tray.set_menu(Some(Box::new(menu)));
        *ids = Some(new_ids);
        *handles = new_handles;
    }

    /// 窗口事件诊断日志（与菜单日志同文件）：创建成功/失败、回退浏览器
    /// 都留痕，真机窗口打不开时先看这里。行尾带 pid：两个托盘进程
    /// 并存时 window created 出现两次，pid 能区分是哪一个进程建的。
    fn log_window(line: &str) {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(data_dir().join("tray-menu.log")) {
            let _ = writeln!(f, "window {line} pid={}", std::process::id());
        }
    }

    /// macOS 激活策略（3.0.0-rc.6 定版）：全程 Accessory，
    /// 永不切 Regular。托盘/窗口进程是裸二进制
    /// /usr/local/hapfq/hapfq（无 bundle），Regular 形态下
    /// Dock 显示通用黑色 exec 图标（rc.5 真机）；Accessory
    /// 下窗口照常显示聚焦、菜单栏照常（app menu 在 alpha
    /// 已建），Dock 不出图标。显示抢前台靠 app_window
    /// show() 的 activateIgnoringOtherApps，不靠 Regular。
    fn set_activation(target: &tao::event_loop::EventLoopWindowTarget<()>, regular: bool) {
        #[cfg(target_os = "macos")]
        {
            use tao::platform::macos::{ActivationPolicy, EventLoopWindowTargetExtMacOS};
            target.set_activation_policy_at_runtime(if regular { ActivationPolicy::Regular } else { ActivationPolicy::Accessory });
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (target, regular);
        }
    }

    /// 显示应用窗口（3.0.0-alpha）：首次懒创建（失败回退浏览器并回报
    /// 确认失败），之后显示并聚焦；成功回报确认，桌面入口凭确认
    /// 决定是否自己回退浏览器。3.0.1：按窗口状态分派
    /// Create/Show/Raise（判定见核心纯函数 window_open_action）——
    /// 已可见（含被其他应用埋住、最小化）走 Raise 强制带前，
    /// 不得短路；三条打开路径（托盘/桌面入口与 .app/接管恢复）
    /// 统一强带前，日志 `window raised src=…` 留痕核对。
    fn show_app_window(target: &tao::event_loop::EventLoopWindowTarget<()>, win: &mut Option<crate::app_window::AppWindow>, cmd_tx: &Sender<Cmd>, source: hapfq_core::tray::WindowRaiseSource) {
        use hapfq_core::tray::WindowOpenAction;
        let action = hapfq_core::tray::window_open_action(window_presence(win));
        if action == WindowOpenAction::Create {
            match crate::app_window::AppWindow::create(target, &daemon_base(), &data_dir()) {
                Ok(w) => {
                    log_window("created");
                    *win = Some(w);
                }
                Err(e) => {
                    log_window(&format!("create-failed {e} fallback=browser"));
                    open_page();
                    let _ = cmd_tx.send(Cmd::WindowAck(false, e));
                    let _ = cmd_tx.send(Cmd::WindowVisibility(false));
                    return;
                }
            }
        }
        // 保持 Accessory 显示（rc.6）：切 Regular 会让裸二进制
        // 进程在 Dock 出通用 exec 图标；强带前由 show()/raise()
        // 内 activateIgnoringOtherApps + NSWindow 置前完成
        set_activation(target, false);
        let ok = match win {
            Some(w) => match action {
                WindowOpenAction::Raise => w.raise(),
                _ => w.show(),
            },
            None => false,
        };
        // 带前日志带 ok=（3.0.5）：Windows 前台锁定抢不过时
        // ok=false（已闪任务栏），真机核对不再靠猜；保留
        // "window raised" 前缀（B 段脚本 grep 它）
        log_window(&format!("raised src={} action={action:?} ok={ok}", source.as_str()));
        // ack(true) 不再显示当刻发（3.0.5 M22④）：窗口 tick
        // 在守护页加载完成/可见满 8 秒时交付 AckShown，托盘
        // 侧据此回确认；显隐证据仍当刻上报（接管恢复用）
        let _ = cmd_tx.send(Cmd::WindowVisibility(true));
    }

    /// 关窗=隐藏（页面保持加载、登录态在），激活策略切回托盘形态；
    /// 隐藏前落盘窗口几何（窗口记忆），并上报守护窗口已不可见。
    fn hide_app_window(target: &tao::event_loop::EventLoopWindowTarget<()>, win: &mut Option<crate::app_window::AppWindow>, cmd_tx: &Sender<Cmd>) {
        if let Some(w) = win {
            w.save_geometry_now("hide");
            w.hide();
        }
        set_activation(target, false);
        let _ = cmd_tx.send(Cmd::WindowVisibility(false));
    }

    /// 窗口存在状态（3.0.0-rc.4 显隐决策输入）：未创建/已隐藏/可见
    fn window_presence(win: &Option<crate::app_window::AppWindow>) -> hapfq_core::tray::WindowPresence {
        match win {
            None => hapfq_core::tray::WindowPresence::NotCreated,
            Some(w) if w.is_visible() => hapfq_core::tray::WindowPresence::Visible,
            Some(_) => hapfq_core::tray::WindowPresence::Hidden,
        }
    }

    /// 执行窗口显隐动作（3.0.0-rc.4，判定见
    /// hapfq_core::tray::window_visibility_action）：浏览器模式
    /// 下开浏览器前先隐藏应用窗口（隐藏前落盘几何、上报显隐
    /// 证据），不与浏览器页面双开。ack_shown 为 Some 时动作后
    /// 回窗口确认（show 待办在途时桌面入口凭确认收尾）；Show
    /// 的确认由 show_app_window 内部回（创建失败回退浏览器）。
    fn execute_window_action(target: &tao::event_loop::EventLoopWindowTarget<()>, win: &mut Option<crate::app_window::AppWindow>, cmd_tx: &Sender<Cmd>, action: hapfq_core::tray::WindowAction, ack_shown: Option<bool>, source: hapfq_core::tray::WindowRaiseSource) {
        use hapfq_core::tray::WindowAction;
        match action {
            WindowAction::Show => {
                show_app_window(target, win, cmd_tx, source);
            }
            WindowAction::HideAndOpenBrowser | WindowAction::OpenBrowser => {
                log_window(&format!("hide-open-browser action={action:?}"));
                hide_app_window(target, win, cmd_tx);
                open_page();
                if let Some(shown) = ack_shown {
                    let _ = cmd_tx.send(Cmd::WindowAck(shown, "open-mode=browser".into()));
                }
            }
            WindowAction::HideOnly => {
                log_window("hide-only");
                hide_app_window(target, win, cmd_tx);
                if let Some(shown) = ack_shown {
                    let _ = cmd_tx.send(Cmd::WindowAck(shown, "open-mode=browser".into()));
                }
            }
            WindowAction::None => {}
        }
    }

    pub fn run() {
        // macOS 27 菜单图片正道修复：事件循环与首次建菜单之前装 swizzle
        #[cfg(target_os = "macos")]
        crate::menu_imgvis::install();
        // 单实例：pidfile 记录本进程；守护启动时清理陈旧托盘（见守护 kill_stale_tray）
        let pid_path = data_dir().join("tray.pid");
        let _ = std::fs::write(&pid_path, std::process::id().to_string());

        let (cmd_tx, cmd_rx) = channel::<Cmd>();
        let (snap_tx, snap_rx) = channel::<Snapshot>();
        let (quit_tx, quit_rx) = channel::<()>();
        std::thread::spawn(move || worker(cmd_rx, snap_tx, quit_tx));

        #[allow(unused_mut)] // macOS 上 set_activation_policy 需要 mut，Windows 不需要
        let mut event_loop = EventLoopBuilder::new().build();
        // macOS accessory：不占 Dock、不抢焦点（托盘应用形态）
        #[cfg(target_os = "macos")]
        {
            use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};
            event_loop.set_activation_policy(ActivationPolicy::Accessory);
        }

        let gray = decode_icon(ICON_GRAY);
        let mut tray = TrayIconBuilder::new().with_tooltip("HapFQ");
        if let Some(icon) = gray.clone() {
            tray = tray.with_icon(icon);
        }
        let tray = match tray.build() {
            Ok(t) => t,
            Err(e) => {
                eprintln!("托盘创建失败: {e}");
                return;
            }
        };
        let menu_rx = MenuEvent::receiver();
        let tray_rx = TrayIconEvent::receiver();
        let mut ids: Option<MenuIds> = None;
        let mut handles: Option<MenuHandles> = None;
        let mut last_icon: Option<TrayIconState> = None;
        let mut last_snap: Option<Snapshot> = None;
        // 同步状态：连续拉取失败计数 + 上一份好状态（降级判定见 sync_view）
        let mut sync_failures: u32 = 0;
        let mut last_good_status: Option<TrayStatus> = None;
        let mut last_view: Option<hapfq_core::tray::SyncView> = None;
        // 结构刷新门：只管整表重建（节点子菜单结构/守护断开形态）；
        // 打开期禁止重建（set_menu 丢弃正在 tracking 的旧菜单会让打开的
        // 菜单消失）。状态字段（核心/TUN/系统代理/busy/状态行）改原地
        // 更新，不受门限制，菜单打开期间也实时跟随守护状态。
        let mut gate = MenuRefreshGate::new();
        let start = std::time::Instant::now();
        let _ = cmd_tx.send(Cmd::Refresh);
        // 应用窗口（3.0.0-alpha）：首次打开时懒创建，关窗隐藏不销毁
        let mut app_win: Option<crate::app_window::AppWindow> = None;

        event_loop.run(move |event, target, control_flow| {
            *control_flow = ControlFlow::WaitUntil(std::time::Instant::now() + Duration::from_millis(150));
            if quit_rx.try_recv().is_ok() {
                // 退出托盘前落盘窗口几何（rc.2）：拖动后防抖窗口内
                // 退出不再丢最后一段位置
                if let Some(w) = &mut app_win {
                    w.save_geometry_now("quit");
                }
                *control_flow = ControlFlow::Exit;
                return;
            }
            // 0) 窗口事件：关窗=隐藏（不销毁、不退进程），页面与登录态保留
            if let tao::event::Event::WindowEvent { window_id, event: tao::event::WindowEvent::CloseRequested, .. } = event {
                if app_win.as_ref().map(|w| w.window_id()) == Some(window_id) {
                    hide_app_window(target, &mut app_win, &cmd_tx);
                }
            }
            // 窗口移动/缩放：窗口记忆落盘（防抖在 AppWindow 内）
            // 事件只作触发、几何现读（rc.7）：来源分 resize/move
            // 写进落盘日志，真机拉大后看 src=resize 行 w/h 是否已变
            let geometry_src = match &event {
                tao::event::Event::WindowEvent { event: tao::event::WindowEvent::Resized(_), .. } => Some("resize"),
                tao::event::Event::WindowEvent { event: tao::event::WindowEvent::Moved(_), .. } => Some("move"),
                _ => None,
            };
            if let (Some(src), tao::event::Event::WindowEvent { window_id, .. }) = (geometry_src, &event) {
                if let Some(w) = &mut app_win {
                    if w.window_id() == *window_id {
                        w.on_geometry_changed(src);
                    }
                }
            }
            // 窗口被销毁（异常路径）：清掉句柄并切回托盘形态，下次
            // 打开重新懒创建，不拿已销毁窗口继续 show/tick
            if let tao::event::Event::WindowEvent { window_id, event: tao::event::WindowEvent::Destroyed, .. } = event {
                if app_win.as_ref().map(|w| w.window_id()) == Some(window_id) {
                    app_win = None;
                    set_activation(target, false);
                    let _ = cmd_tx.send(Cmd::WindowVisibility(false));
                    log_window("destroyed");
                }
            }
            // 窗口 tick：守护探活通了跳真实页面；加载页浏览器按钮隐藏
            // 窗口后开浏览器（rc.4：只开浏览器会与窗口双开，窗口稍后
            // 加载真实页状态打架）；页面外链被拦截后交系统浏览器
            let tick_presence = window_presence(&app_win);
            let tick_action = match &mut app_win {
                Some(w) => match w.tick() {
                    crate::app_window::WindowTick::OpenBrowser => Some(hapfq_core::tray::window_visibility_action("browser", tick_presence, hapfq_core::tray::WindowTrigger::BrowserButton)),
                    crate::app_window::WindowTick::OpenExternal(urls) => {
                        // 外链逐个全部打开（3.0.5），不再只开最后一个
                        for url in &urls {
                            open_url(url);
                        }
                        None
                    }
                    crate::app_window::WindowTick::AckShown => {
                        // 显示确认到期（3.0.5 M22④）：守护页已加载
                        // 完成或可见满 8 秒兜底，回 ack(true)
                        let _ = cmd_tx.send(Cmd::WindowAck(true, String::new()));
                        None
                    }
                    crate::app_window::WindowTick::None => None,
                },
                None => None,
            };
            if let Some(action) = tick_action {
                execute_window_action(target, &mut app_win, &cmd_tx, action, None, hapfq_core::tray::WindowRaiseSource::App);
                // 加载页「用浏览器打开」（3.0.5 M22④）：回
                // ack(false, "loading-page-browser") 让桌面入口
                // 立即收尾，不等 8 秒超时；reason 与创建失败
                // 区分，守护不报创建失败通知
                let _ = cmd_tx.send(Cmd::WindowAck(false, "loading-page-browser".into()));
            }
            let now = start.elapsed().as_secs();
            // 1) 托盘图标事件先处理：macOS 上 Click Down 在菜单 tracking 开始前
            //    入队、事件循环在 tracking 期间仍运行，先排空它才能保证
            //    打开标记赶在同 tick 的快照重建之前生效。
            while let Ok(ev) = tray_rx.try_recv() {
                if let TrayIconEvent::Click { button_state, .. } = ev {
                    // 左右键按下都弹菜单（与 macOS 一致）；页面只经菜单「打开页面」
                    // 打开——Windows 左键单击直接开页面会每点一次多一个浏览器标签，
                    // 且与托盘库默认左键弹菜单叠加（2026-12-20 真机）。
                    let down = button_state == tray_icon::MouseButtonState::Down;
                    if hapfq_core::tray::tray_click_action(down) == hapfq_core::tray::TrayClickAction::OpenMenu {
                        gate.on_menu_opened(now);
                        // 打开时顺带刷新一次：快照在打开期被门积压，
                        // 关闭后立即重建，下次打开即最新
                        let _ = cmd_tx.send(Cmd::Refresh);
                    }
                }
            }
            // 2) 菜单选择事件：菜单随选择关闭，先放行积压的结构重建再派发动作
            while let Ok(ev) = menu_rx.try_recv() {
                if gate.on_menu_closed() {
                    if let Some(snap) = &last_snap {
                        // 重建喂有效快照（3.0.5），与结构签名同口径
                        let eff = effective_snapshot(snap, last_good_status.as_ref(), last_view.unwrap_or(hapfq_core::tray::SyncView::Live));
                        rebuild_menu(&tray, &eff, &mut ids, &mut handles);
                    }
                }
                let id = ev.id.as_ref();
                // macOS 应用菜单「退出 HapFQ」（⌘Q）：按退出托盘语义走
                // （关开关再退进程），不走 NSApp terminate 被看护误判拉起
                if app_win.as_ref().map(|w| !w.quit_id.is_empty() && w.quit_id == id).unwrap_or(false) {
                    let _ = cmd_tx.send(Cmd::Quit);
                    continue;
                }
                let Some(ids) = &ids else { continue };
                if id == ids.open {
                    // 打开方式（3.0.0-rc.1）：窗口模式本地立即显示
                    // （守护未起先出加载页），同时置守护待办统一
                    // 三条入口并回报确认；浏览器模式开浏览器标签
                    // 并隐藏应用窗口（rc.4：此前只开浏览器，原来
                    // 开着的应用窗口还开着，双开状态打架）。窗口
                    // 创建失败在 show_app_window 内回退浏览器。
                    // 打开方式读磁盘 setting（rc.4）：设置保存同步
                    // 落盘，磁盘比轮询快照新，模式刚切换时菜单
                    // 不按旧快照误开窗口；守护未起时同理（rc.2）
                    let open_mode = hapfq_core::state::read_page_open_mode();
                    let action = hapfq_core::tray::window_visibility_action(&open_mode, window_presence(&app_win), hapfq_core::tray::WindowTrigger::TrayOpenPage);
                    log_window(&format!("tray-open mode={} action={action:?}", hapfq_core::tray::normalized_page_open_mode(&open_mode)));
                    execute_window_action(target, &mut app_win, &cmd_tx, action, None, hapfq_core::tray::WindowRaiseSource::Tray);
                    if action == hapfq_core::tray::WindowAction::Show {
                        let _ = cmd_tx.send(Cmd::ShowWindow);
                    }
                } else if id == ids.core {
                    // 方向由 worker 派发前拉新快照计算（3.0.5
                    // 动作新鲜度），主线程不再按菜单打开时的
                    // 旧快照取反（打开期间状态已变会关反）
                    let _ = cmd_tx.send(Cmd::CoreToggle);
                } else if id == ids.tun {
                    // 模式单选（2.6.5）：点 TUN 切到 TUN（含抑制态开启、清抑制标记）；
                    // 已是 TUN 模式由 worker 按新快照守卫跳过
                    // （守护侧同样按步序空转兜底）
                    let _ = cmd_tx.send(Cmd::Mode(TrayMode::Tun));
                } else if id == ids.sysproxy {
                    // 点系统代理一键切过去（TUN 开着时守护先停 TUN 再开系统代理）
                    let _ = cmd_tx.send(Cmd::Mode(TrayMode::SysProxy));
                } else if id == ids.restart {
                    // 重启守护前同步落盘窗口几何（rc.3）：守护重启
                    // 会杀旧托盘进程，节流 trailing 未写完的拖动
                    // 必须在重启请求发出前已落盘（rc.1 真机：拉大
                    // 后马上点重启，窗口恢复成默认尺寸）
                    if let Some(w) = &mut app_win {
                        w.save_geometry_now("restart");
                    }
                    let _ = cmd_tx.send(Cmd::RestartDaemon);
                } else if id == ids.quit {
                    if let Some(w) = &mut app_win {
                        w.save_geometry_now("quit");
                    }
                    let _ = cmd_tx.send(Cmd::Quit);
                } else if let Some(loc) = ids.connect.get(id) {
                    let _ = cmd_tx.send(Cmd::Connect(loc.clone()));
                }
            }
            // 3) 守护快照：图标/tooltip 每轮更新；状态字段原地更新（菜单
            //    打开期间也实时跟随，不等关闭放行）；只有结构变化（节点
            //    子菜单/守护断开形态）经刷新门决定是否整表重建。
            while let Ok(snap) = snap_rx.try_recv() {
                match &snap.status {
                    Some(st) => {
                        sync_failures = 0;
                        last_good_status = Some(st.clone());
                    }
                    None => {
                        sync_failures = sync_failures.saturating_add(1);
                    }
                }
                let view = hapfq_core::tray::sync_view(sync_failures, last_good_status.is_some());
                if last_view != Some(view) {
                    log_sync(view, sync_failures);
                    last_view = Some(view);
                }
                // 图标跟随有效状态（3.0.5）：Stale 期保持上一份
                // 好状态的图标（与菜单圆点同口径），Down 才灰；
                // 旧实现取原始 snap.status，拉取失败一轮图标
                // 立即变灰、与圆点不一致闪烁
                let icon_state = match view {
                    hapfq_core::tray::SyncView::Down => TrayIconState::Gray,
                    _ => snap
                        .status
                        .as_ref()
                        .or(last_good_status.as_ref())
                        .map(|s| tray_icon_state(s.core_running, s.tun_state))
                        .unwrap_or(TrayIconState::Gray),
                };
                if last_icon != Some(icon_state) {
                    let png = match icon_state {
                        TrayIconState::Gray => ICON_GRAY,
                        TrayIconState::Blue => ICON_BLUE,
                        TrayIconState::Green => ICON_GREEN,
                        TrayIconState::Yellow => ICON_YELLOW,
                    };
                    if let Some(icon) = decode_icon(png) {
                        let _ = tray.set_icon(Some(icon));
                    }
                    last_icon = Some(icon_state);
                }
                let tooltip = match (&snap.status, view) {
                    (Some(s), _) => format!("HapFQ — {}", tray_status_line(s)),
                    (None, hapfq_core::tray::SyncView::Stale) => "HapFQ — 同步中…".to_string(),
                    (None, _) => "HapFQ — 守护连接中断".to_string(),
                };
                let _ = tray.set_tooltip(Some(tooltip));
                // 结构签名：Down 视图按守护断开形态；Stale 保留上一份结构
                let structure = match view {
                    hapfq_core::tray::SyncView::Down => hapfq_core::tray::menu_structure_signature(None, None),
                    _ => hapfq_core::tray::menu_structure_signature(snap.status.as_ref().or(last_good_status.as_ref()), snap.nodes.as_ref()),
                };
                let rebuild = gate.on_snapshot(structure, now);
                last_snap = Some(snap);
                if rebuild {
                    if let Some(snap) = &last_snap {
                        // 重建喂有效快照（3.0.5），与结构签名同口径
                        let eff = effective_snapshot(snap, last_good_status.as_ref(), view);
                        rebuild_menu(&tray, &eff, &mut ids, &mut handles);
                    }
                }
                // 窗口待办（3.0.0-alpha/rc.4）：守护状态接口取走的
                // show/hide/open_browser 待办随快照到达，合并成
                // 单个动作执行（判定见 snapshot_window_action）：
                // 窗口模式显示窗口；浏览器模式隐藏窗口并开浏览器
                // （rc.4：此前在途 show 待办只开浏览器不隐藏，
                // 与已开的应用窗口双开）；设置切换的 open_browser
                // 待办让用户落到浏览器页面；hide 待办只隐藏。
                // show 待办在途时回确认（桌面入口凭确认收尾，
                // 浏览器模式回 ack(false) 不再等满约 8 秒超时，
                // 守护对该 reason 不报创建失败通知）
                if let Some(st) = last_snap.as_ref().and_then(|s| s.status.as_ref()) {
                    let (show_p, hide_p, open_p) = (st.show_window, st.hide_window, st.open_browser);
                    if show_p || hide_p || open_p {
                        let action = hapfq_core::tray::snapshot_window_action(&st.open_mode, window_presence(&app_win), show_p, hide_p, open_p);
                        log_window(&format!("snapshot-window-action action={action:?} show={show_p} hide={hide_p} open_browser={open_p} restore={} mode={}", st.restore_window, hapfq_core::tray::normalized_page_open_mode(&st.open_mode)));
                        let ack = if show_p && action != hapfq_core::tray::WindowAction::Show { Some(false) } else { None };
                        // 带前来源（3.0.1）：本轮显示来自接管恢复标
                        // restore，桌面入口/.app 的 show 待办标 app
                        let source = if st.restore_window { hapfq_core::tray::WindowRaiseSource::Restore } else { hapfq_core::tray::WindowRaiseSource::App };
                        execute_window_action(target, &mut app_win, &cmd_tx, action, ack, source);
                    }
                }
                // 原地更新：Live 用新快照；Stale 用上一份好状态 + 同步中
                // 标记且动作项禁用；Down 已由结构重建切到断开菜单。
                if let Some(h) = &handles {
                    match view {
                        hapfq_core::tray::SyncView::Live => {
                            if let Some(st) = last_snap.as_ref().and_then(|s| s.status.as_ref()) {
                                let acting = last_snap.as_ref().map(|s| s.acting).unwrap_or(false);
                                update_in_place(h, st, acting, "");
                            }
                        }
                        hapfq_core::tray::SyncView::Stale => {
                            if let Some(st) = &last_good_status {
                                update_in_place(h, st, true, " · 同步中…");
                            }
                        }
                        hapfq_core::tray::SyncView::Down => {
                            // 结构重建被门积压时先原地明示断开并禁用动作项，
                            // 不伪装成核心已停止；关闭菜单后结构重建切断开菜单
                            h.status.set_text("守护连接中断（重试中…）");
                            h.core.set_enabled(false);
                            h.tun.set_enabled(false);
                            h.sysproxy.set_enabled(false);
                            h.restart.set_enabled(false);
                            h.nodes_sub.set_enabled(false);
                            for item in &h.node_items {
                                item.set_enabled(false);
                            }
                        }
                    }
                }
            }
            // 4) 打开期兜底：Esc/点外部关闭无事件，超时后放行积压的结构重建
            if gate.poll(now) {
                if let Some(snap) = &last_snap {
                    // 重建喂有效快照（3.0.5），与结构签名同口径
                    let eff = effective_snapshot(snap, last_good_status.as_ref(), last_view.unwrap_or(hapfq_core::tray::SyncView::Live));
                    rebuild_menu(&tray, &eff, &mut ids, &mut handles);
                }
            }
        });
    }
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
pub fn run() {
    imp::run();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunked_decode_handles_utf8_split_and_extensions() {
        // 「你好」= E4 BD A0 E5 A5 BD：第一块只切 2 字节，
        // 多字节字符跨 chunk 边界，字节级解码后完整还原
        let body: &[u8] = b"2\r\n\xe4\xbd\r\n4\r\n\xa0\xe5\xa5\xbd\r\n0\r\n\r\n";
        let out = decode_chunked_body(body).expect("跨块中文应解码成功");
        assert_eq!(String::from_utf8(out).unwrap(), "你好");
        // 大小行带 ;ext 扩展、大写十六进制
        let body: &[u8] = b"A;foo=bar\r\n0123456789\r\n0\r\n\r\n";
        assert_eq!(decode_chunked_body(body).unwrap(), b"0123456789".to_vec());
        // 尾部 trailer 头忽略
        let body: &[u8] = b"3\r\nabc\r\n0\r\nX-Trailer: 1\r\n\r\n";
        assert_eq!(decode_chunked_body(body).unwrap(), b"abc".to_vec());
        // 截断/坏大小行返回 None，不 panic
        assert!(decode_chunked_body(b"5\r\nab").is_none());
        assert!(decode_chunked_body(b"zz\r\nabc\r\n0\r\n\r\n").is_none());
        assert!(decode_chunked_body(b"").is_none());
    }

    #[test]
    fn host_from_bind_addr_picks_connectable_host() {
        assert_eq!(host_from_bind_addr("127.0.0.1:1949").as_deref(), Some("127.0.0.1"));
        assert_eq!(host_from_bind_addr("192.168.1.5:1949").as_deref(), Some("192.168.1.5"));
        assert_eq!(host_from_bind_addr("[::1]:1949").as_deref(), Some("[::1]"));
        assert_eq!(host_from_bind_addr("localhost:1949").as_deref(), Some("localhost"));
        assert_eq!(host_from_bind_addr("192.168.1.5").as_deref(), Some("192.168.1.5"));
        // 通配地址不是可连接目标
        assert_eq!(host_from_bind_addr("0.0.0.0:1949"), None);
        assert_eq!(host_from_bind_addr("[::]:1949"), None);
        assert_eq!(host_from_bind_addr("::"), None);
        assert_eq!(host_from_bind_addr(""), None);
        assert_eq!(host_from_bind_addr("  "), None);
    }
}
