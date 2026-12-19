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
#[cfg(target_os = "windows")]
use hapfq_core::tray::{core_dot_icon_rgba, CORE_DOT_ICON_SIZE};

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn run() {
    eprintln!("托盘快捷控制仅支持 macOS / Windows");
}

/// 守护地址：守护 spawn 时经 HAPFQ_TRAY_ADDR 传入（回环 + 实际端口）；
/// 手动运行 `hapfq tray` 时缺省 127.0.0.1:2017。
#[cfg_attr(not(any(target_os = "macos", target_os = "windows")), allow(dead_code))]
fn daemon_base() -> String {
    match std::env::var("HAPFQ_TRAY_ADDR") {
        Ok(a) if !a.trim().is_empty() => format!("http://{}", a.trim()),
        _ => "http://127.0.0.1:2017".to_string(),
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
    #[cfg(target_os = "macos")]
    use tray_icon::menu::NativeIcon;
    #[cfg(target_os = "windows")]
    use tray_icon::menu::Icon as MenuIcon;
    use tray_icon::{Icon, TrayIconBuilder, TrayIconEvent};

    const ICON_GRAY: &[u8] = include_bytes!("../../../assets/tray-gray.png");
    const ICON_BLUE: &[u8] = include_bytes!("../../../assets/tray-blue.png");
    const ICON_GREEN: &[u8] = include_bytes!("../../../assets/tray-green.png");
    const ICON_YELLOW: &[u8] = include_bytes!("../../../assets/tray-yellow.png");

    /// 主线程 → worker 的命令
    enum Cmd {
        Refresh,
        Core(bool),
        /// 模式单选切换（2.6.5）：守护一键停旧模式、启新模式，失败回滚
        Mode(TrayMode),
        Connect(String),
        RestartDaemon,
        Quit,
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

    fn open_page() {
        let url = daemon_base();
        #[cfg(target_os = "macos")]
        {
            let _ = std::process::Command::new("open").arg(&url).spawn();
        }
        #[cfg(target_os = "windows")]
        {
            let _ = std::process::Command::new("cmd").args(["/C", "start", "", &url]).spawn();
        }
    }

    /// 守护不可达时本地拉起守护：macOS 走 LaunchAgent，Windows 直接 spawn 同 exe。
    fn start_daemon_local() {
        #[cfg(target_os = "macos")]
        {
            let plist = {
                let home = std::env::var("HOME").unwrap_or_default();
                format!("{home}/Library/LaunchAgents/com.hapfq.plist")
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

        fn request(&self, method: &str, path: &str, body: Option<&str>, timeout_secs: u64) -> Option<(u16, String)> {
            use std::io::{Read, Write};
            let mut stream = std::net::TcpStream::connect(&self.addr).ok()?;
            let _ = stream.set_read_timeout(Some(Duration::from_secs(timeout_secs)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(timeout_secs)));
            let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {}\r\nX-HapFQ-Tray-Token: {}\r\nConnection: close\r\n", self.addr, self.token);
            if let Some(b) = body {
                req.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", b.len()));
            }
            req.push_str("\r\n");
            if let Some(b) = body {
                req.push_str(b);
            }
            stream.write_all(req.as_bytes()).ok()?;
            let mut raw = String::new();
            stream.read_to_string(&mut raw).ok()?;
            let (head, text) = raw.split_once("\r\n\r\n")?;
            let code: u16 = head.split_whitespace().nth(1)?.parse().ok()?;
            // axum Json 响应带 Content-Length；若为 chunked 则逐块拼回
            let text = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
                let mut out = String::new();
                let mut rest = text;
                loop {
                    let (size_line, after) = rest.split_once("\r\n")?;
                    let size = usize::from_str_radix(size_line.trim(), 16).ok()?;
                    if size == 0 {
                        break;
                    }
                    out.push_str(after.get(..size)?);
                    rest = after.get(size + 2..)?;
                }
                out
            } else {
                text.to_string()
            };
            Some((code, text))
        }

        fn get<T: serde::de::DeserializeOwned>(&mut self, path: &str) -> Option<T> {
            for attempt in 0..2 {
                let (code, text) = self.request("GET", path, None, 5)?;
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

        fn post(&mut self, path: &str, body: serde_json::Value) -> bool {
            let payload = body.to_string();
            for attempt in 0..2 {
                // 动作接口等核心启停/TUN 落定才返回，读超时放宽到 20 秒；
                // 超时不等于动作失败（守护侧继续执行），快轮询会跟上真实状态
                let Some((code, text)) = self.request("POST", path, Some(&payload), 20) else { return false };
                if code == 401 && attempt == 0 {
                    self.token = read_token();
                    continue;
                }
                if code != 200 {
                    return false;
                }
                return serde_json::from_str::<serde_json::Value>(&text).map(|v| v.get("ok").and_then(|o| o.as_bool()) == Some(true)).unwrap_or(false);
            }
            false
        }

        fn status(&mut self) -> Option<TrayStatus> {
            self.get("/api/tray/status")
        }

        fn nodes(&mut self) -> Option<TrayNodeList> {
            self.get("/api/tray/nodes")
        }
    }

    fn worker(cmd_rx: Receiver<Cmd>, snap_tx: Sender<Snapshot>, quit_tx: Sender<()>) {
        let mut client = Client::new();
        let send = |client: &mut Client, acting: bool, snap_tx: &Sender<Snapshot>| {
            let status = client.status();
            let nodes = if status.is_some() { client.nodes() } else { None };
            let _ = snap_tx.send(Snapshot { status, nodes, acting });
        };
        // 动作后快轮询：立即拉快照不等 2 秒轮询，守护 busy 未清时
        // 每 500ms 跟进一轮（上限约 30 秒），菜单项在状态落定后
        // 1 轮内由灰变白；acting 随守护 busy 走，不靠本地猜测。
        let settle = |client: &mut Client, snap_tx: &Sender<Snapshot>| {
            for _ in 0..60 {
                let status = client.status();
                let busy = status.as_ref().map(|s| s.busy).unwrap_or(true);
                let nodes = if status.is_some() { client.nodes() } else { None };
                let _ = snap_tx.send(Snapshot { status, nodes, acting: busy });
                if !busy {
                    return;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            send(client, false, snap_tx);
        };
        send(&mut client, false, &snap_tx);
        loop {
            match cmd_rx.recv_timeout(Duration::from_secs(2)) {
                Ok(Cmd::Refresh) => send(&mut client, false, &snap_tx),
                Ok(Cmd::Core(on)) => {
                    send(&mut client, true, &snap_tx);
                    client.post("/api/tray/core", serde_json::json!({"on": on}));
                    settle(&mut client, &snap_tx);
                }
                Ok(Cmd::Mode(mode)) => {
                    send(&mut client, true, &snap_tx);
                    client.post("/api/tray/mode", serde_json::json!({"mode": mode}));
                    settle(&mut client, &snap_tx);
                }
                Ok(Cmd::Connect(loc)) => {
                    send(&mut client, true, &snap_tx);
                    client.post("/api/tray/connect", serde_json::json!({"locator": loc}));
                    settle(&mut client, &snap_tx);
                }
                Ok(Cmd::RestartDaemon) => {
                    if client.status().is_some() {
                        client.post("/api/tray/daemon/restart", serde_json::json!({}));
                    } else {
                        start_daemon_local();
                    }
                    std::thread::sleep(Duration::from_millis(800));
                    send(&mut client, false, &snap_tx);
                }
                Ok(Cmd::Quit) => {
                    // 退出托盘 = 关设置开关（守护看护循环也会终止本进程）
                    client.post("/api/tray/quit", serde_json::json!({}));
                    let _ = quit_tx.send(());
                    return;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => send(&mut client, false, &snap_tx),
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
        core: IconMenuItem,
        tun: CheckMenuItem,
        sysproxy: CheckMenuItem,
        restart: MenuItem,
        nodes_sub: Submenu,
        /// 「切换节点」子菜单全部子项（自动组+节点）：活更新时逐项
        /// set_enabled 与父项同判据（2.6.7 真机缺陷：只更新父项，
        /// 子项在 en.nodes=false 时构建后永远灰着）。
        node_items: Vec<CheckMenuItem>,
    }

    /// 核心圆点选图（建项与原地更新共用）：macOS 系统状态图，
    /// Windows 自绘位图。判定来自 core_dot 纯逻辑，与守护状态同源。
    fn set_core_dot(item: &IconMenuItem, core_running: bool) {
        let dot = core_dot(core_running);
        #[cfg(target_os = "macos")]
        {
            let native = match dot {
                CoreDot::Green => NativeIcon::StatusAvailable,
                CoreDot::Gray => NativeIcon::StatusUnavailable,
            };
            item.set_native_icon(Some(native));
        }
        #[cfg(target_os = "windows")]
        {
            let icon = MenuIcon::from_rgba(core_dot_icon_rgba(core_running), CORE_DOT_ICON_SIZE, CORE_DOT_ICON_SIZE).ok();
            item.set_icon(icon);
        }
        let _ = dot;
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
        // 「核心」在分隔线下、重启守护上方（2.6.1 真机标注调整）；状态用圆点图标
        // 表达（开=绿点、关=灰点），不用勾选；点击仍按守护状态取反，
        // 核心开关变化已在菜单签名内，圆点随刷新门更新。TUN/系统代理保持勾选。
        // 2.6.2：2.6.1 自绘 RGBA 圆点在 macOS 真机菜单里不渲染（图标列宽为零），
        // macOS 改用系统状态图（绿=StatusAvailable、灰=StatusUnavailable），
        // Windows 无对应系统圆点图，保留自绘位图。建项传入后 append 完成再
        // set 一次（走活 NSMenuItem/HMENU 更新路径），双保险防建时路径丢失。
        let dot = core_dot(st.core_running);
        #[cfg(target_os = "macos")]
        let core_item = {
            let native = match dot {
                CoreDot::Green => NativeIcon::StatusAvailable,
                CoreDot::Gray => NativeIcon::StatusUnavailable,
            };
            let item = IconMenuItem::with_id_and_native_icon(&ids.core, "核心", en.core, Some(native.clone()), None);
            let _ = menu.append(&item);
            item.set_native_icon(Some(native));
            item
        };
        #[cfg(target_os = "windows")]
        let core_item = {
            let icon = MenuIcon::from_rgba(core_dot_icon_rgba(st.core_running), CORE_DOT_ICON_SIZE, CORE_DOT_ICON_SIZE).ok();
            let item = IconMenuItem::with_id(&ids.core, "核心", en.core, icon.clone(), None);
            let _ = menu.append(&item);
            item.set_icon(icon);
            item
        };
        log_menu_build(st.core_running, dot);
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
        set_core_dot(&handles.core, st.core_running);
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
    fn log_menu_build(core_running: bool, dot: CoreDot) {
        use std::io::Write;
        #[cfg(target_os = "macos")]
        let path_desc = match dot {
            CoreDot::Green => "macos-native:StatusAvailable",
            CoreDot::Gray => "macos-native:StatusUnavailable",
        };
        #[cfg(target_os = "windows")]
        let path_desc = match dot {
            CoreDot::Green => "windows-rgba:green",
            CoreDot::Gray => "windows-rgba:gray",
        };
        let line = format!(
            "menu-build version={} core_running={} dot={:?} icon={}\n",
            env!("CARGO_PKG_VERSION"),
            core_running,
            dot,
            path_desc
        );
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(data_dir().join("tray-menu.log")) {
            let _ = f.write_all(line.as_bytes());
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

    fn rebuild_menu(tray: &tray_icon::TrayIcon, snap: &Snapshot, ids: &mut Option<MenuIds>, handles: &mut Option<MenuHandles>) {
        let (menu, new_ids, new_handles) = build_menu(snap);
        tray.set_menu(Some(Box::new(menu)));
        *ids = Some(new_ids);
        *handles = new_handles;
    }

    pub fn run() {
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

        event_loop.run(move |_event, _, control_flow| {
            *control_flow = ControlFlow::WaitUntil(std::time::Instant::now() + Duration::from_millis(150));
            if quit_rx.try_recv().is_ok() {
                *control_flow = ControlFlow::Exit;
                return;
            }
            let now = start.elapsed().as_secs();
            // 1) 托盘图标事件先处理：macOS 上 Click Down 在菜单 tracking 开始前
            //    入队、事件循环在 tracking 期间仍运行，先排空它才能保证
            //    打开标记赶在同 tick 的快照重建之前生效。
            while let Ok(ev) = tray_rx.try_recv() {
                if let TrayIconEvent::Click { button, button_state: tray_icon::MouseButtonState::Down, .. } = ev {
                    // macOS 左右键都弹菜单；Windows 右键弹菜单、左键打开页面
                    #[cfg(target_os = "macos")]
                    let opens_menu = true;
                    #[cfg(target_os = "windows")]
                    let opens_menu = button == tray_icon::MouseButton::Right;
                    if opens_menu {
                        gate.on_menu_opened(now);
                        // 打开时顺带刷新一次：快照在打开期被门积压，
                        // 关闭后立即重建，下次打开即最新
                        let _ = cmd_tx.send(Cmd::Refresh);
                    }
                    #[cfg(target_os = "macos")]
                    let _ = button;
                }
                if let TrayIconEvent::Click { button: tray_icon::MouseButton::Left, button_state: tray_icon::MouseButtonState::Up, .. } = ev {
                    #[cfg(target_os = "windows")]
                    open_page();
                    #[cfg(not(target_os = "windows"))]
                    let _ = ev;
                }
            }
            // 2) 菜单选择事件：菜单随选择关闭，先放行积压的结构重建再派发动作
            while let Ok(ev) = menu_rx.try_recv() {
                if gate.on_menu_closed() {
                    if let Some(snap) = &last_snap {
                        rebuild_menu(&tray, snap, &mut ids, &mut handles);
                    }
                }
                let id = ev.id.as_ref();
                let Some(ids) = &ids else { continue };
                let last_status = last_snap.as_ref().and_then(|s| s.status.as_ref());
                if id == ids.open {
                    open_page();
                } else if id == ids.core {
                    if let Some(s) = last_status {
                        let _ = cmd_tx.send(Cmd::Core(!s.core_running));
                    }
                } else if id == ids.tun {
                    if let Some(s) = last_status {
                        // 模式单选（2.6.5）：点 TUN 切到 TUN（含抑制态开启、清抑制标记）；
                        // 已是 TUN 模式则无动作（守护侧同样按步序空转兜底）
                        if current_mode(s) != Some(TrayMode::Tun) {
                            let _ = cmd_tx.send(Cmd::Mode(TrayMode::Tun));
                        }
                    }
                } else if id == ids.sysproxy {
                    if let Some(s) = last_status {
                        // 点系统代理一键切过去（TUN 开着时守护先停 TUN 再开系统代理）
                        if current_mode(s) != Some(TrayMode::SysProxy) {
                            let _ = cmd_tx.send(Cmd::Mode(TrayMode::SysProxy));
                        }
                    }
                } else if id == ids.restart {
                    let _ = cmd_tx.send(Cmd::RestartDaemon);
                } else if id == ids.quit {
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
                let icon_state = snap.status.as_ref().map(|s| tray_icon_state(s.core_running, s.tun_state)).unwrap_or(TrayIconState::Gray);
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
                        rebuild_menu(&tray, snap, &mut ids, &mut handles);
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
                    rebuild_menu(&tray, snap, &mut ids, &mut handles);
                }
            }
        });
    }
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
pub fn run() {
    imp::run();
}
