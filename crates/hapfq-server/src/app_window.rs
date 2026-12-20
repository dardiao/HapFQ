//! 应用窗口（3.0.0-alpha，webview 方案 A）：wry 窗口内嵌托盘进程。
//!
//! 首次「打开页面」时懒创建 tao 窗口 + wry WebView，加载守护地址；
//! 关窗只隐藏不销毁，再开瞬间回来。登录态持久化：Windows WebView2
//! 数据目录在 `~/.hapfq/webview/`；macOS WKWebView 的 WebContext
//! 数据目录实际未被 wry 使用，登录态在系统默认 website data store
//! （~/Library/WebKit 下），重启后仍在（alpha.3 注释修正；
//! data_store_identifier 与 .app 打包一起留到 3.0.0 定）。守护未
//! 就绪时先显示本地加载页，探活线程持续轮询 /api/version，就绪
//! 上升沿跳/重载真实页面；加载页超时给「重试 / 用浏览器打开」
//! 按钮（浏览器走托盘既有 open_page 路径，经 IPC 回主线程执行）。
//! 导出下载由 wry 下载回调捕获落盘路径，完成后才 toast 真实路径。
//!
//! 平台：macOS WKWebView、Windows WebView2（系统运行时，不打包浏览器）。
//! 窗口创建失败由调用方回退浏览器并写日志，本模块只报 Err。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tao::dpi::LogicalSize;
use tao::event_loop::EventLoopWindowTarget;
use tao::window::{Window, WindowBuilder, WindowId};
use wry::{WebContext, WebView, WebViewBuilder};

/// 主线程每 tick 处理的窗口动作
pub enum WindowTick {
    None,
    /// 加载页点了「用浏览器打开」：调用方走既有 open_page 路径
    OpenBrowser,
    /// 页面外链被拦截：调用方用系统浏览器打开该 URL（窗口不被带走）
    OpenExternal(String),
}

pub struct AppWindow {
    window: Window,
    webview: WebView,
    /// WebContext 必须与 WebView 同寿（数据目录在此）
    _context: WebContext,
    base_url: String,
    loaded_real: bool,
    /// 上一 tick 的守护就绪状态：就绪上升沿触发真实页重载（D2）
    was_ready: bool,
    daemon_ready: Arc<AtomicBool>,
    /// macOS 内容进程被回收标记：tick 里按守护就绪状态重载/回加载页
    content_terminated: Arc<AtomicBool>,
    browser_requested: Arc<AtomicBool>,
    probe_stop: Arc<AtomicBool>,
    /// 导航拦截队列：外链交浏览器、同源新窗请求在本窗口加载
    nav_queue: Arc<std::sync::Mutex<Vec<NavAction>>>,
    /// 下载 started 阶段捕获的目标路径（macOS 完成回调不带路径）
    download_started: Arc<std::sync::Mutex<Vec<(String, PathBuf)>>>,
    /// 下载完成事件队列：tick 里归并路径并 toast 真实落盘位置
    download_events: Arc<std::sync::Mutex<Vec<DownloadEvent>>>,
    /// macOS 应用菜单「退出 HapFQ」项 id（托盘侧据此走退出托盘语义；
    /// 预定义 quit 会直接 terminate 进程、被守护看护误判拉起）
    pub quit_id: String,
}

enum NavAction {
    External(String),
    LoadSame(String),
}

struct DownloadEvent {
    url: String,
    path: Option<PathBuf>,
    success: bool,
}

/// 窗口侧诊断日志（与托盘菜单日志同文件）：本模块拿不到托盘侧
/// log_window，数据目录创建失败等窗口内事件直接追加同文件。
fn log_window_line(data_dir: &Path, line: &str) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(data_dir.join("tray-menu.log")) {
        let _ = writeln!(f, "window {line} pid={}", std::process::id());
    }
}

impl Drop for AppWindow {
    fn drop(&mut self) {
        self.probe_stop.store(true, Ordering::SeqCst);
    }
}

/// 守护未就绪加载页：纯本地 HTML（不依赖守护），15 秒未跳走显示
/// 「重试 / 用浏览器打开」；重试只重置计时（探活线程一直在跑），
/// 浏览器按钮经 IPC 通知主线程。真实页面跳转由 Rust 侧探活驱动，
/// 不靠页面跨源 fetch（守护无 CORS，跨源读不到响应）。
fn loading_html() -> String {
    r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>HapFQ</title>
<style>
  body { font-family: -apple-system, "PingFang SC", "Microsoft YaHei", sans-serif; background: #101418; color: #d7dde6; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; }
  .box { text-align: center; max-width: 420px; padding: 24px; }
  h1 { font-size: 20px; font-weight: 600; margin: 0 0 12px; }
  p { font-size: 14px; line-height: 1.7; color: #9aa7b5; margin: 0 0 20px; }
  .spin { width: 28px; height: 28px; margin: 0 auto 18px; border: 3px solid #2a333f; border-top-color: #4da3ff; border-radius: 50%; animation: r 0.9s linear infinite; }
  @keyframes r { to { transform: rotate(360deg); } }
  .btns { display: none; gap: 12px; justify-content: center; }
  button { font-size: 14px; padding: 8px 18px; border-radius: 8px; border: 1px solid #3a4656; background: #1b232e; color: #d7dde6; cursor: pointer; }
  button.primary { background: #1668d8; border-color: #1668d8; color: #fff; }
</style>
</head>
<body>
<div class="box">
  <div class="spin"></div>
  <h1>正在启动守护…</h1>
  <p id="hint">HapFQ 守护正在启动，页面马上就来。</p>
  <div class="btns" id="btns">
    <button class="primary" id="retry">重试</button>
    <button id="browser">用浏览器打开</button>
  </div>
</div>
<script>
  var timer = null;
  function arm() {
    document.getElementById('btns').style.display = 'none';
    document.getElementById('hint').textContent = 'HapFQ 守护正在启动，页面马上就来。';
    clearTimeout(timer);
    timer = setTimeout(function () {
      document.getElementById('hint').textContent = '守护启动较久。可以继续等，或改用浏览器打开。';
      document.getElementById('btns').style.display = 'flex';
    }, 15000);
  }
  document.getElementById('retry').addEventListener('click', function () {
    if (window.ipc) window.ipc.postMessage('probe');
    arm();
  });
  document.getElementById('browser').addEventListener('click', function () {
    if (window.ipc) window.ipc.postMessage('open-browser');
  });
  arm();
</script>
</body>
</html>"#
        .to_string()
}

/// 探活线程：持续轮询守护 /api/version 并上报就绪状态（alpha.3 改
/// 为不退出：守护加载途中死掉时就绪状态落回 false，恢复时主线程
/// 凭上升沿重载真实页面，不再永久停在 WebKit 错误页）。守护地址
/// 是回环+实际端口（HAPFQ_TRAY_ADDR 口径）。
fn spawn_probe(base_url: String, ready: Arc<AtomicBool>, stop: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        let addr = base_url.trim_start_matches("http://").trim_end_matches('/').to_string();
        while !stop.load(Ordering::SeqCst) {
            ready.store(probe_version(&addr), Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(500));
        }
    });
}

fn probe_version(addr: &str) -> bool {
    use std::io::{Read, Write};
    use std::net::ToSocketAddrs;
    let Some(sock) = addr.to_socket_addrs().ok().and_then(|mut it| it.next()) else { return false };
    let Ok(mut stream) = std::net::TcpStream::connect_timeout(&sock, Duration::from_secs(1)) else { return false };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let req = format!("GET /api/version HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = String::new();
    if stream.read_to_string(&mut buf).is_err() {
        return false;
    }
    buf.contains("\"version\"")
}

/// macOS 应用菜单：应用菜单（关于/隐藏/退出）+ 编辑菜单（⌘C/⌘V 进
/// webview 必需）。只在首次建窗时装一次；托盘状态菜单是独立的
/// NSStatusItem 菜单，不受影响。
#[cfg(target_os = "macos")]
fn install_app_menu() -> String {
    use tray_icon::menu::accelerator::Accelerator;
    use tray_icon::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};
    let menu = Menu::new();
    let app_menu = Submenu::new("HapFQ", true);
    let _ = app_menu.append(&PredefinedMenuItem::about(Some("关于 HapFQ"), None));
    let _ = app_menu.append(&PredefinedMenuItem::separator());
    let _ = app_menu.append(&PredefinedMenuItem::hide(Some("隐藏 HapFQ")));
    let _ = app_menu.append(&PredefinedMenuItem::hide_others(Some("隐藏其他")));
    let _ = app_menu.append(&PredefinedMenuItem::separator());
    // 退出走自定义项（托盘侧收到后按「退出托盘」语义关开关再退出）：
    // 预定义 quit 直接 terminate 进程，守护看护会把托盘误判拉起
    let quit_item = MenuItem::with_id("hapfq-app-quit", "退出 HapFQ", true, "CmdOrCtrl+Q".parse::<Accelerator>().ok());
    let quit_id = quit_item.id().as_ref().to_string();
    let _ = app_menu.append(&quit_item);
    let _ = menu.append(&app_menu);
    let edit_menu = Submenu::new("编辑", true);
    let _ = edit_menu.append(&PredefinedMenuItem::undo(Some("撤销")));
    let _ = edit_menu.append(&PredefinedMenuItem::redo(Some("重做")));
    let _ = edit_menu.append(&PredefinedMenuItem::separator());
    let _ = edit_menu.append(&PredefinedMenuItem::cut(Some("剪切")));
    let _ = edit_menu.append(&PredefinedMenuItem::copy(Some("复制")));
    let _ = edit_menu.append(&PredefinedMenuItem::paste(Some("粘贴")));
    let _ = edit_menu.append(&PredefinedMenuItem::select_all(Some("全选")));
    let _ = menu.append(&edit_menu);
    // 窗口菜单（alpha.3）：⌘W 关窗（走 CloseRequested=隐藏）、⌘M 最小化、
    // 缩放与全部置于顶层用预定义项，系统按 key window 分发
    let window_menu = Submenu::new("窗口", true);
    let _ = window_menu.append(&PredefinedMenuItem::minimize(Some("最小化")));
    let _ = window_menu.append(&PredefinedMenuItem::maximize(Some("缩放")));
    let _ = window_menu.append(&PredefinedMenuItem::separator());
    let _ = window_menu.append(&PredefinedMenuItem::bring_all_to_front(Some("全部置于顶层")));
    let _ = window_menu.append(&PredefinedMenuItem::separator());
    let _ = window_menu.append(&PredefinedMenuItem::close_window(Some("关闭窗口")));
    let _ = menu.append(&window_menu);
    menu.init_for_nsapp();
    // 菜单对象需与应用同寿：泄漏一份（进程级单例，只装一次）
    std::mem::forget(menu);
    quit_id
}

impl AppWindow {
    /// 创建窗口（主线程调用）：建窗 + webview（先加载页）+ 探活线程。
    /// 任一步失败返回 Err，调用方回退浏览器。
    pub fn create(target: &EventLoopWindowTarget<()>, base_url: &str, data_dir: &Path) -> Result<Self, String> {
        // 建窗先隐藏（alpha.3 D1）：tao 默认 visible+focused 会在应用
        // 仍是 Accessory 时就 orderFront，首次打开可能不置前；显示
        // 由 show_app_window 先切 Regular 再 show() 统一处理
        let window = WindowBuilder::new()
            .with_title("HapFQ")
            .with_inner_size(LogicalSize::new(1100.0, 760.0))
            .with_min_inner_size(LogicalSize::new(900.0, 600.0))
            .with_visible(false)
            .build(target)
            .map_err(|e| format!("窗口创建失败: {e}"))?;
        let webview_dir: PathBuf = data_dir.join("webview");
        if let Err(e) = std::fs::create_dir_all(&webview_dir) {
            // macOS 该目录实际未被 WKWebView 使用，失败只留痕不阻塞建窗；
            // Windows WebContext 后续失败仍会走创建失败回退浏览器
            log_window_line(data_dir, &format!("webview-dir-failed {e}"));
        }
        let mut context = WebContext::new(Some(webview_dir));
        let browser_requested = Arc::new(AtomicBool::new(false));
        let ipc_flag = browser_requested.clone();
        // 导航拦截（alpha.2）：窗口只承载守护页面；外链交系统浏览器，
        // 同源 target=_blank 在本窗口加载——窗口无前进/后退，外链
        // 带走即困死（判定纯函数见 hapfq_core::tray::webview_nav_decision）
        let nav_queue: Arc<std::sync::Mutex<Vec<NavAction>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
        let nav_q = nav_queue.clone();
        let nav_base = base_url.to_string();
        let newwin_q = nav_queue.clone();
        let newwin_base = base_url.to_string();
        // 下载回调（alpha.3 D5）：started 捕获目标路径（macOS 完成
        // 回调不带路径），completed 只入队，tick 里归并路径后才
        // toast 真实落盘位置——不再静默落盘、完成前抢报成功
        let download_started: Arc<std::sync::Mutex<Vec<(String, PathBuf)>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
        let download_events: Arc<std::sync::Mutex<Vec<DownloadEvent>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
        let dl_started = download_started.clone();
        let dl_events = download_events.clone();
        // macOS 内容进程被回收标记（alpha.3 D2）：tick 里重载/回加载页
        let content_terminated = Arc::new(AtomicBool::new(false));
        let content_flag = content_terminated.clone();
        let builder = WebViewBuilder::new_with_web_context(&mut context)
            .with_html(loading_html())
            .with_download_started_handler(move |url, path| {
                if let Ok(mut v) = dl_started.lock() {
                    v.push((url, path.clone()));
                }
                true
            })
            .with_download_completed_handler(move |url, path, success| {
                if let Ok(mut v) = dl_events.lock() {
                    v.push(DownloadEvent { url, path, success });
                }
            })
            .with_ipc_handler(move |req| {
                if req.body() == "open-browser" {
                    ipc_flag.store(true, Ordering::SeqCst);
                }
            })
            .with_navigation_handler(move |url| {
                match hapfq_core::tray::webview_nav_decision(&url, &nav_base) {
                    hapfq_core::tray::NavDecision::Allow => true,
                    hapfq_core::tray::NavDecision::External => {
                        if let Ok(mut q) = nav_q.lock() {
                            q.push(NavAction::External(url));
                        }
                        false
                    }
                }
            })
            .with_new_window_req_handler(move |url, _features| {
                let action = match hapfq_core::tray::webview_nav_decision(&url, &newwin_base) {
                    hapfq_core::tray::NavDecision::Allow => NavAction::LoadSame(url),
                    hapfq_core::tray::NavDecision::External => NavAction::External(url),
                };
                if let Ok(mut q) = newwin_q.lock() {
                    q.push(action);
                }
                wry::NewWindowResponse::Deny
            });
        #[cfg(target_os = "macos")]
        let builder = {
            use wry::WebViewBuilderExtDarwin;
            builder.with_on_web_content_process_terminate_handler(move || {
                content_flag.store(true, Ordering::SeqCst);
            })
        };
        #[cfg(not(target_os = "macos"))]
        let _ = &content_flag;
        let webview = builder
            .build(&window)
            .map_err(|e| format!("webview 创建失败: {e}"))?;
        #[cfg(target_os = "macos")]
        let quit_id = install_app_menu();
        #[cfg(not(target_os = "macos"))]
        let quit_id = String::new();
        let daemon_ready = Arc::new(AtomicBool::new(false));
        let probe_stop = Arc::new(AtomicBool::new(false));
        spawn_probe(base_url.to_string(), daemon_ready.clone(), probe_stop.clone());
        Ok(Self {
            window,
            webview,
            _context: context,
            base_url: base_url.to_string(),
            loaded_real: false,
            was_ready: false,
            daemon_ready,
            content_terminated,
            browser_requested,
            probe_stop,
            nav_queue,
            download_started,
            download_events,
            quit_id,
        })
    }

    pub fn window_id(&self) -> WindowId {
        self.window.id()
    }

    pub fn show(&self) {
        // 最小化窗口先 deminiaturize（alpha.3 D1）：tao set_focus 对
        // miniaturized 窗口跳过激活、set_visible 不保证恢复，黄点
        // 最小化后托盘打开必须显式取消最小化再显示聚焦
        if self.window.is_minimized() {
            self.window.set_minimized(false);
        }
        self.window.set_visible(true);
        self.window.set_focus();
        let _ = self.webview.focus();
    }

    pub fn hide(&self) {
        self.window.set_visible(false);
    }

    /// 主线程每 tick 调用：按探活就绪状态与内容进程回收标记做
    /// 导航恢复（判定见 hapfq_core::tray::webview_recovery）；下载
    /// 完成事件归并落盘路径后 toast；加载页浏览器按钮转交调用方
    /// 走既有 open_page 路径。
    pub fn tick(&mut self) -> WindowTick {
        let ready = self.daemon_ready.load(Ordering::SeqCst);
        let terminated = self.content_terminated.swap(false, Ordering::SeqCst);
        let real_url = format!("{}/", self.base_url.trim_end_matches('/'));
        match hapfq_core::tray::webview_recovery(self.was_ready, ready, self.loaded_real, terminated) {
            hapfq_core::tray::WebviewRecovery::LoadReal => {
                if self.webview.load_url(&real_url).is_ok() {
                    self.loaded_real = true;
                }
            }
            hapfq_core::tray::WebviewRecovery::ReloadReal => {
                if self.webview.reload().is_err() {
                    let _ = self.webview.load_url(&real_url);
                }
            }
            hapfq_core::tray::WebviewRecovery::ShowLoading => {
                let _ = self.webview.load_html(&loading_html());
                self.loaded_real = false;
            }
            hapfq_core::tray::WebviewRecovery::None => {}
        }
        self.was_ready = ready;
        // 下载完成：started 捕获路径与 completed 路径归并后才报成功
        let events: Vec<DownloadEvent> = self.download_events.lock().map(|mut v| v.drain(..).collect()).unwrap_or_default();
        for ev in events {
            let resolved = self
                .download_started
                .lock()
                .ok()
                .and_then(|mut started| hapfq_core::tray::resolve_download_path(&mut started, &ev.url, ev.path.clone()));
            let script = hapfq_core::tray::download_toast_script(resolved.as_deref().and_then(|p| p.to_str()), ev.success);
            let _ = self.webview.evaluate_script(&script);
        }
        if self.browser_requested.swap(false, Ordering::SeqCst) {
            return WindowTick::OpenBrowser;
        }
        let mut external: Option<String> = None;
        if let Ok(mut q) = self.nav_queue.lock() {
            for action in q.drain(..) {
                match action {
                    NavAction::LoadSame(url) => {
                        let _ = self.webview.load_url(&url);
                    }
                    NavAction::External(url) => {
                        external = Some(url);
                    }
                }
            }
        }
        if let Some(url) = external {
            return WindowTick::OpenExternal(url);
        }
        WindowTick::None
    }
}
