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

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tao::dpi::{LogicalPosition, LogicalSize};
use tao::event_loop::EventLoopWindowTarget;
use tao::window::{Window, WindowBuilder, WindowId};
use wry::{WebContext, WebView, WebViewBuilder};

/// 主线程每 tick 处理的窗口动作
pub enum WindowTick {
    None,
    /// 加载页点了「用浏览器打开」：调用方走既有 open_page 路径，
    /// 并回 ack(false, "loading-page-browser")（3.0.5 M22④）
    OpenBrowser,
    /// 页面外链被拦截：调用方用系统浏览器逐个打开（窗口不被
    /// 带走）；一 tick 内多条外链全部交付，不再只留最后一个
    OpenExternal(Vec<String>),
    /// 窗口显示确认到期（3.0.5 M22④）：守护页已加载完成
    /// 或窗口可见满 8 秒兜底，调用方回 ack(true)
    AckShown,
}

pub struct AppWindow {
    window: Window,
    webview: WebView,
    /// WebContext 必须与 WebView 同寿（数据目录在此）
    _context: WebContext,
    /// 守护地址（共享格）：导航/页面加载回调与探活线程共读；
    /// 页面改口后窗口内跳新口经探活确认采纳新地址（3.0.5），
    /// 三处口径同步更新，不再各持一份旧地址
    base_url: Arc<std::sync::Mutex<String>>,
    /// 守护页已加载完成（3.0.5 M22④）：页面加载 Finished
    /// 且 URL 为守护源时置位，ack(true) 时机判定输入
    page_loaded: Arc<AtomicBool>,
    /// 待回的窗口显示确认（3.0.5 M22④）：show/raise 后置位，
    /// tick 按 ack_decision 到期交付 AckShown 后清除
    ack_pending: bool,
    /// 本轮确认周期窗口可见起始时刻（8 秒兜底计时）
    visible_since: Option<std::time::Instant>,
    /// 待交付的外链队列（3.0.5）：ack 优先交付时外链留队
    /// 下一 tick 全部交付，不丢不合并
    pending_externals: VecDeque<String>,
    loaded_real: bool,
    /// 上一 tick 的守护就绪状态：就绪上升沿触发真实页重载（D2）
    was_ready: bool,
    daemon_ready: Arc<AtomicBool>,
    /// macOS 内容进程被回收标记：tick 里按守护就绪状态重载/回加载页
    content_terminated: Arc<AtomicBool>,
    browser_requested: Arc<AtomicBool>,
    /// 页面右键「粘贴」经 ipc 请求原生剪贴板读（rc.2）：WKWebView/
    /// WebView2 的 clipboard.readText 无宿主授权大概率被拒，托盘
    /// 进程读系统剪贴板后经 evaluate_script 回填页面
    clipboard_requested: Arc<AtomicBool>,
    probe_stop: Arc<AtomicBool>,
    /// 导航拦截队列：外链交浏览器、同源新窗请求在本窗口加载
    nav_queue: Arc<std::sync::Mutex<Vec<NavAction>>>,
    /// 下载 started 阶段捕获的目标路径与开始时刻（macOS
    /// 完成回调不带路径；时刻供归并前过期清理，3.0.5）
    download_started: Arc<std::sync::Mutex<Vec<(String, PathBuf, u64)>>>,
    /// 下载完成事件队列：tick 里归并路径并 toast 真实落盘位置
    download_events: Arc<std::sync::Mutex<Vec<DownloadEvent>>>,
    /// macOS 应用菜单「退出 HapFQ」项 id（托盘侧据此走退出托盘语义；
    /// 预定义 quit 会直接 terminate 进程、被守护看护误判拉起）
    pub quit_id: String,
    /// 窗口记忆（3.0.0-rc.1）：数据目录与当前几何（非最大化矩形 +
    /// 最大化标记）；移动/缩放防抖落盘，隐藏时强制落盘
    data_dir: PathBuf,
    geometry: hapfq_core::tray::WindowGeometry,
    /// 已落盘几何（rc.3）：与当前几何相同则不重复写，建窗初始
    /// Moved/Resized 事件不会把保存值回写成钳制值覆盖
    persisted_geometry: hapfq_core::tray::WindowGeometry,
    /// 几何落盘节流（rc.3 leading+trailing 200ms）：首事件立即
    /// 写、后续合并、静默满窗 tick 写最终值（判定纯函数见
    /// hapfq_core::tray::GeometrySaveThrottle）
    geometry_throttle: hapfq_core::tray::GeometrySaveThrottle,
    /// 节流单调时钟起点
    created_at: std::time::Instant,
    /// 几何已变更未落盘（trailing 待写）
    geometry_dirty: bool,
    /// 窗口边框差（逻辑 px，rc.7）：建窗后、wry 换 contentView
    /// 前测得的 outer-inner（macOS 为标题栏高、Windows 为边框+
    /// 标题栏）。保存时现读 outer_size 减此差得内尺寸——macOS
    /// 上 wry setContentView 换掉 tao 的 ns_view 后 inner_size()
    /// 读已脱离窗口的旧 view 帧、恒为建窗尺寸（rc.5 真机：
    /// 位置在存、尺寸永远 1100×760），outer_size 读 NSWindow
    /// 帧实时值不受影响
    chrome_delta: (f64, f64),
    /// 最近一次几何变更来源（resize/move/hide/restart/quit），
    /// 落盘日志带 src 便于真机核对
    geometry_src: &'static str,
    /// 当前是否可见（3.0.0-rc.4 显隐决策输入）：show/hide 时
    /// 同步维护，不读 tao is_visible（最小化时各平台口径不一，
    /// 最小化窗口仍算「开着」，浏览器模式下要一并隐藏）
    visible: bool,
}

enum NavAction {
    External(String),
    LoadSame(String),
    /// 回环异端口导航（3.0.5）：可能是守护改口后的新地址，
    /// tick 探活确认是守护才采纳新口并在窗口内加载，
    /// 否则按外链交系统浏览器
    DaemonMove(String),
}

/// 当前 epoch 毫秒（下载条目时刻用）
fn epoch_ms_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// URL 的 host:port 段（改口采纳时拼新守护地址用）
fn url_host_port(url: &str) -> Option<String> {
    let rest = url.strip_prefix("http://").or_else(|| url.strip_prefix("https://"))?;
    let hp = rest.split('/').next()?;
    if hp.is_empty() {
        None
    } else {
        Some(hp.to_string())
    }
}

/// 原生下载事件（rc.5）：started 也入队，tick 里喂给页面下载
/// 提示状态机更新同一提示元素（目标路径文案），不再只有完成
/// 时另建一条 toast、把「正在下载」进度条悬空
enum DownloadEvent {
    Started { path: PathBuf },
    Completed { url: String, path: Option<PathBuf>, success: bool },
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
/// 是回环+实际端口（HAPFQ_TRAY_ADDR 口径），每轮从共享格现读
/// （改口采纳后探活自动跟新口）。3.0.5：结果经 ProbeDebounce
/// 去抖上报——单次失败不落 ready=false，连续 3 次失败才判定
/// 不可达，瞬时抖动不再触发页面重载。
fn spawn_probe(base_cell: Arc<std::sync::Mutex<String>>, ready: Arc<AtomicBool>, stop: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        let mut debounce = hapfq_core::tray::ProbeDebounce::new();
        while !stop.load(Ordering::SeqCst) {
            let addr = base_cell
                .lock()
                .map(|g| g.trim_start_matches("http://").trim_end_matches('/').to_string())
                .unwrap_or_default();
            ready.store(debounce.observe(probe_version(&addr)), Ordering::SeqCst);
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
        // 窗口记忆（3.0.0-rc.1）：读上次几何并钳回可见区（多屏拔掉
        // 后窗口不丢到屏外，钳制纯函数见 hapfq_core::tray）
        let monitors: Vec<(f64, f64, f64, f64)> = target
            .available_monitors()
            .map(|m| {
                let scale = m.scale_factor();
                let pos = m.position();
                let size = m.size();
                (pos.x as f64 / scale, pos.y as f64 / scale, size.width as f64 / scale, size.height as f64 / scale)
            })
            .collect();
        let geometry_path = data_dir.join("webview").join("window.json");
        let saved: Option<hapfq_core::tray::WindowGeometry> = std::fs::read_to_string(&geometry_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok());
        let geometry_file_exists = geometry_path.exists();
        let geometry = hapfq_core::tray::clamp_window_geometry(saved, &monitors);
        // 建窗落盘规则（rc.3）：window.json 不存在时写默认（钳制后）
        // 几何；存在则只读不回写，防建窗把用户保存的几何覆盖成
        // 默认值。实际写盘在结构体建成后由 write_geometry 统一做
        // （原子写+日志），这里只记是否需要补写默认
        // 建窗先隐藏（alpha.3 D1）：tao 默认 visible+focused 会在应用
        // 仍是 Accessory 时就 orderFront，首次打开可能不置前；显示
        // 由 show_app_window 先切 Regular 再 show() 统一处理
        // 标题栏（rc.8）：Windows 清标题文字（页面内已有品牌头，
        // 标题栏左上角图标+文字重复，真机红框要求去除），
        // macOS 保持居中标题；判定见核心纯函数
        let titlebar = hapfq_core::tray::window_titlebar_config(cfg!(target_os = "windows"));
        let window = WindowBuilder::new()
            .with_title(titlebar.title)
            .with_inner_size(LogicalSize::new(geometry.width, geometry.height))
            .with_min_inner_size(LogicalSize::new(hapfq_core::tray::WINDOW_MIN_WIDTH, hapfq_core::tray::WINDOW_MIN_HEIGHT))
            .with_position(LogicalPosition::new(geometry.x, geometry.y))
            .with_visible(false)
            .build(target)
            .map_err(|e| format!("窗口创建失败: {e}"))?;
        // 边框差（rc.7）：必须在 wry 建 webview（setContentView
        // 换掉 tao 的 ns_view）之前测，此时 inner_size 还是真
        // 内容区尺寸；之后 macOS inner_size 恒为建窗值不可用，
        // 保存改现读 outer_size 减此差。测不到（尺寸为零）回
        // (0,0)，保存退化为外框尺寸、仅差一个标题栏高
        let chrome_delta = {
            let scale = window.scale_factor();
            let outer = window.outer_size();
            let inner = window.inner_size();
            if scale > 0.0 && inner.width > 0 && inner.height > 0 {
                (
                    (outer.width as f64 - inner.width as f64) / scale,
                    (outer.height as f64 - inner.height as f64) / scale,
                )
            } else {
                (0.0, 0.0)
            }
        };
        if geometry.maximized {
            window.set_maximized(true);
        }
        // Windows 标题栏图标隐藏（rc.9）：WS_EX_DLGMODALFRAME
        // 扩展样式隐藏标题栏图标（系统原生方式），并显式
        // WM_SETICON ICON_BIG/ICON_SMALL 设 exe 资源 FQ 图标
        // 保证任务栏/Alt-Tab 显示 FQ（rc.8 的 1×1 透明图标
        // 掩码全 0，真机渲染黑块且任务栏全黑，作废）。样式法
        // 代价：标题栏系统菜单（Alt+Space）随图标隐藏，日志
        // 注明；按钮/拖拽/双击最大化不变。失败只留痕不阻塞
        // 建窗（退化为默认图标显示）
        #[cfg(target_os = "windows")]
        if titlebar.icon_strategy == hapfq_core::tray::TitlebarIconStrategy::HideIconStyle {
            if hide_titlebar_icon(&window) {
                log_window_line(data_dir, "titlebar-icon-hidden style=dlgmodalframe sysmenu=off");
            } else {
                log_window_line(data_dir, "titlebar-icon-hide-failed");
            }
        }
        let webview_dir: PathBuf = data_dir.join("webview");
        if let Err(e) = std::fs::create_dir_all(&webview_dir) {
            // macOS 该目录实际未被 WKWebView 使用，失败只留痕不阻塞建窗；
            // Windows WebContext 后续失败仍会走创建失败回退浏览器
            log_window_line(data_dir, &format!("webview-dir-failed {e}"));
        }
        let mut context = WebContext::new(Some(webview_dir));
        let browser_requested = Arc::new(AtomicBool::new(false));
        let ipc_flag = browser_requested.clone();
        let clipboard_requested = Arc::new(AtomicBool::new(false));
        let ipc_clip = clipboard_requested.clone();
        // 守护地址共享格（3.0.5）：导航/页面加载回调与探活
        // 线程共读，改口采纳后统一更新
        let base_cell: Arc<std::sync::Mutex<String>> = Arc::new(std::sync::Mutex::new(base_url.to_string()));
        // 页面加载完成标记（3.0.5 M22④）：Finished 且守护源
        // 才置位，ack(true) 时机判定输入
        let page_loaded = Arc::new(AtomicBool::new(false));
        let pl_flag = page_loaded.clone();
        let pl_base = base_cell.clone();
        // 导航拦截（alpha.2）：窗口只承载守护页面；外链交系统浏览器，
        // 同源 target=_blank 在本窗口加载——窗口无前进/后退，外链
        // 带走即困死（判定纯函数见 hapfq_core::tray::webview_nav_decision）。
        // 回环异端口（守护改口候选，3.0.5）入队 DaemonMove，
        // tick 探活确认后采纳新口在窗口内加载
        let nav_queue: Arc<std::sync::Mutex<Vec<NavAction>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
        let nav_q = nav_queue.clone();
        let nav_base = base_cell.clone();
        let newwin_q = nav_queue.clone();
        let newwin_base = base_cell.clone();
        // 下载回调（alpha.3 D5）：started 捕获目标路径（macOS 完成
        // 回调不带路径），completed 只入队，tick 里归并路径后才
        // toast 真实落盘位置——不再静默落盘、完成前抢报成功
        let download_started: Arc<std::sync::Mutex<Vec<(String, PathBuf, u64)>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
        let download_events: Arc<std::sync::Mutex<Vec<DownloadEvent>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
        let dl_started = download_started.clone();
        let dl_events = download_events.clone();
        let dl_events_started = download_events.clone();
        // macOS 内容进程被回收标记（alpha.3 D2）：tick 里重载/回加载页
        let content_terminated = Arc::new(AtomicBool::new(false));
        let content_flag = content_terminated.clone();
        let builder = WebViewBuilder::new_with_web_context(&mut context)
            // 严格互斥标记（3.0.3）：专属 UA 后缀，主文档与子资源
            // 请求都带；守护据此判定应用窗口来源（判定见核心
            // hapfq_core::tray::has_app_marker）。wry 无法给主请求
            // 加自定义头，UA 后缀是等价的注入路径。
            .with_user_agent(hapfq_core::tray::APP_WINDOW_USER_AGENT)
            .with_html(loading_html())
            // 页面加载事件（3.0.5 M22④）：守护源 Finished 才算
            // 守护页真正显示（ack 时机）；守护源/本地加载页开始
            // 加载时清标记，重载期间 ack 等新一轮 Finished
            .with_on_page_load_handler(move |event, url| {
                let base = pl_base.lock().map(|g| g.clone()).unwrap_or_default();
                match event {
                    wry::PageLoadEvent::Finished => {
                        if hapfq_core::tray::daemon_origin_matches(&url, &base) {
                            pl_flag.store(true, Ordering::SeqCst);
                        }
                    }
                    wry::PageLoadEvent::Started => {
                        if hapfq_core::tray::daemon_origin_matches(&url, &base) || url.starts_with("about:") || url.starts_with("data:") {
                            pl_flag.store(false, Ordering::SeqCst);
                        }
                    }
                }
            })
            .with_download_started_handler(move |url, path| {
                if let Ok(mut v) = dl_started.lock() {
                    let now = epoch_ms_now();
                    v.push((url.clone(), path.clone(), now));
                    hapfq_core::tray::prune_download_started(&mut v, now);
                }
                if let Ok(mut v) = dl_events_started.lock() {
                    v.push(DownloadEvent::Started { path: path.clone() });
                }
                true
            })
            .with_download_completed_handler(move |url, path, success| {
                if let Ok(mut v) = dl_events.lock() {
                    v.push(DownloadEvent::Completed { url, path, success });
                }
            })
            .with_ipc_handler(move |req| {
                if req.body() == "open-browser" {
                    ipc_flag.store(true, Ordering::SeqCst);
                } else if req.body() == "clipboard-read" {
                    ipc_clip.store(true, Ordering::SeqCst);
                }
            })
            .with_navigation_handler(move |url| {
                let base = nav_base.lock().map(|g| g.clone()).unwrap_or_default();
                match hapfq_core::tray::webview_nav_decision(&url, &base) {
                    hapfq_core::tray::NavDecision::Allow => true,
                    hapfq_core::tray::NavDecision::External => {
                        if let Ok(mut q) = nav_q.lock() {
                            if hapfq_core::tray::loopback_daemon_move_candidate(&url, &base) {
                                q.push(NavAction::DaemonMove(url));
                            } else {
                                q.push(NavAction::External(url));
                            }
                        }
                        false
                    }
                }
            })
            .with_new_window_req_handler(move |url, _features| {
                let base = newwin_base.lock().map(|g| g.clone()).unwrap_or_default();
                let action = match hapfq_core::tray::webview_nav_decision(&url, &base) {
                    hapfq_core::tray::NavDecision::Allow => NavAction::LoadSame(url),
                    hapfq_core::tray::NavDecision::External => {
                        if hapfq_core::tray::loopback_daemon_move_candidate(&url, &base) {
                            NavAction::DaemonMove(url)
                        } else {
                            NavAction::External(url)
                        }
                    }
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
        spawn_probe(base_cell.clone(), daemon_ready.clone(), probe_stop.clone());
        let mut app_window = Self {
            window,
            webview,
            _context: context,
            base_url: base_cell,
            page_loaded,
            ack_pending: false,
            visible_since: None,
            pending_externals: VecDeque::new(),
            loaded_real: false,
            was_ready: false,
            daemon_ready,
            content_terminated,
            browser_requested,
            clipboard_requested,
            probe_stop,
            nav_queue,
            download_started,
            download_events,
            quit_id,
            data_dir: data_dir.to_path_buf(),
            geometry,
            persisted_geometry: geometry,
            geometry_throttle: hapfq_core::tray::GeometrySaveThrottle::new(),
            created_at: std::time::Instant::now(),
            geometry_dirty: false,
            chrome_delta,
            geometry_src: "create",
            visible: false,
        };
        if !geometry_file_exists {
            app_window.write_geometry("create");
        }
        Ok(app_window)
    }

    pub fn window_id(&self) -> WindowId {
        self.window.id()
    }

    /// 当前守护地址（共享格现读，改口采纳后为新地址）
    fn base_url(&self) -> String {
        self.base_url.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// 开启一轮窗口显示确认（3.0.5 M22④）：ack(true) 不再
    /// 显示当刻立即发，等守护页加载完成或可见满 8 秒由
    /// tick 交付 AckShown。上一轮确认未交付时保留原可见
    /// 起始时刻（窗口连续可见，兜底计时不重置）。
    fn begin_ack_cycle(&mut self) {
        if !self.ack_pending {
            self.visible_since = Some(std::time::Instant::now());
        }
        self.ack_pending = true;
    }

    /// 显示窗口并强带前，返回带前是否成功（Windows 前台
    /// 锁定抢不过时 false，托盘日志 ok= 留痕）。
    pub fn show(&mut self) -> bool {
        // 最小化窗口先 deminiaturize（alpha.3 D1）：tao set_focus 对
        // miniaturized 窗口跳过激活、set_visible 不保证恢复，黄点
        // 最小化后托盘打开必须显式取消最小化再显示聚焦
        if self.window.is_minimized() {
            self.window.set_minimized(false);
        }
        self.window.set_visible(true);
        let ok = self.raise_to_front();
        self.visible = true;
        self.begin_ack_cycle();
        ok
    }

    /// 已可见窗口强制带前（3.0.1）：窗口开着但被其他应用埋住
    /// （或最小化）时，打开页面走此路径——先 set_visible(true)
    /// 兜底（窗口可能被系统/其他路径隐藏而 visible 标记未
    /// 同步，3.0.5），再取消最小化后强带前，不得因「已可见」
    /// 短路。判定见核心纯函数
    /// hapfq_core::tray::window_open_action（Visible→Raise）。
    /// 返回带前是否成功。
    pub fn raise(&mut self) -> bool {
        if self.window.is_minimized() {
            self.window.set_minimized(false);
        }
        self.window.set_visible(true);
        let ok = self.raise_to_front();
        self.visible = true;
        self.begin_ack_cycle();
        ok
    }

    /// 强带前（3.0.1）：show 与 raise 共用。macOS：进程全程
    /// Accessory（裸二进制切 Regular 会在 Dock 出通用 exec
    /// 图标，rc.6 定版），靠 activateIgnoringOtherApps 激活
    /// 应用，再对 NSWindow orderFrontRegardless +
    /// makeKeyAndOrderFront 把窗口带到最前并获焦——3.0.0 只
    /// 激活应用 + tao set_focus，被其他程序埋住的窗口带不
    /// 回来（真机 2026-12-21：开多个程序后窗口沉底、Cmd+Tab
    /// 也找不到，Accessory 应用本就不进 Cmd+Tab，托盘打开
    /// 页面是唯一找回入口）；顺带重申 activationPolicy=
    /// accessory（原始值 1）防任何路径把策略切回 Regular。
    /// Windows：AttachThreadInput 兜底 SetForegroundWindow
    /// （同路径核对：tao set_focus 对已被埋住的窗口同样不
    /// 保证抢前台）。返回是否真正抢到前台（3.0.5：Windows
    /// 以 GetForegroundWindow 核对，失败闪任务栏；macOS
    /// orderFrontRegardless 无前台锁定问题，恒 true）。
    fn raise_to_front(&mut self) -> bool {
        #[cfg(target_os = "macos")]
        {
            use tao::platform::macos::WindowExtMacOS;
            if let Some(mtm) = objc2::MainThreadMarker::new() {
                let app = objc2_app_kit::NSApplication::sharedApplication(mtm);
                let _: () = unsafe { objc2::msg_send![&*app, setActivationPolicy: 1isize] };
                let _: () = unsafe { objc2::msg_send![&*app, activateIgnoringOtherApps: true] };
            }
            let ns_win = self.window.ns_window() as *mut objc2::runtime::AnyObject;
            if !ns_win.is_null() {
                let _: () = unsafe { objc2::msg_send![&*ns_win, orderFrontRegardless] };
                let _: () = unsafe { objc2::msg_send![&*ns_win, makeKeyAndOrderFront: std::ptr::null_mut::<objc2::runtime::AnyObject>()] };
            }
        }
        #[cfg(target_os = "windows")]
        let ok = raise_foreground_windows(&self.window);
        #[cfg(not(target_os = "windows"))]
        let ok = true;
        self.window.set_focus();
        let _ = self.webview.focus();
        ok
    }

    pub fn hide(&mut self) {
        self.window.set_visible(false);
        self.visible = false;
        // 隐藏后本轮显示确认作废（3.0.5）：窗口已不在屏上，
        // 不再补发 ack(true)；浏览器模式切换的 ack(false)
        // 由托盘侧动作执行路径另行回
        self.ack_pending = false;
        self.visible_since = None;
    }

    /// 当前是否可见（3.0.0-rc.4）：托盘显隐决策的窗口状态输入
    pub fn is_visible(&self) -> bool {
        self.visible
    }

    fn geometry_now_ms(&self) -> u64 {
        self.created_at.elapsed().as_millis() as u64
    }

    /// 窗口移动/缩放事件（窗口记忆）：更新几何并即时节流落盘
    /// （rc.3 leading+trailing 200ms：首事件立即写、后续合并、
    /// 静默满窗 tick 写最终值，拖完 200ms 内最终几何已落盘）。
    /// 几何与已落盘值相同（建窗初始事件）不写。最大化时只记
    /// 标记、保留上次非最大化矩形，取消最大化后回到原位置尺寸。
    pub fn on_geometry_changed(&mut self, src: &'static str) {
        self.geometry_src = src;
        self.refresh_geometry();
        if self.geometry == self.persisted_geometry {
            self.geometry_dirty = false;
            return;
        }
        self.geometry_dirty = true;
        let now_ms = self.geometry_now_ms();
        if self.geometry_throttle.on_event(now_ms) == hapfq_core::tray::GeometrySaveAction::WriteNow {
            self.write_geometry(src);
        }
    }

    /// 立即落盘窗口几何（隐藏/关窗/重启守护/退出托盘前调用）：
    /// 同步现读当前尺寸位置后写盘，不依赖节流与 tick——守护
    /// 重启会杀旧托盘进程，重启请求发出前必须已落盘（rc.3）。
    pub fn save_geometry_now(&mut self, src: &'static str) {
        self.geometry_src = src;
        self.refresh_geometry();
        if self.geometry != self.persisted_geometry || self.geometry_dirty {
            self.write_geometry(src);
        }
    }

    /// 现读窗口矩形并合并（rc.7）：Resized/Moved 事件只作触发，
    /// 尺寸位置一律从窗口句柄现读 outer_size/outer_position
    /// （NSWindow/窗口帧实时值），不读 inner_size——macOS 上
    /// wry setContentView 换掉 tao 的 ns_view 后 inner_size 读
    /// 已脱离窗口的旧 view 帧、恒为建窗尺寸（rc.5 真机：位置
    /// 在存、尺寸永远 1100×760）。内尺寸 = outer 减建窗时测
    /// 得的边框差；maximized/minimized 现读判定，合并规则见
    /// hapfq_core::tray::merge_window_geometry（最小化不写、
    /// 最大化保留正常矩形，rc.2 的 Windows 最小化防护由此
    /// 覆盖：最小化时合并直接返回现值）。
    fn refresh_geometry(&mut self) {
        let minimized = self.window.is_minimized();
        // 全屏按最大化同路处理（3.0.5）：macOS 全屏矩形是
        // 整屏尺寸，tao is_maximized 不报全屏，不拦截会把
        // 全屏矩形写成正常矩形、退出全屏后窗口尺寸记忆被污染
        let maximized = self.window.is_maximized() || macos_window_fullscreen(&self.window);
        let live = if minimized || maximized {
            None
        } else {
            let scale = self.window.scale_factor();
            let outer = self.window.outer_size();
            if scale > 0.0 && outer.width > 0 && outer.height > 0 {
                self.window.outer_position().ok().map(|pos| hapfq_core::tray::LiveWindowRect {
                    x: pos.x as f64 / scale,
                    y: pos.y as f64 / scale,
                    width: outer.width as f64 / scale - self.chrome_delta.0,
                    height: outer.height as f64 / scale - self.chrome_delta.1,
                })
            } else {
                None
            }
        };
        self.geometry = hapfq_core::tray::merge_window_geometry(self.geometry, live, maximized, minimized);
    }

    fn write_geometry(&mut self, src: &'static str) {
        let dir = self.data_dir.join("webview");
        let _ = std::fs::create_dir_all(&dir);
        let tmp = dir.join("window.json.tmp-hapfq");
        // 原子写：临时文件 + rename，托盘被杀在写盘中途也不
        // 留半截 window.json。写失败登记节流 pending（3.0.5
        // mark_failed），tick 静默满窗后重试，不再静默丢几何
        let written = serde_json::to_string(&self.geometry)
            .map(|text| std::fs::write(&tmp, text).is_ok() && std::fs::rename(&tmp, dir.join("window.json")).is_ok())
            .unwrap_or(false);
        if written {
            {
                self.geometry_dirty = false;
                self.persisted_geometry = self.geometry;
                let now_ms = self.geometry_now_ms();
                self.geometry_throttle.mark_written(now_ms);
                // 日志带来源与现读外框值（rc.7）：真机拉大后看
                // src=resize 行的 w/h 是否已变、outer 是否同步变
                let scale = self.window.scale_factor();
                let outer = self.window.outer_size();
                let (outer_w, outer_h) = if scale > 0.0 {
                    (outer.width as f64 / scale, outer.height as f64 / scale)
                } else {
                    (0.0, 0.0)
                };
                log_window_line(
                    &self.data_dir,
                    &format!(
                        "geometry saved src={} w={:.0} h={:.0} x={:.0} y={:.0} maximized={} outer_w={:.0} outer_h={:.0}",
                        src, self.geometry.width, self.geometry.height, self.geometry.x, self.geometry.y, self.geometry.maximized, outer_w, outer_h
                    ),
                );
            }
        } else {
            self.geometry_throttle.mark_failed();
            self.geometry_dirty = true;
        }
    }

    /// 主线程每 tick 调用：按探活就绪状态与内容进程回收标记做
    /// 导航恢复（判定见 hapfq_core::tray::webview_recovery）；下载
    /// 完成事件归并落盘路径后 toast；加载页浏览器按钮转交调用方
    /// 走既有 open_page 路径。
    pub fn tick(&mut self) -> WindowTick {
        let ready = self.daemon_ready.load(Ordering::SeqCst);
        let terminated = self.content_terminated.swap(false, Ordering::SeqCst);
        let real_url = format!("{}/", self.base_url().trim_end_matches('/'));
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
                self.page_loaded.store(false, Ordering::SeqCst);
            }
            hapfq_core::tray::WebviewRecovery::None => {}
        }
        self.was_ready = ready;
        // 下载事件（rc.5）：started 把目标路径喂给页面状态机更新
        // 同一提示元素；completed 归并路径后在同一元素上报完成/
        // 失败并自动消失——不再另建 toast 把「正在下载」悬空
        let events: Vec<DownloadEvent> = self.download_events.lock().map(|mut v| v.drain(..).collect()).unwrap_or_default();
        for ev in events {
            let script = match ev {
                DownloadEvent::Started { path, .. } => hapfq_core::tray::download_event_script("progress", path.to_str()),
                DownloadEvent::Completed { url, path, success } => {
                    let resolved = self
                        .download_started
                        .lock()
                        .ok()
                        .and_then(|mut started| hapfq_core::tray::resolve_download_path(&mut started, &url, path, epoch_ms_now()));
                    if success {
                        hapfq_core::tray::download_event_script("done", resolved.as_deref().and_then(|p| p.to_str()))
                    } else {
                        hapfq_core::tray::download_event_script("failed", None)
                    }
                }
            };
            let _ = self.webview.evaluate_script(&script);
        }
        // 几何 trailing flush（rc.3）：节流窗内合并的最后一段拖动
        // 在静默满 200ms 后由 tick 写最终值（判定见节流状态机）
        if self.geometry_dirty && self.geometry_throttle.on_tick(self.geometry_now_ms()) {
            let src = self.geometry_src;
            self.write_geometry(src);
        }
        // 原生剪贴板粘贴（rc.2）：页面右键「粘贴」经 ipc 请求，
        // 托盘进程读系统剪贴板文本回填页面 __hapfqPaste；读不到
        // （空/非文本）回空串，页面据此提示
        if self.clipboard_requested.swap(false, Ordering::SeqCst) {
            let text = read_native_clipboard_text().unwrap_or_default();
            let script = hapfq_core::tray::paste_text_script(&text);
            let _ = self.webview.evaluate_script(&script);
        }
        if self.browser_requested.swap(false, Ordering::SeqCst) {
            // 加载页选浏览器（3.0.5 M22④）：本轮显示确认作废，
            // 托盘侧回 ack(false, "loading-page-browser") 并开浏览器
            self.ack_pending = false;
            self.visible_since = None;
            return WindowTick::OpenBrowser;
        }
        // 导航队列（3.0.5）：外链全部入队逐个交付（不再只留
        // 最后一个）；改口候选探活确认后采纳新守护地址
        let nav_actions: Vec<NavAction> = self.nav_queue.lock().map(|mut q| q.drain(..).collect()).unwrap_or_default();
        for action in nav_actions {
            match action {
                NavAction::LoadSame(url) => {
                    let _ = self.webview.load_url(&url);
                }
                NavAction::External(url) => {
                    self.pending_externals.push_back(url);
                }
                NavAction::DaemonMove(url) => {
                    self.handle_daemon_move(url);
                }
            }
        }
        // 显示确认到期（3.0.5 M22④）：守护页加载完成或可见
        // 满 8 秒兜底才回 ack(true)；优先于外链交付（桌面
        // 入口等确认有 8 秒时限），外链留队下一 tick
        if self.ack_pending && self.visible {
            let visible_ms = self.visible_since.map(|t| t.elapsed().as_millis() as u64).unwrap_or(0);
            if hapfq_core::tray::ack_decision(self.page_loaded.load(Ordering::SeqCst), visible_ms) {
                self.ack_pending = false;
                self.visible_since = None;
                return WindowTick::AckShown;
            }
        }
        if !self.pending_externals.is_empty() {
            let urls: Vec<String> = self.pending_externals.drain(..).collect();
            return WindowTick::OpenExternal(urls);
        }
        WindowTick::None
    }

    /// 守护改口采纳（3.0.5）：回环异端口导航先探活新地址
    /// /api/version，确认是守护才把共享格切到新地址并在
    /// 窗口内加载（探活线程随共享格自动跟新口）；探活失败
    /// 按外链交系统浏览器，与旧行为一致。探活在主线程同步
    /// 执行（连接拒绝通常立即返回；改口是低频路径）。
    fn handle_daemon_move(&mut self, url: String) {
        let Some(host_port) = url_host_port(&url) else {
            self.pending_externals.push_back(url);
            return;
        };
        if !probe_version(&host_port) {
            self.pending_externals.push_back(url);
            return;
        }
        let new_base = format!("http://{host_port}");
        if let Ok(mut g) = self.base_url.lock() {
            *g = new_base.clone();
        }
        log_window_line(&self.data_dir, &format!("daemon-moved base={new_base}"));
        self.page_loaded.store(false, Ordering::SeqCst);
        if self.webview.load_url(&url).is_ok() {
            self.loaded_real = true;
        } else {
            // 加载发起失败：回未加载态，探活就绪上升沿重试
            self.loaded_real = false;
            self.was_ready = false;
        }
    }
}

/// macOS 窗口是否全屏（3.0.5）：NSWindow styleMask 的
/// fullScreen 位（1<<14）。全屏时几何按最大化同路处理，
/// 不把整屏矩形写成正常矩形。
#[cfg(target_os = "macos")]
fn macos_window_fullscreen(window: &Window) -> bool {
    use tao::platform::macos::WindowExtMacOS;
    let ns_win = window.ns_window() as *mut objc2::runtime::AnyObject;
    if ns_win.is_null() {
        return false;
    }
    let mask: usize = unsafe { objc2::msg_send![&*ns_win, styleMask] };
    mask & (1usize << 14) != 0
}

#[cfg(not(target_os = "macos"))]
fn macos_window_fullscreen(_window: &Window) -> bool {
    false
}

/// 读系统剪贴板文本（rc.2 原生粘贴）：macOS NSPasteboard /
/// Windows CF_UNICODETEXT。剪贴板无文本或读取失败返回 None，
/// 页面据此提示用 ⌘V/Ctrl+V。只读文本格式，不碰其它格式。
#[cfg(target_os = "macos")]
fn read_native_clipboard_text() -> Option<String> {
    use objc2_app_kit::{NSPasteboard, NSPasteboardTypeString};
    let pb = NSPasteboard::generalPasteboard();
    let s = pb.stringForType(unsafe { NSPasteboardTypeString })?;
    Some(s.to_string())
}

/// Windows 标题栏图标隐藏（rc.9）：给窗口加 WS_EX_DLGMODALFRAME
/// 扩展样式——对话框式边框不绘制标题栏图标（系统原生隐藏
/// 方式，不用假图标；rc.8 的 1×1 透明图标 AND 掩码全 0=
/// 不透明，真机左上角渲染黑块、任务栏图标也被牵连全黑）。
/// 样式只影响图标与系统菜单：最小化/最大化/关闭按钮、拖拽、
/// 双击最大化由 WS_OVERLAPPEDWINDOW 决定、不变；系统菜单
/// （左上角点击/Alt+Space）随图标隐藏，调用方日志注明。
/// 任务栏/Alt-Tab 图标专项：显式 WM_SETICON ICON_BIG 与
/// ICON_SMALL 设 exe 资源 FQ 图标（winresource 内嵌 ID 1），
/// Windows 强带前（3.0.1）：已可见窗口被埋住时 tao set_focus
/// 不保证抢前台（前台锁定），AttachThreadInput 把当前线程
/// 输入队列临时并入前台线程后 SetForegroundWindow +
/// BringWindowToTop，用完立即分离；最小化先 SW_RESTORE。
/// 返回是否真正抢到前台（3.0.5）：SetForegroundWindow 后
/// GetForegroundWindow()==本 hwnd 才算成功；前台锁定抢
/// 不过时 FlashWindowEx 闪任务栏按钮提醒用户点它（窗口
/// 已在任务栏，闪烁是系统给的正道提示），并返回 false
/// 供托盘日志 ok=false 留痕。任一步失败不阻塞
/// （set_focus 仍在后面兜底）。
#[cfg(target_os = "windows")]
fn raise_foreground_windows(window: &Window) -> bool {
    use tao::platform::windows::WindowExtWindows;
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        BringWindowToTop, FlashWindowEx, GetForegroundWindow, GetWindowThreadProcessId, IsIconic, SetForegroundWindow, ShowWindow, FLASHWINFO, FLASHW_ALL, FLASHW_TIMERNOFG, SW_RESTORE,
    };
    let hwnd = window.hwnd() as HWND;
    if hwnd == 0 {
        return false;
    }
    unsafe {
        if IsIconic(hwnd) != 0 {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        }
        let fg = GetForegroundWindow();
        let fg_thread = if fg != 0 { GetWindowThreadProcessId(fg, std::ptr::null_mut()) } else { 0 };
        let cur_thread = GetCurrentThreadId();
        let attached = fg_thread != 0 && fg_thread != cur_thread && AttachThreadInput(cur_thread, fg_thread, 1) != 0;
        let _ = SetForegroundWindow(hwnd);
        let _ = BringWindowToTop(hwnd);
        if attached {
            let _ = AttachThreadInput(cur_thread, fg_thread, 0);
        }
        if GetForegroundWindow() == hwnd {
            return true;
        }
        let info = FLASHWINFO {
            cbSize: core::mem::size_of::<FLASHWINFO>() as u32,
            hwnd,
            dwFlags: FLASHW_ALL | FLASHW_TIMERNOFG,
            uCount: 3,
            dwTimeout: 0,
        };
        let _ = FlashWindowEx(&info);
        false
    }
}

/// 不依赖 shell 回退链（rc.8 任务栏全黑即回退取到黑小图标）。
/// 样式设置失败时备选：正确构造的透明小图标（32bpp DIB
/// alpha=0 + AND 掩码全 1）挂 ICON_SMALL，ICON_BIG 仍设 FQ。
/// 返回 true=标题栏图标已隐藏且大图标已设。HICON 与窗口
/// 同寿（进程级单窗口），不 DestroyIcon；LoadIcon 返回的
/// 资源图标为共享句柄、本就不该销毁。任一步失败返回
/// false，调用方留痕、退化为默认图标显示，不阻塞建窗。
#[cfg(target_os = "windows")]
fn hide_titlebar_icon(window: &Window) -> bool {
    use tao::platform::windows::WindowExtWindows;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, GetWindowLongPtrW, LoadIconW, LoadImageW, SendMessageW, SetWindowLongPtrW, SetWindowPos, GWL_EXSTYLE, ICON_BIG, ICON_SMALL, IMAGE_ICON, LR_DEFAULTCOLOR, SM_CXICON, SM_CXSMICON, SM_CYICON, SM_CYSMICON,
        SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, WM_SETICON, WS_EX_DLGMODALFRAME,
    };
    unsafe {
        let hwnd = window.hwnd() as HWND;
        if hwnd == 0 {
            return false;
        }
        // 任务栏/Alt-Tab 图标：显式设 exe 资源 FQ 图标
        // （winresource set_icon 内嵌资源 ID 1）。3.0.5：按
        // 系统度量取对应尺寸的图标分别设 ICON_BIG/ICON_SMALL
        // （LoadIconW 只给默认尺寸，高 DPI 下任务栏缩放发糊/
        // 取图回退链不可靠）；LoadImageW 取图失败的槽位回退
        // LoadIconW 路径。标题栏图标槽被样式隐藏后小图标不
        // 显示，任务栏在任何 DPI 下取到的都是 FQ、不会取到黑块
        let hinst = GetModuleHandleW(core::ptr::null());
        // MAKEINTRESOURCE(1)：winresource 内嵌图标资源 ID 1
        let load_sized = |cx: i32, cy: i32| -> isize {
            if hinst == 0 {
                return 0;
            }
            LoadImageW(hinst, 1 as *const u16, IMAGE_ICON, cx, cy, LR_DEFAULTCOLOR)
        };
        let metric = |idx: u32, fallback: i32| -> i32 {
            let v = GetSystemMetrics(idx);
            if v > 0 { v } else { fallback }
        };
        let mut big_icon = load_sized(metric(SM_CXICON, 32), metric(SM_CYICON, 32));
        let mut small_icon = load_sized(metric(SM_CXSMICON, 16), metric(SM_CYSMICON, 16));
        if big_icon == 0 || small_icon == 0 {
            let fq_icon = if hinst != 0 { LoadIconW(hinst, 1 as *const u16) } else { 0 };
            if big_icon == 0 {
                big_icon = fq_icon;
            }
            if small_icon == 0 {
                small_icon = fq_icon;
            }
        }
        let big_set = big_icon != 0;
        if big_set {
            let _ = SendMessageW(hwnd, WM_SETICON, ICON_BIG as WPARAM, big_icon as LPARAM);
        }
        // 3.0.20：ICON_SMALL 显式设 NULL。原先设 FQ 小图标会让
        // 标题栏图标槽重新显示（DLGMODALFRAME 隐藏被覆盖，
        // 真机截图左上角仍有图标）；任务栏/Alt-Tab 用 ICON_BIG
        let _ = small_icon;
        let _ = SendMessageW(hwnd, WM_SETICON, ICON_SMALL as WPARAM, 0);
        // 样式法：扩展样式加 WS_EX_DLGMODALFRAME 后强制重绘边框
        let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let _ = SetWindowLongPtrW(hwnd, GWL_EXSTYLE, ex | WS_EX_DLGMODALFRAME as isize);
        let style_applied = GetWindowLongPtrW(hwnd, GWL_EXSTYLE) & WS_EX_DLGMODALFRAME as isize != 0;
        if style_applied {
            let _ = SetWindowPos(hwnd, 0, 0, 0, 0, 0, SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
            return big_set;
        }
        // 备选：样式没生效时挂正确构造的透明小图标（掩码全 1）
        set_transparent_small_icon(hwnd) && big_set
    }
}

/// 备选透明小图标（rc.9）：16×16、32bpp DIB 颜色位图全像素
/// alpha=0 + 1bpp AND 掩码全 1（掩码位 1=透明，rc.8 掩码
/// 全 0 是黑块根因）。DIBSection 保证 alpha 通道真实保留
/// （CreateBitmap 的 DDB 不保证）。位图建图标后即可释放
/// （系统已拷贝）；HICON 与窗口同寿，不 DestroyIcon。
#[cfg(target_os = "windows")]
fn set_transparent_small_icon(hwnd: windows_sys::Win32::Foundation::HWND) -> bool {
    use windows_sys::Win32::Foundation::{LPARAM, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::{
        CreateBitmap, CreateDIBSection, DeleteObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HGDIOBJ,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{CreateIconIndirect, SendMessageW, ICONINFO, ICON_SMALL, WM_SETICON};
    unsafe {
        let mut info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: core::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: 16,
                biHeight: 16,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                biSizeImage: 0,
                biXPelsPerMeter: 0,
                biYPelsPerMeter: 0,
                biClrUsed: 0,
                biClrImportant: 0,
            },
            bmiColors: [windows_sys::Win32::Graphics::Gdi::RGBQUAD { rgbBlue: 0, rgbGreen: 0, rgbRed: 0, rgbReserved: 0 }],
        };
        let mut bits: *mut core::ffi::c_void = core::ptr::null_mut();
        let color = CreateDIBSection(0, &mut info, DIB_RGB_COLORS, &mut bits, 0, 0);
        if color == 0 || bits.is_null() {
            if color != 0 {
                let _ = DeleteObject(color as HGDIOBJ);
            }
            return false;
        }
        // 16×16×4 字节全 0：每像素 alpha=0（全透明）
        core::ptr::write_bytes(bits as *mut u8, 0, 16 * 16 * 4);
        // AND 掩码：16×16 1bpp，每行 2 字节、共 32 字节全 0xFF
        let mask_bits = [0xFFu8; 32];
        let mask = CreateBitmap(16, 16, 1, 1, mask_bits.as_ptr() as *const core::ffi::c_void);
        if mask == 0 {
            let _ = DeleteObject(color as HGDIOBJ);
            return false;
        }
        let icon_info = ICONINFO { fIcon: 1, xHotspot: 0, yHotspot: 0, hbmMask: mask, hbmColor: color };
        let icon = CreateIconIndirect(&icon_info);
        let _ = DeleteObject(color as HGDIOBJ);
        let _ = DeleteObject(mask as HGDIOBJ);
        if icon == 0 {
            return false;
        }
        let _ = SendMessageW(hwnd, WM_SETICON, ICON_SMALL as WPARAM, icon as LPARAM);
        true
    }
}

#[cfg(target_os = "windows")]
fn read_native_clipboard_text() -> Option<String> {
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::DataExchange::{CloseClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard};
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
    const CF_UNICODETEXT: u32 = 13;
    unsafe {
        if OpenClipboard(0) == 0 {
            return None;
        }
        let text = (|| {
            if IsClipboardFormatAvailable(CF_UNICODETEXT) == 0 {
                return None;
            }
            let handle = GetClipboardData(CF_UNICODETEXT) as HANDLE;
            if handle == 0 {
                return None;
            }
            let ptr = GlobalLock(handle) as *const u16;
            if ptr.is_null() {
                return None;
            }
            let units = GlobalSize(handle) / 2;
            let slice = std::slice::from_raw_parts(ptr, units);
            let end = slice.iter().position(|&c| c == 0).unwrap_or(units);
            let s = String::from_utf16_lossy(&slice[..end]);
            let _ = GlobalUnlock(handle);
            Some(s)
        })();
        let _ = CloseClipboard();
        text
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn read_native_clipboard_text() -> Option<String> {
    None
}
