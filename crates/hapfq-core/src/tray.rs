//! 托盘快捷控制（2.6.0）：守护与托盘进程共用的状态类型与纯逻辑。
//! 守护经 /api/tray/* 提供状态与开关操作，托盘进程轮询渲染菜单与图标。

use serde::{Deserialize, Serialize};

/// TUN 状态（与页面状态栏 displayState 同口径同优先级）：
/// 关 / 运行中 / 恢复中（守护重启恢复进行中）/ 恢复重试中（看门狗退避重试）/
/// 待启动（偏好开但尚未运行、无恢复动作在进行）/ 已停（救援后自动恢复被抑制）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TunState {
    Off,
    Running,
    Restoring,
    Recovering,
    PendingStart,
    Suppressed,
}

impl TunState {
    /// 与页面 tun_display_state 逐项同判据（守护侧单测锁定两边映射一致）：
    /// 运行证据优先于一切（恢复动作未收尾但 TUN 已真运行即显示运行中，
    /// 不许久停恢复中）；恢复中只在恢复动作真实进行中出现，偏好开但
    /// 无恢复动作是待启动，不冒充恢复中（2.6.2 真机缺陷：链式模式下
    /// 托盘快照未查 helper，enabled&&!running 一律误判恢复中）。
    pub fn classify(installed: bool, running: bool, enabled: bool, restoring: bool, recovering: bool, suppressed: bool) -> Self {
        if !installed {
            TunState::Off
        } else if running {
            TunState::Running
        } else if suppressed && enabled {
            TunState::Suppressed
        } else if restoring {
            TunState::Restoring
        } else if recovering {
            TunState::Recovering
        } else if enabled {
            TunState::PendingStart
        } else {
            TunState::Off
        }
    }
}

/// TUN 有效开关（托盘勾选与切换共用）：抑制态下偏好虽开但实际已停，
/// 勾选应显示未开、点击应走开启（清抑制标记），不能按偏好反转成关闭。
pub fn tun_effective_on(enabled: bool, state: TunState) -> bool {
    enabled && state != TunState::Suppressed
}

/// 托盘图标状态：核心关=灰、核心开 TUN 关/待启动=蓝、TUN 恢复中/恢复重试中=黄、TUN 开=绿。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayIconState {
    Gray,
    Blue,
    Yellow,
    Green,
}

pub fn tray_icon_state(core_running: bool, tun: TunState) -> TrayIconState {
    if !core_running {
        return TrayIconState::Gray;
    }
    match tun {
        TunState::Running => TrayIconState::Green,
        TunState::Restoring | TunState::Recovering => TrayIconState::Yellow,
        // 已停（救援后）/待启动与关同色：核心开、TUN 未运行且无恢复动作在进行，不黄着假装恢复中
        TunState::Off | TunState::Suppressed | TunState::PendingStart => TrayIconState::Blue,
    }
}

/// 「核心」菜单项圆点图标边长（像素）：菜单图标槽约 16pt，32px 适配 Retina/高 DPI。
pub const CORE_DOT_ICON_SIZE: u32 = 32;

/// 「核心」菜单项圆点种类（纯判定，菜单构建层据此选图）：
/// 与托盘图标同状态同色（2.6.15 用户标注：圆点跟随托盘图标颜色，
/// Mac/Windows 一致）——灰=核心关、蓝=核心开 TUN 关、黄=TUN 恢复中、
/// 绿=核心+TUN 都开。两平台统一用 core_dot_icon_rgba 自绘位图
/// （macOS 系统状态图只有绿/灰且在 macOS 27 菜单里不渲染，已弃用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreDot {
    Gray,
    Blue,
    Yellow,
    Green,
}

pub fn core_dot(state: TrayIconState) -> CoreDot {
    match state {
        TrayIconState::Gray => CoreDot::Gray,
        TrayIconState::Blue => CoreDot::Blue,
        TrayIconState::Yellow => CoreDot::Yellow,
        TrayIconState::Green => CoreDot::Green,
    }
}

/// 圆点 RGB：取托盘图标资产（assets/tray-*.png）的主色，
/// 保证菜单圆点与菜单栏图标同色，深浅色菜单下均可辨。
pub fn core_dot_rgb(dot: CoreDot) -> (u8, u8, u8) {
    match dot {
        CoreDot::Gray => (138, 138, 138),
        CoreDot::Blue => (37, 99, 235),
        CoreDot::Yellow => (202, 138, 4),
        CoreDot::Green => (22, 163, 74),
    }
}

/// 「核心」菜单项圆点图标 RGBA（纯函数，代码生成不依赖图片文件）：
/// 按托盘图标状态着色的实心圆，圆外透明、边缘抗锯齿。
pub fn core_dot_icon_rgba(state: TrayIconState) -> Vec<u8> {
    let size = CORE_DOT_ICON_SIZE as usize;
    let (r, g, b) = core_dot_rgb(core_dot(state));
    let center = (size as f32 - 1.0) / 2.0;
    let radius = size as f32 * 0.38; // 直径约占边长 76%，菜单槽内更醒目
    let mut rgba = vec![0u8; size * size * 4];
    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - center;
            let dy = y as f32 - center;
            let dist = (dx * dx + dy * dy).sqrt();
            // 边缘 1px 内按覆盖率渐变 alpha 抗锯齿
            let alpha = ((radius + 0.5 - dist).clamp(0.0, 1.0) * 255.0) as u8;
            if alpha == 0 {
                continue;
            }
            let i = (y * size + x) * 4;
            rgba[i] = r;
            rgba[i + 1] = g;
            rgba[i + 2] = b;
            rgba[i + 3] = alpha;
        }
    }
    rgba
}

/// 「核心」菜单项标题内嵌圆点（macOS 用）：macOS 27 状态菜单不渲染
/// NSMenuItem 图片（系统状态图与自绘 RGBA 均真机证实路径走通但无图，
/// 2026-12-20），改把圆点画进标题文字，颜色与托盘图标同四态。
/// Windows 菜单图片渲染正常，继续用图标圆点、标题不带 emoji。
pub fn core_dot_emoji(state: TrayIconState) -> &'static str {
    match core_dot(state) {
        CoreDot::Gray => "⚪",
        CoreDot::Blue => "🔵",
        CoreDot::Yellow => "🟡",
        CoreDot::Green => "🟢",
    }
}

/// 「核心」菜单项标题：emoji_dot 为真时圆点跟在文字后（macOS 变通形态，
/// 「核心」与其他菜单项文字对齐），否则纯文字（圆点走图标列，
/// Windows 与 macOS 正道修复后统一）。
pub fn core_item_title(state: TrayIconState, emoji_dot: bool) -> String {
    if emoji_dot {
        format!("核心 {}", core_dot_emoji(state))
    } else {
        "核心".into()
    }
}

/// 「核心」状态列圆点图边长（pt）：macOS 菜单状态列约 14–16pt，
/// 取 16pt 与图片列图标槽同宽；源图仍用 32px RGBA 适配 Retina。
pub const CORE_STATE_IMAGE_SIZE_PT: f64 = 16.0;

/// 「核心」菜单项识别标记（NSMenuItem tag）：状态列 swizzle 首次按
/// Muda 类名 + 精确标题「核心」识别后写入，后续按 tag 识别；
/// TUN/系统代理/节点等真勾选项永不写此 tag，状态图不受影响。
pub const CORE_MENU_ITEM_TAG: isize = 0x4846_5101;

/// 「核心」菜单项勾选态（纯判定）：状态列模式下 state 与核心开关
/// 同步（on=核心开，显示彩色圆点；off=核心关，显示灰点）。
pub fn core_menu_checked(core_running: bool) -> bool {
    core_running
}

/// 状态列圆点图种类（纯判定）：on 图跟随托盘图标四态同色，
/// off 图恒为灰；核心关时 on 图取灰兜底（state=off 时不显示）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoreStateImages {
    pub on: CoreDot,
    pub off: CoreDot,
}

pub fn core_state_images(state: TrayIconState, core_running: bool) -> CoreStateImages {
    CoreStateImages {
        on: if core_running { core_dot(state) } else { CoreDot::Gray },
        off: CoreDot::Gray,
    }
}

/// 状态列 swizzle 目标判定（纯函数）：tag 已标记，或 Muda 菜单项
/// 且标题精确为「核心」。类名用包含匹配而非相等：muda 0.22.3 的
/// define_class! 未加 #[name]，objc2 运行时类名是带模块路径与
/// 版本后缀的 "muda::platform_impl::macos::ns_menu_item::
/// MudaNSMenuItem0.22.3"，相等匹配永不命中（alpha.4 审计缺陷：
/// 状态图从未设上，核心开显系统 ✓、关显空白）。标题仍须精确
/// 「核心」：节点子项标题带延迟/候选后缀、TUN/系统代理标题不同，
/// 均不会误判；系统菜单项类名不含 MudaNSMenuItem 也不会误判。
pub fn core_state_image_target(title: &str, class_name: &str, tag: isize) -> bool {
    tag == CORE_MENU_ITEM_TAG || (title == "核心" && class_name.contains("MudaNSMenuItem"))
}

/// 状态列上下文打包（纯函数）：托盘侧在每次建菜单/原地同步前把
/// 当前图标状态与核心开关写入全局原子量，setState swizzle 据此
/// 选 on 图颜色。bit3=有效位，bit2=core_running，bit0-1=圆点种类。
pub fn pack_core_state_context(state: TrayIconState, core_running: bool) -> u8 {
    let dot = match core_dot(state) {
        CoreDot::Gray => 0,
        CoreDot::Blue => 1,
        CoreDot::Yellow => 2,
        CoreDot::Green => 3,
    };
    0b1000 | if core_running { 0b0100 } else { 0 } | dot
}

pub fn unpack_core_state_context(packed: u8) -> Option<(TrayIconState, bool)> {
    if packed & 0b1000 == 0 {
        return None;
    }
    let state = match packed & 0b0011 {
        0 => TrayIconState::Gray,
        1 => TrayIconState::Blue,
        2 => TrayIconState::Yellow,
        _ => TrayIconState::Green,
    };
    Some((state, packed & 0b0100 != 0))
}

/// macOS 27 菜单图片正道修复（3.0.0-alpha 实验）：NSMenuItem 新增
/// preferredImageVisibility，默认 Automatic 在链接 27 SDK 的应用里
/// 隐藏全部菜单项图片；逐项设 Visible（原始值 1）opt-in 显示。
pub const MENU_IMAGE_VISIBILITY_VISIBLE: isize = 1;

/// swizzle 判定（纯函数）：设图后是否顺带设 preferredImageVisibility=1。
/// 图片置空（清除图标）时不设；系统无此选择器（macOS <27）时不设，
/// 自动 no-op，不做版本字符串判断。
pub fn menu_image_should_show(has_image: bool, api_available: bool) -> bool {
    has_image && api_available
}

/// 桌面入口（`hapfq open`）等窗口确认的判定（纯函数，3.0.0-alpha）：
/// 置 show_window 待办后轮询守护的窗口确认状态。必须区分「托盘已
/// 回退浏览器」与「等确认超时」：前者桌面入口不能再开第二个标签，
/// 后者才由桌面入口回退浏览器。旧确认（时刻早于本次请求）不算数，
/// 防上一次打开的残留误判。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenAckDecision {
    /// 窗口已显示，桌面入口完成
    Shown,
    /// 托盘创建窗口失败且已回退浏览器，桌面入口不要重复打开
    TrayFallback,
    /// 等确认超时，桌面入口回退浏览器
    Timeout,
    /// 继续等
    Wait,
}

pub fn open_ack_decision(ack_at_ms: u64, ack_shown: bool, requested_at_ms: u64, waited_ms: u64, timeout_ms: u64) -> OpenAckDecision {
    if ack_at_ms >= requested_at_ms && ack_at_ms > 0 {
        return if ack_shown { OpenAckDecision::Shown } else { OpenAckDecision::TrayFallback };
    }
    if waited_ms >= timeout_ms {
        return OpenAckDecision::Timeout;
    }
    OpenAckDecision::Wait
}

/// show_window 待办时效（3.0.0-alpha.3）：桌面入口等确认上限 8 秒，
/// 托盘轮询与守护启动再留 4 秒余量；超过 12 秒的待办视为过期，
/// 守护消费时直接丢弃，避免托盘迟到启动后与已回退的浏览器双开。
pub const SHOW_WINDOW_TTL_MS: u64 = 12_000;

pub fn show_window_fresh(requested_at_ms: u64, now_ms: u64) -> bool {
    requested_at_ms > 0 && now_ms.saturating_sub(requested_at_ms) <= SHOW_WINDOW_TTL_MS
}

/// webview 导航恢复判定（纯函数，3.0.0-alpha.3）：探活持续上报守护
/// 就绪状态；真实页面已请求加载后守护由不可达恢复可达时重载，修
/// 导航途中守护死掉留下的 WebKit 错误页。内容进程被回收时，守护
/// 可达直接重载真实页，不可达先回本地加载页等下一次就绪上升沿。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebviewRecovery {
    None,
    LoadReal,
    ReloadReal,
    ShowLoading,
}

pub fn webview_recovery(prev_ready: bool, ready: bool, loaded_real: bool, content_terminated: bool) -> WebviewRecovery {
    if content_terminated {
        return match (ready, loaded_real) {
            (true, true) => WebviewRecovery::ReloadReal,
            (true, false) => WebviewRecovery::LoadReal,
            (false, _) => WebviewRecovery::ShowLoading,
        };
    }
    if ready && !loaded_real {
        return WebviewRecovery::LoadReal;
    }
    if ready && loaded_real && !prev_ready {
        return WebviewRecovery::ReloadReal;
    }
    WebviewRecovery::None
}

/// 外链 scheme 白名单（纯函数，3.0.0-alpha.3）：应用窗口拦截到的
/// 外链只允许 http/https/mailto 交系统打开。订阅 profileUrl 等
/// 可控字符串不能借外链入口触发任意本地协议。
pub fn external_url_allowed(url: &str) -> bool {
    let Some((scheme, _)) = url.trim().split_once(':') else { return false };
    matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https" | "mailto")
}

/// 下载完成路径归并（纯函数，3.0.0-alpha.3）：macOS 完成回调不带
/// 路径，用 started 阶段按 URL 捕获的目标路径补齐；Windows 完成
/// 回调自带路径时优先用它。同 URL 多次下载按 FIFO 取最早一条。
pub fn resolve_download_path(started: &mut Vec<(String, std::path::PathBuf)>, url: &str, completed_path: Option<std::path::PathBuf>) -> Option<std::path::PathBuf> {
    let captured = started.iter().position(|(u, _)| u == url).map(|i| started.remove(i).1);
    completed_path.or(captured)
}

/// 下载完成 toast 脚本（纯函数，3.0.0-alpha.3）：下载真正结束后
/// 才报成功并写真实落盘路径；失败明说失败。路径经 JSON 字符串
/// 转义后注入，页面无 toast 函数时静默跳过。
pub fn download_toast_script(path: Option<&str>, success: bool) -> String {
    let (msg, kind) = if success {
        match path {
            Some(p) if !p.is_empty() => (format!("已下载到：{p}"), "ok"),
            _ => ("下载已完成".to_string(), "ok"),
        }
    } else {
        ("下载失败，请重试".to_string(), "err")
    };
    let msg = serde_json::to_string(&msg).unwrap_or_else(|_| "\"下载状态已更新\"".to_string());
    format!("if (typeof toast === 'function') toast({msg}, '{kind}', 6000);")
}

/// macOS LaunchAgent 路径判定（纯函数，3.0.0-alpha.3）：安装器
/// 把守护 plist 装到 /Library/LaunchAgents 并删除用户目录旧 plist，
/// 托盘自拉守护优先系统路径；系统路径不存在（旧安装/手工部署）
/// 时才回退用户路径。
pub fn macos_launch_agent_plist_path(home: &str, library_exists: bool) -> String {
    if library_exists {
        "/Library/LaunchAgents/com.hapfq.plist".to_string()
    } else {
        format!("{home}/Library/LaunchAgents/com.hapfq.plist")
    }
}

/// 应用窗口导航判定（纯函数，3.0.0-alpha.2）：webview 只承载守护
/// 页面本身——守护同源（回环 + 守护端口）放行；本地加载页的
/// about:/data: 放行；其余（外链、mailto 等）一律交系统浏览器，
/// 窗口不被外链带走困死（窗口无前进/后退按钮）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavDecision {
    /// 窗口内导航
    Allow,
    /// 拦截并交系统浏览器打开
    External,
}

pub fn webview_nav_decision(url: &str, base_url: &str) -> NavDecision {
    if url.starts_with("about:") || url.starts_with("data:") {
        return NavDecision::Allow;
    }
    let base_port = base_url
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .split('/')
        .next()
        .and_then(|hp| hp.rsplit(':').next())
        .unwrap_or("");
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"));
    if let Some(rest) = rest {
        let host_port = rest.split('/').next().unwrap_or("");
        let (host, port) = match host_port.rsplit_once(':') {
            Some((h, p)) => (h, p),
            None => (host_port, ""),
        };
        let loopback = matches!(host, "127.0.0.1" | "localhost" | "[::1]");
        if loopback && !base_port.is_empty() && port == base_port {
            return NavDecision::Allow;
        }
    }
    NavDecision::External
}

/// 托盘状态快照（守护 GET /api/tray/status 的 data）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TrayStatus {
    pub version: String,
    pub core_running: bool,
    pub tun_state: TunState,
    pub tun_enabled: bool,
    pub sys_proxy_on: bool,
    pub sys_proxy_mode: String,
    /// 当前连接实体（自动组或单节点）；未选节点为 None
    pub connected: Option<TrayConnected>,
    /// 当前出口（自动组为探测选中的出口节点，单节点即自身）；核心未跑为 None
    pub exit: Option<TrayExit>,
    pub up_rate: u64,
    pub down_rate: u64,
    /// 核心启停/更新安装进行中：托盘菜单禁用开关防连点
    pub busy: bool,
    /// 守护重启恢复进行中（TUN 黄态来源之一）
    pub restoring: bool,
    /// 待办动作（3.0.0-alpha）：显示应用窗口。守护在 GET /api/tray/status
    /// 时取走（取后清零），托盘轮询拿到即显示 webview 窗口；动作接口
    /// 返回的快照里恒为 false，不消费待办。
    #[serde(default)]
    pub show_window: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TrayConnected {
    pub locator: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TrayExit {
    pub name: String,
    pub delay_ms: Option<u32>,
}

/// 托盘节点列表（GET /api/tray/nodes 的 data）：自动组在前、节点按延迟排序。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TrayNodeList {
    pub autos: Vec<TrayAutoEntry>,
    pub nodes: Vec<TrayNodeEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TrayAutoEntry {
    pub locator: String,
    pub label: String,
    pub candidates: usize,
    /// 当前连接的就是这个自动组
    pub current: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TrayNodeEntry {
    pub locator: String,
    pub name: String,
    pub delay_ms: Option<u32>,
    /// 当前连接的单节点
    pub current: bool,
    /// 自动组当前出口节点
    pub is_exit: bool,
}

/// 延迟字符串解析为毫秒：真测速优先、TCP 兜底；timeout/空/非法为 None。
pub fn parse_latency_ms(http: &str, tcp: &str) -> Option<u32> {
    let ms = |v: &str| -> Option<u32> { v.trim().trim_end_matches("ms").trim().parse().ok() };
    ms(http).or_else(|| ms(tcp))
}

/// 节点排序分（与自动组候选同一套语义）：真测速毫秒最优，TCP 次之（+1e6），
/// 双超时剔除（None），未测速排最后（2e6+序号保序）。
pub fn latency_score(http: &str, tcp: &str, idx: usize) -> Option<u32> {
    let ms = |v: &str| -> Option<u32> { v.trim().trim_end_matches("ms").trim().parse().ok() };
    match (ms(http), ms(tcp)) {
        (Some(h), _) => Some(h),
        (None, Some(t)) => Some(t + 1_000_000),
        (None, None) => {
            if http == "timeout" && tcp == "timeout" {
                None
            } else {
                Some(2_000_000 + idx as u32)
            }
        }
    }
}

/// 托盘快照系统代理取值（2.6.4）：优先 OS 实读（与页面同源，外部改动
/// 托盘与页面一致反映）；OS 读不到（None）时降级回状态记录。
/// 返回 (on, mode, from_os)。
pub fn sysproxy_pick(os: Option<(bool, &str)>, state_on: bool, state_mode: &str) -> (bool, String, bool) {
    match os {
        Some((on, mode)) => (on, mode.to_string(), true),
        None => (state_on, state_mode.to_string(), false),
    }
}

/// 系统代理模式文案：规则/全局（快照 mode 字段，OS 实读或状态记录）
pub fn sysproxy_mode_label(mode: &str) -> &'static str {
    if mode == "rule" { "规则" } else { "全局" }
}

/// 菜单状态行文案（纯函数）：如「核心运行中 · TUN 运行中 · 香港-09 · 237ms」。
/// 系统代理开时写明模式（2.6.4）：「系统代理（规则）」/「系统代理（全局）」；
/// TUN 待启动/已停（救援后）时系统代理兜底开着则一并写出，不再只靠勾选判断。
pub fn tray_status_line(st: &TrayStatus) -> String {
    if !st.core_running {
        return match &st.connected {
            Some(c) => format!("核心已停止 · 已选 {}", c.label),
            None => "核心已停止 · 未选节点".to_string(),
        };
    }
    let sysproxy = format!("系统代理（{}）", sysproxy_mode_label(&st.sys_proxy_mode));
    let tun = match st.tun_state {
        TunState::Running => "TUN 运行中".to_string(),
        TunState::Restoring => "TUN 恢复中".to_string(),
        TunState::Recovering => "TUN 恢复重试中".to_string(),
        TunState::PendingStart => {
            if st.sys_proxy_on { format!("TUN 待启动 · {sysproxy}") } else { "TUN 待启动".to_string() }
        }
        TunState::Suppressed => {
            if st.sys_proxy_on { format!("TUN 已停（救援后） · {sysproxy}") } else { "TUN 已停（救援后）".to_string() }
        }
        TunState::Off => {
            if st.sys_proxy_on { sysproxy } else { "TUN 关".to_string() }
        }
    };
    match &st.exit {
        Some(e) => match e.delay_ms {
            Some(d) => format!("核心运行中 · {tun} · {} · {d}ms", e.name),
            None => format!("核心运行中 · {tun} · {}", e.name),
        },
        None => format!("核心运行中 · {tun}"),
    }
}

/// 托盘菜单各开关项可用态：不可用项置灰不可点，
/// 不再点了被守护拒绝后勾选静默弹回。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MenuEnable {
    pub core: bool,
    pub tun: bool,
    pub sysproxy: bool,
    pub nodes: bool,
    pub restart: bool,
}

/// 可用态判定（纯函数）：
/// - busy/acting（启停进行中）全项禁用防连点（既有口径）；
/// - 核心未开：TUN/系统代理/切换节点置灰（无核心无从切换）；
/// - 核心开着：TUN 与系统代理是模式单选项，两项都可点——点另一项
///   一键切换（2.6.5 真机反馈：2.6.4 把 TUN 开着时的系统代理置灰，
///   挡住了最自然的切换动作）；点当前模式无动作（见 mode_switch_steps）。
pub fn menu_enable(st: &TrayStatus, acting: bool) -> MenuEnable {
    let base = !acting && !st.busy;
    MenuEnable {
        core: base,
        tun: base && st.core_running,
        sysproxy: base && st.core_running,
        nodes: base && st.core_running,
        restart: base,
    }
}

/// 「切换节点」子菜单子项可用态（纯函数）：与父项同一判据（en.nodes），
/// 活更新时逐项跟随。2.6.7 真机缺陷：子项只在建菜单时取当时的
/// en.nodes，实时更新只对父项 set_enabled——菜单在 en.nodes=false 时
/// 构建（核心未开/动作进行中/快照未就绪），核心开后子菜单能展开、
/// 子项却永远灰着，直到结构重建。父子共用本函数保证一致性。
pub fn node_child_enabled(en: &MenuEnable) -> bool {
    en.nodes
}

/// 流量模式（托盘单选）：TUN 全机捕获 / 系统代理 / 无（直连）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TrayMode {
    Tun,
    SysProxy,
}

impl TrayMode {
    pub fn label(self) -> &'static str {
        match self {
            TrayMode::Tun => "TUN",
            TrayMode::SysProxy => "系统代理",
        }
    }
}

/// 当前生效模式（纯判定，托盘勾选/点击与守护切换共用）：
/// - 核心未开：无模式（None）；
/// - TUN 真运行/恢复中/恢复重试中：TUN（实际在捕获流量）；
/// - 否则系统代理开着：系统代理（TUN 待启动时系统代理兜底开着，
///   实际流量走系统代理，点 TUN 应切换过去）；
/// - 否则 TUN 有效开关开（待启动）：TUN（意图已定、正在落定）；
/// - 都没有：None（直连）。
pub fn current_mode(st: &TrayStatus) -> Option<TrayMode> {
    if !st.core_running {
        return None;
    }
    if matches!(st.tun_state, TunState::Running | TunState::Restoring | TunState::Recovering) {
        return Some(TrayMode::Tun);
    }
    if st.sys_proxy_on {
        return Some(TrayMode::SysProxy);
    }
    if tun_effective_on(st.tun_enabled, st.tun_state) {
        return Some(TrayMode::Tun);
    }
    None
}

/// 模式切换的单步动作（守护按序执行，失败走回滚步）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchStep {
    StopTun,
    StartTun,
    StopSysProxy,
    StartSysProxy,
}

/// 模式切换计划（纯函数）：当前模式 → 目标模式的执行步序。
/// 点当前已生效的模式返回空步序（无动作，不重复触发）；
/// 模式间切换先停旧模式再启新模式；从直连（None）切入只启目标。
pub fn mode_switch_steps(current: Option<TrayMode>, target: TrayMode) -> Vec<SwitchStep> {
    if current == Some(target) {
        return Vec::new();
    }
    match (current, target) {
        (Some(TrayMode::Tun), TrayMode::SysProxy) => vec![SwitchStep::StopTun, SwitchStep::StartSysProxy],
        (Some(TrayMode::SysProxy), TrayMode::Tun) => vec![SwitchStep::StopSysProxy, SwitchStep::StartTun],
        (None, TrayMode::Tun) => vec![SwitchStep::StartTun],
        (None, TrayMode::SysProxy) => vec![SwitchStep::StartSysProxy],
        _ => Vec::new(),
    }
}

/// 切换失败时的回滚步序（纯函数）：新模式启动失败后恢复原模式。
/// 从直连切入失败无回滚（仍是直连，即原状态，不冒充正常切换成功）；
/// 原模式恢复也失败时守护必须明确报降级（核心直连），不许两边都关还显示正常。
pub fn mode_switch_rollback_steps(current: Option<TrayMode>, target: TrayMode) -> Vec<SwitchStep> {
    match (current, target) {
        (Some(TrayMode::Tun), TrayMode::SysProxy) => vec![SwitchStep::StartTun],
        (Some(TrayMode::SysProxy), TrayMode::Tun) => vec![SwitchStep::StartSysProxy],
        _ => Vec::new(),
    }
}

/// 开系统代理前等 TUN 真停的上限与轮询间隔（守护守卫用）。
pub const SYSPROXY_TUN_STOP_TIMEOUT_MS: u64 = 10_000;
pub const SYSPROXY_TUN_STOP_POLL_MS: u64 = 200;

/// 开系统代理的 TUN 互斥守卫判定（纯函数）：
/// - helper 未报 TUN 运行：放行（TUN 没在捕获流量）；
/// - helper 报运行且 TUN 偏好开着：TUN 真在用，立即拒绝（页面语义不变）；
/// - helper 报运行但偏好已关：TUN 正在停止（helper 侧进程退出是异步的，
///   tun_set(false) 重启核心后即返回，进程可能还没退完），未超时先等；
/// - 等满上限仍在运行：拒绝并报停止超时（托盘切换据此回滚恢复 TUN）。
/// 2.6.8 真机缺陷：守卫不分偏好、见运行即拒，托盘 TUN→系统代理
/// 一键切换在 TUN 退出途中被误拒、回滚回 TUN。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SysproxyTunGuard {
    Proceed,
    Wait,
    RefuseActive,
    RefuseTimeout,
}

pub fn sysproxy_tun_guard(tun_pref_on: bool, helper_running: bool, elapsed_ms: u64, timeout_ms: u64) -> SysproxyTunGuard {
    if !helper_running {
        return SysproxyTunGuard::Proceed;
    }
    if tun_pref_on {
        return SysproxyTunGuard::RefuseActive;
    }
    if elapsed_ms < timeout_ms {
        SysproxyTunGuard::Wait
    } else {
        SysproxyTunGuard::RefuseTimeout
    }
}

/// 速率文案：B/s、KB/s、MB/s（菜单状态行与 tooltip 用）。
pub fn fmt_rate(bytes_per_sec: u64) -> String {
    if bytes_per_sec < 1024 {
        format!("{bytes_per_sec} B/s")
    } else if bytes_per_sec < 1024 * 1024 {
        format!("{:.1} KB/s", bytes_per_sec as f64 / 1024.0)
    } else {
        format!("{:.1} MB/s", bytes_per_sec as f64 / (1024.0 * 1024.0))
    }
}

/// 托盘鉴权判定（纯函数）：回环来源 + token 哈希命中 + 无 Origin 头（原生客户端
/// 不带 Origin；带 Origin 的是浏览器跨站请求，一律拒绝）。登录 token 不在此列。
pub fn tray_auth_allowed(peer_loopback: bool, has_origin: bool, presented_hash: &str, expected_hash: &str) -> bool {
    peer_loopback && !has_origin && !expected_hash.is_empty() && presented_hash == expected_hash
}

/// 菜单内容签名：只包含影响菜单文案/勾选/可用态的字段。
/// 速率与延迟每轮轮询都在变，若纳入签名，菜单会每 2 秒重建一次；
/// macOS 上 set_menu 会丢弃正在 tracking 的旧 NSMenu，打开的菜单随之消失
/// （2026-12-18 真机缺陷）。状态行与节点标签里的延迟因此可能滞后，
/// tooltip 每轮更新携带最新延迟，菜单在下次签名变化/打开前刷新时对齐。
pub fn menu_signature(status: Option<&TrayStatus>, nodes: Option<&TrayNodeList>, acting: bool) -> String {
    let Some(st) = status else {
        return "daemon-down".to_string();
    };
    let mut sig = format!(
        "core={} tun={:?}/{} sysproxy={}/{} busy={} acting={} connected={} exit={}",
        st.core_running,
        st.tun_state,
        st.tun_enabled,
        st.sys_proxy_on,
        st.sys_proxy_mode,
        st.busy,
        acting,
        st.connected.as_ref().map(|c| c.label.as_str()).unwrap_or(""),
        st.exit.as_ref().map(|e| e.name.as_str()).unwrap_or(""),
    );
    match nodes {
        None => sig.push_str("|nodes=loading"),
        Some(list) => {
            for a in &list.autos {
                sig.push_str(&format!("|auto:{}:{}:{}:{}", a.locator, a.label, a.candidates, a.current));
            }
            for n in &list.nodes {
                sig.push_str(&format!("|node:{}:{}:{}:{}", n.locator, n.name, n.current, n.is_exit));
            }
        }
    }
    sig
}

/// 菜单结构签名：只包含决定菜单项集合的字段（守护在册与否、节点子菜单
/// 的条目与勾选）。状态行文案、核心/TUN/系统代理开关、busy 可用态不进
/// 结构签名——这些由托盘对活菜单项原地更新（set_text/set_checked/
/// set_enabled/set_icon），菜单打开期间也实时跟随，不再整表重建。
/// 2.6.2 真机缺陷：整表重建被刷新门积压时，菜单冻结在旧快照
/// （页面核心运行中、托盘却显示核心已停止且全项禁用）。
pub fn menu_structure_signature(status: Option<&TrayStatus>, nodes: Option<&TrayNodeList>) -> String {
    if status.is_none() {
        return "daemon-down".to_string();
    }
    let mut sig = "up".to_string();
    match nodes {
        None => sig.push_str("|nodes=loading"),
        Some(list) => {
            for a in &list.autos {
                sig.push_str(&format!("|auto:{}:{}:{}:{}", a.locator, a.label, a.candidates, a.current));
            }
            for n in &list.nodes {
                sig.push_str(&format!("|node:{}:{}:{}:{}", n.locator, n.name, n.current, n.is_exit));
            }
        }
    }
    sig
}

/// TUN 菜单项文案（纯函数）：恢复中/恢复重试中/待启动/已停（救援后）带后缀明示。
pub fn tun_menu_label(state: TunState) -> &'static str {
    match state {
        TunState::Restoring => "TUN（恢复中）",
        TunState::Recovering => "TUN（恢复重试中）",
        TunState::PendingStart => "TUN（待启动）",
        TunState::Suppressed => "TUN（已停，救援后）",
        _ => "TUN",
    }
}

/// 快照同步视图：托盘拉取状态连续失败时的降级判定。
/// 有上一份好快照且失败未超阈值 → Stale（保留菜单、状态行标同步中、
/// 动作项禁用防按旧状态操作）；超过阈值或从未成功 → Down
/// （守护连接中断菜单，保留启动守护/打开页面/退出，轮询继续重试）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncView {
    Live,
    Stale,
    Down,
}

/// 连续失败容忍轮数（托盘 2 秒一轮，3 轮约 6 秒）：守护重启/装包
/// 切换的短暂不可达不误报断开，超限明确降级且继续重试。
pub const SNAPSHOT_STALE_AFTER: u32 = 3;

pub fn sync_view(consecutive_failures: u32, has_last_good: bool) -> SyncView {
    if consecutive_failures == 0 {
        SyncView::Live
    } else if has_last_good && consecutive_failures <= SNAPSHOT_STALE_AFTER {
        SyncView::Stale
    } else {
        SyncView::Down
    }
}

/// 菜单打开期兜底时长（秒）：Esc/点外部关闭菜单时 tray-icon 不发关闭事件，
/// 打开超过此时长仍无菜单选择事件则视为已关闭，放行积压的结构重建。
/// 状态字段已改原地更新，兜底只影响节点子菜单等结构变化的生效时机。
pub const MENU_OPEN_FALLBACK_SECS: u64 = 45;

/// 菜单刷新门（纯状态机，时间以单调秒注入便于单测）：
/// - 签名未变：永不重建；
/// - 菜单打开期：签名变化只记 pending，不重建（重建会关掉打开的菜单）；
/// - 菜单关闭（选择事件或兜底超时）：pending 一次性放行重建，
///   保证下次打开时勾选态已是最新。
#[derive(Debug, Default)]
pub struct MenuRefreshGate {
    open: bool,
    opened_at: u64,
    applied: Option<String>,
    pending: Option<String>,
}

impl MenuRefreshGate {
    pub fn new() -> Self {
        Self::default()
    }

    fn open_expired(&self, now_secs: u64) -> bool {
        self.open && now_secs.saturating_sub(self.opened_at) >= MENU_OPEN_FALLBACK_SECS
    }

    /// 收到新快照签名：返回 true 表示应立即重建菜单。
    pub fn on_snapshot(&mut self, signature: String, now_secs: u64) -> bool {
        if self.applied.as_deref() == Some(signature.as_str()) {
            // 状态已回到当前菜单的样子（如打开期内来回切换后复原）：积压作废
            self.pending = None;
            return false;
        }
        if self.open && !self.open_expired(now_secs) {
            self.pending = Some(signature);
            return false;
        }
        self.open = false;
        self.applied = Some(signature);
        self.pending = None;
        true
    }

    /// 菜单打开（托盘图标点击）：只记录，不重建——菜单正以当前内容显示。
    /// 已处于打开标记时不重置 opened_at：Esc 关闭无事件时 open 标记会
    /// 残留，若每次重开都重置兜底计时，反复开/关会让兜底永不触发、
    /// 积压的结构重建永远不放行（2.6.2 真机缺陷的活锁形态）。
    pub fn on_menu_opened(&mut self, now_secs: u64) {
        if !self.open {
            self.opened_at = now_secs;
        }
        self.open = true;
    }

    /// 菜单关闭（菜单项被选中）：返回 true 表示有积压刷新应立即重建。
    pub fn on_menu_closed(&mut self) -> bool {
        self.open = false;
        match self.pending.take() {
            Some(sig) => {
                self.applied = Some(sig);
                true
            }
            None => false,
        }
    }

    /// 每 tick 调用：打开期兜底超时则按关闭处理，返回是否应重建。
    pub fn poll(&mut self, now_secs: u64) -> bool {
        if self.open_expired(now_secs) {
            return self.on_menu_closed();
        }
        false
    }

    pub fn is_open(&self) -> bool {
        self.open
    }
}

/// 托盘进程重启退避（秒）：连续失败指数退避 2→4→8→16→30 封顶。
pub fn tray_respawn_delay_secs(consecutive_failures: u32) -> u64 {
    match consecutive_failures {
        0 => 0,
        1 => 2,
        2 => 4,
        3 => 8,
        4 => 16,
        _ => 30,
    }
}

/// 托盘图标点击动作（纯判定，平台无关）：左右键按下都弹菜单，页面只经菜单
/// 「打开页面」打开。Windows 左键单击直接开页面会每点一次多一个浏览器标签
/// （浏览器无法复用已有标签），且与托盘库默认的左键弹菜单叠加成双动作
/// （2026-12-20 真机：没点菜单项也多出标签页）。双击开页面同日评估后
/// 用户决定不要（菜单里打开就够了，macOS 双击判定还会拖慢单击菜单）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayClickAction {
    /// 弹菜单（并刷新快照、立结构重建门）
    OpenMenu,
    /// 无动作
    None,
}

pub fn tray_click_action(down: bool) -> TrayClickAction {
    if down {
        TrayClickAction::OpenMenu
    } else {
        TrayClickAction::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(core: bool, tun: TunState) -> TrayStatus {
        TrayStatus {
            version: "2.6.5".into(),
            core_running: core,
            tun_state: tun,
            tun_enabled: tun != TunState::Off,
            sys_proxy_on: false,
            sys_proxy_mode: "global".into(),
            connected: None,
            exit: None,
            up_rate: 0,
            down_rate: 0,
            busy: false,
            restoring: false,
            show_window: false,
        }
    }

    #[test]
    fn menu_image_visibility_decision() {
        // 有图且系统有新 API（macOS 27+）才设 Visible；清图不设；
        // 旧系统无选择器自动 no-op
        assert!(menu_image_should_show(true, true));
        assert!(!menu_image_should_show(false, true));
        assert!(!menu_image_should_show(true, false));
        assert!(!menu_image_should_show(false, false));
        assert_eq!(MENU_IMAGE_VISIBILITY_VISIBLE, 1);
    }

    #[test]
    fn webview_nav_allows_only_daemon_origin() {
        assert_eq!(webview_nav_decision("http://127.0.0.1:2017/", "http://127.0.0.1:2017"), NavDecision::Allow);
        assert_eq!(webview_nav_decision("http://localhost:2017/nodes", "http://127.0.0.1:2017"), NavDecision::Allow);
        assert_eq!(webview_nav_decision("about:blank", "http://127.0.0.1:2017"), NavDecision::Allow);
        assert_eq!(webview_nav_decision("https://github.com/dardiao/HapFQ", "http://127.0.0.1:2017"), NavDecision::External);
        assert_eq!(webview_nav_decision("http://127.0.0.1:20170/", "http://127.0.0.1:2017"), NavDecision::External);
        assert_eq!(webview_nav_decision("http://127.0.0.1:2017.evil.example/", "http://127.0.0.1:2017"), NavDecision::External);
        assert_eq!(webview_nav_decision("mailto:a@b.example", "http://127.0.0.1:2017"), NavDecision::External);
    }

    #[test]
    fn open_ack_waits_for_fresh_confirmation() {
        // 本次请求的确认已到：显示成功与托盘已回退必须分开判定，
        // 否则桌面入口会在托盘已开浏览器后再开第二个标签
        assert_eq!(open_ack_decision(1000, true, 900, 100, 8000), OpenAckDecision::Shown);
        assert_eq!(open_ack_decision(1000, false, 900, 100, 8000), OpenAckDecision::TrayFallback);
        // 旧确认（早于本次请求）不算数，继续等
        assert_eq!(open_ack_decision(500, true, 900, 100, 8000), OpenAckDecision::Wait);
        // 从未确认（ack_at=0）继续等；超时才由桌面入口回退浏览器
        assert_eq!(open_ack_decision(0, false, 900, 100, 8000), OpenAckDecision::Wait);
        assert_eq!(open_ack_decision(0, false, 900, 8000, 8000), OpenAckDecision::Timeout);
        assert_eq!(open_ack_decision(500, true, 900, 9000, 8000), OpenAckDecision::Timeout);
    }

    #[test]
    fn show_window_pending_expires_after_ttl() {
        assert!(show_window_fresh(10_000, 10_000));
        assert!(show_window_fresh(10_000, 22_000));
        assert!(!show_window_fresh(10_000, 22_001));
        assert!(!show_window_fresh(0, 10_000));
        // 时钟回拨/同毫秒边界不误杀
        assert!(show_window_fresh(10_000, 9_999));
    }

    #[test]
    fn webview_recovery_reloads_on_ready_rising_edge() {
        assert_eq!(webview_recovery(false, true, false, false), WebviewRecovery::LoadReal);
        assert_eq!(webview_recovery(false, true, true, false), WebviewRecovery::ReloadReal);
        assert_eq!(webview_recovery(true, true, true, false), WebviewRecovery::None);
        assert_eq!(webview_recovery(true, false, true, false), WebviewRecovery::None);
        assert_eq!(webview_recovery(false, true, true, true), WebviewRecovery::ReloadReal);
        assert_eq!(webview_recovery(false, true, false, true), WebviewRecovery::LoadReal);
        assert_eq!(webview_recovery(true, false, true, true), WebviewRecovery::ShowLoading);
    }

    #[test]
    fn external_url_scheme_whitelist() {
        assert!(external_url_allowed("https://example.com/?a=1&b=2"));
        assert!(external_url_allowed("HTTP://example.com"));
        assert!(external_url_allowed("mailto:a@b.example"));
        assert!(!external_url_allowed("file:///etc/passwd"));
        assert!(!external_url_allowed("javascript:alert(1)"));
        assert!(!external_url_allowed("example.com/no-scheme"));
        assert!(!external_url_allowed(""));
    }

    #[test]
    fn download_path_resolution_and_toast_script() {
        let mut started = vec![
            ("blob:one".to_string(), std::path::PathBuf::from("/tmp/one.json")),
            ("blob:one".to_string(), std::path::PathBuf::from("/tmp/two.json")),
        ];
        assert_eq!(
            resolve_download_path(&mut started, "blob:one", None),
            Some(std::path::PathBuf::from("/tmp/one.json"))
        );
        assert_eq!(
            resolve_download_path(&mut started, "blob:one", Some(std::path::PathBuf::from("/tmp/done.json"))),
            Some(std::path::PathBuf::from("/tmp/done.json"))
        );
        assert!(started.is_empty());
        let script = download_toast_script(Some("/Users/x/Downloads/a\"b.json"), true);
        assert!(script.contains("已下载到：/Users/x/Downloads/a\\\"b.json"));
        assert!(script.contains("'ok'"));
        assert!(download_toast_script(None, false).contains("下载失败"));
    }

    #[test]
    fn macos_launch_agent_prefers_library_plist() {
        assert_eq!(macos_launch_agent_plist_path("/Users/x", true), "/Library/LaunchAgents/com.hapfq.plist");
        assert_eq!(macos_launch_agent_plist_path("/Users/x", false), "/Users/x/Library/LaunchAgents/com.hapfq.plist");
    }

    #[test]
    fn tray_click_only_opens_menu_never_page() {
        // 按下（左右键同判定）弹菜单；抬起无动作。页面只经菜单项打开，
        // 防 Windows 左键单击每点一次多一个浏览器标签。
        assert_eq!(tray_click_action(true), TrayClickAction::OpenMenu);
        assert_eq!(tray_click_action(false), TrayClickAction::None);
    }

    #[test]
    fn core_dot_kind_maps_icon_state() {
        // 菜单构建层断言：圆点种类与托盘图标状态一一对应（四态同色），
        // 且自绘位图中心色与种类 RGB 一致；RGB 取托盘图标资产主色。
        assert_eq!(core_dot(TrayIconState::Gray), CoreDot::Gray);
        assert_eq!(core_dot(TrayIconState::Blue), CoreDot::Blue);
        assert_eq!(core_dot(TrayIconState::Yellow), CoreDot::Yellow);
        assert_eq!(core_dot(TrayIconState::Green), CoreDot::Green);
        assert_eq!(core_dot_rgb(CoreDot::Gray), (138, 138, 138));
        assert_eq!(core_dot_rgb(CoreDot::Blue), (37, 99, 235));
        assert_eq!(core_dot_rgb(CoreDot::Yellow), (202, 138, 4));
        assert_eq!(core_dot_rgb(CoreDot::Green), (22, 163, 74));
        let size = CORE_DOT_ICON_SIZE as usize;
        let c = size / 2;
        let center_rgb = |buf: &[u8]| {
            let i = (c * size + c) * 4;
            (buf[i], buf[i + 1], buf[i + 2])
        };
        for state in [TrayIconState::Gray, TrayIconState::Blue, TrayIconState::Yellow, TrayIconState::Green] {
            assert_eq!(center_rgb(&core_dot_icon_rgba(state)), core_dot_rgb(core_dot(state)));
        }
    }

    #[test]
    fn core_state_column_decisions() {
        // 状态列：checked 与核心开关同步；on 图四态同色、off 图恒灰
        assert!(core_menu_checked(true));
        assert!(!core_menu_checked(false));
        assert_eq!(core_state_images(TrayIconState::Green, true), CoreStateImages { on: CoreDot::Green, off: CoreDot::Gray });
        assert_eq!(core_state_images(TrayIconState::Blue, true).on, CoreDot::Blue);
        assert_eq!(core_state_images(TrayIconState::Yellow, true).on, CoreDot::Yellow);
        assert_eq!(core_state_images(TrayIconState::Gray, false), CoreStateImages { on: CoreDot::Gray, off: CoreDot::Gray });
        // 目标判定：tag 标记优先；首次靠 Muda 类名 + 精确标题；
        // 真勾选项（TUN/系统代理/节点）与系统菜单项不误判
        assert!(core_state_image_target("核心", "MudaNSMenuItem", 0));
        // muda 0.22.3 真实运行时类名（objc2 define_class! 无 #[name]，
        // 带模块路径与版本后缀）：包含匹配必须命中，相等匹配会漏
        assert!(core_state_image_target("核心", "muda::platform_impl::macos::ns_menu_item::MudaNSMenuItem0.22.3", 0));
        assert!(!core_state_image_target("TUN", "muda::platform_impl::macos::ns_menu_item::MudaNSMenuItem0.22.3", 0));
        assert!(core_state_image_target("核心", "NSMenuItem", CORE_MENU_ITEM_TAG));
        assert!(!core_state_image_target("TUN", "MudaNSMenuItem", 0));
        assert!(!core_state_image_target("系统代理", "MudaNSMenuItem", 0));
        assert!(!core_state_image_target("核心 · 12ms", "MudaNSMenuItem", 0));
        assert!(!core_state_image_target("核心", "NSMenuItem", 0));
        // 上下文打包往返；无效位不解包
        for (state, running) in [(TrayIconState::Gray, false), (TrayIconState::Blue, true), (TrayIconState::Yellow, true), (TrayIconState::Green, true)] {
            assert_eq!(unpack_core_state_context(pack_core_state_context(state, running)), Some((state, running)));
        }
        assert_eq!(unpack_core_state_context(0), None);
        // 状态列图尺寸落在状态列实际宽度内（14–16pt）
        assert!((14.0..=16.0).contains(&CORE_STATE_IMAGE_SIZE_PT));
    }

    #[test]
    fn core_item_title_emoji_dot_per_state() {
        // macOS 标题圆点跟在文字后（「核心」与其他菜单项对齐），四态与
        // 托盘图标同色；Windows 纯文字（图标圆点）。
        assert_eq!(core_item_title(TrayIconState::Green, true), "核心 🟢");
        assert_eq!(core_item_title(TrayIconState::Blue, true), "核心 🔵");
        assert_eq!(core_item_title(TrayIconState::Yellow, true), "核心 🟡");
        assert_eq!(core_item_title(TrayIconState::Gray, true), "核心 ⚪");
        assert_eq!(core_item_title(TrayIconState::Green, false), "核心");
        assert_eq!(core_item_title(TrayIconState::Gray, false), "核心");
    }

    #[test]
    fn core_dot_icon_colored_per_state() {
        let on = core_dot_icon_rgba(TrayIconState::Green);
        let off = core_dot_icon_rgba(TrayIconState::Gray);
        let size = CORE_DOT_ICON_SIZE as usize;
        assert_eq!(on.len(), size * size * 4);
        assert_eq!(off.len(), size * size * 4);
        let px = |buf: &[u8], x: usize, y: usize| {
            let i = (y * size + x) * 4;
            [buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]
        };
        let c = size / 2;
        assert_eq!(px(&on, c, c), [22, 163, 74, 255], "绿态中心为不透明绿");
        assert_eq!(px(&off, c, c), [138, 138, 138, 255], "灰态中心为不透明灰");
        assert_eq!(px(&on, 0, 0)[3], 0, "圆外透明");
        assert_eq!(px(&off, size - 1, size - 1)[3], 0, "圆外透明");
        assert_ne!(on, off, "开/关图标必须不同");
        assert!(on.chunks(4).any(|p| p[3] > 0 && p[3] < 255), "边缘应有抗锯齿过渡像素");
        let opaque = on.chunks(4).filter(|p| p[3] == 255).count();
        let total = size * size;
        assert!(opaque > total / 5 && opaque < total / 2, "圆点面积占比异常: {opaque}/{total}");
        // 核心开关变化必须触发菜单签名变化，圆点才随刷新门更新
        let mut a = status(true, TunState::Running);
        let s_on = menu_signature(Some(&a), Some(&nodes()), false);
        a.core_running = false;
        assert_ne!(menu_signature(Some(&a), Some(&nodes()), false), s_on, "核心开关变化须触发菜单重建");
    }

    #[test]
    fn icon_state_mapping() {
        assert_eq!(tray_icon_state(false, TunState::Off), TrayIconState::Gray);
        assert_eq!(tray_icon_state(false, TunState::Running), TrayIconState::Gray, "核心关一律灰");
        assert_eq!(tray_icon_state(true, TunState::Off), TrayIconState::Blue);
        assert_eq!(tray_icon_state(true, TunState::Restoring), TrayIconState::Yellow);
        assert_eq!(tray_icon_state(true, TunState::Running), TrayIconState::Green);
        assert_eq!(tray_icon_state(true, TunState::Suppressed), TrayIconState::Blue, "已停（救援后）不黄着假装恢复中");
        assert_eq!(tray_icon_state(true, TunState::Recovering), TrayIconState::Yellow, "恢复重试中黄");
        assert_eq!(tray_icon_state(true, TunState::PendingStart), TrayIconState::Blue, "待启动不黄着假装恢复中");
        // 有效开关：抑制态点击走开启（清标记），其余按偏好
        assert!(tun_effective_on(true, TunState::Running));
        assert!(tun_effective_on(true, TunState::Restoring));
        assert!(tun_effective_on(true, TunState::PendingStart), "待启动勾选显示开、点击关闭");
        assert!(!tun_effective_on(true, TunState::Suppressed), "抑制态勾选显示未开、点击开启");
        assert!(!tun_effective_on(false, TunState::Off));
    }

    #[test]
    fn tun_state_classify_settles() {
        // classify(installed, running, enabled, restoring, recovering, suppressed)
        // 恢复中→运行中落定：运行证据齐备即运行中，恢复标记未清也不久停恢复中
        assert_eq!(TunState::classify(true, true, true, true, false, false), TunState::Running, "恢复未收尾但 TUN 已真运行");
        assert_eq!(TunState::classify(true, true, true, false, true, false), TunState::Running, "重试计数未清但已运行");
        assert_eq!(TunState::classify(true, true, true, false, false, true), TunState::Running, "运行中优先于抑制标记残留");
        // helper 超时/未查到运行证据时不误判恢复中：无恢复动作证据只是待启动
        assert_eq!(TunState::classify(true, false, true, false, false, false), TunState::PendingStart, "偏好开未运行且无恢复动作≠恢复中");
        // 恢复中只在恢复动作真实进行中出现
        assert_eq!(TunState::classify(true, false, true, true, false, false), TunState::Restoring);
        assert_eq!(TunState::classify(true, false, true, false, true, false), TunState::Recovering);
        assert_eq!(TunState::classify(true, false, true, true, true, false), TunState::Restoring, "守护恢复优先于看门狗重试");
        // 意图/抑制标记残留：抑制优先于恢复中，偏好关时不单独成态
        assert_eq!(TunState::classify(true, false, true, true, false, true), TunState::Suppressed, "抑制优先于恢复中");
        assert_eq!(TunState::classify(true, false, true, false, false, true), TunState::Suppressed, "rescue 后偏好开但已停");
        assert_eq!(TunState::classify(true, false, false, false, false, true), TunState::Off, "偏好关时抑制不单独成态");
        assert_eq!(TunState::classify(true, false, false, false, false, false), TunState::Off);
        assert_eq!(TunState::classify(false, false, true, false, false, false), TunState::Off, "helper 未安装不显示待启动/恢复中");
    }

    #[test]
    fn latency_parse_and_score() {
        assert_eq!(parse_latency_ms("237ms", "50ms"), Some(237), "真测速优先");
        assert_eq!(parse_latency_ms("timeout", "50ms"), Some(50), "真超时回退 TCP 显示");
        assert_eq!(parse_latency_ms("timeout", "timeout"), None);
        assert_eq!(parse_latency_ms("", ""), None);
        assert_eq!(latency_score("100ms", "timeout", 0), Some(100));
        assert_eq!(latency_score("timeout", "30ms", 0), Some(1_000_030));
        assert_eq!(latency_score("timeout", "timeout", 0), None, "双超时剔除");
        assert_eq!(latency_score("", "", 5), Some(2_000_005), "未测速保序排最后");
        assert!(latency_score("90ms", "", 9) < latency_score("timeout", "10ms", 0), "真测速组排在纯 TCP 组前");
    }

    #[test]
    fn status_line_text() {
        let mut st = status(false, TunState::Off);
        assert_eq!(tray_status_line(&st), "核心已停止 · 未选节点");
        st.connected = Some(TrayConnected { locator: "auto:sub:1".into(), label: "自动·CFNext（10 个候选）".into() });
        assert_eq!(tray_status_line(&st), "核心已停止 · 已选 自动·CFNext（10 个候选）");
        st.core_running = true;
        st.tun_state = TunState::Running;
        st.exit = Some(TrayExit { name: "香港-09".into(), delay_ms: Some(237) });
        assert_eq!(tray_status_line(&st), "核心运行中 · TUN 运行中 · 香港-09 · 237ms");
        st.tun_state = TunState::Restoring;
        assert!(tray_status_line(&st).contains("TUN 恢复中"));
        st.tun_state = TunState::Recovering;
        assert!(tray_status_line(&st).contains("TUN 恢复重试中"));
        st.tun_state = TunState::PendingStart;
        assert!(tray_status_line(&st).contains("TUN 待启动"));
        st.tun_state = TunState::Suppressed;
        assert!(tray_status_line(&st).contains("TUN 已停（救援后）"));
        st.tun_state = TunState::Off;
        st.sys_proxy_on = true;
        assert!(tray_status_line(&st).contains("系统代理（全局）"), "fixture 模式 global 应写全局");
        st.exit = Some(TrayExit { name: "美国-01".into(), delay_ms: None });
        assert_eq!(tray_status_line(&st), "核心运行中 · 系统代理（全局） · 美国-01");
        st.sys_proxy_mode = "rule".into();
        assert_eq!(tray_status_line(&st), "核心运行中 · 系统代理（规则） · 美国-01");
        // TUN 待启动时系统代理兜底开着：状态行一并写出模式
        st.tun_state = TunState::PendingStart;
        assert!(tray_status_line(&st).contains("TUN 待启动 · 系统代理（规则）"));
        // TUN 运行中状态行保持 TUN 口径（系统代理此时必关）
        st.tun_state = TunState::Running;
        st.sys_proxy_on = false;
        assert_eq!(tray_status_line(&st), "核心运行中 · TUN 运行中 · 美国-01");
    }

    #[test]
    fn sysproxy_pick_os_first_fallback_state() {
        // OS 实读优先：外部关掉代理时托盘随 OS 显示关，不被状态记录骗
        assert_eq!(sysproxy_pick(Some((false, "rule")), true, "global"), (false, "rule".to_string(), true));
        assert_eq!(sysproxy_pick(Some((true, "rule")), false, "global"), (true, "rule".to_string(), true));
        // OS 读不到降级状态记录
        assert_eq!(sysproxy_pick(None, true, "rule"), (true, "rule".to_string(), false));
    }

    #[test]
    fn menu_enable_matrix() {
        // 核心关：TUN/系统代理/切换节点置灰，核心与重启可用
        let st = status(false, TunState::Off);
        let e = menu_enable(&st, false);
        assert!(e.core && e.restart && !e.tun && !e.sysproxy && !e.nodes);
        // 核心开 + TUN 关：全可用
        let st = status(true, TunState::Off);
        let e = menu_enable(&st, false);
        assert!(e.core && e.tun && e.sysproxy && e.nodes && e.restart);
        // TUN 运行中/恢复中：系统代理仍可点（模式单选，一键切换过去，2.6.5）
        for ts in [TunState::Running, TunState::Restoring, TunState::Recovering] {
            let e = menu_enable(&status(true, ts), false);
            assert!(e.sysproxy && e.tun && e.nodes, "{ts:?} 时系统代理应可点切换");
        }
        // 系统代理开着时 TUN 同样可点切换
        let mut st = status(true, TunState::Off);
        st.sys_proxy_on = true;
        let e = menu_enable(&st, false);
        assert!(e.tun && e.sysproxy, "系统代理模式下 TUN 应可点切换");
        // TUN 待启动：系统代理可开（兜底）
        assert!(menu_enable(&status(true, TunState::PendingStart), false).sysproxy);
        // busy/acting：全项禁用防连点
        let mut st = status(true, TunState::Off);
        st.busy = true;
        let e = menu_enable(&st, false);
        assert!(!e.core && !e.tun && !e.sysproxy && !e.nodes && !e.restart);
        assert!(!menu_enable(&status(true, TunState::Off), true).core);
    }

    #[test]
    fn node_child_enabled_follows_parent() {
        // 父子一致性：所有状态组合下子项可用态恒等于父项 en.nodes
        for core in [false, true] {
            for busy in [false, true] {
                for acting in [false, true] {
                    let mut st = status(core, TunState::Off);
                    st.busy = busy;
                    let e = menu_enable(&st, acting);
                    assert_eq!(node_child_enabled(&e), e.nodes, "core={core} busy={busy} acting={acting}");
                }
            }
        }
        // 2.6.7 回归：菜单在核心未开时构建（子项生来禁用），核心开后
        // 活更新须把子项恢复可点，不等结构重建
        let built = menu_enable(&status(false, TunState::Off), false);
        assert!(!node_child_enabled(&built), "核心未开时子项应禁用");
        let after = menu_enable(&status(true, TunState::Off), false);
        assert!(node_child_enabled(&after), "核心开后子项应恢复可点");
        // 动作进行中禁用、动作结束恢复
        assert!(!node_child_enabled(&menu_enable(&status(true, TunState::Off), true)));
        assert!(node_child_enabled(&menu_enable(&status(true, TunState::Off), false)));
    }

    #[test]
    fn mode_switch_plan_and_rollback() {
        // TUN → 系统代理：先停 TUN 再开系统代理；失败回滚重开 TUN
        assert_eq!(
            mode_switch_steps(Some(TrayMode::Tun), TrayMode::SysProxy),
            vec![SwitchStep::StopTun, SwitchStep::StartSysProxy]
        );
        assert_eq!(
            mode_switch_rollback_steps(Some(TrayMode::Tun), TrayMode::SysProxy),
            vec![SwitchStep::StartTun],
            "开系统代理失败须恢复 TUN"
        );
        // 系统代理 → TUN：先关系统代理再开 TUN；失败回滚重开系统代理
        assert_eq!(
            mode_switch_steps(Some(TrayMode::SysProxy), TrayMode::Tun),
            vec![SwitchStep::StopSysProxy, SwitchStep::StartTun]
        );
        assert_eq!(
            mode_switch_rollback_steps(Some(TrayMode::SysProxy), TrayMode::Tun),
            vec![SwitchStep::StartSysProxy],
            "开 TUN 失败须恢复系统代理"
        );
        // 点当前已生效模式：空步序（无动作，不重复触发）
        assert!(mode_switch_steps(Some(TrayMode::Tun), TrayMode::Tun).is_empty());
        assert!(mode_switch_steps(Some(TrayMode::SysProxy), TrayMode::SysProxy).is_empty());
        assert!(mode_switch_rollback_steps(Some(TrayMode::Tun), TrayMode::Tun).is_empty());
        // 直连切入：只启目标；失败无回滚（仍是直连原状态）
        assert_eq!(mode_switch_steps(None, TrayMode::Tun), vec![SwitchStep::StartTun]);
        assert_eq!(mode_switch_steps(None, TrayMode::SysProxy), vec![SwitchStep::StartSysProxy]);
        assert!(mode_switch_rollback_steps(None, TrayMode::Tun).is_empty());
        assert!(mode_switch_rollback_steps(None, TrayMode::SysProxy).is_empty());
    }

    #[test]
    fn sysproxy_tun_guard_matrix() {
        use SysproxyTunGuard::*;
        let t = SYSPROXY_TUN_STOP_TIMEOUT_MS;
        // helper 未报运行：偏好开/关都放行（TUN 没在捕获）
        assert_eq!(sysproxy_tun_guard(true, false, 0, t), Proceed);
        assert_eq!(sysproxy_tun_guard(false, false, 0, t), Proceed);
        assert_eq!(sysproxy_tun_guard(false, false, t + 1, t), Proceed);
        // 偏好开且 TUN 运行：立即拒绝，不等（页面语义不变）
        assert_eq!(sysproxy_tun_guard(true, true, 0, t), RefuseActive);
        assert_eq!(sysproxy_tun_guard(true, true, t + 1, t), RefuseActive);
        // 偏好已关、TUN 还在退出：未超时先等（2.6.8 回归：旧守卫此处误拒）
        assert_eq!(sysproxy_tun_guard(false, true, 0, t), Wait);
        assert_eq!(sysproxy_tun_guard(false, true, t - 1, t), Wait);
        // 等满上限仍运行：报停止超时拒绝
        assert_eq!(sysproxy_tun_guard(false, true, t, t), RefuseTimeout);
        assert_eq!(sysproxy_tun_guard(false, true, t + 5_000, t), RefuseTimeout);
        // 等待途中偏好被重新打开（用户又开了 TUN）：立即按真在用拒绝
        assert_eq!(sysproxy_tun_guard(true, true, 500, t), RefuseActive);
    }

    #[test]
    fn current_mode_matrix() {
        // TUN 真运行/恢复中：TUN 模式
        for ts in [TunState::Running, TunState::Restoring, TunState::Recovering] {
            assert_eq!(current_mode(&status(true, ts)), Some(TrayMode::Tun), "{ts:?}");
        }
        // TUN 待启动但系统代理兜底开着：实际走系统代理，点 TUN 应切换
        let mut st = status(true, TunState::PendingStart);
        st.sys_proxy_on = true;
        assert_eq!(current_mode(&st), Some(TrayMode::SysProxy));
        // TUN 待启动且系统代理关：意图 TUN
        assert_eq!(current_mode(&status(true, TunState::PendingStart)), Some(TrayMode::Tun));
        // 已停（救援后）+ 系统代理开：系统代理模式
        let mut st = status(true, TunState::Suppressed);
        st.sys_proxy_on = true;
        assert_eq!(current_mode(&st), Some(TrayMode::SysProxy));
        // TUN 关 + 系统代理开 / 都关
        let mut st = status(true, TunState::Off);
        st.sys_proxy_on = true;
        assert_eq!(current_mode(&st), Some(TrayMode::SysProxy));
        assert_eq!(current_mode(&status(true, TunState::Off)), None, "直连无模式");
        // 核心未开：无模式（菜单两项置灰，点击不触发切换）
        let mut st = status(false, TunState::Running);
        st.sys_proxy_on = true;
        assert_eq!(current_mode(&st), None);
        let e = menu_enable(&st, false);
        assert!(!e.tun && !e.sysproxy, "核心关两项置灰");
        // 模式 JSON 口径（托盘接口 mode 字段）
        assert_eq!(serde_json::to_value(TrayMode::Tun).unwrap(), "tun");
        assert_eq!(serde_json::to_value(TrayMode::SysProxy).unwrap(), "sysProxy");
        assert_eq!(serde_json::from_value::<TrayMode>(serde_json::json!("sysProxy")).unwrap(), TrayMode::SysProxy);
    }

    #[test]
    fn rate_format() {
        assert_eq!(fmt_rate(0), "0 B/s");
        assert_eq!(fmt_rate(512), "512 B/s");
        assert_eq!(fmt_rate(2048), "2.0 KB/s");
        assert_eq!(fmt_rate(3 * 1024 * 1024), "3.0 MB/s");
    }

    #[test]
    fn auth_matrix() {
        assert!(tray_auth_allowed(true, false, "abc", "abc"));
        assert!(!tray_auth_allowed(false, false, "abc", "abc"), "非回环拒绝");
        assert!(!tray_auth_allowed(true, true, "abc", "abc"), "带 Origin 的跨站请求拒绝");
        assert!(!tray_auth_allowed(true, false, "wrong", "abc"), "错 token 拒绝");
        assert!(!tray_auth_allowed(true, false, "", "abc"), "无 token 拒绝");
        assert!(!tray_auth_allowed(true, false, "abc", ""), "守护未生成 token 时全拒");
    }

    #[test]
    fn respawn_backoff() {
        assert_eq!(tray_respawn_delay_secs(0), 0);
        assert_eq!(tray_respawn_delay_secs(1), 2);
        assert_eq!(tray_respawn_delay_secs(3), 8);
        assert_eq!(tray_respawn_delay_secs(9), 30);
    }

    fn nodes() -> TrayNodeList {
        TrayNodeList {
            autos: vec![TrayAutoEntry { locator: "auto:sub:1".into(), label: "自动·CFNext".into(), candidates: 10, current: true }],
            nodes: vec![TrayNodeEntry { locator: "node:1".into(), name: "香港-09".into(), delay_ms: Some(237), current: false, is_exit: true }],
        }
    }

    #[test]
    fn menu_signature_ignores_volatile_fields() {
        let mut a = status(true, TunState::Off);
        a.exit = Some(TrayExit { name: "香港-09".into(), delay_ms: Some(237) });
        a.up_rate = 100;
        a.down_rate = 200;
        let mut b = a.clone();
        b.exit = Some(TrayExit { name: "香港-09".into(), delay_ms: Some(180) });
        b.up_rate = 999_999;
        b.down_rate = 888_888;
        let mut n2 = nodes();
        n2.nodes[0].delay_ms = Some(90);
        assert_eq!(
            menu_signature(Some(&a), Some(&nodes()), false),
            menu_signature(Some(&b), Some(&n2), false),
            "速率/延迟变化不得触发菜单重建（2 秒消失缺陷根因）"
        );
    }

    #[test]
    fn menu_signature_tracks_menu_fields() {
        let base = status(true, TunState::Off);
        let sig = |st: &TrayStatus, n: Option<&TrayNodeList>, acting: bool| menu_signature(Some(st), n, acting);
        let s0 = sig(&base, Some(&nodes()), false);
        let mut v = base.clone();
        v.core_running = false;
        assert_ne!(sig(&v, Some(&nodes()), false), s0, "核心开关");
        v = base.clone();
        v.tun_state = TunState::Running;
        v.tun_enabled = true;
        assert_ne!(sig(&v, Some(&nodes()), false), s0, "TUN 状态");
        v = base.clone();
        v.sys_proxy_on = true;
        assert_ne!(sig(&v, Some(&nodes()), false), s0, "系统代理勾选");
        v = base.clone();
        v.busy = true;
        assert_ne!(sig(&v, Some(&nodes()), false), s0, "busy 影响可用态");
        assert_ne!(sig(&base, Some(&nodes()), true), s0, "acting 影响可用态");
        v = base.clone();
        v.connected = Some(TrayConnected { locator: "node:1".into(), label: "香港-09".into() });
        assert_ne!(sig(&v, Some(&nodes()), false), s0, "已选节点文案");
        v = base.clone();
        v.exit = Some(TrayExit { name: "美国-01".into(), delay_ms: None });
        assert_ne!(sig(&v, Some(&nodes()), false), s0, "出口名");
        let mut n = nodes();
        n.nodes[0].current = true;
        assert_ne!(sig(&base, Some(&n), false), s0, "节点勾选");
        n = nodes();
        n.autos[0].candidates = 11;
        assert_ne!(sig(&base, Some(&n), false), s0, "自动组候选数文案");
        assert_ne!(sig(&base, None, false), s0, "节点读取中与已加载不同");
        assert_eq!(menu_signature(None, None, false), "daemon-down");
        assert_ne!(menu_signature(None, None, false), s0, "守护不可达是独立菜单形态");
    }

    #[test]
    fn menu_gate_blocks_rebuild_while_open() {
        let mut g = MenuRefreshGate::new();
        assert!(g.on_snapshot("a".into(), 0), "首次快照建菜单");
        assert!(!g.on_snapshot("a".into(), 2), "签名不变不重建");
        g.on_menu_opened(3);
        assert!(g.is_open());
        assert!(!g.on_snapshot("b".into(), 4), "打开期签名变化不重建");
        assert!(!g.on_snapshot("c".into(), 6), "打开期连续变化仍不重建");
        assert!(g.on_menu_closed(), "关闭后积压刷新放行一次");
        assert!(!g.on_menu_closed(), "无积压时关闭不重建");
        assert!(!g.on_snapshot("c".into(), 8), "已应用的签名不重建");
        assert!(g.on_snapshot("d".into(), 10), "关闭状态下签名变化立即重建");
    }

    #[test]
    fn menu_gate_pending_clears_when_state_returns() {
        let mut g = MenuRefreshGate::new();
        assert!(g.on_snapshot("a".into(), 0));
        g.on_menu_opened(1);
        assert!(!g.on_snapshot("b".into(), 2));
        assert!(!g.on_snapshot("a".into(), 4), "状态回到当前菜单样子");
        assert!(!g.on_menu_closed(), "积压已作废，关闭不重建");
    }

    #[test]
    fn menu_gate_fallback_expires_open_state() {
        let mut g = MenuRefreshGate::new();
        assert!(g.on_snapshot("a".into(), 0));
        g.on_menu_opened(10);
        assert!(!g.on_snapshot("b".into(), 12));
        assert!(!g.poll(10 + MENU_OPEN_FALLBACK_SECS - 1), "兜底未到期不放行");
        assert!(g.poll(10 + MENU_OPEN_FALLBACK_SECS), "Esc 关闭无事件时兜底放行积压刷新");
        assert!(!g.is_open());
        // 兜底后新一轮打开/关闭正常工作
        g.on_menu_opened(100);
        assert!(!g.on_snapshot("c".into(), 101));
        assert!(g.on_menu_closed());
    }

    #[test]
    fn menu_gate_snapshot_after_fallback_rebuilds() {
        let mut g = MenuRefreshGate::new();
        assert!(g.on_snapshot("a".into(), 0));
        g.on_menu_opened(0);
        assert!(g.on_snapshot("b".into(), MENU_OPEN_FALLBACK_SECS), "打开标记已过期时快照直接重建");
        assert!(!g.is_open());
    }

    #[test]
    fn structure_signature_ignores_live_fields() {
        // 状态字段变化（核心开关/busy/TUN/系统代理/出口）走原地更新，
        // 不得触发整表重建；节点条目变化才重建。
        let base = status(true, TunState::Running);
        let s0 = menu_structure_signature(Some(&base), Some(&nodes()));
        let mut v = base.clone();
        v.core_running = false;
        v.busy = true;
        v.tun_state = TunState::Off;
        v.tun_enabled = false;
        v.sys_proxy_on = true;
        v.exit = Some(TrayExit { name: "美国-01".into(), delay_ms: Some(90) });
        v.up_rate = 12345;
        assert_eq!(menu_structure_signature(Some(&v), Some(&nodes())), s0, "状态字段变化不重建菜单结构");
        let mut n = nodes();
        n.nodes[0].current = true;
        assert_ne!(menu_structure_signature(Some(&base), Some(&n)), s0, "节点勾选变化重建子菜单");
        n = nodes();
        n.autos[0].candidates = 11;
        assert_ne!(menu_structure_signature(Some(&base), Some(&n)), s0, "自动组候选数变化重建");
        assert_ne!(menu_structure_signature(Some(&base), None), s0, "节点读取中与已加载不同");
        assert_eq!(menu_structure_signature(None, None), "daemon-down");
        assert_ne!(menu_structure_signature(None, Some(&nodes())), s0, "守护断开是独立结构");
    }

    #[test]
    fn sync_view_degrades_and_recovers() {
        assert_eq!(sync_view(0, false), SyncView::Live);
        assert_eq!(sync_view(0, true), SyncView::Live, "拉取成功立即回到实时");
        assert_eq!(sync_view(1, true), SyncView::Stale, "短暂失败保留上一份快照");
        assert_eq!(sync_view(SNAPSHOT_STALE_AFTER, true), SyncView::Stale);
        assert_eq!(sync_view(SNAPSHOT_STALE_AFTER + 1, true), SyncView::Down, "超限明确降级为连接中断");
        assert_eq!(sync_view(1, false), SyncView::Down, "从未成功过直接连接中断菜单");
    }

    #[test]
    fn menu_gate_reopen_does_not_reset_fallback() {
        // Esc 关闭无事件：open 标记残留时反复重开不得重置兜底计时，
        // 否则积压重建永不放行（真机菜单冻结旧状态的活锁）。
        let mut g = MenuRefreshGate::new();
        assert!(g.on_snapshot("a".into(), 0));
        g.on_menu_opened(10);
        assert!(!g.on_snapshot("b".into(), 12), "打开期积压");
        g.on_menu_opened(40); // Esc 关闭后重开（无关闭事件，标记残留）
        assert!(g.poll(10 + MENU_OPEN_FALLBACK_SECS), "兜底按首次打开计时放行");
        assert!(!g.is_open());
    }

    #[test]
    fn core_state_drives_menu_build_decisions() {
        // core_running 真/假两种菜单构建判定：圆点、状态行、TUN 文案同源；
        // 圆点经托盘图标状态判定（核心+TUN 开=绿、核心关=灰）。
        let on = status(true, TunState::Running);
        assert_eq!(core_dot(tray_icon_state(on.core_running, on.tun_state)), CoreDot::Green);
        assert!(tray_status_line(&on).starts_with("核心运行中"));
        assert_eq!(tun_menu_label(on.tun_state), "TUN");
        let mut off = status(false, TunState::Off);
        off.connected = Some(TrayConnected { locator: "auto:sub:1".into(), label: "自动·CFNext（10 个候选）".into() });
        assert_eq!(core_dot(tray_icon_state(off.core_running, off.tun_state)), CoreDot::Gray);
        assert_eq!(tray_status_line(&off), "核心已停止 · 已选 自动·CFNext（10 个候选）");
        assert_eq!(tun_menu_label(TunState::Restoring), "TUN（恢复中）");
        assert_eq!(tun_menu_label(TunState::Recovering), "TUN（恢复重试中）");
        assert_eq!(tun_menu_label(TunState::PendingStart), "TUN（待启动）");
        assert_eq!(tun_menu_label(TunState::Suppressed), "TUN（已停，救援后）");
        // 核心停→起的转换必须改变菜单签名（原地更新与结构判定都感知）
        assert_ne!(
            menu_signature(Some(&off), Some(&nodes()), false),
            menu_signature(Some(&on), Some(&nodes()), false),
            "核心开关转换须被菜单感知"
        );
    }

    #[test]
    fn status_json_roundtrip() {
        let st = status(true, TunState::Restoring);
        let v = serde_json::to_value(&st).unwrap();
        assert_eq!(v["tunState"], "restoring");
        assert_eq!(v["coreRunning"], true);
        let back: TrayStatus = serde_json::from_value(v).unwrap();
        assert_eq!(back, st);
    }
}
