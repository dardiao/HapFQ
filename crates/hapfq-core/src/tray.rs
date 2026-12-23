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
/// 「核心」菜单项标题：恒为纯文字（圆点走状态列/图片列图形）。
/// 2.6.16–2.6.17 的 emoji 圆点变通已退役（3.0.0-rc.1：状态列
/// 圆点真机成立，emoji 路径删除，不再保留双轨）。
pub fn core_item_title() -> &'static str {
    "核心"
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

/// 探活去抖（3.0.5）：守护探活单次失败（瞬时连接抖动/守护忙）
/// 不再立即落 ready=false 触发页面重载风暴；连续 3 次失败才
/// 判定守护不可达，一次成功立即恢复就绪。初始未就绪：首次
/// 成功前恒 false，不误报就绪。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProbeDebounce {
    ready: bool,
    consecutive_failures: u32,
}

/// 连续失败判定不可达的阈值（探活 500ms 一轮，3 次约 1.5 秒）。
pub const PROBE_DEBOUNCE_FAILURES: u32 = 3;

impl ProbeDebounce {
    pub fn new() -> Self {
        Self::default()
    }

    /// 喂一轮探活结果，返回去抖后的就绪状态。
    pub fn observe(&mut self, ok: bool) -> bool {
        if ok {
            self.consecutive_failures = 0;
            self.ready = true;
        } else {
            self.consecutive_failures = self.consecutive_failures.saturating_add(1);
            if self.consecutive_failures >= PROBE_DEBOUNCE_FAILURES {
                self.ready = false;
            }
        }
        self.ready
    }
}

/// 接管恢复待办重投判定（纯函数，3.0.5）：守护置恢复显示待办
/// 后托盘未在 10 秒内回窗口确认（ack），判定应重投一次；最多
/// 重投 2 次防无限循环。sent_at_ms=0（未投递）/已确认/重投
/// 耗尽均不重投。时钟回拨按 0 间隔处理，不误重投。
pub fn restore_redelivery_due(sent_at_ms: u64, now_ms: u64, acked: bool, redeliveries: u32) -> bool {
    sent_at_ms > 0 && !acked && redeliveries < 2 && now_ms.saturating_sub(sent_at_ms) >= 10_000
}

/// 窗口显示确认（ack(true)）兜底时限（3.0.5 M22④）：窗口
/// 可见满 8 秒仍无守护页加载完成事件，也发 ack(true) 兜底，
/// 防守护页加载事件丢失时桌面入口永远等不到确认。
pub const ACK_VISIBLE_FALLBACK_MS: u64 = 8_000;

/// 窗口显示确认时机判定（纯函数，3.0.5 M22④）：窗口显示后
/// 不立即 ack(true)——守护页（守护源 URL）首次加载完成才
/// 确认，确认的语义是「守护页面已真正显示」而非「窗口框已
/// 弹出」；窗口可见满兜底时限仍无加载完成事件也确认。
pub fn ack_decision(page_loaded: bool, visible_ms: u64) -> bool {
    page_loaded || visible_ms >= ACK_VISIBLE_FALLBACK_MS
}

/// URL 的 host:port 拆分（纯函数）：http/https 才返回，
/// host 小写化、port 为字符串（无端口为空串）；IPv6 字面量
/// 保留方括号形态。解析失败返回 None。
fn url_host_port(url: &str) -> Option<(String, String)> {
    let rest = url.trim().strip_prefix("http://").or_else(|| url.trim().strip_prefix("https://"))?;
    let host_port = rest.split('/').next().unwrap_or("");
    // 去掉可能的 userinfo（守护地址不会带，防御性处理）
    let host_port = host_port.rsplit('@').next().unwrap_or(host_port);
    if let Some(stripped) = host_port.strip_prefix('[') {
        let (host, after) = stripped.split_once(']')?;
        let port = after.strip_prefix(':').unwrap_or("");
        return Some((format!("[{}]", host.to_ascii_lowercase()), port.to_string()));
    }
    match host_port.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => Some((h.to_ascii_lowercase(), p.to_string())),
        _ => Some((host_port.to_ascii_lowercase(), String::new())),
    }
}

/// URL 是否守护源（纯函数，3.0.5）：host:port 与守护地址
/// 完全一致才算守护页加载完成（ack 时机判定用）。守护地址
/// 恒带端口；URL 无端口不算同源。
pub fn daemon_origin_matches(url: &str, base_url: &str) -> bool {
    match (url_host_port(url), url_host_port(base_url)) {
        (Some((uh, up)), Some((bh, bp))) => !bp.is_empty() && up == bp && uh == bh,
        _ => false,
    }
}

/// 回环异端口导航是否守护改口候选（纯函数，3.0.5）：页面
/// 改页面口后在应用窗口内跳新口，导航拦截看到回环地址但
/// 端口与守护现地址不同——可能是守护已迁到新口（应采纳
/// 新口并在窗口内加载），也可能是本机其他服务（应交系统
/// 浏览器）。本判定只圈候选，是否真是守护由探活 /api/version
/// 确认后采纳。非回环/同端口/无端口均不是候选。
pub fn loopback_daemon_move_candidate(url: &str, base_url: &str) -> bool {
    let (Some((uh, up)), Some((_, bp))) = (url_host_port(url), url_host_port(base_url)) else {
        return false;
    };
    let loopback = matches!(uh.as_str(), "127.0.0.1" | "localhost" | "[::1]");
    loopback && !up.is_empty() && up != bp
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

/// 下载 started 条目保留时限（3.0.5）：开始后 10 分钟仍无
/// 完成回调的条目视为已死（下载被取消/回调丢失），归并前
/// 先清掉，防陈旧条目把新下载的完成路径错配到旧路径。
pub const DOWNLOAD_STARTED_TTL_MS: u64 = 600_000;
/// 下载 started 条目总量封顶（3.0.5）：超限丢最旧，
/// 防回调丢失时队列无界增长。
pub const DOWNLOAD_STARTED_MAX: usize = 16;

/// 下载 started 队列清理（纯函数，3.0.5）：条目带开始时刻
/// （epoch 毫秒）；先丢超过保留时限的条目，再按总量封顶
/// 从最旧开始丢。时钟回拨的条目（时刻在未来）保留。
pub fn prune_download_started(started: &mut Vec<(String, std::path::PathBuf, u64)>, now_ms: u64) {
    started.retain(|(_, _, at)| now_ms.saturating_sub(*at) <= DOWNLOAD_STARTED_TTL_MS);
    while started.len() > DOWNLOAD_STARTED_MAX {
        started.remove(0);
    }
}

/// 下载完成路径归并（纯函数，3.0.0-alpha.3；3.0.5 条目带
/// 时刻）：macOS 完成回调不带路径，用 started 阶段按 URL
/// 捕获的目标路径补齐；Windows 完成回调自带路径时优先用
/// 它。同 URL 多次下载按 FIFO 取最早一条。归并前先清理
/// 过期/超限条目（见 prune_download_started）。
pub fn resolve_download_path(started: &mut Vec<(String, std::path::PathBuf, u64)>, url: &str, completed_path: Option<std::path::PathBuf>, now_ms: u64) -> Option<std::path::PathBuf> {
    prune_download_started(started, now_ms);
    let captured = started.iter().position(|(u, _, _)| u == url).map(|i| started.remove(i).1);
    completed_path.or(captured)
}

/// 原生剪贴板粘贴回填脚本（纯函数，3.0.0-rc.2）：托盘进程读
/// 系统剪贴板文本后注入页面 __hapfqPaste；文本经 JSON 字符串
/// 转义，页面无该函数时静默跳过。空串表示剪贴板无文本。
pub fn paste_text_script(text: &str) -> String {
    let t = serde_json::to_string(text).unwrap_or_else(|_| "\"\"".to_string());
    format!("if (typeof window.__hapfqPaste === 'function') window.__hapfqPaste({t});")
}

/// 下载提示无回调兜底时限（3.0.0-rc.5）：开始后 60 秒无任何
/// 进度/完成回调，提示转「下载状态未知」并消失，防永久残留。
pub const DOWNLOAD_TOAST_STALE_MS: u64 = 60_000;
/// 下载完成提示自动消失时限（3.0.0-rc.5）。
pub const DOWNLOAD_TOAST_DONE_MS: u64 = 3_000;
/// 下载失败提示自动消失时限（3.0.0-rc.5）。
pub const DOWNLOAD_TOAST_FAIL_MS: u64 = 5_000;

/// 下载提示状态机（纯函数，3.0.0-rc.5）：单一提示元素全生命周期
/// ——开始建提示、进度更新同一元素、完成/失败/超时在同一元素上
/// 收尾自动消失；× 关闭后本轮后续回调一律忽略（防复活），新一轮
/// 用户触发的 Started 才重新建提示。3.0.5：60 秒 stale 兜底进入
/// FinishedStale（提示转「下载状态未知」）而非终态 Finished——
/// stale 后迟到的 Done/Failed 仍要报真实结果（迟到完成显示
/// 已下载路径），只有正常 Finished 后的迟到事件才忽略。
/// 页面 JS 同构实现（ui.html __hapfqDownloadEvent），改判定两边一起改。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadToastState {
    Idle,
    Active,
    Finished,
    /// stale 兜底已触发（「下载状态未知」）：非终态，迟到
    /// Done/Failed 仍收尾报真实结果
    FinishedStale,
    Dismissed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadToastEvent {
    /// 用户在页面触发下载（新一轮）
    Started,
    /// 原生 started/进度回调（带目标路径文案）
    Progress,
    Done,
    Failed,
    /// 60 秒无回调兜底
    Stale,
    /// 用户点 × 关闭
    ClosedByUser,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadToastAction {
    Show,
    Update,
    FinishOk,
    FinishErr,
    FinishStale,
    Ignore,
}

pub fn download_toast_transition(state: DownloadToastState, event: DownloadToastEvent) -> (DownloadToastState, DownloadToastAction) {
    use DownloadToastAction::*;
    use DownloadToastEvent::*;
    use DownloadToastState::*;
    match (state, event) {
        (_, ClosedByUser) => (Dismissed, Ignore),
        (Dismissed, Started) => (Active, Show),
        (Dismissed, _) => (Dismissed, Ignore),
        (Idle, Started) | (Idle, Progress) => (Active, Show),
        (Idle, Done) => (Finished, FinishOk),
        (Idle, Failed) => (Finished, FinishErr),
        (Idle, Stale) => (Idle, Ignore),
        (Active, Started) | (Active, Progress) => (Active, Update),
        (Active, Done) => (Finished, FinishOk),
        (Active, Failed) => (Finished, FinishErr),
        (Active, Stale) => (FinishedStale, FinishStale),
        // stale 后迟到完成/失败：报真实结果（已下载路径/失败），
        // 不被「下载状态未知」吞掉；再次 Stale 无动作；新一轮
        // Started/原生 Progress 重新建提示
        (FinishedStale, Done) => (Finished, FinishOk),
        (FinishedStale, Failed) => (Finished, FinishErr),
        (FinishedStale, Started) | (FinishedStale, Progress) => (Active, Show),
        (FinishedStale, Stale) => (FinishedStale, Ignore),
        (Finished, Started) | (Finished, Progress) => (Active, Show),
        (Finished, _) => (Finished, Ignore),
    }
}

/// 下载事件注入脚本（纯函数，3.0.0-rc.5）：原生下载回调不再直
/// 接新建 toast，改把事件喂给页面下载提示状态机
/// __hapfqDownloadEvent（单一提示元素）；kind 取
/// progress/done/failed，text 为路径或失败原因（可空）。文本经
/// JSON 字符串转义，页面无该函数时静默跳过。
pub fn download_event_script(kind: &str, text: Option<&str>) -> String {
    let k = serde_json::to_string(kind).unwrap_or_else(|_| "\"progress\"".to_string());
    let t = serde_json::to_string(text.unwrap_or("")).unwrap_or_else(|_| "\"\"".to_string());
    format!("if (typeof window.__hapfqDownloadEvent === 'function') window.__hapfqDownloadEvent({k}, {t});")
}

/// 浏览器打开防抖窗口（3.0.0-rc.6）：浏览器模式下连点托盘
/// 「打开 HapFQ 页面」会重复堆标签（真机证据 2026-12-20
/// 21:19）；上次打开后 5 秒内的重复触发直接忽略。判定收敛
/// 到托盘 open_page 与桌面入口 open_page_cmd 共用的落盘时刻
/// （~/.hapfq/open-page-last.json），两条路径同一口径。
pub const OPEN_PAGE_DEBOUNCE_MS: u64 = 5_000;

/// 防抖判定（纯函数）：last_open_ms 为上次成功打开的 epoch
/// 毫秒（0=从未打开）；距上次不足窗口期即防抖忽略。时钟回拨
/// （now<last）按 0 间隔处理，同样防抖，不误开。
pub fn open_page_debounced(last_open_ms: u64, now_ms: u64) -> bool {
    last_open_ms > 0 && now_ms.saturating_sub(last_open_ms) < OPEN_PAGE_DEBOUNCE_MS
}

/// 重复标签心跳（3.0.0-rc.6，仅浏览器模式）：页面 localStorage
/// 单键心跳 {tabId, bootId, at}，持有标签每 1.5 秒续约，
/// 15 秒未续约视为过期可接管（3.0.5 由 5 秒放宽：后台标签
/// 定时器被浏览器节流时 5 秒太紧、易误接管）。持有者 bootId
/// 与本标签不同（守护重启过、心跳是旧守护时代的残留）直接
/// 接管，不等过期。页面 JS 与本组纯函数同构
/// （tab_guard_action 镜像 __hapfqTabGuardTick），改判定两边
/// 同改。应用窗口（window.ipc 存在）不写心跳、不受守护。
pub const TAB_HEARTBEAT_RENEW_MS: u64 = 1_500;
pub const TAB_HEARTBEAT_STALE_MS: u64 = 15_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TabGuardAction {
    /// 本标签持有心跳（写入/续约），正常使用
    Claim,
    /// 已有其他活跃标签持有，本标签显示重复提示
    ShowDuplicate,
}

/// 心跳新鲜度（纯函数）：at 为持有者上次续约 epoch 毫秒
/// （0=无心跳）；距今不超过过期窗口即新鲜。时钟回拨按新鲜
/// 处理，不误接管。
pub fn tab_heartbeat_fresh(at_ms: u64, now_ms: u64) -> bool {
    at_ms > 0 && now_ms.saturating_sub(at_ms) <= TAB_HEARTBEAT_STALE_MS
}

/// 标签守护判定（纯函数）：holder 为心跳现持有者
/// (tabId, bootId, 续约时刻)，None=无心跳。本标签持有→续约；
/// 无心跳/心跳过期→接管持有；他人新鲜持有→重复提示。
/// 持有者 bootId 与本标签 bootId 不同（守护重启过、心跳是
/// 旧守护时代残留）→ 视为陈旧持有者直接接管，不等 15 秒
/// 过期；任一侧 bootId 为空（版本尚未拉到）时不比对、回退
/// 新鲜度判定，防持有者首轮心跳 bootId 未就绪被误接管。
/// 「继续在此标签使用」按钮走强制接管（JS 直接写本标签
/// 心跳），旧标签下次续约判定落到 ShowDuplicate 反显提示。
pub fn tab_guard_action(own_tab_id: &str, own_boot_id: &str, holder: Option<(&str, &str, u64)>, now_ms: u64) -> TabGuardAction {
    match holder {
        None => TabGuardAction::Claim,
        Some((id, _, _)) if id == own_tab_id => TabGuardAction::Claim,
        Some((_, boot, _)) if !boot.is_empty() && !own_boot_id.is_empty() && boot != own_boot_id => TabGuardAction::Claim,
        Some((_, _, at)) if tab_heartbeat_fresh(at, now_ms) => TabGuardAction::ShowDuplicate,
        Some(_) => TabGuardAction::Claim,
    }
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
    /// 页面打开方式（3.0.0-rc.1）：window（应用窗口，默认）| browser。
    /// 托盘菜单/桌面入口/恢复 pill 三入口统一按此判定；旧守护快照
    /// 无此字段时默认 window。
    #[serde(default = "default_page_open_mode")]
    pub open_mode: String,
    /// 隐藏应用窗口待办（3.0.0-rc.4）：守护在 GET /api/tray/status
    /// 时取走（取后清零），托盘拿到即隐藏应用窗口（隐藏前落盘
    /// 几何并上报显隐）；动作接口返回的快照里恒为 false。
    #[serde(default)]
    pub hide_window: bool,
    /// 开浏览器页面待办（3.0.0-rc.4）：守护在 GET /api/tray/status
    /// 时取走，托盘拿到即隐藏应用窗口并开系统浏览器标签（设置里
    /// 从应用窗口切到浏览器模式保存后让用户落到浏览器页面）。
    #[serde(default)]
    pub open_browser: bool,
    /// 本轮 show_window 来自更新/重启接管恢复（3.0.1）：守护把
    /// 恢复待办并入 show_window 交付时同步置位，托盘据此把带前
    /// 日志来源标 restore（与桌面入口/.app 的 app 区分）；旧守护
    /// 快照无此字段时默认 false。
    #[serde(default)]
    pub restore_window: bool,
}

fn default_page_open_mode() -> String {
    "window".to_string()
}

/// 页面打开方式归一化（纯函数）：只有显式 browser 走浏览器，
/// 其余（window/空/非法旧值）一律应用窗口——打开方式写坏不能
/// 让桌面入口落空。
pub fn normalized_page_open_mode(mode: &str) -> &'static str {
    if mode.trim() == "browser" {
        "browser"
    } else {
        "window"
    }
}

/// 三条打开入口是否走应用窗口（纯判定）：浏览器模式下托盘菜单、
/// 桌面入口、恢复 pill 都改开系统浏览器，行为回到 2.6.x。
pub fn open_entry_uses_window(mode: &str) -> bool {
    normalized_page_open_mode(mode) == "window"
}

/// 应用窗口专属标记（3.0.3 严格互斥）：wry 建窗时以 with_user_agent
/// 注入（主文档与子资源请求都带，浏览器没有）；页面 JS 的 API
/// 请求另带 X-HapFQ-Surface: window 头（window.ipc 存在时才带，
/// rc.4 起）。两者任一命中即视为应用窗口来源。
pub const APP_WINDOW_UA_MARKER: &str = "HapFQAppWindow/1";
pub const APP_WINDOW_USER_AGENT: &str = "Mozilla/5.0 (compatible; HapFQAppWindow/1)";

pub fn has_app_marker(user_agent: Option<&str>, surface_header: Option<&str>) -> bool {
    user_agent.map(|ua| ua.contains(APP_WINDOW_UA_MARKER)).unwrap_or(false) || surface_header == Some("window")
}

/// 页面访问判定（3.0.3 严格互斥，3.0.4 双向对称）：应用窗口
/// 模式下无标记来源（浏览器）只给提示页；回退状态（应用窗口
/// 创建失败已回退浏览器）期间浏览器放行，不能把人锁死。
/// 浏览器模式下带应用标记的来源（残留未收起的应用窗口）同样
/// 只给反向提示页、API 拒绝——托盘在浏览器模式本就不开窗口、
/// 切浏览器时窗口收起，残留窗口若仍可见不得继续可用；
/// 浏览器来源（无标记）一律放行，用户永远能从浏览器进设置
/// 切回，不存在锁死路径。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageAccess {
    Allow,
    /// 应用窗口模式 + 浏览器来源：给「当前为应用窗口模式」提示页
    Notice,
    /// 浏览器模式 + 应用窗口来源：给「当前为浏览器模式」提示页
    BrowserNotice,
}

pub fn page_access(mode: &str, has_app_marker: bool, fallback_active: bool) -> PageAccess {
    if normalized_page_open_mode(mode) != "window" {
        return if has_app_marker { PageAccess::BrowserNotice } else { PageAccess::Allow };
    }
    if has_app_marker || fallback_active {
        PageAccess::Allow
    } else {
        PageAccess::Notice
    }
}

/// 更新/重启接管后是否恢复显示应用窗口（纯判定，3.0.0-rc.1）：
/// 更新前窗口可见、托盘开着、打开方式为应用窗口、且没有更新的
/// show_window 待办在途时才置恢复待办，防与桌面入口待办重复弹窗。
pub fn window_restore_should_pend(intent_window_visible: bool, tray_enabled: bool, open_mode: &str, show_pending: bool) -> bool {
    intent_window_visible && tray_enabled && open_entry_uses_window(open_mode) && !show_pending
}

/// 接管恢复的窗口显隐证据取较新者（纯判定，3.0.0-rc.2）：重启
/// 意图快照在更新/重启流程开始时定格，安装数秒窗口内用户开关
/// 窗口只更新 window-visible.json；取 at 较新的一份显隐，防接管
/// 后恢复状态与实际相反。meta_at<=0（无证据文件）用意图值。
pub fn window_evidence_newer(intent_visible: bool, intent_at: i64, meta_visible: bool, meta_at: i64) -> bool {
    if meta_at > intent_at {
        meta_visible
    } else {
        intent_visible
    }
}

/// 应用窗口存在状态（3.0.0-rc.4 显隐决策输入）：未创建（托盘
/// 还没建过窗口）/ 已创建但隐藏 / 已创建且可见。守护侧只知
/// 可见与否（window_visible 上报），未创建与隐藏同按 Hidden
/// 传入，隐藏动作对两者都是安全空转。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowPresence {
    NotCreated,
    Hidden,
    Visible,
}

/// 窗口显隐决策的触发来源（3.0.0-rc.4）：同一打开方式下不同
/// 来源动作不同——如接管恢复在浏览器模式只隐藏不弹窗，设置
/// 保存切浏览器则要让用户落到浏览器页面。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowTrigger {
    /// 托盘菜单「打开 HapFQ 页面」
    TrayOpenPage,
    /// 应用窗口加载页「用浏览器打开」按钮（窗口内明确选浏览器）
    BrowserButton,
    /// 设置保存：from_window=保存发生在应用窗口页面（页面凭
    /// window.ipc 标识来源）；mode_changed=打开方式本次真的变了
    SettingsSaved { from_window: bool, mode_changed: bool },
    /// show_window 待办被托盘消费（桌面入口/托盘菜单置位）
    ShowPending,
    /// 接管恢复待办被托盘消费（更新/重启接管、恢复托盘 pill）
    RestorePending,
    /// 桌面入口（`hapfq open`）守护侧判定
    DesktopOpen,
}

/// 窗口显隐动作（3.0.0-rc.4）：执行方（托盘/守护）据此隐藏、
/// 显示或开浏览器。HideAndOpenBrowser 与 OpenBrowser 的差别只
/// 在窗口是否需要隐藏（隐藏前落盘几何并上报显隐证据）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowAction {
    /// 显示应用窗口（沿用既有 show 路径，创建失败回退浏览器）
    Show,
    /// 隐藏应用窗口并开系统浏览器标签（单页面面切换）
    HideAndOpenBrowser,
    /// 只开系统浏览器标签（窗口未创建/已隐藏，无需隐藏）
    OpenBrowser,
    /// 只隐藏应用窗口（确保隐藏，不开新页面）
    HideOnly,
    /// 无动作
    None,
}

/// 窗口显隐决策（纯函数，3.0.0-rc.4）：打开方式 × 窗口状态 ×
/// 触发来源 → 动作。核心不变式：浏览器模式下应用窗口不得与
/// 浏览器页面同时开着（双开状态打架，rc.3 真机缺陷）——凡
/// 浏览器模式的打开类触发都先隐藏窗口再开浏览器；设置保存
/// 切到浏览器时，在应用窗口里保存的要落到浏览器页面，在
/// 浏览器里保存的只需确保窗口隐藏；切回应用窗口模式才显示
/// 窗口，无关保存不弹窗。接管恢复在浏览器模式只隐藏不弹窗
/// （没人要求打开页面），切回应用模式后恢复逻辑照常显示。
pub fn window_visibility_action(mode: &str, presence: WindowPresence, trigger: WindowTrigger) -> WindowAction {
    let browser = normalized_page_open_mode(mode) == "browser";
    let visible = presence == WindowPresence::Visible;
    match trigger {
        // 加载页按钮是窗口内明确选浏览器，与打开方式无关
        WindowTrigger::BrowserButton => {
            if visible { WindowAction::HideAndOpenBrowser } else { WindowAction::OpenBrowser }
        }
        WindowTrigger::TrayOpenPage | WindowTrigger::ShowPending | WindowTrigger::DesktopOpen => {
            if !browser {
                WindowAction::Show
            } else if visible {
                WindowAction::HideAndOpenBrowser
            } else {
                WindowAction::OpenBrowser
            }
        }
        WindowTrigger::RestorePending => {
            if !browser {
                WindowAction::Show
            } else if visible {
                WindowAction::HideOnly
            } else {
                WindowAction::None
            }
        }
        WindowTrigger::SettingsSaved { from_window, mode_changed } => {
            if browser {
                if from_window {
                    // 在应用窗口里切到浏览器：隐藏窗口并开浏览器，
                    // 让用户落到浏览器页面；方式没变（浏览器→浏览器）
                    // 的无关保存不把人从窗口里赶走，双开残留由托盘
                    // 打开页面/浏览器侧保存收敛
                    if mode_changed { WindowAction::HideAndOpenBrowser } else { WindowAction::None }
                } else if visible {
                    // 在浏览器里保存：确保应用窗口隐藏（收敛双开）
                    WindowAction::HideOnly
                } else {
                    WindowAction::None
                }
            } else if mode_changed {
                // 切回应用窗口模式：显示应用窗口（既有 show 路径）
                WindowAction::Show
            } else {
                WindowAction::None
            }
        }
    }
}

/// 打开页面时对应用窗口的动作（纯函数，3.0.1）：窗口状态 →
/// 建窗/显示/带前。已可见（含被其他应用埋住、最小化）必须走
/// Raise 强制带前——3.0.0 真机：窗口开着被多个程序埋住后托盘
/// 「打开 HapFQ 页面」带不回来（Accessory 应用不进 Cmd+Tab，
/// 托盘是唯一找回入口），已可见不得短路跳过带前。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowOpenAction {
    /// 窗口未创建：懒创建后显示并带前
    Create,
    /// 窗口已创建但隐藏：显示并带前
    Show,
    /// 窗口已可见：强制带前（激活应用 + 窗口置前获焦）
    Raise,
}

/// 打开页面动作决策（纯函数，3.0.1）：见 WindowOpenAction。
pub fn window_open_action(presence: WindowPresence) -> WindowOpenAction {
    match presence {
        WindowPresence::NotCreated => WindowOpenAction::Create,
        WindowPresence::Hidden => WindowOpenAction::Show,
        WindowPresence::Visible => WindowOpenAction::Raise,
    }
}

/// 带前动作来源（3.0.1）：托盘日志 `window raised src=…` 用，
/// 真机核对三条打开路径（托盘菜单/桌面入口与 .app/接管恢复）
/// 是否都走了强带前。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowRaiseSource {
    /// 托盘菜单「打开 HapFQ 页面」
    Tray,
    /// 桌面入口 / HapFQ.app（经守护 show 待办）
    App,
    /// 更新/重启接管恢复（经守护恢复待办）
    Restore,
}

impl WindowRaiseSource {
    /// 日志来源标识（纯函数）
    pub fn as_str(self) -> &'static str {
        match self {
            WindowRaiseSource::Tray => "tray",
            WindowRaiseSource::App => "app",
            WindowRaiseSource::Restore => "restore",
        }
    }
}

/// 托盘快照待办合并决策（纯函数，3.0.0-rc.4）：一轮状态轮询
/// 可同时带 show/hide/open_browser 多个待办（模式切换与桌面
/// 入口竞态），合并成单个动作防重复开浏览器标签。优先级：
/// open_browser（设置切换已明确要落浏览器）> show（按
/// ShowPending 判定，浏览器模式开浏览器并回确认）> hide。
/// 桌面入口等确认超时后守护清 show 只留 hide，走 HideOnly。
pub fn snapshot_window_action(mode: &str, presence: WindowPresence, show_pending: bool, hide_pending: bool, open_browser_pending: bool) -> WindowAction {
    if open_browser_pending {
        if presence == WindowPresence::Visible {
            WindowAction::HideAndOpenBrowser
        } else {
            WindowAction::OpenBrowser
        }
    } else if show_pending {
        window_visibility_action(mode, presence, WindowTrigger::ShowPending)
    } else if hide_pending {
        WindowAction::HideOnly
    } else {
        WindowAction::None
    }
}

/// 应用窗口创建失败的页面明示文案（纯函数，3.0.0-rc.1）：窗口
/// 创建失败已回退浏览器时经守护通知通道 toast 一次，说明原因
/// 与出路，不让用户对着浏览器标签猜。Windows 最常见原因是缺
/// WebView2 运行时（老 Win10），明说且不捆绑运行时。
pub fn window_create_failure_notice(is_windows: bool) -> &'static str {
    if is_windows {
        "应用窗口打开失败（可能缺少 WebView2 运行时），已改用浏览器打开页面。可安装 Microsoft Edge WebView2 运行时后重试，或在设置里把打开方式固定为浏览器"
    } else {
        "应用窗口打开失败，已改用浏览器打开页面。可在设置里把打开方式固定为浏览器"
    }
}

/// 应用窗口几何（逻辑坐标，3.0.0-rc.1 窗口记忆）：存
/// ~/.hapfq/webview/window.json，托盘重启后恢复。
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WindowGeometry {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
    pub maximized: bool,
}

pub const WINDOW_DEFAULT_WIDTH: f64 = 1100.0;
pub const WINDOW_DEFAULT_HEIGHT: f64 = 760.0;
pub const WINDOW_MIN_WIDTH: f64 = 900.0;
pub const WINDOW_MIN_HEIGHT: f64 = 600.0;

impl Default for WindowGeometry {
    fn default() -> Self {
        Self { x: 0.0, y: 0.0, width: WINDOW_DEFAULT_WIDTH, height: WINDOW_DEFAULT_HEIGHT, maximized: false }
    }
}

/// 窗口几何钳制（纯函数）：把保存的几何钳回可见区。选与保存矩形
/// 交集最大的显示器，尺寸钳到 [最小尺寸, 该显示器尺寸]、位置钳到
/// 完全落在该显示器内（多屏拔掉后窗口不会丢到屏外）；无保存值或
/// 与任何显示器都无交集时在主显示器居中；无显示器信息时回默认
/// 尺寸原点。monitors 为逻辑坐标 (x, y, w, h)，首项为主显示器。
pub fn clamp_window_geometry(saved: Option<WindowGeometry>, monitors: &[(f64, f64, f64, f64)]) -> WindowGeometry {
    let centered = |m: (f64, f64, f64, f64), w: f64, h: f64, maximized: bool| WindowGeometry {
        x: m.0 + ((m.2 - w) / 2.0).max(0.0),
        y: m.1 + ((m.3 - h) / 2.0).max(0.0),
        width: w,
        height: h,
        maximized,
    };
    let Some(primary) = monitors.first().copied() else {
        return WindowGeometry::default();
    };
    let Some(g) = saved else {
        return centered(primary, WINDOW_DEFAULT_WIDTH.min(primary.2), WINDOW_DEFAULT_HEIGHT.min(primary.3), false);
    };
    // 找交集最大的显示器；保存矩形退化（尺寸非正）按无交集处理
    let mut best: Option<((f64, f64, f64, f64), f64)> = None;
    if g.width > 0.0 && g.height > 0.0 {
        for m in monitors {
            let iw = (g.x + g.width).min(m.0 + m.2) - g.x.max(m.0);
            let ih = (g.y + g.height).min(m.1 + m.3) - g.y.max(m.1);
            if iw > 0.0 && ih > 0.0 {
                let area = iw * ih;
                if best.map(|(_, a)| area > a).unwrap_or(true) {
                    best = Some((*m, area));
                }
            }
        }
    }
    let Some((m, _)) = best else {
        return centered(primary, WINDOW_DEFAULT_WIDTH.min(primary.2), WINDOW_DEFAULT_HEIGHT.min(primary.3), false);
    };
    let w = g.width.clamp(WINDOW_MIN_WIDTH.min(m.2), m.2);
    let h = g.height.clamp(WINDOW_MIN_HEIGHT.min(m.3), m.3);
    WindowGeometry {
        x: g.x.clamp(m.0, (m.0 + m.2 - w).max(m.0)),
        y: g.y.clamp(m.1, (m.1 + m.3 - h).max(m.1)),
        width: w,
        height: h,
        maximized: g.maximized,
    }
}

/// 窗口现读矩形（逻辑坐标，3.0.0-rc.7）：保存时从窗口句柄现读
/// outer_size/outer_position 后换算成的内尺寸矩形（x/y 为外框
/// 左上、width/height 为内容区尺寸，与 WindowGeometry 同口径）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LiveWindowRect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

/// 几何合并（纯函数，rc.7）：事件只作触发，落盘值来自现读矩形。
/// 最小化不写（Windows 最小化 Resized(0,0)+图标位会污染记忆）；
/// 最大化只记标记、保留上次非最大化矩形（取消最大化回到原
/// 位置尺寸）；现读失败/退化（live=None）保持现值；其余情况
/// 现读矩形成为新的正常矩形。rc.5 真机缺陷：macOS 上 wry 建
/// webview 时 setContentView 换掉 tao 的 ns_view，tao
/// inner_size() 读已脱离窗口的旧 view 帧、恒为建窗尺寸，位置
/// 走 outer_position 实时帧正常——尺寸永远存默认 1100×760。
/// 现读改走 outer_size（NSWindow 帧实时值）减建窗时测得的
/// 边框差，合并判定抽此纯函数单测。
pub fn merge_window_geometry(
    current: WindowGeometry,
    live: Option<LiveWindowRect>,
    maximized: bool,
    minimized: bool,
) -> WindowGeometry {
    if minimized {
        return current;
    }
    if maximized {
        return WindowGeometry { maximized: true, ..current };
    }
    match live {
        Some(r) if r.width > 0.0 && r.height > 0.0 => WindowGeometry {
            x: r.x,
            y: r.y,
            width: r.width,
            height: r.height,
            maximized: false,
        },
        _ => current,
    }
}

/// 标题栏图标策略（3.0.0-rc.9）：Default=系统默认（窗口类/
/// exe 资源图标），HideIconStyle=给窗口加 WS_EX_DLGMODALFRAME
/// 扩展样式隐藏标题栏图标（系统原生隐藏方式，不用假图标；
/// rc.8 的 1×1 透明图标因 AND 掩码全 0 在真机渲染成黑块、
/// 任务栏图标也被牵连全黑，作废）。样式法代价：标题栏系统
/// 菜单（左上角点击/Alt+Space）随图标一并隐藏，属可接受
/// 降级（页面内功能不受影响，日志注明）；最小化/最大化/
/// 关闭按钮、拖拽、双击最大化由 WS_OVERLAPPEDWINDOW 样式
/// 决定、不受影响。任务栏/Alt-Tab 图标由实现侧显式
/// WM_SETICON ICON_BIG 设 exe 资源 FQ 图标保证，不依赖回退。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TitlebarIconStrategy {
    Default,
    HideIconStyle,
}

/// 应用窗口标题栏配置（纯函数，rc.8 建、rc.9 改图标策略、
/// 3.0.25 恢复 Windows 标题文字）：Windows 标题恢复「HapFQ」
/// ——空标题时任务栏按钮只有图标没文字、按钮还被拉得很长
/// （2026-12-23 真机截图），标题栏左上角随之显示图标+「HapFQ」，
/// 属 Windows 机制、用户已接受；macOS 标题栏居中显示标题且
/// 无小图标概念，保持「HapFQ」不变。任务栏/Alt-Tab 图标由
/// 实现侧显式 WM_SETICON ICON_BIG 设 exe 资源 FQ 图标保证。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowTitlebar {
    pub title: &'static str,
    pub icon_strategy: TitlebarIconStrategy,
}

pub fn window_titlebar_config(is_windows: bool) -> WindowTitlebar {
    if is_windows {
        WindowTitlebar { title: "HapFQ", icon_strategy: TitlebarIconStrategy::HideIconStyle }
    } else {
        WindowTitlebar { title: "HapFQ", icon_strategy: TitlebarIconStrategy::Default }
    }
}

/// 窗口几何落盘节流窗（毫秒，rc.3）：leading+trailing——首个
/// 几何事件立即写，后续事件合并，静默满窗后 tick 写最终值。
/// 保证拖完 200ms 内最终几何已落盘，拉大后马上点托盘「重启
/// 守护」（守护重启会杀旧托盘）也不丢尺寸（rc.1 真机缺陷：
/// 500ms 防抖以「距上次落盘」计时且重启路径不强制保存，菜单
/// tracking 期间 tick 尾随 flush 未赶上托盘被杀，window.json
/// 停在默认几何）。
pub const GEOMETRY_SAVE_THROTTLE_MS: u64 = 200;

/// 几何落盘节流判定（纯函数状态机）：时间以单调毫秒传入，
/// 不读时钟，事件序列可单测复现。
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct GeometrySaveThrottle {
    /// 上次实际写盘时刻（None=从未写过）
    last_write_ms: Option<u64>,
    /// 有未落盘的几何变更
    pending: bool,
    /// 最近一次几何事件时刻（trailing 静默窗从它起算）
    last_event_ms: u64,
}

/// 几何事件后节流动作
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeometrySaveAction {
    /// 立即写盘（leading edge 或距上次写盘已满窗）
    WriteNow,
    /// 已合并，等 tick 在静默满窗后写最终值
    WaitTrailing,
}

impl GeometrySaveThrottle {
    pub fn new() -> Self {
        Self::default()
    }

    /// 几何事件到达：距上次写盘满窗（含从未写过）立即写，
    /// 否则标记 pending 等 trailing。now_ms 为单调毫秒。
    pub fn on_event(&mut self, now_ms: u64) -> GeometrySaveAction {
        self.last_event_ms = now_ms;
        match self.last_write_ms {
            None => GeometrySaveAction::WriteNow,
            Some(w) if now_ms.saturating_sub(w) >= GEOMETRY_SAVE_THROTTLE_MS => GeometrySaveAction::WriteNow,
            Some(_) => {
                self.pending = true;
                GeometrySaveAction::WaitTrailing
            }
        }
    }

    /// tick 检查：pending 且距最近事件静默满窗 → 应写最终值。
    pub fn on_tick(&mut self, now_ms: u64) -> bool {
        self.pending && now_ms.saturating_sub(self.last_event_ms) >= GEOMETRY_SAVE_THROTTLE_MS
    }

    /// 写盘成功后登记：清 pending、记写盘时刻。
    pub fn mark_written(&mut self, now_ms: u64) {
        self.last_write_ms = Some(now_ms);
        self.pending = false;
    }

    /// 写盘失败后登记（3.0.5）：置 pending 使 on_tick 在静默
    /// 满窗后重试写盘。leading 写失败时 pending 原本为
    /// false，不置位则失败的几何永远等不到 trailing 重试、
    /// 只能靠下一次几何事件或强制保存兜底。
    pub fn mark_failed(&mut self) {
        self.pending = true;
    }

    pub fn is_pending(&self) -> bool {
        self.pending
    }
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

/// 常量时间字符串相等（纯函数，3.0.5）：长度不等直接
/// false（长度本身不敏感，哈希长度固定）；等长逐字节异或
/// 累积、不提前返回，比较耗时与首个不同字节位置无关，
/// 防计时侧信道逐字节猜 token 哈希。
fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// 托盘鉴权判定（纯函数）：回环来源 + token 哈希命中 + 无 Origin 头（原生客户端
/// 不带 Origin；带 Origin 的是浏览器跨站请求，一律拒绝）。登录 token 不在此列。
/// 哈希比较走常量时间（3.0.5），防计时侧信道。
pub fn tray_auth_allowed(peer_loopback: bool, has_origin: bool, presented_hash: &str, expected_hash: &str) -> bool {
    peer_loopback && !has_origin && !expected_hash.is_empty() && ct_eq(presented_hash, expected_hash)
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
/// 兜底时刻（3.0.5）：Esc 关闭无事件时 open 标记残留、用户
/// 重开菜单——重开时刻 reopened_at 顺延兜底（用户正看着
/// 菜单时不在 45 秒整点把菜单重建关掉），但总延迟封顶
/// opened_at+90：force 时刻 = max(opened_at+45,
/// min(reopened_at+45, opened_at+90))。反复开/关仍不会
/// 活锁（封顶保证积压最迟 90 秒放行）。
#[derive(Debug, Default)]
pub struct MenuRefreshGate {
    open: bool,
    opened_at: u64,
    /// 物理重开时刻（open 标记残留期间的最近一次打开）：
    /// 兜底顺延从它起算，总延迟封顶 opened_at+90
    reopened_at: u64,
    applied: Option<String>,
    pending: Option<String>,
}

impl MenuRefreshGate {
    pub fn new() -> Self {
        Self::default()
    }

    fn open_expired(&self, now_secs: u64) -> bool {
        if !self.open {
            return false;
        }
        let force_at = (self.opened_at + MENU_OPEN_FALLBACK_SECS)
            .max((self.reopened_at + MENU_OPEN_FALLBACK_SECS).min(self.opened_at + MENU_OPEN_FALLBACK_SECS * 2));
        now_secs >= force_at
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
    /// 已处于打开标记时（Esc 关闭无事件、标记残留）不重置
    /// opened_at，只更新 reopened_at 顺延兜底：用户正看着
    /// 重开的菜单时不在 45 秒整点重建关掉它；总延迟由
    /// open_expired 封顶 opened_at+90，反复开/关不会活锁
    /// （2.6.2 真机缺陷的活锁形态仍被封顶挡住）。
    pub fn on_menu_opened(&mut self, now_secs: u64) {
        if !self.open {
            self.opened_at = now_secs;
        }
        self.reopened_at = now_secs;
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
            open_mode: "window".into(),
            hide_window: false,
            open_browser: false,
            restore_window: false,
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
        assert_eq!(webview_nav_decision("http://127.0.0.1:1949/", "http://127.0.0.1:1949"), NavDecision::Allow);
        assert_eq!(webview_nav_decision("http://localhost:1949/nodes", "http://127.0.0.1:1949"), NavDecision::Allow);
        assert_eq!(webview_nav_decision("about:blank", "http://127.0.0.1:1949"), NavDecision::Allow);
        assert_eq!(webview_nav_decision("https://github.com/dardiao/HapFQ", "http://127.0.0.1:1949"), NavDecision::External);
        assert_eq!(webview_nav_decision("http://127.0.0.1:19490/", "http://127.0.0.1:1949"), NavDecision::External);
        assert_eq!(webview_nav_decision("http://127.0.0.1:1949.evil.example/", "http://127.0.0.1:1949"), NavDecision::External);
        assert_eq!(webview_nav_decision("mailto:a@b.example", "http://127.0.0.1:1949"), NavDecision::External);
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
            ("blob:one".to_string(), std::path::PathBuf::from("/tmp/one.json"), 1_000),
            ("blob:one".to_string(), std::path::PathBuf::from("/tmp/two.json"), 2_000),
        ];
        assert_eq!(
            resolve_download_path(&mut started, "blob:one", None, 3_000),
            Some(std::path::PathBuf::from("/tmp/one.json"))
        );
        assert_eq!(
            resolve_download_path(&mut started, "blob:one", Some(std::path::PathBuf::from("/tmp/done.json")), 3_000),
            Some(std::path::PathBuf::from("/tmp/done.json"))
        );
        assert!(started.is_empty());
        let script = download_event_script("done", Some("/Users/x/Downloads/a\"b.json"));
        assert!(script.contains("window.__hapfqDownloadEvent(\"done\", \"/Users/x/Downloads/a\\\"b.json\")"));
        assert!(script.contains("typeof window.__hapfqDownloadEvent === 'function'"));
        assert!(download_event_script("failed", None).contains("\"failed\", \"\""));
    }

    #[test]
    fn open_page_debounce_window() {
        // 从未打开（0）不防抖
        assert!(!open_page_debounced(0, 100_000));
        // 窗口期内重复触发防抖，边界（恰好 5 秒）放行
        assert!(open_page_debounced(100_000, 100_000));
        assert!(open_page_debounced(100_000, 104_999));
        assert!(!open_page_debounced(100_000, 105_000));
        assert!(!open_page_debounced(100_000, 200_000));
        // 时钟回拨按 0 间隔防抖，不误开
        assert!(open_page_debounced(100_000, 99_000));
    }

    #[test]
    fn tab_guard_heartbeat_decision() {
        use TabGuardAction::*;
        // 无心跳 → 本标签持有
        assert_eq!(tab_guard_action("me", "boot1", None, 20_000), Claim);
        // 本标签持有 → 续约
        assert_eq!(tab_guard_action("me", "boot1", Some(("me", "boot1", 19_000)), 20_000), Claim);
        // 他人新鲜持有 → 重复提示（边界 15 秒内含 15 秒）
        assert_eq!(tab_guard_action("me", "boot1", Some(("other", "boot1", 19_000)), 20_000), ShowDuplicate);
        assert_eq!(tab_guard_action("me", "boot1", Some(("other", "boot1", 5_000)), 20_000), ShowDuplicate);
        // 他人心跳过期 → 接管持有
        assert_eq!(tab_guard_action("me", "boot1", Some(("other", "boot1", 4_999)), 20_000), Claim);
        assert_eq!(tab_guard_action("me", "boot1", Some(("other", "boot1", 0)), 20_000), Claim);
        // 持有者 bootId 不同（守护重启过、心跳残留）→ 直接接管，不等过期
        assert_eq!(tab_guard_action("me", "boot2", Some(("other", "boot1", 19_500)), 20_000), Claim);
        // 任一侧 bootId 为空（版本未拉到）不比对：回退新鲜度判定
        assert_eq!(tab_guard_action("me", "", Some(("other", "boot1", 19_500)), 20_000), ShowDuplicate);
        assert_eq!(tab_guard_action("me", "boot1", Some(("other", "", 19_500)), 20_000), ShowDuplicate);
        // 时钟回拨按新鲜，不误接管
        assert!(tab_heartbeat_fresh(20_000, 19_000));
        assert!(!tab_heartbeat_fresh(0, 19_000));
        assert_eq!(TAB_HEARTBEAT_STALE_MS, 15_000);
        // 接管后旧标签视角：持有者已变他人且新鲜 → 反显提示
        assert_eq!(tab_guard_action("other", "boot1", Some(("me", "boot1", 20_000)), 20_500), ShowDuplicate);
    }

    #[test]
    fn download_toast_state_machine() {
        use DownloadToastAction::*;
        use DownloadToastEvent::*;
        use DownloadToastState::*;
        // 正常一轮：开始建提示 → 进度更新同一元素 → 完成收尾
        let (s, a) = download_toast_transition(Idle, Started);
        assert_eq!((s, a), (Active, Show));
        let (s, a) = download_toast_transition(s, Progress);
        assert_eq!((s, a), (Active, Update));
        let (s, a) = download_toast_transition(s, Done);
        assert_eq!((s, a), (Finished, FinishOk));
        // 完成后再来迟到回调不复活；新一轮 Started 重新建
        assert_eq!(download_toast_transition(s, Done), (Finished, Ignore));
        assert_eq!(download_toast_transition(s, Started), (Active, Show));
        // 失败收尾
        assert_eq!(download_toast_transition(Active, Failed), (Finished, FinishErr));
        // 60 秒无回调兜底转「下载状态未知」（FinishedStale 非终态）；
        // 空闲时 Stale 无动作
        let (s, a) = download_toast_transition(Active, Stale);
        assert_eq!((s, a), (FinishedStale, FinishStale));
        assert_eq!(download_toast_transition(Idle, Stale), (Idle, Ignore));
        // stale 后迟到完成仍报真实结果（显示已下载路径），迟到失败报失败
        assert_eq!(download_toast_transition(s, Done), (Finished, FinishOk));
        assert_eq!(download_toast_transition(s, Failed), (Finished, FinishErr));
        // stale 后再次 Stale 无动作；新一轮 Started 重新建提示
        assert_eq!(download_toast_transition(s, Stale), (FinishedStale, Ignore));
        assert_eq!(download_toast_transition(s, Started), (Active, Show));
        // stale 提示被用户关掉后，迟到完成不再复活
        let (s2, _) = download_toast_transition(s, ClosedByUser);
        assert_eq!(download_toast_transition(s2, Done), (Dismissed, Ignore));
        // 手动关后本轮回调全忽略，新一轮 Started 才重建
        let (s, a) = download_toast_transition(Active, ClosedByUser);
        assert_eq!((s, a), (Dismissed, Ignore));
        assert_eq!(download_toast_transition(s, Progress), (Dismissed, Ignore));
        assert_eq!(download_toast_transition(s, Done), (Dismissed, Ignore));
        assert_eq!(download_toast_transition(s, Started), (Active, Show));
        // 原生进度先到（页面 Started 丢失）也能建提示
        assert_eq!(download_toast_transition(Idle, Progress), (Active, Show));
        assert_eq!(DOWNLOAD_TOAST_STALE_MS, 60_000);
        assert_eq!(DOWNLOAD_TOAST_DONE_MS, 3_000);
        assert_eq!(DOWNLOAD_TOAST_FAIL_MS, 5_000);
    }

    #[test]
    fn probe_debounce_requires_three_failures() {
        let mut d = ProbeDebounce::new();
        // 初始未就绪：失败不误报就绪
        assert!(!d.observe(false));
        assert!(!d.observe(false));
        // 一次成功立即就绪
        assert!(d.observe(true));
        // 单次/两次失败不落 false（瞬时抖动不触发重载）
        assert!(d.observe(false));
        assert!(d.observe(false));
        // 成功清零失败计数
        assert!(d.observe(true));
        assert!(d.observe(false));
        assert!(d.observe(false));
        // 连续第 3 次失败才落 false
        assert!(!d.observe(false));
        assert!(!d.observe(false));
        // 恢复后一次成功即 true
        assert!(d.observe(true));
    }

    #[test]
    fn restore_redelivery_timing() {
        // 未投递（0）/已确认/重投耗尽均不重投
        assert!(!restore_redelivery_due(0, 100_000, false, 0));
        assert!(!restore_redelivery_due(10_000, 100_000, true, 0));
        assert!(!restore_redelivery_due(10_000, 100_000, false, 2));
        assert!(!restore_redelivery_due(10_000, 100_000, false, 3));
        // 10 秒未满不重投，满 10 秒重投（边界含 10 秒）
        assert!(!restore_redelivery_due(10_000, 19_999, false, 0));
        assert!(restore_redelivery_due(10_000, 20_000, false, 0));
        assert!(restore_redelivery_due(10_000, 20_000, false, 1));
        // 时钟回拨不误重投
        assert!(!restore_redelivery_due(10_000, 9_000, false, 0));
    }

    #[test]
    fn ack_decision_and_daemon_origin() {
        // 守护页加载完成立即确认；未加载时可见满 8 秒兜底确认
        assert!(ack_decision(true, 0));
        assert!(!ack_decision(false, 0));
        assert!(!ack_decision(false, 7_999));
        assert!(ack_decision(false, 8_000));
        assert_eq!(ACK_VISIBLE_FALLBACK_MS, 8_000);
        // 守护源：host:port 完全一致才算
        assert!(daemon_origin_matches("http://127.0.0.1:1949/", "http://127.0.0.1:1949"));
        assert!(daemon_origin_matches("http://127.0.0.1:1949/nodes", "http://127.0.0.1:1949"));
        assert!(!daemon_origin_matches("http://127.0.0.1:1950/", "http://127.0.0.1:1949"));
        assert!(!daemon_origin_matches("http://localhost:1949/", "http://127.0.0.1:1949"));
        assert!(!daemon_origin_matches("about:blank", "http://127.0.0.1:1949"));
        assert!(!daemon_origin_matches("http://127.0.0.1/", "http://127.0.0.1:1949"));
        // 改口候选：回环异端口是候选，同端口/非回环/无端口不是
        assert!(loopback_daemon_move_candidate("http://127.0.0.1:1950/", "http://127.0.0.1:1949"));
        assert!(loopback_daemon_move_candidate("http://localhost:1950/", "http://127.0.0.1:1949"));
        assert!(!loopback_daemon_move_candidate("http://127.0.0.1:1949/", "http://127.0.0.1:1949"));
        assert!(!loopback_daemon_move_candidate("http://192.168.1.5:1950/", "http://127.0.0.1:1949"));
        assert!(!loopback_daemon_move_candidate("https://example.com:1950/", "http://127.0.0.1:1949"));
        assert!(!loopback_daemon_move_candidate("http://127.0.0.1/", "http://127.0.0.1:1949"));
    }

    #[test]
    fn download_started_prune_ttl_and_cap() {
        let now = 1_000_000u64;
        let mut started: Vec<(String, std::path::PathBuf, u64)> = vec![
            ("old".into(), std::path::PathBuf::from("/tmp/old"), now - DOWNLOAD_STARTED_TTL_MS - 1),
            ("edge".into(), std::path::PathBuf::from("/tmp/edge"), now - DOWNLOAD_STARTED_TTL_MS),
            ("new".into(), std::path::PathBuf::from("/tmp/new"), now),
        ];
        prune_download_started(&mut started, now);
        // 超过 10 分钟的丢弃，恰好 10 分钟的保留
        assert_eq!(started.iter().map(|(u, _, _)| u.as_str()).collect::<Vec<_>>(), vec!["edge", "new"]);
        // 总量封顶 16：超限丢最旧
        let mut many: Vec<(String, std::path::PathBuf, u64)> = (0..20).map(|i| (format!("u{i}"), std::path::PathBuf::from(format!("/tmp/{i}")), now)).collect();
        prune_download_started(&mut many, now);
        assert_eq!(many.len(), DOWNLOAD_STARTED_MAX);
        assert_eq!(many[0].0, "u4");
        // 归并前先清理：过期条目不被错配
        let mut stale = vec![("blob:x".to_string(), std::path::PathBuf::from("/tmp/stale"), now - DOWNLOAD_STARTED_TTL_MS - 1)];
        assert_eq!(resolve_download_path(&mut stale, "blob:x", None, now), None);
        assert!(stale.is_empty());
    }

    #[test]
    fn paste_text_script_escapes_and_guards() {
        let script = paste_text_script("a\"b\nc");
        assert!(script.contains("window.__hapfqPaste(\"a\\\"b\\nc\")"));
        assert!(script.contains("typeof window.__hapfqPaste === 'function'"));
        assert!(paste_text_script("").contains("__hapfqPaste(\"\")"));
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
    fn core_item_title_is_plain_text() {
        // emoji 圆点变通已退役：标题恒为纯文字，圆点走状态列/图片列图形
        assert_eq!(core_item_title(), "核心");
    }

    #[test]
    fn page_open_mode_normalization() {
        assert_eq!(normalized_page_open_mode("browser"), "browser");
        assert_eq!(normalized_page_open_mode(" browser "), "browser");
        assert_eq!(normalized_page_open_mode("window"), "window");
        assert_eq!(normalized_page_open_mode(""), "window");
        assert_eq!(normalized_page_open_mode("garbage"), "window");
        assert!(open_entry_uses_window("window"));
        assert!(!open_entry_uses_window("browser"));
        // TrayStatus 旧 JSON 无 openMode 时默认 window
        let v = serde_json::to_value(status(true, TunState::Running)).unwrap();
        assert_eq!(v["openMode"], "window");
    }

    #[test]
    fn window_restore_pending_decision() {
        // 更新前窗口可见 + 托盘开 + 窗口模式 + 无待办在途 → 置恢复待办
        assert!(window_restore_should_pend(true, true, "window", false));
        // 窗口原本没开：不恢复
        assert!(!window_restore_should_pend(false, true, "window", false));
        // 托盘关：托盘进程不在，置待办也无人消费
        assert!(!window_restore_should_pend(true, false, "window", false));
        // 浏览器模式：浏览器标签不归守护恢复
        assert!(!window_restore_should_pend(true, true, "browser", false));
        // 已有 show_window 待办：不重复置，防双弹窗
        assert!(!window_restore_should_pend(true, true, "window", true));
    }

    #[test]
    fn window_evidence_takes_newer() {
        // meta 较新：安装窗口期内关掉窗口 → 不恢复
        assert!(!window_evidence_newer(true, 100, false, 200));
        // meta 较新：安装窗口期内打开窗口 → 恢复
        assert!(window_evidence_newer(false, 100, true, 200));
        // 意图较新或无 meta：用意图值
        assert!(window_evidence_newer(true, 200, false, 100));
        assert!(window_evidence_newer(true, 100, false, 0));
        assert!(!window_evidence_newer(false, 100, true, 100));
    }

    #[test]
    fn window_open_action_matrix() {
        use WindowOpenAction::*;
        use WindowPresence::*;
        // 3.0.1 埋底带前：已可见（含被埋住/最小化）必须 Raise
        // 强制带前，不得短路；隐藏走 Show；未创建走 Create
        assert_eq!(window_open_action(Visible), Raise);
        assert_eq!(window_open_action(Hidden), Show);
        assert_eq!(window_open_action(NotCreated), Create);
        // 带前日志来源标识三条打开路径齐全
        assert_eq!(WindowRaiseSource::Tray.as_str(), "tray");
        assert_eq!(WindowRaiseSource::App.as_str(), "app");
        assert_eq!(WindowRaiseSource::Restore.as_str(), "restore");
    }

    #[test]
    fn page_access_matrix() {
        // 浏览器模式（3.0.4 对称互斥）：无标记（真浏览器）一律放行；
        // 带标记（残留应用窗口）给反向提示页，回退标记不影响此判定
        for fb in [true, false] {
            assert_eq!(page_access("browser", false, fb), PageAccess::Allow);
            assert_eq!(page_access("browser", true, fb), PageAccess::BrowserNotice);
        }
        // 应用窗口模式：有标记放行、无标记提示、回退期间无标记也放行
        assert_eq!(page_access("window", true, false), PageAccess::Allow);
        assert_eq!(page_access("window", true, true), PageAccess::Allow);
        assert_eq!(page_access("window", false, true), PageAccess::Allow);
        assert_eq!(page_access("window", false, false), PageAccess::Notice);
        // 空/非法模式归一为应用窗口
        assert_eq!(page_access("", false, false), PageAccess::Notice);
        assert_eq!(page_access("bogus", true, false), PageAccess::Allow);
        // 标记识别：UA 后缀或 Surface 头任一命中
        assert!(has_app_marker(Some("Mozilla/5.0 HapFQAppWindow/1"), None));
        assert!(has_app_marker(Some("Mozilla/5.0"), Some("window")));
        assert!(!has_app_marker(Some("Mozilla/5.0"), None));
        assert!(!has_app_marker(None, Some("browser")));
        assert!(!has_app_marker(None, None));
    }

    #[test]
    fn window_visibility_action_matrix() {
        use WindowAction::*;
        use WindowPresence::*;
        use WindowTrigger::*;
        // 托盘打开页面：窗口模式显示窗口；浏览器模式开浏览器且
        // 窗口可见时先隐藏（rc.3 真机双开缺陷），未创建/已隐藏只开浏览器
        assert_eq!(window_visibility_action("window", Visible, TrayOpenPage), Show);
        assert_eq!(window_visibility_action("window", NotCreated, TrayOpenPage), Show);
        assert_eq!(window_visibility_action("browser", Visible, TrayOpenPage), HideAndOpenBrowser);
        assert_eq!(window_visibility_action("browser", Hidden, TrayOpenPage), OpenBrowser);
        assert_eq!(window_visibility_action("browser", NotCreated, TrayOpenPage), OpenBrowser);
        // show 待办与桌面入口同判定
        assert_eq!(window_visibility_action("browser", Visible, ShowPending), HideAndOpenBrowser);
        assert_eq!(window_visibility_action("window", Hidden, ShowPending), Show);
        assert_eq!(window_visibility_action("browser", Visible, DesktopOpen), HideAndOpenBrowser);
        assert_eq!(window_visibility_action("window", Visible, DesktopOpen), Show);
        // 加载页浏览器按钮与打开方式无关：窗口内选浏览器即隐藏+开浏览器
        assert_eq!(window_visibility_action("window", Visible, BrowserButton), HideAndOpenBrowser);
        assert_eq!(window_visibility_action("browser", Visible, BrowserButton), HideAndOpenBrowser);
        // 设置保存切浏览器：窗口内保存落到浏览器页面；浏览器内
        // 保存只确保窗口隐藏；方式没变的窗口内无关保存不赶人
        assert_eq!(window_visibility_action("browser", Visible, SettingsSaved { from_window: true, mode_changed: true }), HideAndOpenBrowser);
        assert_eq!(window_visibility_action("browser", Visible, SettingsSaved { from_window: false, mode_changed: true }), HideOnly);
        assert_eq!(window_visibility_action("browser", Hidden, SettingsSaved { from_window: false, mode_changed: true }), None);
        assert_eq!(window_visibility_action("browser", Visible, SettingsSaved { from_window: false, mode_changed: false }), HideOnly);
        assert_eq!(window_visibility_action("browser", Visible, SettingsSaved { from_window: true, mode_changed: false }), None);
        // 设置保存切回窗口模式：显示窗口；窗口模式无关保存不弹窗
        assert_eq!(window_visibility_action("window", Hidden, SettingsSaved { from_window: false, mode_changed: true }), Show);
        assert_eq!(window_visibility_action("window", Visible, SettingsSaved { from_window: true, mode_changed: true }), Show);
        assert_eq!(window_visibility_action("window", Hidden, SettingsSaved { from_window: false, mode_changed: false }), None);
        // 接管恢复：窗口模式显示；浏览器模式只隐藏不弹窗
        // （更新接管不得把应用窗口复活），切回窗口模式后照常显示
        assert_eq!(window_visibility_action("window", Hidden, RestorePending), Show);
        assert_eq!(window_visibility_action("browser", Visible, RestorePending), HideOnly);
        assert_eq!(window_visibility_action("browser", Hidden, RestorePending), None);
        assert_eq!(window_visibility_action("browser", NotCreated, RestorePending), None);
        // 非法打开方式按窗口模式处理（与归一化同口径）
        assert_eq!(window_visibility_action("garbage", Visible, TrayOpenPage), Show);
    }

    #[test]
    fn snapshot_window_action_merges_pendings() {
        use WindowAction::*;
        use WindowPresence::*;
        // 无待办无动作
        assert_eq!(snapshot_window_action("window", Visible, false, false, false), None);
        assert_eq!(snapshot_window_action("browser", Visible, false, false, false), None);
        // open_browser 优先：只开一次浏览器，窗口可见先隐藏
        assert_eq!(snapshot_window_action("browser", Visible, true, true, true), HideAndOpenBrowser);
        assert_eq!(snapshot_window_action("browser", Hidden, false, false, true), OpenBrowser);
        // show 次之：浏览器模式开浏览器（桌面入口凭确认收尾），
        // 与 hide 同轮也不降级成只隐藏（浏览器还没人开）
        assert_eq!(snapshot_window_action("browser", Visible, true, true, false), HideAndOpenBrowser);
        assert_eq!(snapshot_window_action("browser", Hidden, true, false, false), OpenBrowser);
        assert_eq!(snapshot_window_action("window", Hidden, true, false, false), Show);
        // 只剩 hide：隐藏窗口（桌面入口超时已自开浏览器）
        assert_eq!(snapshot_window_action("browser", Visible, false, true, false), HideOnly);
        assert_eq!(snapshot_window_action("window", Visible, false, true, false), HideOnly);
    }

    #[test]
    fn window_create_failure_notice_names_webview2_on_windows() {
        assert!(window_create_failure_notice(true).contains("WebView2"));
        assert!(window_create_failure_notice(true).contains("浏览器"));
        assert!(!window_create_failure_notice(false).contains("WebView2"));
        assert!(window_create_failure_notice(false).contains("浏览器"));
    }

    #[test]
    fn window_geometry_clamp_keeps_window_visible() {
        let monitors = [(0.0, 0.0, 1920.0, 1080.0), (1920.0, 0.0, 1280.0, 800.0)];
        // 无保存值：主屏居中默认尺寸
        let g = clamp_window_geometry(None, &monitors);
        assert_eq!((g.width, g.height), (WINDOW_DEFAULT_WIDTH, WINDOW_DEFAULT_HEIGHT));
        assert_eq!((g.x, g.y), ((1920.0 - WINDOW_DEFAULT_WIDTH) / 2.0, (1080.0 - WINDOW_DEFAULT_HEIGHT) / 2.0));
        // 保存值在副屏内：原样保留（含最大化标记）
        let saved = WindowGeometry { x: 2000.0, y: 100.0, width: 1000.0, height: 700.0, maximized: true };
        assert_eq!(clamp_window_geometry(Some(saved), &monitors), saved);
        // 副屏被拔掉（只剩主屏）：钳回主屏内
        let g = clamp_window_geometry(Some(saved), &monitors[..1]);
        assert!(g.x >= 0.0 && g.x + g.width <= 1920.0 && g.y >= 0.0 && g.y + g.height <= 1080.0);
        // 尺寸超屏：钳到显示器尺寸；尺寸过小：钳到最小尺寸
        let big = WindowGeometry { x: 0.0, y: 0.0, width: 4000.0, height: 3000.0, maximized: false };
        let g = clamp_window_geometry(Some(big), &monitors);
        assert_eq!((g.width, g.height), (1920.0, 1080.0));
        let small = WindowGeometry { x: 10.0, y: 10.0, width: 300.0, height: 200.0, maximized: false };
        let g = clamp_window_geometry(Some(small), &monitors);
        assert_eq!((g.width, g.height), (WINDOW_MIN_WIDTH, WINDOW_MIN_HEIGHT));
        // 完全在屏外：回主屏居中
        let off = WindowGeometry { x: -5000.0, y: -5000.0, width: 1000.0, height: 700.0, maximized: false };
        let g = clamp_window_geometry(Some(off), &monitors);
        assert!(g.x >= 0.0 && g.y >= 0.0);
        // 无显示器信息：默认几何
        assert_eq!(clamp_window_geometry(Some(saved), &[]), WindowGeometry::default());
        // JSON 往返（camelCase）
        let v = serde_json::to_value(saved).unwrap();
        assert_eq!(v["maximized"], true);
        assert_eq!(serde_json::from_value::<WindowGeometry>(v).unwrap(), saved);
    }

    #[test]
    fn geometry_save_throttle_leading_trailing() {
        // 模拟拖动事件序列：t=0 首事件立即写（leading），
        // 50/120ms 合并，静默满 200ms 后 tick 写最终值；
        // 全程写盘 2 次，最终值=最后事件几何
        let mut th = GeometrySaveThrottle::new();
        let mut writes: Vec<(u64, f64)> = Vec::new();
        let mut width = 1100.0;
        for (t, w) in [(0u64, 1150.0f64), (50, 1300.0), (120, 1450.0)] {
            width = w;
            if th.on_event(t) == GeometrySaveAction::WriteNow {
                writes.push((t, width));
                th.mark_written(t);
            }
        }
        assert_eq!(writes, vec![(0, 1150.0)]);
        assert!(th.is_pending());
        assert!(!th.on_tick(300), "距最近事件 180ms 未满静默窗");
        assert!(th.on_tick(320), "静默满 200ms 应写最终值");
        writes.push((320, width));
        th.mark_written(320);
        assert_eq!(writes.len(), 2);
        assert_eq!(writes[1].1, 1450.0, "trailing 写的是最终几何");
        assert!(!th.is_pending());
        assert!(!th.on_tick(1000), "无 pending 时 tick 不写");

        // 拖完后间隔满窗的孤立事件：leading 立即写，不等 trailing
        assert_eq!(th.on_event(600), GeometrySaveAction::WriteNow);
        th.mark_written(600);
        // 窗内连续事件只合并一次 trailing
        assert_eq!(th.on_event(650), GeometrySaveAction::WaitTrailing);
        assert_eq!(th.on_event(700), GeometrySaveAction::WaitTrailing);
        assert!(!th.on_tick(850));
        assert!(th.on_tick(900));
    }

    #[test]
    fn geometry_save_throttle_mark_failed_retries() {
        // leading 写失败：mark_failed 置 pending，静默满窗后
        // tick 重试（不置位则失败几何永远等不到 trailing）
        let mut th = GeometrySaveThrottle::new();
        assert_eq!(th.on_event(0), GeometrySaveAction::WriteNow);
        th.mark_failed();
        assert!(th.is_pending());
        assert!(!th.on_tick(100), "距最近事件未满静默窗不重试");
        assert!(th.on_tick(200), "静默满窗应重试写盘");
        // 重试又失败：pending 保持，下一 tick 继续重试
        th.mark_failed();
        assert!(th.on_tick(250));
        th.mark_written(250);
        assert!(!th.is_pending());
        assert!(!th.on_tick(1000));
    }

    #[test]
    fn merge_window_geometry_uses_live_rect() {
        // 拉大序列：默认 1100×760 → 拖拽中 1300×900 → 拉大后
        // 1600×1000，落盘值必须是拉大后尺寸（rc.5 真机缺陷：
        // 尺寸取自 wry 换掉的旧 view 帧，恒为建窗值 1100×760）
        let start = WindowGeometry { x: 110.0, y: 76.0, width: 1100.0, height: 760.0, maximized: false };
        let mid = LiveWindowRect { x: 110.0, y: 76.0, width: 1300.0, height: 900.0 };
        let g = merge_window_geometry(start, Some(mid), false, false);
        assert_eq!((g.width, g.height), (1300.0, 900.0));
        let big = LiveWindowRect { x: 146.0, y: 141.0, width: 1600.0, height: 1000.0 };
        let g = merge_window_geometry(g, Some(big), false, false);
        assert_eq!((g.x, g.y, g.width, g.height), (146.0, 141.0, 1600.0, 1000.0));
        assert!(!g.maximized);

        // 最大化：只记标记，现读的全屏矩形不覆盖正常矩形
        let full = LiveWindowRect { x: 0.0, y: 0.0, width: 1920.0, height: 1080.0 };
        let g = merge_window_geometry(g, Some(full), true, false);
        assert!(g.maximized);
        assert_eq!((g.x, g.y, g.width, g.height), (146.0, 141.0, 1600.0, 1000.0), "最大化保留正常矩形");
        // 取消最大化：现读矩形重新成为正常矩形、标记清除
        let g = merge_window_geometry(g, Some(big), false, false);
        assert!(!g.maximized);
        assert_eq!((g.width, g.height), (1600.0, 1000.0));

        // 最小化：不写（图标位/零尺寸不污染记忆）
        let icon = LiveWindowRect { x: -32000.0, y: -32000.0, width: 0.0, height: 0.0 };
        assert_eq!(merge_window_geometry(g, Some(icon), false, true), g);
        // 现读失败/退化：保持现值
        assert_eq!(merge_window_geometry(g, None, false, false), g);
        let zero = LiveWindowRect { x: 0.0, y: 0.0, width: 0.0, height: 0.0 };
        assert_eq!(merge_window_geometry(g, Some(zero), false, false), g);
    }

    #[test]
    fn window_titlebar_config_windows_title_for_taskbar() {
        // Windows：标题 HapFQ（任务栏按钮显示图标+文字、不再
        // 空标题长按钮；3.0.25）+ 样式法图标策略不变；任务栏
        // 图标由实现侧 ICON_BIG 显式设 FQ
        let win = window_titlebar_config(true);
        assert_eq!(win.title, "HapFQ");
        assert_eq!(win.icon_strategy, TitlebarIconStrategy::HideIconStyle);
        // macOS：保持居中标题 HapFQ、图标默认（无此概念）
        let mac = window_titlebar_config(false);
        assert_eq!(mac.title, "HapFQ");
        assert_eq!(mac.icon_strategy, TitlebarIconStrategy::Default);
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
        // 常量时间比较：等长末字节不同、等长首字节不同、长度不同均拒绝
        assert!(ct_eq("0123456789abcdef", "0123456789abcdef"));
        assert!(!ct_eq("0123456789abcdeg", "0123456789abcdef"));
        assert!(!ct_eq("1123456789abcdef", "0123456789abcdef"));
        assert!(!ct_eq("0123456789abcde", "0123456789abcdef"));
        assert!(!ct_eq("0123456789abcdef0", "0123456789abcdef"));
        assert!(ct_eq("", ""));
        assert!(!tray_auth_allowed(true, false, "abd", "abc"), "等长错末字节拒绝");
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
    fn menu_gate_reopen_extends_fallback_capped() {
        // 3.0.5 口径：Esc 关闭无事件、标记残留时重开顺延兜底
        // （用户正看着菜单不在 45 秒整点重建关掉），总延迟封顶
        // opened_at+90：t0 打开、t0+40 重开、t0+45 不关、t0+85 关。
        let mut g = MenuRefreshGate::new();
        assert!(g.on_snapshot("a".into(), 0));
        g.on_menu_opened(100);
        assert!(!g.on_snapshot("b".into(), 102), "打开期积压");
        g.on_menu_opened(140); // Esc 关闭后重开（无关闭事件，标记残留）
        assert!(!g.poll(145), "重开顺延：t0+45 不关菜单");
        assert!(g.is_open());
        assert!(!g.poll(184), "顺延后兜底未到期不放行");
        assert!(g.poll(185), "t0+85（重开+45）兜底放行积压刷新");
        assert!(!g.is_open());
        // 封顶：反复重开也最迟 opened_at+90 放行，不活锁
        let mut g = MenuRefreshGate::new();
        assert!(g.on_snapshot("a".into(), 0));
        g.on_menu_opened(0);
        assert!(!g.on_snapshot("b".into(), 1));
        g.on_menu_opened(40);
        g.on_menu_opened(80);
        assert!(!g.poll(89), "封顶未到期");
        assert!(g.poll(90), "总延迟封顶 90 秒放行");
        // 无重开时与旧口径一致：45 秒整点放行
        let mut g = MenuRefreshGate::new();
        assert!(g.on_snapshot("a".into(), 0));
        g.on_menu_opened(10);
        assert!(!g.on_snapshot("b".into(), 12));
        assert!(g.poll(10 + MENU_OPEN_FALLBACK_SECS), "无重开按首次打开计时");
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
