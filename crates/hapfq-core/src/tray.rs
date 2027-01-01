//! 托盘快捷控制：守护与托盘进程共用的状态类型与纯逻辑。
//! 守护经 /api/tray/* 提供状态与开关操作，托盘进程轮询渲染菜单与图标。
//! 3.1.0 起页面只在系统浏览器打开，托盘不再内嵌任何窗口；
//! 核心/TUN/系统代理三开关的状态机在 switches 模块。

use serde::{Deserialize, Serialize};

fn default_icon_state() -> crate::switches::IconState {
    crate::switches::IconState::Gray
}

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

/// 托盘图标四态：与 switches::IconState 同一类型同一派生
/// （灰=核心关、蓝=核心开、绿=核心+TUN、黄=核心+系统代理或
/// 任一开关过渡/失败），托盘图标、核心圆点、页面状态栏圆点、
/// API icon 字段共用 switches::icon_state，不再各算各的。
pub use crate::switches::IconState as TrayIconState;

pub fn tray_icon_state(core_running: bool, tun: TunState, sys_proxy_on: bool) -> TrayIconState {
    crate::switches::icon_state(&crate::switches::Switches::from_probed(core_running, tun, sys_proxy_on))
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

/// 外链 scheme 白名单（纯函数，3.0.0-alpha.3）：托盘打开页面/外链入口拿到的
/// 外链只允许 http/https/mailto 交系统打开。订阅 profileUrl 等
/// 可控字符串不能借外链入口触发任意本地协议。
pub fn external_url_allowed(url: &str) -> bool {
    let Some((scheme, _)) = url.trim().split_once(':') else { return false };
    matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https" | "mailto")
}

/// 下载 started 条目保留时限（3.0.5）：开始后 10 分钟仍无
/// 完成回调的条目视为已死（下载被取消/回调丢失），归并前
/// 先清掉，防陈旧条目把新下载的完成路径错配到旧路径。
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
    /// 三开关独立状态机快照（3.1.0）：实测派生，托盘勾选/页面
    /// 状态栏/API 共用。旧守护快照无此字段时默认全关，托盘随即
    /// 用 core_running/tun_state/sys_proxy_on 自行派生兜底。
    #[serde(default)]
    pub switches: crate::switches::Switches,
    /// 图标四态（switches::icon_state 派生，单一来源）
    #[serde(default = "default_icon_state")]
    pub icon: crate::switches::IconState,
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
/// 系统代理开时写明模式：「系统代理（规则）」/「系统代理（全局）」；
/// TUN 与系统代理双开时两样都写出（3.1.0 独立开关）。
pub fn tray_status_line(st: &TrayStatus) -> String {
    if !st.core_running {
        return match &st.connected {
            Some(c) => format!("核心已停止 · 已选 {}", c.label),
            None => "核心已停止 · 未选节点".to_string(),
        };
    }
    let sysproxy = format!("系统代理（{}）", sysproxy_mode_label(&st.sys_proxy_mode));
    // 三开关独立（3.1.0）：TUN 与系统代理可双开，状态行两样都写明，
    // 不再假设 TUN 开时系统代理必关
    let tun_part = match st.tun_state {
        TunState::Running => Some("TUN 运行中".to_string()),
        TunState::Restoring => Some("TUN 恢复中".to_string()),
        TunState::Recovering => Some("TUN 恢复重试中".to_string()),
        TunState::PendingStart => Some("TUN 待启动".to_string()),
        TunState::Suppressed => Some("TUN 已停（救援后）".to_string()),
        TunState::Off => None,
    };
    let tun = match (tun_part, st.sys_proxy_on) {
        (Some(t), true) => format!("{t} · {sysproxy}"),
        (Some(t), false) => t,
        (None, true) => sysproxy,
        (None, false) => "TUN 关".to_string(),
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

/// 可用态判定（纯函数，3.1.0 三开关独立）：
/// - busy/acting（启停进行中）全项禁用防连点；
/// - TUN/系统代理核心关着也可点：开它们会自动先开核心
///   （switches::plan_turn_on），不再置灰挡住；
/// - 切换节点仍需核心运行。
pub fn menu_enable(st: &TrayStatus, acting: bool) -> MenuEnable {
    let base = !acting && !st.busy;
    MenuEnable {
        core: base,
        tun: base,
        sysproxy: base,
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
            switches: crate::switches::Switches::from_probed(core, tun, false),
            icon: tray_icon_state(core, tun, false),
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
        // 四态单一派生（switches::icon_state）：灰/蓝/绿/黄
        assert_eq!(tray_icon_state(false, TunState::Off, false), TrayIconState::Gray);
        assert_eq!(tray_icon_state(false, TunState::Running, true), TrayIconState::Gray, "核心关一律灰");
        assert_eq!(tray_icon_state(true, TunState::Off, false), TrayIconState::Blue);
        assert_eq!(tray_icon_state(true, TunState::Off, true), TrayIconState::Yellow, "核心+系统代理黄");
        assert_eq!(tray_icon_state(true, TunState::Running, false), TrayIconState::Green);
        assert_eq!(tray_icon_state(true, TunState::Running, true), TrayIconState::Green, "双开绿（TUN 捕获流量）");
        assert_eq!(tray_icon_state(true, TunState::Restoring, false), TrayIconState::Yellow, "TUN 启动中黄");
        assert_eq!(tray_icon_state(true, TunState::Recovering, false), TrayIconState::Yellow, "恢复重试中黄");
        assert_eq!(tray_icon_state(true, TunState::PendingStart, false), TrayIconState::Yellow, "待启动=启动中黄");
        assert_eq!(tray_icon_state(true, TunState::Suppressed, false), TrayIconState::Blue, "已停（救援后）不黄着假装恢复中");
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
        // 双开（3.1.0 独立开关）：状态行 TUN 与系统代理都写明
        st.tun_state = TunState::Running;
        assert_eq!(tray_status_line(&st), "核心运行中 · TUN 运行中 · 系统代理（规则） · 美国-01");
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
        // 核心关：TUN/系统代理仍可点（开它们自动先开核心，3.1.0 独立开关），
        // 切换节点置灰，核心与重启可用
        let st = status(false, TunState::Off);
        let e = menu_enable(&st, false);
        assert!(e.core && e.restart && e.tun && e.sysproxy && !e.nodes);
        // 核心开：全可用；TUN 与系统代理独立可点（双开允许）
        let st = status(true, TunState::Off);
        let e = menu_enable(&st, false);
        assert!(e.core && e.tun && e.sysproxy && e.nodes && e.restart);
        for ts in [TunState::Running, TunState::Restoring, TunState::Recovering] {
            let e = menu_enable(&status(true, ts), false);
            assert!(e.sysproxy && e.tun && e.nodes, "{ts:?} 时系统代理应可点");
        }
        let mut st = status(true, TunState::Off);
        st.sys_proxy_on = true;
        let e = menu_enable(&st, false);
        assert!(e.tun && e.sysproxy, "系统代理开着时 TUN 应可点");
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
        assert_eq!(core_dot(tray_icon_state(on.core_running, on.tun_state, on.sys_proxy_on)), CoreDot::Green);
        assert!(tray_status_line(&on).starts_with("核心运行中"));
        assert_eq!(tun_menu_label(on.tun_state), "TUN");
        let mut off = status(false, TunState::Off);
        off.connected = Some(TrayConnected { locator: "auto:sub:1".into(), label: "自动·CFNext（10 个候选）".into() });
        assert_eq!(core_dot(tray_icon_state(off.core_running, off.tun_state, off.sys_proxy_on)), CoreDot::Gray);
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
