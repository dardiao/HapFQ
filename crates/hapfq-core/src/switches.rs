//! 三开关独立状态机（3.1.0 推倒重写）：核心 / TUN / 系统代理三个
//! 独立开关，各自只有 Off / Starting / On / Stopping / Failed(reason)
//! 五态，互不牵连——唯一依赖是 TUN 与系统代理都需要核心先开：
//! - 开 TUN 或系统代理时核心没开，先自动开核心，再开它自己；
//! - 关核心时先依次关 TUN、系统代理，最后关核心；
//! - 关 TUN 只关 TUN，关系统代理只关系统代理；
//! - TUN 与系统代理可以同时开（不再互斥）：全机流量实际由 TUN
//!   捕获，系统代理设置保留在位无害，关 TUN 后系统代理立即接续，
//!   不必重新设置。图标双开时显示绿（TUN 在捕获流量）。
//! - 某个开关启动/停止失败只回滚它自己（落 Failed 带原因），
//!   绝不静默翻转另外两个开关的状态。
//!
//! 显示状态一律来自实测（from_probed：核心进程、helper TUN 运行
//! 证据、系统代理 OS 实读），不拿偏好冒充实际。托盘图标、页面
//! 状态栏圆点、API 的 icon 字段共用 icon_state 一个派生函数，
//! 三处永远同色：灰=核心关、蓝=核心开（TUN/系统代理都关）、
//! 绿=核心+TUN、黄=核心+系统代理；任一开关 Starting/Stopping/
//! Failed 时黄（过渡/异常需注意），不冒充已落定。

use serde::{Deserialize, Serialize};

use crate::tray::TunState;

/// 三个开关的身份。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchId {
    Core,
    Tun,
    SysProxy,
}

/// 单个开关的状态。Failed 带可读原因（页面/托盘明示，不静默）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "state", content = "reason")]
pub enum SwitchState {
    Off,
    Starting,
    On,
    Stopping,
    Failed(String),
}

impl SwitchState {
    pub fn is_on(&self) -> bool {
        matches!(self, SwitchState::On)
    }
    pub fn is_off(&self) -> bool {
        matches!(self, SwitchState::Off)
    }
    /// 过渡态（启动中/停止中）：图标黄、按钮禁用防连点。
    pub fn is_transitional(&self) -> bool {
        matches!(self, SwitchState::Starting | SwitchState::Stopping)
    }
    pub fn is_failed(&self) -> bool {
        matches!(self, SwitchState::Failed(_))
    }
}

/// 三开关快照（API switches 字段与托盘快照共用同一形状）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Switches {
    pub core: SwitchState,
    pub tun: SwitchState,
    pub sys_proxy: SwitchState,
}

impl Default for Switches {
    fn default() -> Self {
        Switches { core: SwitchState::Off, tun: SwitchState::Off, sys_proxy: SwitchState::Off }
    }
}

impl Switches {
    pub fn get(&self, id: SwitchId) -> &SwitchState {
        match id {
            SwitchId::Core => &self.core,
            SwitchId::Tun => &self.tun,
            SwitchId::SysProxy => &self.sys_proxy,
        }
    }

    fn get_mut(&mut self, id: SwitchId) -> &mut SwitchState {
        match id {
            SwitchId::Core => &mut self.core,
            SwitchId::Tun => &mut self.tun,
            SwitchId::SysProxy => &mut self.sys_proxy,
        }
    }

    /// 从实测证据构造（显示真相）：核心运行证据、TUN 分类
    /// （TunState 与页面 displayState 同判据）、系统代理 OS 实读。
    /// 核心没开时 TUN/系统代理不可能真在工作（原生 TUN 本身就是
    /// 核心，调用方已把 helper 运行证据并入 core_running），
    /// 归一为 Off，不拿偏好冒充开启。
    pub fn from_probed(core_running: bool, tun: TunState, sys_proxy_on: bool) -> Self {
        if !core_running {
            return Switches::default();
        }
        let tun_state = match tun {
            TunState::Running => SwitchState::On,
            TunState::Restoring | TunState::Recovering | TunState::PendingStart => SwitchState::Starting,
            TunState::Off | TunState::Suppressed => SwitchState::Off,
        };
        Switches {
            core: SwitchState::On,
            tun: tun_state,
            sys_proxy: if sys_proxy_on { SwitchState::On } else { SwitchState::Off },
        }
    }

    /// 失败只回滚自己：该开关落 Failed(reason)，另外两个原样不动。
    pub fn apply_failure(&mut self, id: SwitchId, reason: impl Into<String>) {
        *self.get_mut(id) = SwitchState::Failed(reason.into());
    }
}

/// 托盘/状态栏图标四态（单一派生，见 icon_state）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum IconState {
    Gray,
    Blue,
    Yellow,
    Green,
}

impl IconState {
    pub fn as_str(&self) -> &'static str {
        match self {
            IconState::Gray => "gray",
            IconState::Blue => "blue",
            IconState::Yellow => "yellow",
            IconState::Green => "green",
        }
    }
}

/// 图标派生（托盘图标、核心圆点、页面状态栏圆点、API icon 共用）：
/// 任一开关过渡/失败 → 黄；核心关 → 灰；核心+TUN → 绿（双开也绿，
/// TUN 在捕获流量）；核心+系统代理 → 黄；只有核心 → 蓝。
pub fn icon_state(sw: &Switches) -> IconState {
    let any_unsettled = [&sw.core, &sw.tun, &sw.sys_proxy].iter().any(|s| s.is_transitional() || s.is_failed());
    if any_unsettled {
        return IconState::Yellow;
    }
    if !sw.core.is_on() {
        return IconState::Gray;
    }
    if sw.tun.is_on() {
        return IconState::Green;
    }
    if sw.sys_proxy.is_on() {
        return IconState::Yellow;
    }
    IconState::Blue
}

/// 开关动作的单步（守护按序执行；步失败只回滚该步所属开关）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    StartCore,
    StopCore,
    StartTun,
    StopTun,
    StartSysProxy,
    StopSysProxy,
}

/// 打开某开关的计划：已开/启动中为空计划（幂等，不重复触发）；
/// TUN/系统代理依赖核心——核心没开先 StartCore 再开它自己；
/// 核心 Failed 时同样先重试 StartCore。开 TUN 不动系统代理，
/// 开系统代理不动 TUN（独立，双开允许）。
pub fn plan_turn_on(id: SwitchId, sw: &Switches) -> Vec<Step> {
    let target = sw.get(id);
    if target.is_on() || matches!(target, SwitchState::Starting) {
        return Vec::new();
    }
    match id {
        SwitchId::Core => vec![Step::StartCore],
        SwitchId::Tun => {
            let mut steps = Vec::new();
            if !sw.core.is_on() {
                steps.push(Step::StartCore);
            }
            steps.push(Step::StartTun);
            steps
        }
        SwitchId::SysProxy => {
            let mut steps = Vec::new();
            if !sw.core.is_on() {
                steps.push(Step::StartCore);
            }
            steps.push(Step::StartSysProxy);
            steps
        }
    }
}

/// 关闭某开关的计划：已关为空计划；关 TUN/系统代理只关自己；
/// 关核心先依次关 TUN、系统代理（顺序固定：先撤全机捕获、再撤
/// 系统代理指向、最后停核心，任一时刻不留指向死端口的设置），
/// 最后 StopCore。核心已关但 TUN/系统代理还开着（异常残留）时
/// 照样把它们关掉，不因核心已关就漏关。
pub fn plan_turn_off(id: SwitchId, sw: &Switches) -> Vec<Step> {
    match id {
        SwitchId::Tun => {
            if sw.tun.is_off() { Vec::new() } else { vec![Step::StopTun] }
        }
        SwitchId::SysProxy => {
            if sw.sys_proxy.is_off() { Vec::new() } else { vec![Step::StopSysProxy] }
        }
        SwitchId::Core => {
            let mut steps = Vec::new();
            if !sw.tun.is_off() {
                steps.push(Step::StopTun);
            }
            if !sw.sys_proxy.is_off() {
                steps.push(Step::StopSysProxy);
            }
            if !sw.core.is_off() {
                steps.push(Step::StopCore);
            }
            steps
        }
    }
}

/// 核心启动时旧 TUN 的处置（3.1.6）：旧 TUN 是接管层残留，不是核心的
/// 前置条件。停得掉照常按偏好重开；停不掉只降级本轮 TUN（核心照常
/// 启动、socks/系统代理可用），绝不因残留 TUN 把核心堵死。分流模式
/// 是配置维度，不参与开关联动，任何模式下核心都可独立启停。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreStartTun {
    /// 无旧 TUN 或已停稳：按偏好决定是否开 TUN
    AsPreferred,
    /// 旧 TUN 停不掉：本轮强制不开 TUN，核心降级启动
    DegradeNoTun,
}

pub fn core_start_tun_decision(old_tun_running: bool, old_tun_stopped: bool) -> CoreStartTun {
    if old_tun_running && !old_tun_stopped {
        CoreStartTun::DegradeNoTun
    } else {
        CoreStartTun::AsPreferred
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sw(core: SwitchState, tun: SwitchState, sys: SwitchState) -> Switches {
        Switches { core, tun, sys_proxy: sys }
    }

    #[test]
    fn icon_four_states_and_both_on_is_green() {
        assert_eq!(icon_state(&Switches::default()), IconState::Gray);
        assert_eq!(icon_state(&sw(SwitchState::On, SwitchState::Off, SwitchState::Off)), IconState::Blue);
        assert_eq!(icon_state(&sw(SwitchState::On, SwitchState::On, SwitchState::Off)), IconState::Green);
        assert_eq!(icon_state(&sw(SwitchState::On, SwitchState::Off, SwitchState::On)), IconState::Yellow);
        // 双开：TUN 捕获流量，绿
        assert_eq!(icon_state(&sw(SwitchState::On, SwitchState::On, SwitchState::On)), IconState::Green);
    }

    #[test]
    fn icon_unsettled_is_yellow_never_settled_color() {
        for s in [SwitchState::Starting, SwitchState::Stopping, SwitchState::Failed("x".into())] {
            assert_eq!(icon_state(&sw(s.clone(), SwitchState::Off, SwitchState::Off)), IconState::Yellow);
            assert_eq!(icon_state(&sw(SwitchState::On, s.clone(), SwitchState::Off)), IconState::Yellow);
            assert_eq!(icon_state(&sw(SwitchState::On, SwitchState::On, s)), IconState::Yellow);
        }
    }

    #[test]
    fn turn_on_tun_or_sysproxy_auto_starts_core_first() {
        let off = Switches::default();
        assert_eq!(plan_turn_on(SwitchId::Tun, &off), vec![Step::StartCore, Step::StartTun]);
        assert_eq!(plan_turn_on(SwitchId::SysProxy, &off), vec![Step::StartCore, Step::StartSysProxy]);
        assert_eq!(plan_turn_on(SwitchId::Core, &off), vec![Step::StartCore]);
        let core_on = sw(SwitchState::On, SwitchState::Off, SwitchState::Off);
        assert_eq!(plan_turn_on(SwitchId::Tun, &core_on), vec![Step::StartTun]);
        assert_eq!(plan_turn_on(SwitchId::SysProxy, &core_on), vec![Step::StartSysProxy]);
        // 核心失败态：开 TUN 先重试核心
        let core_failed = sw(SwitchState::Failed("boom".into()), SwitchState::Off, SwitchState::Off);
        assert_eq!(plan_turn_on(SwitchId::Tun, &core_failed), vec![Step::StartCore, Step::StartTun]);
    }

    #[test]
    fn turn_on_is_idempotent_and_independent() {
        // 已开/启动中：空计划
        let both = sw(SwitchState::On, SwitchState::On, SwitchState::On);
        assert!(plan_turn_on(SwitchId::Tun, &both).is_empty());
        assert!(plan_turn_on(SwitchId::SysProxy, &both).is_empty());
        assert!(plan_turn_on(SwitchId::Core, &both).is_empty());
        let starting = sw(SwitchState::On, SwitchState::Starting, SwitchState::Off);
        assert!(plan_turn_on(SwitchId::Tun, &starting).is_empty());
        // 独立：TUN 开着时开系统代理只开系统代理，不关 TUN；反之亦然
        let tun_on = sw(SwitchState::On, SwitchState::On, SwitchState::Off);
        assert_eq!(plan_turn_on(SwitchId::SysProxy, &tun_on), vec![Step::StartSysProxy]);
        let sys_on = sw(SwitchState::On, SwitchState::Off, SwitchState::On);
        assert_eq!(plan_turn_on(SwitchId::Tun, &sys_on), vec![Step::StartTun]);
    }

    #[test]
    fn turn_off_core_stops_tun_then_sysproxy_then_core() {
        let both = sw(SwitchState::On, SwitchState::On, SwitchState::On);
        assert_eq!(plan_turn_off(SwitchId::Core, &both), vec![Step::StopTun, Step::StopSysProxy, Step::StopCore]);
        let tun_only = sw(SwitchState::On, SwitchState::On, SwitchState::Off);
        assert_eq!(plan_turn_off(SwitchId::Core, &tun_only), vec![Step::StopTun, Step::StopCore]);
        let core_only = sw(SwitchState::On, SwitchState::Off, SwitchState::Off);
        assert_eq!(plan_turn_off(SwitchId::Core, &core_only), vec![Step::StopCore]);
        assert!(plan_turn_off(SwitchId::Core, &Switches::default()).is_empty());
        // 异常残留：核心已关但系统代理还开着，关核心也要把它撤掉
        let residue = sw(SwitchState::Off, SwitchState::Off, SwitchState::On);
        assert_eq!(plan_turn_off(SwitchId::Core, &residue), vec![Step::StopSysProxy]);
    }

    #[test]
    fn turn_off_tun_or_sysproxy_touches_only_itself() {
        let both = sw(SwitchState::On, SwitchState::On, SwitchState::On);
        assert_eq!(plan_turn_off(SwitchId::Tun, &both), vec![Step::StopTun]);
        assert_eq!(plan_turn_off(SwitchId::SysProxy, &both), vec![Step::StopSysProxy]);
        assert!(plan_turn_off(SwitchId::Tun, &Switches::default()).is_empty());
    }

    #[test]
    fn failure_rolls_back_only_itself() {
        let mut s = sw(SwitchState::On, SwitchState::On, SwitchState::On);
        s.apply_failure(SwitchId::Tun, "helper 无响应");
        assert_eq!(s.tun, SwitchState::Failed("helper 无响应".into()));
        assert_eq!(s.core, SwitchState::On);
        assert_eq!(s.sys_proxy, SwitchState::On);
    }

    #[test]
    fn from_probed_reflects_actual_not_preference() {
        // 核心没开：TUN/系统代理偏好再开也显示关
        assert_eq!(Switches::from_probed(false, TunState::PendingStart, true), Switches::default());
        let s = Switches::from_probed(true, TunState::Running, true);
        assert_eq!(s, sw(SwitchState::On, SwitchState::On, SwitchState::On));
        assert_eq!(icon_state(&s), IconState::Green);
        // TUN 恢复中 = Starting（黄），不冒充运行中
        let s = Switches::from_probed(true, TunState::Restoring, false);
        assert_eq!(s.tun, SwitchState::Starting);
        assert_eq!(icon_state(&s), IconState::Yellow);
        // 救援抑制 = Off
        let s = Switches::from_probed(true, TunState::Suppressed, false);
        assert_eq!(s.tun, SwitchState::Off);
        assert_eq!(icon_state(&s), IconState::Blue);
    }

    #[test]
    fn stale_tun_never_blocks_core_start() {
        assert_eq!(core_start_tun_decision(false, false), CoreStartTun::AsPreferred);
        assert_eq!(core_start_tun_decision(true, true), CoreStartTun::AsPreferred);
        // 旧 TUN 停不掉：降级本轮 TUN，核心照常启动，不堵死
        assert_eq!(core_start_tun_decision(true, false), CoreStartTun::DegradeNoTun);
    }

    #[test]
    fn switches_json_shape_for_ui() {
        let s = sw(SwitchState::On, SwitchState::Failed("x".into()), SwitchState::Off);
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(v["core"]["state"], "on");
        assert_eq!(v["tun"]["state"], "failed");
        assert_eq!(v["tun"]["reason"], "x");
        assert_eq!(v["sysProxy"]["state"], "off");
        let back: Switches = serde_json::from_value(v).unwrap();
        assert_eq!(back, s);
    }
}
