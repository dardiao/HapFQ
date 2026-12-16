//! IP 转发网关模式的纯逻辑：开关条件、状态机与恢复顺序。
//!
//! 网关模式的实际动作（开 IP 转发、起 DNS 转发服务）在特权 helper 里执行
//! （macOS LaunchDaemon / Windows SYSTEM 计划任务），守护进程只发命令与读回状态。
//! 这里只放可单测的判定：什么时候允许开、TUN 生命周期变化时网关如何跟随、
//! 关闭时按什么顺序恢复。

use std::net::Ipv4Addr;

/// 网关开启条件：核心运行 + TUN 真正在运行。任一不满足返回人话原因（页面禁用开关时显示）。
pub fn gateway_can_enable(core_running: bool, tun_running: bool) -> Result<(), &'static str> {
    if !core_running {
        return Err("核心未运行：先打开核心开关");
    }
    if !tun_running {
        return Err("TUN 未运行：网关模式靠 TUN 分流，先开启 TUN");
    }
    Ok(())
}

/// 关闭网关时的恢复顺序：先停 DNS 转发（局域网设备立刻停止经本机解析，
/// 避免转发已关但 DNS 还应答出经代理的地址导致设备连不上），再关 IP 转发。
pub const GATEWAY_STOP_ORDER: [&str; 2] = ["dns", "forwarding"];

/// 网关状态机事件
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum GatewayEvent {
    /// 用户在页面打开网关开关（已通过 gateway_can_enable 校验）
    UserEnable,
    /// 用户在页面关闭网关开关
    UserDisable,
    /// TUN 启动并自检通过（核心重启/TUN 重开后）
    TunUp,
    /// 用户关 TUN 或停核心（主动关闭，偏好一并清掉）
    TunDownByUser,
    /// TUN/核心异常死亡、看门狗清理、TUN 自检回滚（偏好清掉，避免异常恢复后擅自开网关）
    TunDownAbnormal,
    /// 内部重启（改设置/切节点等 stop_core(clear=false) 路径）：TUN 暂时停下但偏好保留
    TunRestarting,
}

/// 状态机动作
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum GatewayAction {
    None,
    /// 调 helper 开转发 + DNS 转发
    Start,
    /// 调 helper 按 GATEWAY_STOP_ORDER 恢复
    Stop,
}

/// 状态机：(偏好, 实际激活) + 事件 -> (新偏好, 新激活, 动作)。
/// 偏好持久化在 State.gateway_enabled；激活是运行时真相（helper 读回为准，
/// 这里的 active 只作守护侧记账，helper 失败时守护会把 active 置回 false）。
pub fn gateway_transition(pref: bool, active: bool, event: GatewayEvent) -> (bool, bool, GatewayAction) {
    use GatewayAction as A;
    use GatewayEvent as E;
    match event {
        E::UserEnable => (true, true, A::Start),
        E::UserDisable => (false, false, if active { A::Stop } else { A::None }),
        E::TunUp => {
            if pref && !active {
                (true, true, A::Start)
            } else {
                (pref, active, A::None)
            }
        }
        E::TunDownByUser | E::TunDownAbnormal => (false, false, if active { A::Stop } else { A::None }),
        E::TunRestarting => (pref, false, if active { A::Stop } else { A::None }),
    }
}

/// 局域网 IP 是否可用作网关地址：非回环、非未指定、非链路本地（169.254 无 DHCP 时的假地址）。
/// 私有网段与运营商 CGNAT（100.64/10）都接受——家庭路由也有用 100.x 网段的。
pub fn is_usable_lan_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local() && !ip.is_multicast() && !ip.is_broadcast()
}

/// 从候选地址里挑网关 IP：优先 RFC1918 私有网段，其次其他可用地址；保持输入顺序稳定。
pub fn pick_lan_ipv4(candidates: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    candidates
        .iter()
        .copied()
        .find(|ip| ip.is_private())
        .or_else(|| candidates.iter().copied().find(|ip| is_usable_lan_ipv4(*ip)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn can_enable_gates() {
        assert!(gateway_can_enable(true, true).is_ok());
        assert!(gateway_can_enable(false, true).is_err());
        assert!(gateway_can_enable(true, false).is_err());
        assert!(gateway_can_enable(false, false).is_err());
    }

    #[test]
    fn transition_follows_tun_lifecycle() {
        use GatewayAction as A;
        use GatewayEvent as E;
        // 用户打开：记偏好并启动
        assert_eq!(gateway_transition(false, false, E::UserEnable), (true, true, A::Start));
        // TUN 重开且偏好开着：自动恢复网关
        assert_eq!(gateway_transition(true, false, E::TunUp), (true, true, A::Start));
        // TUN 重开但偏好关：不动
        assert_eq!(gateway_transition(false, false, E::TunUp), (false, false, A::None));
        // 已激活时 TUN 再次 Up（重复事件）：不重复启动
        assert_eq!(gateway_transition(true, true, E::TunUp), (true, true, A::None));
        // 用户关 TUN：停网关且清偏好，TUN 再开也不会擅自恢复
        assert_eq!(gateway_transition(true, true, E::TunDownByUser), (false, false, A::Stop));
        assert_eq!(gateway_transition(false, false, E::TunUp), (false, false, A::None));
        // 异常死亡/回滚：同用户关闭，清偏好
        assert_eq!(gateway_transition(true, true, E::TunDownAbnormal), (false, false, A::Stop));
        // 内部重启：停激活但保留偏好，TunUp 后恢复
        assert_eq!(gateway_transition(true, true, E::TunRestarting), (true, false, A::Stop));
        assert_eq!(gateway_transition(true, false, E::TunUp), (true, true, A::Start));
        // 未激活时关：不发多余 Stop
        assert_eq!(gateway_transition(false, false, E::UserDisable), (false, false, A::None));
        assert_eq!(gateway_transition(true, true, E::UserDisable), (false, false, A::Stop));
    }

    #[test]
    fn stop_order_dns_before_forwarding() {
        assert_eq!(GATEWAY_STOP_ORDER, ["dns", "forwarding"]);
    }

    #[test]
    fn lan_ip_pick() {
        let v = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        assert_eq!(pick_lan_ipv4(&[v("127.0.0.1"), v("192.168.1.5")]), Some(v("192.168.1.5")));
        assert_eq!(pick_lan_ipv4(&[v("169.254.1.2"), v("10.0.0.8")]), Some(v("10.0.0.8")));
        assert_eq!(pick_lan_ipv4(&[v("100.64.1.2")]), Some(v("100.64.1.2")));
        assert_eq!(pick_lan_ipv4(&[v("127.0.0.1")]), None);
        assert_eq!(pick_lan_ipv4(&[]), None);
        // 私有优先于公网地址（多网卡时网关应报内网口）
        assert_eq!(pick_lan_ipv4(&[v("203.0.113.9"), v("172.16.0.3")]), Some(v("172.16.0.3")));
    }
}
