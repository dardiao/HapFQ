//! hapfq-core：HapFQ 的业务库（无 UI 依赖）。
//! 模块分工：
//! - node/link/subscription：链接与订阅解析
//! - rules/xray_gen：分流规则语言与 Xray 配置生成
//! - state/setting：持久配置
//! - core_mgr/speedtest：核心进程管理与延迟探测
//!
//! 协议握手不自研，拉起外部 Xray / sing-box 子进程。

pub mod chain;
pub mod core_mgr;
pub mod gateway;
pub mod juicity;
pub mod link;
pub mod netroute;
pub mod node;
pub mod process;
pub mod rules;
pub mod ruleset;
pub mod selfupdate;
pub mod session;
pub mod setting;
pub mod singbox_gen;
pub mod speedtest;
pub mod state;
pub mod subscription;
pub mod switches;
pub mod traffic;
pub mod tray;
pub mod unlock;
pub mod xray_gen;

pub use link::{node_to_link, parse_link, to_link};
pub use node::{Node, Protocol};

/// Windows：给子进程加 CREATE_NO_WINDOW，不分配控制台窗口。
/// 守护以隐藏方式启动时子进程本可继承隐藏控制台，但守护若被无控制台地拉起
/// （如 DETACHED_PROCESS），控制台子系统子进程会各自新开可见黑窗，周期性拉起
/// （xray 统计查询、curl 下载）会形成关不掉的弹窗风暴（2026-12-20 真机）。
/// 所有守护子进程统一经此加标志，启动方式不再影响是否弹窗。非 Windows 为空操作。
pub fn no_window(cmd: &mut std::process::Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    #[cfg(not(windows))]
    {
        let _ = cmd;
    }
}

/// 同 [`no_window`]，tokio 版。
pub fn no_window_tokio(cmd: &mut tokio::process::Command) {
    #[cfg(windows)]
    {
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    #[cfg(not(windows))]
    {
        let _ = cmd;
    }
}
pub use rules::{extract_process_rules, pac_is_custom, pac_uses_rules_text, parse_ext_outbounds, parse_rules, preset_for_mode, preset_rules, process_rule_lines, rules_to_xray_rules, validate_process_rules, xray_ruleset_warnings, ExtOutbound, ProcessRule, Rule, RuleKind, Rules, DEFAULT_PAC_MODE, DEFAULT_RULES};
pub use setting::{Ports, Setting};
pub use state::State;
