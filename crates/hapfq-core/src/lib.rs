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
pub mod traffic;
pub mod tray;
pub mod unlock;
pub mod xray_gen;

pub use link::{node_to_link, parse_link, to_link};
pub use node::{Node, Protocol};
pub use rules::{pac_is_custom, pac_uses_rules_text, parse_ext_outbounds, parse_rules, preset_rules, rules_to_xray_rules, xray_ruleset_warnings, ExtOutbound, Rule, RuleKind, Rules, DEFAULT_RULES};
pub use setting::{Ports, Setting};
pub use state::State;
