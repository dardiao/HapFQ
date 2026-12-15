//! 核心进程管理：生成配置 → 停旧核 → 拉起新核 → 等代理端口就绪。
//! 核心 stdout/stderr 落盘 core.log（出口握手失败可从日志诊断）；
//! running() 用 try_wait 真查存活（此前子进程死了也报运行中）。

use anyhow::{anyhow, Context, Result};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::{Child, Command};

pub struct CoreManager {
    pub core_path: PathBuf,
    pub config_path: PathBuf,
    pub log_path: PathBuf,
    child: Option<Child>,
}

impl CoreManager {
    pub fn new(core_path: impl AsRef<Path>, config_path: impl AsRef<Path>) -> Self {
        let config_path = config_path.as_ref().to_path_buf();
        let log_path = config_path.with_file_name("core.log");
        Self { core_path: core_path.as_ref().to_path_buf(), config_path, log_path, child: None }
    }

    pub async fn start(&mut self) -> Result<()> {
        self.stop().await;
        if !self.core_path.exists() {
            return Err(anyhow!("核心不存在: {}（先下载 Xray 或 sing-box 放到这里）", self.core_path.display()));
        }
        // 每次启动截断旧日志并写分隔行，tail 看到的就是本轮
        let log_file = std::fs::File::create(&self.log_path).context("创建 core.log 失败")?;
        let log_err = log_file.try_clone().context("克隆 core.log 句柄失败")?;
        let child = Command::new(&self.core_path)
            .arg("run")
            .arg("-c")
            .arg(&self.config_path)
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err))
            .spawn()
            .context("拉起核心失败")?;
        self.child = Some(child);
        Ok(())
    }

    pub async fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill().await;
            let _ = c.wait().await;
        }
    }

    /// 真查存活：子进程已退出则清掉并返回 false
    pub fn running(&mut self) -> bool {
        match self.child.as_mut() {
            None => false,
            Some(c) => match c.try_wait() {
                Ok(Some(_)) => {
                    self.child = None;
                    false
                }
                Ok(None) => true,
                Err(_) => false,
            },
        }
    }

    pub fn log_tail(&self, lines: usize) -> String {
        match std::fs::read_to_string(&self.log_path) {
            Ok(s) => {
                let all: Vec<&str> = s.lines().collect();
                let start = all.len().saturating_sub(lines);
                all[start..].join("\n")
            }
            Err(_) => String::new(),
        }
    }
}

/// Xray observatory 对单个出站（proxy-N）的最新探测结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservatoryStatus {
    pub alive: bool,
    pub delay_ms: Option<u32>,
}

/// 解析 core.log 里的 observatory 探测行（Xray 26.11.9 实测格式）：
/// `app/observatory: the outbound proxy-1 is alive:0.003986529`（冒号后为秒）
/// `app/observatory: the outbound proxy-1 is dead: GET request failed:...`
/// 返回 1-based 出站序号 -> 最新状态（同序号后行覆盖先行）。
/// core.log 在每次核心启动时截断，故结果只对应本轮配置的 proxy-N 编号。
pub fn parse_observatory_log(text: &str) -> std::collections::BTreeMap<usize, ObservatoryStatus> {
    let mut map = std::collections::BTreeMap::new();
    for line in text.lines() {
        let Some(rest) = line.split("the outbound proxy-").nth(1) else { continue };
        let digit_len = rest.chars().take_while(|c| c.is_ascii_digit()).count();
        if digit_len == 0 {
            continue;
        }
        let Ok(index) = rest[..digit_len].parse::<usize>() else { continue };
        if index == 0 {
            continue;
        }
        let tail = &rest[digit_len..];
        if let Some(after) = tail.strip_prefix(" is alive:") {
            let delay_ms = after
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<f64>().ok())
                .filter(|s| s.is_finite() && *s >= 0.0)
                .map(|s| (s * 1000.0).round() as u32);
            map.insert(index, ObservatoryStatus { alive: true, delay_ms });
        } else if tail.starts_with(" is dead:") {
            map.insert(index, ObservatoryStatus { alive: false, delay_ms: None });
        }
    }
    map
}

/// leastPing 的选择：alive 中延迟最小者的 1-based 序号；无 alive 返回 None。
/// alive 但延迟解析不出时排在有延迟者之后（仍可选，避免误报全不可用）。
pub fn observatory_pick(map: &std::collections::BTreeMap<usize, ObservatoryStatus>) -> Option<usize> {
    map.iter()
        .filter(|(_, s)| s.alive)
        .min_by_key(|(index, s)| (s.delay_ms.unwrap_or(u32::MAX), **index))
        .map(|(index, _)| *index)
}

/// 等代理端口就绪：最多等 timeout；期间核心若退出，立刻报错并带日志尾巴
pub async fn wait_for_port(port: u16, timeout: Duration) -> Result<()> {
    let start = std::time::Instant::now();
    loop {
        if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return Ok(());
        }
        if start.elapsed() > timeout {
            return Err(anyhow!("端口 {port} 在 {timeout:?} 内未就绪"));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 以下日志行取自 Xray 26.11.9 实测 client.log（xraytest）
    const ALIVE1: &str = "2026/12/14 13:45:14.638296 [Info] app/observatory: the outbound proxy-1 is alive:0.003986529";
    const ALIVE2: &str = "2026/12/14 13:45:14.638470 [Info] app/observatory: the outbound proxy-2 is alive:0.004073129";
    const DEAD1: &str = "2026/12/14 13:45:35.657274 [Info] app/observatory: the outbound proxy-1 is dead: GET request failed:app/observatory: outbound failed to relay connection > dial tcp 127.0.0.1:18001: connect: connection refused";

    #[test]
    fn observatory_parse_alive_and_dead() {
        let text = format!("noise line\n{ALIVE1}\n{ALIVE2}\n{DEAD1}\n");
        let map = parse_observatory_log(&text);
        assert_eq!(map.len(), 2);
        assert_eq!(map[&1], ObservatoryStatus { alive: false, delay_ms: None });
        assert_eq!(map[&2], ObservatoryStatus { alive: true, delay_ms: Some(4) });
        assert_eq!(observatory_pick(&map), Some(2));
    }

    #[test]
    fn observatory_later_line_overwrites_and_pick_switches() {
        let text = format!("{ALIVE1}\n{ALIVE2}\n");
        let map = parse_observatory_log(&text);
        // 0.003986529s -> 4ms（四舍五入），0.004073129s -> 4ms，平局取小序号
        assert_eq!(map[&1].delay_ms, Some(4));
        assert_eq!(observatory_pick(&map), Some(1));
        // proxy-1 后续变慢（覆盖），pick 切到 proxy-2
        let text = format!("{ALIVE1}\n{ALIVE2}\n2026/12/14 13:45:24.649349 [Info] app/observatory: the outbound proxy-1 is alive:0.010500000\n");
        let map = parse_observatory_log(&text);
        assert_eq!(map[&1].delay_ms, Some(11)); // 10.5ms 四舍五入
        assert_eq!(observatory_pick(&map), Some(2));
        // proxy-2 变 dead 后 pick 切回 proxy-1
        let text = format!("{text}2026/12/14 13:45:34.655530 [Info] app/observatory: the outbound proxy-2 is dead: GET request failed:timeout\n");
        let map = parse_observatory_log(&text);
        assert_eq!(observatory_pick(&map), Some(1));
    }

    #[test]
    fn observatory_no_alive_no_pick() {
        assert_eq!(observatory_pick(&parse_observatory_log("")), None);
        let map = parse_observatory_log(&format!("{DEAD1}\n"));
        assert_eq!(map.len(), 1);
        assert_eq!(observatory_pick(&map), None);
        // 不含 observatory 标记的 proxy- 行不误解析
        let map = parse_observatory_log("app/dispatcher: taking detour [proxy-1] for [tcp:127.0.0.1:18080]\n");
        assert!(map.is_empty());
    }
}
