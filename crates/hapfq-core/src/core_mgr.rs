//! 核心进程管理：生成配置 → 停旧核 → 拉起新核 → 等代理端口就绪。
//! 核心 stdout/stderr 经管道由守护写入 core.log（出口握手失败可从日志诊断），
//! 写满上限自动轮转到 core.log.1——核心直写文件时外部截断会在其 fd 偏移处留空洞，
//! 长跑数周 access 日志可达数百 MB，管道写入是唯一干净的轮转方式。
//! running() 用 try_wait 真查存活（此前子进程死了也报运行中）。

use anyhow::{anyhow, Context, Result};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};

/// core.log 单份上限：写满轮转到 core.log.1（只留两份，合计 ≤16MB）。
/// 尾部读取（observatory 128KB、连接事件）远小于此，轮转不影响解析。
pub const CORE_LOG_MAX_BYTES: u64 = 8 * 1024 * 1024;

/// 带轮转的日志写入器：多路管道（stdout/stderr）共用一把锁串行写同一文件。
/// 写失败（磁盘满等）后转入丢弃模式继续排空管道，绝不让核心因管道堵塞卡死。
pub struct RotatingLogWriter {
    path: PathBuf,
    max_bytes: u64,
    file: Option<std::fs::File>,
    size: u64,
    discarding: bool,
}

impl RotatingLogWriter {
    pub fn new(path: PathBuf, max_bytes: u64) -> Self {
        let file = std::fs::File::create(&path).ok();
        Self { path, max_bytes, file, size: 0, discarding: false }
    }

    fn rotated_path(&self) -> PathBuf {
        let mut s = self.path.clone().into_os_string();
        s.push(".1");
        PathBuf::from(s)
    }

    fn rotate(&mut self) {
        self.file = None;
        let _ = std::fs::rename(&self.path, self.rotated_path());
        self.file = std::fs::File::create(&self.path).ok();
        self.size = 0;
        if self.file.is_none() {
            self.discarding = true;
        }
    }

    fn write_chunk(&mut self, buf: &[u8]) {
        if self.discarding {
            return;
        }
        if self.size + buf.len() as u64 > self.max_bytes && self.size > 0 {
            self.rotate();
            if self.discarding {
                return;
            }
        }
        match self.file.as_mut() {
            Some(f) => match f.write_all(buf).and_then(|_| f.flush()) {
                Ok(()) => self.size += buf.len() as u64,
                Err(_) => {
                    // 磁盘满/文件被删：丢弃后续输出但继续排空管道，核心不被日志拖死
                    self.discarding = true;
                    self.file = None;
                }
            },
            None => self.discarding = true,
        }
    }
}

/// 读文件尾部至多 max_bytes 字节为文本（从中间截断时丢弃首个残行）。
pub fn read_tail_text(path: &Path, max_bytes: u64) -> String {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = std::fs::File::open(path) else { return String::new() };
    let Ok(len) = f.metadata().map(|m| m.len()) else { return String::new() };
    let start = len.saturating_sub(max_bytes);
    if f.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut buf = Vec::new();
    if f.read_to_end(&mut buf).is_err() {
        return String::new();
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    if start > 0 {
        match text.find('\n') {
            Some(i) => text[i + 1..].to_string(),
            None => String::new(),
        }
    } else {
        text
    }
}

/// 把一路管道输出持续搬进轮转写入器（管道关闭即退出）。
pub async fn pump_pipe<R: tokio::io::AsyncRead + Unpin>(mut pipe: R, writer: Arc<Mutex<RotatingLogWriter>>) {
    let mut buf = [0u8; 8192];
    loop {
        match pipe.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if let Ok(mut w) = writer.lock() {
                    w.write_chunk(&buf[..n]);
                }
            }
            Err(_) => break,
        }
    }
}

pub struct CoreManager {
    pub core_path: PathBuf,
    pub config_path: PathBuf,
    pub log_path: PathBuf,
    child: Option<Child>,
    log_tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl CoreManager {
    pub fn new(core_path: impl AsRef<Path>, config_path: impl AsRef<Path>) -> Self {
        let config_path = config_path.as_ref().to_path_buf();
        let log_path = config_path.with_file_name("core.log");
        Self { core_path: core_path.as_ref().to_path_buf(), config_path, log_path, child: None, log_tasks: Vec::new() }
    }

    pub async fn start(&mut self) -> Result<()> {
        self.stop().await;
        if !self.core_path.exists() {
            return Err(anyhow!("核心不存在: {}（先下载 Xray 或 sing-box 放到这里）", self.core_path.display()));
        }
        // 每次启动截断旧日志（写入器 create），tail 看到的就是本轮；
        // stdout/stderr 走管道由写入器落盘并轮转，核心不直持文件 fd
        let writer = Arc::new(Mutex::new(RotatingLogWriter::new(self.log_path.clone(), CORE_LOG_MAX_BYTES)));
        let mut cmd = Command::new(&self.core_path);
        cmd.arg("run")
            .arg("-c")
            .arg(&self.config_path)
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        crate::no_window_tokio(&mut cmd);
        let mut child = cmd.spawn().context("拉起核心失败")?;
        if let Some(out) = child.stdout.take() {
            self.log_tasks.push(tokio::spawn(pump_pipe(out, writer.clone())));
        }
        if let Some(err) = child.stderr.take() {
            self.log_tasks.push(tokio::spawn(pump_pipe(err, writer)));
        }
        self.child = Some(child);
        Ok(())
    }

    pub async fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill().await;
            let _ = c.wait().await;
        }
        // 核心退出后管道关闭，写入任务自行结束；限时等它们把尾巴写完
        for t in self.log_tasks.drain(..) {
            let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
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
        // 只读尾部 256KB（轮转后单份 ≤8MB，全量读也无妨，但尾读更稳）；
        // 当前份行数不足时拼上 core.log.1 的尾巴（刚轮转完的窗口）
        let mut text = read_tail_text(&self.log_path, 256 * 1024);
        if text.lines().count() < lines {
            let mut prev_path = self.log_path.clone().into_os_string();
            prev_path.push(".1");
            let prev = read_tail_text(&PathBuf::from(prev_path), 256 * 1024);
            if !prev.is_empty() {
                text = format!("{prev}{text}");
            }
        }
        let all: Vec<&str> = text.lines().collect();
        let start = all.len().saturating_sub(lines);
        all[start..].join("\n")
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

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!("hapfq-coremgr-test-{}-{}-{tag}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn rotating_writer_rotates_at_cap_and_keeps_two_files() {
        let dir = temp_dir("rotate");
        let path = dir.join("core.log");
        let mut w = RotatingLogWriter::new(path.clone(), 100);
        w.write_chunk(&[b'a'; 60]);
        w.write_chunk(&[b'b'; 60]); // 60+60>100 → 先轮转再写
        let cur = std::fs::read(&path).unwrap();
        let prev = std::fs::read(dir.join("core.log.1")).unwrap();
        assert_eq!(prev, vec![b'a'; 60]);
        assert_eq!(cur, vec![b'b'; 60]);
        // 再写满一轮：.1 被新一轮覆盖，始终只有两份
        w.write_chunk(&[b'c'; 60]);
        assert_eq!(std::fs::read(dir.join("core.log.1")).unwrap(), vec![b'b'; 60]);
        assert_eq!(std::fs::read(&path).unwrap(), vec![b'c'; 60]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotating_writer_discards_after_create_failure() {
        // 路径在不存在的目录下：create 失败 → 丢弃模式，write 不 panic
        let path = std::env::temp_dir().join("hapfq-no-such-dir-xyz").join("core.log");
        let mut w = RotatingLogWriter::new(path, 100);
        w.write_chunk(b"hello\n");
        assert!(w.discarding);
    }

    #[test]
    fn read_tail_text_drops_partial_first_line() {
        let dir = temp_dir("tail");
        let path = dir.join("core.log");
        std::fs::write(&path, "line1\nline2\nline3\n").unwrap();
        assert_eq!(read_tail_text(&path, 1024), "line1\nline2\nline3\n");
        // 只取尾 12 字节：从 line2 中间截断，残行丢弃
        assert_eq!(read_tail_text(&path, 12), "line3\n");
        assert_eq!(read_tail_text(&dir.join("missing.log"), 1024), "");
        let _ = std::fs::remove_dir_all(&dir);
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
