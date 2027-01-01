//! HapFQ 本体在线更新的纯逻辑：Release 资产选择、下载 URL 白名单、
//! 资产校验（digest/大小）、更新状态机、安装包路径校验。
//! 守护进程（hapfq-server）负责下载与安装编排，这里只放可单测的判定。

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// GitHub Release 的一个资产（只取在线更新需要的字段）
#[derive(Clone, Debug, PartialEq)]
pub struct ReleaseAsset {
    pub name: String,
    pub size: u64,
    pub url: String,
    /// GitHub API 的 digest 字段（如 "sha256:ab12…"）；老 Release 可能没有
    pub digest: Option<String>,
}

/// 从 GitHub releases/latest 的 JSON 里解析资产列表（无 assets 时为空）
pub fn parse_release_assets(release: &Value) -> Vec<ReleaseAsset> {
    let Some(arr) = release.get("assets").and_then(|v| v.as_array()) else { return Vec::new() };
    arr.iter()
        .filter_map(|a| {
            let name = a.get("name")?.as_str()?.to_string();
            let url = a.get("browser_download_url")?.as_str()?.to_string();
            let size = a.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
            let digest = a.get("digest").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string());
            Some(ReleaseAsset { name, size, url, digest })
        })
        .collect()
}

/// 资产文件名净化：只接受纯文件名（无路径分隔、无 ..、非空、长度合理），
/// 防 GitHub API 被污染时用 ../../ 之类名字穿越 updates/ 落盘
pub fn sanitize_asset_name(name: &str) -> Option<String> {
    let n = name.trim();
    if n.is_empty() || n.len() > 128 {
        return None;
    }
    if n.contains('/') || n.contains('\\') || n.contains("..") || n.contains('\0') {
        return None;
    }
    Some(n.to_string())
}

/// 按平台/架构选安装资产：macOS 选对应架构的 .pkg，Windows 选 setup.exe。
/// arch 传 std::env::consts::ARCH（aarch64/x86_64）；资产名里的架构写法是 arm64/x86_64。
pub fn select_asset(assets: &[ReleaseAsset], os: &str, arch: &str) -> Option<ReleaseAsset> {
    match os {
        "macos" => {
            let want = match arch {
                "aarch64" => "arm64",
                "x86_64" => "x86_64",
                _ => return None,
            };
            assets
                .iter()
                .find(|a| {
                    let n = a.name.to_lowercase();
                    n.ends_with(".pkg") && n.contains("macos") && n.contains(want)
                })
                .cloned()
        }
        "windows" => assets.iter().find(|a| a.name.to_lowercase().ends_with("setup.exe")).cloned(),
        _ => None,
    }
}

/// 官方仓库 Release 资产 URL 前缀（唯一默认放行）
pub const OFFICIAL_ASSET_PREFIX: &str = "https://github.com/dardiao/HapFQ/releases/download/";

/// 下载 URL 白名单：只接受官方仓库 Release 资产；extra_prefix 仅供测试
/// （HAPFQ_GITHUB_API_BASE 指向本地模拟服务时由守护传入），生产不传。
pub fn asset_url_allowed(url: &str, extra_prefix: Option<&str>) -> bool {
    if url.starts_with(OFFICIAL_ASSET_PREFIX) {
        return true;
    }
    match extra_prefix {
        Some(p) if !p.is_empty() => url.starts_with(p),
        _ => false,
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// 校验下载结果：有 digest 时按 SHA-256 校验（大小写不敏感）；
/// 无 digest 时至少要求文件大小与资产元数据一致。
/// 进度展示封顶：已下载不得超过资产总大小（镜像忽略 Range 整包追加时
/// 文件会超量，页面曾显示 40.8/38.3 MB；超量本身由下载层早停处理，
/// 这里保证任何来源的进度数字都不越界）。total=0（未知）时原样返回。
pub fn capped_downloaded(downloaded: u64, total: u64) -> u64 {
    if total > 0 { downloaded.min(total) } else { downloaded }
}

/// 文件已超过期望总大小：续传被镜像忽略（回 200 整包追加）或镜像给了
/// 别的构建。total=0（未知）时不判定。
pub fn is_overshoot(size: u64, total: u64) -> bool {
    total > 0 && size > total
}

pub fn verify_asset(file_len: u64, file_sha256: &str, asset: &ReleaseAsset) -> Result<(), String> {
    if file_len == 0 {
        return Err("下载结果为空".into());
    }
    // 大小与摘要双验：有 digest 也先卡精确大小，超量/截断不进 Ready
    if asset.size > 0 && file_len != asset.size {
        return Err(format!("文件大小与发布元数据不一致（期望 {} B，实际 {} B），已删除下载文件", asset.size, file_len));
    }
    if let Some(d) = &asset.digest {
        let want = d.trim().strip_prefix("sha256:").unwrap_or(d.trim());
        if !want.eq_ignore_ascii_case(file_sha256) {
            return Err(format!("SHA-256 校验失败（期望 {want}，实际 {file_sha256}），已删除下载文件"));
        }
        return Ok(());
    }
    Ok(())
}

/// 在线更新阶段（页面按它显示 下载中→校验→待安装→安装中）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdatePhase {
    Idle,
    Downloading,
    Verifying,
    Ready,
    Installing,
    Failed,
    Done,
}

impl UpdatePhase {
    pub fn as_str(&self) -> &'static str {
        match self {
            UpdatePhase::Idle => "idle",
            UpdatePhase::Downloading => "downloading",
            UpdatePhase::Verifying => "verifying",
            UpdatePhase::Ready => "ready",
            UpdatePhase::Installing => "installing",
            UpdatePhase::Failed => "failed",
            UpdatePhase::Done => "done",
        }
    }

    pub fn parse(s: &str) -> UpdatePhase {
        match s {
            "downloading" => UpdatePhase::Downloading,
            "verifying" => UpdatePhase::Verifying,
            "ready" => UpdatePhase::Ready,
            "installing" => UpdatePhase::Installing,
            "failed" => UpdatePhase::Failed,
            "done" => UpdatePhase::Done,
            _ => UpdatePhase::Idle,
        }
    }

    /// 是否有进行中的更新动作（下载/校验/安装），期间不允许重复触发
    pub fn busy(&self) -> bool {
        matches!(self, UpdatePhase::Downloading | UpdatePhase::Verifying | UpdatePhase::Installing)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateEvent {
    StartDownload,
    DownloadOk,
    DownloadFail,
    VerifyOk,
    VerifyFail,
    Cancel,
    StartInstall,
    InstallFail,
    InstallDone,
    Reset,
}

/// 状态机推进：合法转移返回新阶段，非法返回 None（调用方拒绝并保持原阶段）。
/// 顺序保证「先下载校验、后停核心安装」：只有 Ready 才能 StartInstall。
pub fn update_transition(phase: UpdatePhase, event: UpdateEvent) -> Option<UpdatePhase> {
    use UpdateEvent::*;
    use UpdatePhase::*;
    match (phase, event) {
        (Idle | Failed | Done | Ready, StartDownload) => Some(Downloading),
        (Downloading, DownloadOk) => Some(Verifying),
        (Downloading, DownloadFail) => Some(Failed),
        (Downloading, Cancel) => Some(Idle),
        (Verifying, VerifyOk) => Some(Ready),
        (Verifying, VerifyFail) => Some(Failed),
        (Verifying, Cancel) => Some(Idle),
        (Ready, StartInstall) => Some(Installing),
        (Installing, InstallFail) => Some(Failed),
        (Installing, InstallDone) => Some(Done),
        (_, Reset) => Some(Idle),
        _ => None,
    }
}

/// 安装包路径校验（特权侧执行 installer/setup 前的最后一道闸）：
/// 必须是真实存在的常规文件、扩展名匹配、且位于数据目录的 updates/ 下
/// （父目录名 updates、祖父目录名 .hapfq）；override_dir 仅供测试注入。
/// canonicalize 后再判定，符号链接与 .. 绕不过。
pub fn validate_installer_path(path: &Path, ext: &str, override_dir: Option<&Path>) -> Result<PathBuf, String> {
    let canon = path.canonicalize().map_err(|e| format!("安装包不存在: {e}"))?;
    if !canon.is_file() {
        return Err("安装包路径不是文件".into());
    }
    let ext_ok = canon.extension().and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case(ext)).unwrap_or(false);
    if !ext_ok {
        return Err(format!("安装包扩展名不是 .{ext}"));
    }
    let parent = canon.parent().ok_or("安装包路径无父目录")?;
    if let Some(od) = override_dir {
        let od_canon = od.canonicalize().map_err(|e| format!("更新目录不可用: {e}"))?;
        if parent == od_canon {
            return Ok(canon);
        }
        return Err("安装包不在允许的更新目录内".into());
    }
    let parent_name = parent.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let grand_name = parent.parent().and_then(|p| p.file_name()).and_then(|n| n.to_str()).unwrap_or("");
    if parent_name == "updates" && grand_name == ".hapfq" {
        Ok(canon)
    } else {
        Err("安装包不在数据目录 updates/ 内，拒绝安装".into())
    }
}

/// Windows 更新任务状态判定（update-run 写 update-state.json，守护在安装期轮询）：
/// 只认本轮 nonce 匹配的状态，旧状态（上一次更新残留，nonce 不同）一律 Unknown，
/// 防把历史失败误判成本轮失败、或把历史 running 误判成本轮已启动。
/// nonce 由守护触发更新时生成并传给 update-run 写回状态文件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WinUpdateVerdict {
    /// 更新任务已启动（setup 运行中）；携带状态写入时刻 at（unix 秒，缺失为 0）
    Running(i64),
    /// setup 完成且新守护已应答（守护应被替换；旧守护仍存活则属接管失败）
    Done,
    /// 明确失败：带可直接展示给用户的原因（含退出码）
    Failed(String),
    /// 状态缺失/nonce 不匹配/不可解析：还不能下结论
    Unknown,
}

pub fn win_update_verdict(state_json: &str, nonce: u64) -> WinUpdateVerdict {
    let Ok(v) = serde_json::from_str::<Value>(state_json) else {
        return WinUpdateVerdict::Unknown;
    };
    match v.get("nonce").and_then(|n| n.as_u64()) {
        Some(n) if n == nonce => {}
        _ => return WinUpdateVerdict::Unknown,
    }
    let at = v.get("at").and_then(|a| a.as_i64()).unwrap_or(0);
    match v.get("state").and_then(|s| s.as_str()).unwrap_or("") {
        "running" => WinUpdateVerdict::Running(at),
        "done" => WinUpdateVerdict::Done,
        "failed" => {
            let err = v.get("error").and_then(|e| e.as_str()).unwrap_or("").trim().to_string();
            let code = v.get("exitCode").and_then(|c| c.as_i64());
            let detail = match (err.is_empty(), code) {
                (false, Some(c)) => format!("{err}（退出码 {c}）"),
                (false, None) => err,
                (true, Some(c)) => format!("setup.exe 退出码 {c}"),
                (true, None) => "更新任务报告失败（无详情）".into(),
            };
            WinUpdateVerdict::Failed(detail)
        }
        _ => WinUpdateVerdict::Unknown,
    }
}

/// 解析语义化版本：容忍 v 前缀与构建元数据（+...）；预发布后缀按点拆分。
/// 与守护侧 version_newer 同口径（3.0.5 起判定逻辑下沉 core，守护复用）。
fn parse_semver(s: &str) -> Option<(u64, u64, u64, Vec<String>)> {
    let s = s.trim().trim_start_matches('v').trim_start_matches('V');
    let s = s.split('+').next()?;
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, p.split('.').map(|x| x.to_string()).collect::<Vec<_>>()),
        None => (s, Vec::new()),
    };
    let mut it = core.split('.');
    let major: u64 = it.next()?.parse().ok()?;
    let minor: u64 = it.next().unwrap_or("0").parse().ok()?;
    let patch: u64 = it.next().unwrap_or("0").parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    Some((major, minor, patch, pre))
}

/// latest 是否比 current 新（语义化比较：正式版 > 同号预发布；预发布逐段比，数字段按数值）。
fn version_newer(latest: &str, current: &str) -> bool {
    let (Some(l), Some(c)) = (parse_semver(latest), parse_semver(current)) else { return false };
    if (l.0, l.1, l.2) != (c.0, c.1, c.2) {
        return (l.0, l.1, l.2) > (c.0, c.1, c.2);
    }
    match (l.3.is_empty(), c.3.is_empty()) {
        (true, false) => true,
        (false, true) => false,
        (true, true) => false,
        (false, false) => {
            for i in 0..l.3.len().max(c.3.len()) {
                let (a, b) = (l.3.get(i), c.3.get(i));
                match (a, b) {
                    (None, Some(_)) => return false,
                    (Some(_), None) => return true,
                    (Some(a), Some(b)) => {
                        let ord = match (a.parse::<u64>(), b.parse::<u64>()) {
                            (Ok(x), Ok(y)) => x.cmp(&y),
                            (Ok(_), Err(_)) => std::cmp::Ordering::Less,
                            (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
                            (Err(_), Err(_)) => a.cmp(b),
                        };
                        if ord != std::cmp::Ordering::Equal {
                            return ord == std::cmp::Ordering::Greater;
                        }
                    }
                    (None, None) => break,
                }
            }
            false
        }
    }
}

/// current 是否已达到 target（两者都可解析且 target 不比 current 新）。
/// 任一不可解析返回 false（不误判更新已完成）。
pub fn version_at_least(current: &str, target: &str) -> bool {
    parse_semver(current).is_some() && parse_semver(target).is_some() && !version_newer(target, current)
}

/// Windows UAC 提权安装路径的完成判定（3.0.5）：提权 setup 由系统拉起，
/// 守护只能靠「版本变化 + setup 进程存活 + 已等待时长」推断结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UacVerdict {
    /// 版本已达到目标，安装完成
    Done,
    /// 明确失败：带可直接展示给用户的原因
    Failed(String),
    /// 还不能下结论，继续等
    Pending,
}

/// UAC 判定（seen_alive/gone_secs 由调用方跨轮询维护）：见过安装器
/// 存活后连续消失 20 秒才判退出失败；从未见过存活给 120 秒出现窗
/// （UAC 确认 + 解压期进程名切换不误杀）；总上限 600 秒。
pub fn uac_update_verdict(version_now: &str, target: &str, setup_alive: bool, seen_alive: bool, gone_secs: u64, elapsed_secs: u64) -> UacVerdict {
    if version_at_least(version_now, target) {
        return UacVerdict::Done;
    }
    if seen_alive && !setup_alive && gone_secs > 20 {
        return UacVerdict::Failed("安装器已退出但版本未变化（可能被取消或失败）".into());
    }
    if !seen_alive && elapsed_secs > 120 {
        return UacVerdict::Failed("安装器进程 2 分钟内未出现（UAC 可能未完成或被拦截）".into());
    }
    if elapsed_secs > 600 {
        return UacVerdict::Failed("安装超时（10 分钟）".into());
    }
    UacVerdict::Pending
}

/// 安装文件复验（3.0.5）：执行安装器前流式重算 SHA-256 并核对大小，
/// 防下载校验后文件被替换/截断。expected_size=0 表示不校验大小；
/// expected_sha256 为空表示不校验摘要（可带 sha256: 前缀，大小写不敏感）。
pub fn verify_install_file(path: &Path, expected_sha256: &str, expected_size: u64) -> Result<(), String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).map_err(|e| format!("安装包不存在或不可读：{e}"))?;
    let mut hasher = Sha256::new();
    let mut size: u64 = 0;
    let mut buf = [0u8; 8192];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("读取安装包失败：{e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size += n as u64;
    }
    if expected_size > 0 && size != expected_size {
        return Err(format!("安装包大小不一致（期望 {expected_size} B，实际 {size} B），拒绝安装"));
    }
    let want = expected_sha256.trim();
    if !want.is_empty() {
        let want = want.strip_prefix("sha256:").unwrap_or(want);
        let got: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
        if !want.eq_ignore_ascii_case(&got) {
            return Err(format!("安装包 SHA-256 校验失败（期望 {want}，实际 {got}），拒绝安装"));
        }
    }
    Ok(())
}

/// 按资产名精确取 Release 资产的 digest（无此资产或资产无 digest 时 None）。
pub fn find_asset_digest(release: &Value, asset_name: &str) -> Option<String> {
    parse_release_assets(release).into_iter().find(|a| a.name == asset_name).and_then(|a| a.digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn win_update_verdict_requires_matching_nonce() {
        // nonce 匹配组：按 state 判定，running 携带 at
        let running = json!({"state":"running","exitCode":null,"error":"","at":1000,"nonce":42}).to_string();
        assert_eq!(win_update_verdict(&running, 42), WinUpdateVerdict::Running(1000));
        let done = json!({"state":"done","exitCode":0,"error":"","at":1005,"nonce":42}).to_string();
        assert_eq!(win_update_verdict(&done, 42), WinUpdateVerdict::Done);
        let failed = json!({"state":"failed","exitCode":5,"error":"setup.exe 已完成但新守护未应答","at":1010,"nonce":42}).to_string();
        assert_eq!(win_update_verdict(&failed, 42), WinUpdateVerdict::Failed("setup.exe 已完成但新守护未应答（退出码 5）".into()));
        let failed_no_err = json!({"state":"failed","exitCode":3,"error":"","at":1010,"nonce":42}).to_string();
        assert_eq!(win_update_verdict(&failed_no_err, 42), WinUpdateVerdict::Failed("setup.exe 退出码 3".into()));
        let failed_bare = json!({"state":"failed","at":1010,"nonce":42}).to_string();
        assert_eq!(win_update_verdict(&failed_bare, 42), WinUpdateVerdict::Failed("更新任务报告失败（无详情）".into()));
        // running 缺 at 时携带 0；未知 state 仍 Unknown
        let running_no_at = json!({"state":"running","nonce":42}).to_string();
        assert_eq!(win_update_verdict(&running_no_at, 42), WinUpdateVerdict::Running(0));
        let weird = json!({"state":"paused","at":1000,"nonce":42}).to_string();
        assert_eq!(win_update_verdict(&weird, 42), WinUpdateVerdict::Unknown);
        // nonce 不匹配组：旧状态残留一律 Unknown，不误判本轮结果
        assert_eq!(win_update_verdict(&running, 43), WinUpdateVerdict::Unknown);
        assert_eq!(win_update_verdict(&failed, 7), WinUpdateVerdict::Unknown);
        // 无 nonce 字段的旧格式状态、坏 JSON、空对象一律 Unknown
        let legacy = json!({"state":"failed","exitCode":1,"error":"旧失败","at":9999}).to_string();
        assert_eq!(win_update_verdict(&legacy, 42), WinUpdateVerdict::Unknown);
        assert_eq!(win_update_verdict("not json", 42), WinUpdateVerdict::Unknown);
        assert_eq!(win_update_verdict("{}", 42), WinUpdateVerdict::Unknown);
        // nonce 类型不对（字符串）也不认
        let str_nonce = json!({"state":"done","at":1005,"nonce":"42"}).to_string();
        assert_eq!(win_update_verdict(&str_nonce, 42), WinUpdateVerdict::Unknown);
    }

    #[test]
    fn version_at_least_semantics() {
        assert!(version_at_least("3.0.5", "3.0.5"));
        assert!(version_at_least("v3.0.5", "3.0.4"));
        assert!(version_at_least("3.1.0", "3.0.9"));
        assert!(!version_at_least("3.0.4", "3.0.5"));
        // 预发布 < 同号正式版
        assert!(version_at_least("3.0.5", "3.0.5-rc.1"));
        assert!(!version_at_least("3.0.5-rc.1", "3.0.5"));
        assert!(version_at_least("3.0.5-rc.2", "3.0.5-rc.1"));
        assert!(!version_at_least("3.0.5-rc.1", "3.0.5-rc.2"));
        // 不可解析一律 false
        assert!(!version_at_least("junk", "3.0.5"));
        assert!(!version_at_least("3.0.5", "junk"));
        assert!(!version_at_least("", ""));
    }

    #[test]
    fn uac_verdict_branches() {
        // 版本达到目标即 Done（setup 是否存活、等了多久都不影响）
        assert_eq!(uac_update_verdict("3.0.5", "3.0.5", true, true, 0, 5), UacVerdict::Done);
        assert_eq!(uac_update_verdict("3.0.6", "3.0.5", false, true, 9999, 9999), UacVerdict::Done);
        // 见过存活后消失超过 20 秒版本未变：取消/失败
        assert_eq!(
            uac_update_verdict("3.0.4", "3.0.5", false, true, 21, 60),
            UacVerdict::Failed("安装器已退出但版本未变化（可能被取消或失败）".into())
        );
        // 刚消失（<=20 秒）先等一等，版本文件可能还没刷新
        assert_eq!(uac_update_verdict("3.0.4", "3.0.5", false, true, 20, 60), UacVerdict::Pending);
        // 从未见过存活：120 秒出现窗内不误杀，超窗判未出现
        assert_eq!(uac_update_verdict("3.0.4", "3.0.5", false, false, 0, 60), UacVerdict::Pending);
        assert_eq!(uac_update_verdict("3.0.4", "3.0.5", false, false, 0, 120), UacVerdict::Pending);
        assert_eq!(
            uac_update_verdict("3.0.4", "3.0.5", false, false, 0, 121),
            UacVerdict::Failed("安装器进程 2 分钟内未出现（UAC 可能未完成或被拦截）".into())
        );
        // setup 还活着但超过 10 分钟：超时
        assert_eq!(uac_update_verdict("3.0.4", "3.0.5", true, true, 0, 601), UacVerdict::Failed("安装超时（10 分钟）".into()));
        assert_eq!(uac_update_verdict("3.0.4", "3.0.5", true, true, 0, 600), UacVerdict::Pending);
        assert_eq!(uac_update_verdict("3.0.4", "3.0.5", true, true, 0, 60), UacVerdict::Pending);
        // 版本不可解析时不误判 Done
        assert_eq!(uac_update_verdict("", "3.0.5", true, true, 0, 60), UacVerdict::Pending);
    }

    #[test]
    fn verify_install_file_streaming() {
        let dir = std::env::temp_dir().join(format!("hapfq-verify-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("setup.bin");
        // 大于 8KB 的内容验证流式分块哈希
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&f, &data).unwrap();
        let digest = sha256_hex(&data);
        assert!(verify_install_file(&f, &digest, data.len() as u64).is_ok());
        // sha256: 前缀与大小写不敏感
        assert!(verify_install_file(&f, &format!("sha256:{}", digest.to_uppercase()), 0).is_ok());
        // 不校验项：摘要空、大小 0
        assert!(verify_install_file(&f, "", 0).is_ok());
        // 大小不符 / 摘要不符 / 文件不存在
        let e = verify_install_file(&f, "", 99).unwrap_err();
        assert!(e.contains("期望 99") && e.contains("实际 100000"), "{e}");
        assert!(verify_install_file(&f, "00", 0).unwrap_err().contains("SHA-256"));
        assert!(verify_install_file(&dir.join("nope.bin"), "", 0).unwrap_err().contains("不存在"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn find_asset_digest_by_exact_name() {
        let release = sample_release();
        assert_eq!(find_asset_digest(&release, "HapFQ-2.1.0-macos-arm64.pkg").as_deref(), Some("sha256:ABCDEF"));
        assert_eq!(find_asset_digest(&release, "HapFQ-2.1.0-windows-x86_64-setup.exe").as_deref(), Some("sha256:0011"));
        // 资产存在但无 digest / 资产不存在 / 名字不精确匹配
        assert_eq!(find_asset_digest(&release, "HapFQ-2.1.0-macos-x86_64.pkg"), None);
        assert_eq!(find_asset_digest(&release, "nope.pkg"), None);
        assert_eq!(find_asset_digest(&release, "hapfq-2.1.0-macos-arm64.pkg"), None);
        assert_eq!(find_asset_digest(&json!({}), "x"), None);
    }

    #[test]
    fn sanitize_asset_name_rejects_traversal() {
        assert_eq!(sanitize_asset_name("HapFQ-2.3.4-macos-arm64.pkg").as_deref(), Some("HapFQ-2.3.4-macos-arm64.pkg"));
        assert!(sanitize_asset_name("../../macos-arm64.pkg").is_none());
        assert!(sanitize_asset_name("a/b.pkg").is_none());
        assert!(sanitize_asset_name("a\\b.pkg").is_none());
        assert!(sanitize_asset_name("").is_none());
        assert!(sanitize_asset_name("..pkg").is_none());
    }

    fn sample_release() -> Value {
        json!({
            "tag_name": "v2.1.0",
            "assets": [
                {"name": "HapFQ-2.1.0-macos-arm64.pkg", "size": 100, "browser_download_url": "https://github.com/dardiao/HapFQ/releases/download/v2.1.0/HapFQ-2.1.0-macos-arm64.pkg", "digest": "sha256:ABCDEF"},
                {"name": "HapFQ-2.1.0-macos-x86_64.pkg", "size": 200, "browser_download_url": "https://github.com/dardiao/HapFQ/releases/download/v2.1.0/HapFQ-2.1.0-macos-x86_64.pkg"},
                {"name": "HapFQ-2.1.0-windows-x86_64-setup.exe", "size": 300, "browser_download_url": "https://github.com/dardiao/HapFQ/releases/download/v2.1.0/HapFQ-2.1.0-windows-x86_64-setup.exe", "digest": "sha256:0011"},
                {"name": "HapFQ-2.1.0-windows-x86_64-portable.zip", "size": 400, "browser_download_url": "https://github.com/dardiao/HapFQ/releases/download/v2.1.0/HapFQ-2.1.0-windows-x86_64-portable.zip"}
            ]
        })
    }

    #[test]
    fn asset_selection_by_platform() {
        let assets = parse_release_assets(&sample_release());
        assert_eq!(assets.len(), 4);
        assert_eq!(select_asset(&assets, "macos", "aarch64").unwrap().name, "HapFQ-2.1.0-macos-arm64.pkg");
        assert_eq!(select_asset(&assets, "macos", "x86_64").unwrap().name, "HapFQ-2.1.0-macos-x86_64.pkg");
        assert_eq!(select_asset(&assets, "windows", "x86_64").unwrap().name, "HapFQ-2.1.0-windows-x86_64-setup.exe");
        assert!(select_asset(&assets, "linux", "x86_64").is_none());
        assert!(select_asset(&assets, "macos", "riscv64").is_none());
        // digest 解析：有 digest 的带上、没有的为 None
        assert_eq!(assets[0].digest.as_deref(), Some("sha256:ABCDEF"));
        assert_eq!(assets[1].digest, None);
        // 无 assets 字段不崩
        assert!(parse_release_assets(&json!({"tag_name": "v1"})).is_empty());
    }

    #[test]
    fn url_whitelist_official_only() {
        assert!(asset_url_allowed("https://github.com/dardiao/HapFQ/releases/download/v2.1.0/a.pkg", None));
        assert!(!asset_url_allowed("https://github.com/evil/HapFQ/releases/download/v2.1.0/a.pkg", None));
        assert!(!asset_url_allowed("https://evil.example.com/dardiao/HapFQ/releases/download/v2.1.0/a.pkg", None));
        assert!(!asset_url_allowed("http://github.com/dardiao/HapFQ/releases/download/v2.1.0/a.pkg", None));
        // 测试前缀只在显式传入时放行
        assert!(asset_url_allowed("http://127.0.0.1:9999/dl/a.pkg", Some("http://127.0.0.1:9999/")));
        assert!(!asset_url_allowed("http://127.0.0.1:9999/dl/a.pkg", None));
    }

    #[test]
    fn digest_and_size_verification() {
        let assets = parse_release_assets(&sample_release());
        let with_digest = &assets[0];
        // digest 大小写不敏感
        assert!(verify_asset(100, "abcdef", with_digest).is_ok());
        assert!(verify_asset(100, "000000", with_digest).is_err());
        // 无 digest 时按大小校验
        let no_digest = &assets[1];
        assert!(verify_asset(200, "whatever", no_digest).is_ok());
        assert!(verify_asset(199, "whatever", no_digest).is_err());
        // 空文件一律失败
        assert!(verify_asset(0, "abcdef", with_digest).is_err());
        // 有 digest 也卡精确大小：超量（镜像整包追加）/截断都不通过
        assert!(verify_asset(101, "abcdef", with_digest).is_err());
        assert!(verify_asset(99, "abcdef", with_digest).is_err());
        // sha256 已知向量
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn progress_cap_and_overshoot() {
        assert_eq!(capped_downloaded(40_800_000, 38_300_000), 38_300_000);
        assert_eq!(capped_downloaded(10, 38_300_000), 10);
        assert_eq!(capped_downloaded(10, 0), 10);
        assert!(is_overshoot(101, 100));
        assert!(!is_overshoot(100, 100));
        assert!(!is_overshoot(101, 0));
    }

    #[test]
    fn state_machine_order() {
        use UpdateEvent::*;
        use UpdatePhase::*;
        // 正常链：下载 -> 校验 -> 待安装 -> 安装 -> 完成
        let p = update_transition(Idle, StartDownload).unwrap();
        assert_eq!(p, Downloading);
        let p = update_transition(p, DownloadOk).unwrap();
        assert_eq!(p, Verifying);
        let p = update_transition(p, VerifyOk).unwrap();
        assert_eq!(p, Ready);
        let p = update_transition(p, StartInstall).unwrap();
        assert_eq!(p, Installing);
        assert_eq!(update_transition(p, InstallDone), Some(Done));
        // 未校验通过不许安装（先下载校验、后停核心的顺序保证）
        assert_eq!(update_transition(Idle, StartInstall), None);
        assert_eq!(update_transition(Downloading, StartInstall), None);
        assert_eq!(update_transition(Verifying, StartInstall), None);
        // 失败与取消
        assert_eq!(update_transition(Downloading, DownloadFail), Some(Failed));
        assert_eq!(update_transition(Verifying, VerifyFail), Some(Failed));
        assert_eq!(update_transition(Downloading, Cancel), Some(Idle));
        assert_eq!(update_transition(Installing, InstallFail), Some(Failed));
        // 失败后可重新下载；下载中不许重复触发
        assert_eq!(update_transition(Failed, StartDownload), Some(Downloading));
        assert_eq!(update_transition(Downloading, StartDownload), None);
        // 阶段字符串往返
        for ph in [Idle, Downloading, Verifying, Ready, Installing, Failed, Done] {
            assert_eq!(UpdatePhase::parse(ph.as_str()), ph);
        }
        assert!(Downloading.busy() && Installing.busy() && !Ready.busy());
    }

    #[test]
    fn installer_path_validation() {
        let base = std::env::temp_dir().join(format!("hapfq-selfupdate-test-{}", std::process::id()));
        let updates = base.join(".hapfq").join("updates");
        std::fs::create_dir_all(&updates).unwrap();
        let pkg = updates.join("HapFQ-2.1.0-macos-arm64.pkg");
        std::fs::write(&pkg, b"x").unwrap();
        assert!(validate_installer_path(&pkg, "pkg", None).is_ok());
        // 扩展名不符
        assert!(validate_installer_path(&pkg, "exe", None).is_err());
        // 不在 updates/ 下
        let stray = base.join("evil.pkg");
        std::fs::write(&stray, b"x").unwrap();
        assert!(validate_installer_path(&stray, "pkg", None).is_err());
        // .. 绕行：canonicalize 后仍判定真实位置
        let dotdot = updates.join("..").join("evil.pkg");
        assert!(validate_installer_path(&dotdot, "pkg", None).is_err());
        // override 目录（测试注入）
        assert!(validate_installer_path(&stray, "pkg", Some(&base)).is_ok());
        // 不存在的文件
        assert!(validate_installer_path(&updates.join("nope.pkg"), "pkg", None).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }
}
