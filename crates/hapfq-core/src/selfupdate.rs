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
pub fn verify_asset(file_len: u64, file_sha256: &str, asset: &ReleaseAsset) -> Result<(), String> {
    if file_len == 0 {
        return Err("下载结果为空".into());
    }
    if let Some(d) = &asset.digest {
        let want = d.trim().strip_prefix("sha256:").unwrap_or(d.trim());
        if !want.eq_ignore_ascii_case(file_sha256) {
            return Err(format!("SHA-256 校验失败（期望 {want}，实际 {file_sha256}），已删除下载文件"));
        }
        return Ok(());
    }
    if asset.size > 0 && file_len != asset.size {
        return Err(format!("文件大小与发布元数据不一致（期望 {} B，实际 {} B），已删除下载文件", asset.size, file_len));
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
/// 只认触发时刻之后写入的状态，旧状态（上一次更新残留）一律 Unknown，
/// 防把历史失败误判成本轮失败、或把历史 running 误判成本轮已启动。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WinUpdateVerdict {
    /// 更新任务已启动（setup 运行中）
    Running,
    /// setup 完成且新守护已应答（守护应被替换；旧守护仍存活则属接管失败）
    Done,
    /// 明确失败：带可直接展示给用户的原因（含退出码）
    Failed(String),
    /// 状态缺失/过期/不可解析：还不能下结论
    Unknown,
}

pub fn win_update_verdict(state_json: &str, min_at: i64) -> WinUpdateVerdict {
    let Ok(v) = serde_json::from_str::<Value>(state_json) else {
        return WinUpdateVerdict::Unknown;
    };
    let at = v.get("at").and_then(|a| a.as_i64()).unwrap_or(0);
    if at < min_at {
        return WinUpdateVerdict::Unknown;
    }
    match v.get("state").and_then(|s| s.as_str()).unwrap_or("") {
        "running" => WinUpdateVerdict::Running,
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn win_update_verdict_reads_fresh_state_only() {
        // 触发时刻之后的状态才算数；旧状态/坏 JSON 一律 Unknown
        let running = json!({"state":"running","exitCode":null,"error":"","at":1000}).to_string();
        assert_eq!(win_update_verdict(&running, 999), WinUpdateVerdict::Running);
        assert_eq!(win_update_verdict(&running, 1001), WinUpdateVerdict::Unknown);
        let done = json!({"state":"done","exitCode":0,"error":"","at":1005}).to_string();
        assert_eq!(win_update_verdict(&done, 1000), WinUpdateVerdict::Done);
        let failed = json!({"state":"failed","exitCode":5,"error":"setup.exe 已完成但新守护未应答","at":1010}).to_string();
        assert_eq!(win_update_verdict(&failed, 1000), WinUpdateVerdict::Failed("setup.exe 已完成但新守护未应答（退出码 5）".into()));
        let failed_no_err = json!({"state":"failed","exitCode":3,"error":"","at":1010}).to_string();
        assert_eq!(win_update_verdict(&failed_no_err, 1000), WinUpdateVerdict::Failed("setup.exe 退出码 3".into()));
        assert_eq!(win_update_verdict("not json", 0), WinUpdateVerdict::Unknown);
        assert_eq!(win_update_verdict("{}", 0), WinUpdateVerdict::Unknown);
        // 无 at 字段的旧格式状态按过期处理，不误判
        let legacy = json!({"state":"failed","exitCode":1,"error":"旧失败"}).to_string();
        assert_eq!(win_update_verdict(&legacy, 1000), WinUpdateVerdict::Unknown);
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
        // sha256 已知向量
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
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
