//! TUN 特权 helper：以管理员权限运行（macOS LaunchDaemon），
//! 只做一件事——按守护进程给的 sing-box 配置启停 TUN 核心。TUN 需要管理员权限，
//! 守护进程本身以普通用户运行，所以经这个 helper 提权。
//!
//! 协议：一行一个 JSON 请求、一行一个 JSON 响应。
//!   {"cmd":"start","config":{...sing-box 配置...}} -> {"ok":true,"running":true}
//!   {"cmd":"stop"}  -> {"ok":true,"running":false}
//!   {"cmd":"status"} -> {"ok":true,"running":bool,"pid":123,"caps":["gateway","update"]}
//!   {"cmd":"update","pkg":"<数据目录>/updates/*.pkg"} -> {"ok":true,"started":true}
//!     （macOS 本体在线更新：root 运行 installer；路径须过 validate_installer_path，
//!      旧版 helper 无此命令且 status 不带 caps，守护据此提示先手动装一次）
//!
//! 传输：Unix socket（0660 root:admin）。
//!
//! 安全边界：sing-box 二进制固定为 helper 同目录的 hapfq-sing-box（安装时复制，
//! 普通用户改不了）；配置必须含 tun 入站且入站类型只允许 tun/socks/http/mixed；
//! 启动前先跑 sing-box check。

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

#[cfg(unix)]
pub fn sock_path() -> PathBuf {
    std::env::var("HAPFQ_HELPER_SOCK").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("/var/run/hapfq-helper.sock"))
}

fn helper_dir() -> PathBuf {
    if let Ok(d) = std::env::var("HAPFQ_HELPER_DIR") {
        return PathBuf::from(d);
    }
    #[cfg(target_os = "windows")]
    {
        // Windows：%ProgramData%\HapFQ（安装器创建并给 Users 修改权限，守护以普通用户写配置、SYSTEM 的 tun-run 读）
        let base = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into());
        PathBuf::from(base).join("HapFQ")
    }
    #[cfg(not(target_os = "windows"))]
    PathBuf::from("/var/root/hapfq-helper")
}

/// 把裸 OS 错误翻译成用户能照做的指引
#[cfg_attr(target_os = "windows", allow(dead_code))]
fn exec_hint(e: &std::io::Error) -> String {
    #[cfg(target_os = "macos")]
    {
        // Gatekeeper 拦截隔离区二进制时 exec 返回 EAGAIN(35)/EACCES(13)/EPERM(1)
        if matches!(e.raw_os_error(), Some(35) | Some(13) | Some(1)) {
            return format!(
                "sing-box 被 macOS 安全策略拦截（Gatekeeper，{e}）：请在 系统设置→隐私与安全性 点「仍要打开」，或在 HapFQ 页面重新安装 TUN 辅助服务"
            );
        }
    }
    format!("{e}")
}

/// 当前 epoch 秒（更新请求/状态文件的 at 字段）
#[cfg_attr(not(any(target_os = "windows", target_os = "macos")), allow(dead_code))]
fn epoch_secs() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// 原子写 JSON：先写同目录临时文件再 rename 替换，读者不会读到写一半的内容
/// （更新状态/请求文件被守护轮询，半写 JSON 会被误判为状态缺失）。
#[cfg_attr(not(any(target_os = "windows", target_os = "macos")), allow(dead_code))]
fn atomic_write_json(path: &Path, v: &Value) -> Result<(), String> {
    let dir = path.parent().ok_or("目标路径无父目录")?;
    std::fs::create_dir_all(dir).map_err(|e| format!("创建目录失败: {e}"))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("state.json");
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    let tmp = dir.join(format!(".{name}.tmp-{}-{nanos}", std::process::id()));
    let text = v.to_string();
    let write_tmp = (|| -> Result<(), String> {
        let mut f = std::fs::File::create(&tmp).map_err(|e| format!("写临时文件失败: {e}"))?;
        f.write_all(text.as_bytes()).map_err(|e| format!("写临时文件失败: {e}"))?;
        f.sync_all().map_err(|e| format!("同步临时文件失败: {e}"))?;
        Ok(())
    })();
    if let Err(e) = write_tmp {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("原子替换文件失败: {e}"));
    }
    Ok(())
}

/// 追加一行到 helper 目录 update.log（特权侧校验的留痕：API 不可达放行等）。
#[cfg_attr(not(any(target_os = "windows", target_os = "macos")), allow(dead_code))]
fn append_helper_log(msg: &str) {
    let _ = std::fs::create_dir_all(helper_dir());
    let path = helper_dir().join("update.log");
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "[{}] {msg}", epoch_secs());
    }
}

/// Windows 更新状态 JSON 形状（update-run 写、守护轮询读；nonce 区分本轮与旧残留）。
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn update_state_json(state: &str, code: Option<i32>, err: &str, nonce: u64, at: i64) -> Value {
    json!({"state": state, "exitCode": code, "error": err, "at": at, "nonce": nonce})
}

/// Windows 更新请求 JSON 形状（守护写、update-run 读）。
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn update_request_json(setup: &str, target_version: &str, nonce: u64, ui_port: u16, asset_name: &str, at: i64) -> Value {
    json!({"setup": setup, "targetVersion": target_version, "at": at, "nonce": nonce, "uiPort": ui_port, "assetName": asset_name})
}

/// GitHub Release API 地址：HAPFQ_GITHUB_API_BASE 覆盖时拼同一路径（测试/镜像用）。
#[cfg_attr(not(any(target_os = "windows", target_os = "macos")), allow(dead_code))]
fn github_release_api_url(base_env: Option<&str>, target_version: &str) -> String {
    let ver = target_version.trim().strip_prefix('v').unwrap_or(target_version.trim());
    match base_env.map(|b| b.trim()).filter(|b| !b.is_empty()) {
        Some(base) => format!("{}/repos/dardiao/HapFQ/releases/tags/v{ver}", base.trim_end_matches('/')),
        None => format!("https://api.github.com/repos/dardiao/HapFQ/releases/tags/v{ver}"),
    }
}

/// 探活 host：HAPFQ_ADDR 的 host 部分非空且非通配（0.0.0.0/::）时用它，否则回环。
/// 守护可能绑在局域网 IP 上（HAPFQ_ADDR=192.168.x.x:port），探活须连实际绑口。
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn probe_host_from_env(env_addr: Option<&str>) -> String {
    let fallback = "127.0.0.1".to_string();
    let Some(raw) = env_addr.map(|s| s.trim()).filter(|s| !s.is_empty()) else { return fallback };
    match raw.parse::<SocketAddr>() {
        Ok(sa) if !sa.ip().is_unspecified() => sa.ip().to_string(),
        _ => fallback,
    }
}

/// tasklist CSV 输出里是否有指定镜像名进程（首字段精确比对、大小写不敏感）。
/// update-run 跑 setup 前查同名安装程序占用：前一 setup 若挂死（会话 0 弹框
/// 无人点）占着 Inno AppId 互斥锁，新 setup 只会初始化失败退出码 1，
/// 须在跑之前明示「已有安装程序在运行」而不是让用户看裸退出码（3.0.27）。
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn tasklist_image_running(output: &str, image: &str) -> bool {
    output.lines().any(|line| {
        let first = line.trim().trim_start_matches('"');
        match first.split('"').next() {
            Some(name) => name.eq_ignore_ascii_case(image),
            None => false,
        }
    })
}

/// 安装日志尾部摘录（setup 失败时并入更新状态 error，用户在页面就能看到
/// Inno 失败原因，不必去翻 %ProgramData% 日志）：取最后 max_lines 行非空行，
/// 总长超 max_chars 时从头截断并加省略号。
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn log_tail(text: &str, max_lines: usize, max_chars: usize) -> String {
    let lines: Vec<&str> = text.lines().map(|l| l.trim_end()).filter(|l| !l.trim().is_empty()).collect();
    let start = lines.len().saturating_sub(max_lines);
    let joined = lines[start..].join("\n");
    if joined.chars().count() > max_chars {
        let skip = joined.chars().count() - max_chars;
        format!("…{}", joined.chars().skip(skip).collect::<String>())
    } else {
        joined
    }
}

/// 更新探活候选口（顺序去重）：请求 uiPort → 默认 1949 → ui-port.txt 现读值
/// → 存档现读值。3.0.26 起守护首启强制重置页面口到 1949，更新请求带的还是
/// 旧口，只探旧口会把装成功误报失败（3.0.27 多口探活）。
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn probe_candidates(ui_port: u16, file_port: Option<u16>, stored_port: u16) -> Vec<u16> {
    let mut out: Vec<u16> = Vec::new();
    for p in [Some(ui_port), Some(1949), file_port, Some(stored_port)].into_iter().flatten() {
        if p > 0 && !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// ui-port.txt 内容解析：纯数字且在 1–65535 才认，其余 None。
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn parse_ui_port_text(text: &str) -> Option<u16> {
    text.trim().parse::<u16>().ok().filter(|p| *p > 0)
}

/// 进程镜像路径相等判定（Windows TUN PID 复用防护的纯判定）：
/// 大小写不敏感、/ 与 \ 等价、忽略 \\?\ 前缀；期望为裸文件名时按文件名比对。
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn image_path_matches(image: &str, expected: &str) -> bool {
    fn norm(p: &str) -> String {
        let s = p.trim().replace('/', "\\").to_lowercase();
        s.strip_prefix("\\\\?\\").map(|x| x.to_string()).unwrap_or(s)
    }
    let img = norm(image);
    let exp = norm(expected);
    if img.is_empty() || exp.is_empty() {
        return false;
    }
    if img == exp {
        return true;
    }
    if !exp.contains('\\') {
        return img.rsplit('\\').next() == Some(exp.as_str());
    }
    false
}

/// macOS 安装包属主判定：pkg uid 须为控制台用户或 root（0），其余拒绝。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn pkg_uid_allowed(uid: u32, console: Option<u32>) -> bool {
    uid == 0 || console == Some(uid)
}

/// Windows 更新属主判定：setup 与更新请求文件属主各自须为数据目录属主
/// （交互用户）、Administrators 组（S-1-5-32-544）或 SYSTEM（S-1-5-18）。
/// 全新安装后守护由安装器以管理员令牌拉起，下载的 setup 与写的请求文件
/// 属主落成 Administrators 组（真机 3.0.27→3.0.28 误拒），与 macOS 侧
/// root 可信同口径：能以管理员/SYSTEM 身份写文件者本就能装任何东西，
/// 放行不扩大攻击面；其他本地普通用户（非数据目录属主）塞包仍拒绝。
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn win_update_owners_allowed(setup_sid: &str, request_sid: &str, data_sid: &str) -> bool {
    let trusted = |sid: &str| sid == data_sid || sid == "S-1-5-32-544" || sid == "S-1-5-18";
    trusted(setup_sid) && trusted(request_sid)
}

/// 对端 uid 放行判定（fail-closed）：root 或控制台用户放行；
/// 控制台 uid 取不到时仅 root 放行；对端 uid 取不到一律拒绝。
#[cfg_attr(not(unix), allow(dead_code))]
fn peer_uid_decision(peer: Option<u32>, console: Option<u32>) -> bool {
    match (peer, console) {
        (Some(p), Some(c)) => p == 0 || p == c,
        (Some(0), None) => true,
        _ => false,
    }
}

/// 特权侧 GitHub digest 校验（M3，Windows/macOS 共用）：
/// API 可达且 digest 不符 → Err 拒绝安装；API 不可达/无 digest/缺资产信息 →
/// 记日志后 Ok（凭属主校验放行，不因 GitHub 抽风锁死更新）。
#[cfg_attr(not(any(target_os = "windows", target_os = "macos")), allow(dead_code))]
fn verify_release_digest(install_path: &Path, asset_name: &str, target_version: &str) -> Result<(), String> {
    if asset_name.trim().is_empty() || target_version.trim().is_empty() {
        append_helper_log("特权校验：缺资产名或目标版本，跳过 GitHub digest 校验，凭属主校验放行");
        return Ok(());
    }
    let url = github_release_api_url(std::env::var("HAPFQ_GITHUB_API_BASE").ok().as_deref(), target_version);
    let curl = if cfg!(target_os = "windows") { "curl.exe" } else { "curl" };
    let mut cmd = Command::new(curl);
    cmd.args(["-fsS", "--max-time", "15", "-H", "Accept: application/vnd.github+json", "-H", "User-Agent: HapFQ-helper", &url])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    hapfq_core::no_window(&mut cmd);
    let out = match cmd.output() {
        Ok(o) if o.status.success() => o,
        Ok(o) => {
            append_helper_log(&format!("特权校验：GitHub API 不可达（curl 退出码 {:?}），凭属主校验放行", o.status.code()));
            return Ok(());
        }
        Err(e) => {
            append_helper_log(&format!("特权校验：GitHub API 不可达（{e}），凭属主校验放行"));
            return Ok(());
        }
    };
    let release: Value = match serde_json::from_slice(&out.stdout) {
        Ok(v) => v,
        Err(e) => {
            append_helper_log(&format!("特权校验：GitHub API 响应解析失败（{e}），凭属主校验放行"));
            return Ok(());
        }
    };
    let Some(digest) = hapfq_core::selfupdate::find_asset_digest(&release, asset_name) else {
        append_helper_log(&format!("特权校验：GitHub API 可达但资产 {asset_name} 无 digest，凭属主校验放行"));
        return Ok(());
    };
    let size = release
        .get("assets")
        .and_then(|a| a.as_array())
        .and_then(|arr| arr.iter().find(|a| a.get("name").and_then(|n| n.as_str()) == Some(asset_name)))
        .and_then(|a| a.get("size").and_then(|s| s.as_u64()))
        .unwrap_or(0);
    match hapfq_core::selfupdate::verify_install_file(install_path, &digest, size) {
        Ok(()) => {
            append_helper_log(&format!("特权校验：GitHub digest 校验通过（资产 {asset_name}）"));
            Ok(())
        }
        Err(e) => Err(format!("GitHub digest 校验失败，已拒绝安装: {e}")),
    }
}

fn singbox_path() -> PathBuf {
    if let Ok(p) = std::env::var("HAPFQ_HELPER_SINGBOX") {
        return PathBuf::from(p);
    }
    let name = if cfg!(target_os = "windows") { "hapfq-sing-box.exe" } else { "hapfq-sing-box" };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let p = dir.join(name);
            if p.exists() {
                return p;
            }
        }
    }
    let p = helper_dir().join(name);
    if p.exists() {
        return p;
    }
    PathBuf::from("sing-box")
}

/// TUN 配置白名单校验：helper 以 root/SYSTEM 运行 sing-box，配置来自守护进程，
/// 但同 uid 的任意进程也能连 socket（macOS 0660 root:admin / Windows 计划任务），
/// 故按「配置不可信」处理：只放行 HapFQ 生成器实际产出的形态（生成器全集见
/// singbox_gen.rs，单测用生成器真实产出做正例夹具防白名单漏项）。
/// 重点封堵：log.output（root 写任意文件）、experimental.cache_file（同）、
/// remote rule_set（root 拉任意 URL）、clash_api 非回环监听、未知 outbound 类型。
fn validate_config(cfg: &Value) -> Result<(), String> {
    let obj = cfg.as_object().ok_or("配置不是 JSON 对象")?;
    for k in obj.keys() {
        if !matches!(k.as_str(), "log" | "dns" | "inbounds" | "outbounds" | "endpoints" | "route" | "experimental") {
            return Err(format!("不允许的顶层字段: {k}"));
        }
    }
    // log：只许 level/timestamp；output 会让 root sing-box 写任意文件，禁
    if let Some(log) = cfg.get("log") {
        let log = log.as_object().ok_or("log 不是对象")?;
        for k in log.keys() {
            if !matches!(k.as_str(), "level" | "timestamp") {
                return Err(format!("不允许的 log 字段: {k}"));
            }
        }
        if let Some(level) = log.get("level").and_then(|v| v.as_str()) {
            if !matches!(level, "trace" | "debug" | "info" | "warn" | "error" | "fatal" | "panic") {
                return Err(format!("不允许的 log.level: {level}"));
            }
        }
    }
    // experimental：只许 clash_api 且控制器必须回环；cache_file 等一律拒
    if let Some(exp) = cfg.get("experimental") {
        let exp = exp.as_object().ok_or("experimental 不是对象")?;
        for k in exp.keys() {
            if k != "clash_api" {
                return Err(format!("不允许的 experimental 字段: {k}"));
            }
        }
        if let Some(api) = exp.get("clash_api") {
            let api = api.as_object().ok_or("clash_api 不是对象")?;
            for k in api.keys() {
                if !matches!(k.as_str(), "external_controller" | "external_ui" | "secret" | "default_mode") {
                    return Err(format!("不允许的 clash_api 字段: {k}"));
                }
            }
            if api.contains_key("external_ui") {
                return Err("不允许 clash_api.external_ui".into());
            }
            if let Some(ctrl) = api.get("external_controller").and_then(|v| v.as_str()) {
                if !is_loopback_controller(ctrl) {
                    return Err(format!("clash_api.external_controller 必须回环监听: {ctrl}"));
                }
            }
        }
    }
    // dns.servers 类型白名单（生成器全集：udp/tcp/https/local/hosts）
    if let Some(servers) = cfg.pointer("/dns/servers").and_then(|v| v.as_array()) {
        for s in servers {
            match s.get("type").and_then(|v| v.as_str()) {
                Some("udp") | Some("tcp") | Some("https") | Some("local") | Some("hosts") => {}
                other => return Err(format!("不允许的 DNS server 类型: {:?}", other)),
            }
        }
    }
    // inbounds：tun 必备；socks/http/mixed 仅回环或通配监听（port_sharing 语义）
    let inbounds = cfg.get("inbounds").and_then(|v| v.as_array()).ok_or("配置缺少 inbounds")?;
    let mut has_tun = false;
    for ib in inbounds {
        match ib.get("type").and_then(|v| v.as_str()) {
            Some("tun") => {
                has_tun = true;
                if ib.get("platform").is_some() {
                    return Err("不允许 tun.platform（系统代理接管面）".into());
                }
                if let Some(stack) = ib.get("stack").and_then(|v| v.as_str()) {
                    if !matches!(stack, "system" | "gvisor" | "mixed") {
                        return Err(format!("不允许的 tun.stack: {stack}"));
                    }
                }
            }
            Some("socks") | Some("http") | Some("mixed") => {
                match ib.get("listen").and_then(|v| v.as_str()) {
                    Some("127.0.0.1") | Some("0.0.0.0") | Some("::1") | Some("::") => {}
                    other => return Err(format!("代理入站 listen 必须是回环或通配: {:?}", other)),
                }
            }
            other => return Err(format!("不允许的入站类型: {:?}", other)),
        }
    }
    if !has_tun {
        return Err("配置缺少 tun 入站".into());
    }
    // outbounds 类型白名单（生成器全集）
    if let Some(outbounds) = cfg.get("outbounds").and_then(|v| v.as_array()) {
        for ob in outbounds {
            match ob.get("type").and_then(|v| v.as_str()) {
                Some("anytls") | Some("block") | Some("direct") | Some("http") | Some("hysteria2")
                | Some("selector") | Some("shadowsocks") | Some("socks") | Some("trojan")
                | Some("tuic") | Some("urltest") | Some("vless") | Some("vmess") => {}
                other => return Err(format!("不允许的出站类型: {:?}", other)),
            }
        }
    }
    // endpoints：只有 WireGuard
    if let Some(endpoints) = cfg.get("endpoints").and_then(|v| v.as_array()) {
        for ep in endpoints {
            match ep.get("type").and_then(|v| v.as_str()) {
                Some("wireguard") => {}
                other => return Err(format!("不允许的 endpoint 类型: {:?}", other)),
            }
        }
    }
    // route：规则动作白名单；rule_set 只许本地 .srs/.json（remote 会让 root 拉任意 URL；
    // .json 为 2.5.0 文本规则集的 source 格式本地文件，同样只读本地路径）
    if let Some(rules) = cfg.pointer("/route/rules").and_then(|v| v.as_array()) {
        for r in rules {
            if let Some(action) = r.get("action").and_then(|v| v.as_str()) {
                if !matches!(action, "route" | "hijack-dns" | "sniff" | "reject" | "resolve") {
                    return Err(format!("不允许的路由动作: {action}"));
                }
            }
        }
    }
    if let Some(sets) = cfg.pointer("/route/rule_set").and_then(|v| v.as_array()) {
        for s in sets {
            if s.get("type").and_then(|v| v.as_str()) != Some("local") {
                return Err("rule_set 只允许本地类型".into());
            }
            let path = s.get("path").and_then(|v| v.as_str()).ok_or("rule_set 缺少 path")?;
            if !(path.ends_with(".srs") || path.ends_with(".json")) || path.split(['/', '\\']).any(|seg| seg == "..") {
                return Err(format!("rule_set 路径不合法: {path}"));
            }
            // format 与扩展名须一致（生成器恒如此；不一致的配置不放行）
            match s.get("format").and_then(|v| v.as_str()) {
                Some("binary") if path.ends_with(".srs") => {}
                Some("source") if path.ends_with(".json") => {}
                other => return Err(format!("rule_set format 与路径不一致: {other:?} {path}")),
            }
        }
    }
    Ok(())
}

/// clash_api 控制器地址是否回环（127.0.0.1:port / [::1]:port / localhost:port）。
fn is_loopback_controller(ctrl: &str) -> bool {
    if let Ok(sa) = ctrl.parse::<std::net::SocketAddr>() {
        return sa.ip().is_loopback();
    }
    match ctrl.rsplit_once(':') {
        Some((host, port)) => host == "localhost" && port.parse::<u16>().is_ok(),
        None => false,
    }
}

/// 终止进程（先温和、超时强杀）：Unix SIGTERM->SIGKILL；Windows taskkill /T -> /F
fn terminate_pid(pid: u32) {
    #[cfg(target_os = "windows")]
    {
        let mut cmd = Command::new("taskkill");
        cmd.args(["/PID", &pid.to_string(), "/T"]).stdout(Stdio::null()).stderr(Stdio::null());
        hapfq_core::no_window(&mut cmd);
        let _ = cmd.status();
        for _ in 0..30 {
            if !pid_alive(&pid.to_string()) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let mut cmd = Command::new("taskkill");
        cmd.args(["/PID", &pid.to_string(), "/T", "/F"]).stdout(Stdio::null()).stderr(Stdio::null());
        hapfq_core::no_window(&mut cmd);
        let _ = cmd.status();
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = Command::new("kill").args(["-TERM", &pid.to_string()]).status();
        for _ in 0..30 {
            if !pid_alive(&pid.to_string()) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = Command::new("kill").args(["-KILL", &pid.to_string()]).status();
    }
}

/// Windows：取进程镜像完整路径（QueryFullProcessImageNameW），取不到返回 None。
#[cfg(target_os = "windows")]
fn win_process_image_path(pid: u32) -> Option<String> {
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut std::ffi::c_void;
        fn QueryFullProcessImageNameW(handle: *mut std::ffi::c_void, flags: u32, buf: *mut u16, size: *mut u32) -> i32;
        fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf: Vec<u16> = vec![0; 32768];
        let mut size: u32 = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(handle);
        if ok == 0 || size == 0 {
            return None;
        }
        buf.truncate(size as usize);
        Some(String::from_utf16_lossy(&buf))
    }
}

/// Windows：该 PID 是否确为本机 TUN sing-box（镜像路径与 singbox_path 一致）。
/// PID 复用防护：状态文件里的旧 PID 可能已被别的进程复用，杀之前必须核对镜像，
/// 不符视为非本进程不清杀。
#[cfg(target_os = "windows")]
fn win_pid_is_tun(pid: u32) -> bool {
    match win_process_image_path(pid) {
        Some(image) => image_path_matches(&image, &singbox_path().display().to_string()),
        None => false,
    }
}

/// Windows：终止 TUN 进程（先核镜像路径，非本进程不杀）。
#[cfg(target_os = "windows")]
fn terminate_tun_pid(pid: u32) {
    if win_pid_is_tun(pid) {
        terminate_pid(pid);
    }
}

fn pid_alive(pid: &str) -> bool {
    #[cfg(target_os = "windows")]
    {
        // tasklist 按 PID 过滤：输出含该 PID 才算活着（无匹配时输出提示行）
        let mut cmd = Command::new("tasklist");
        cmd.args(["/FI", &format!("PID eq {pid}"), "/NH"]);
        hapfq_core::no_window(&mut cmd);
        cmd.output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains(pid))
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "windows"))]
    {
        Command::new("kill").args(["-0", pid]).stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false)
    }
}

// ---------- IP 转发网关模式（helper 侧执行） ----------
// 网关 = 开系统 IP 转发 + 在局域网 IP 的 53 端口跑 DNS 转发服务。
// LAN 设备把网关/DNS 填本机局域网 IP 后，流量经内核转发进 TUN 走既有分流；
// DNS 查询由转发服务发出（本机流量，进 TUN 被 hijack-dns 按 DNS 规则应答，
// 与本机解析语义一致）。sing-box v1.14.9 没有 DNS server 入站类型，故转发服务
// 在 helper 内实现 UDP 中继（选型说明见 2.0.0 报告）。

/// DNS 转发上游：中继把查询发往这里；包从本机发出后进 TUN 被 hijack-dns 接管，
/// 实际应答由 sing-box 的 DNS 规则决定，上游地址只作 TUN 未劫持时的兜底直连目标。
fn dns_upstream() -> SocketAddr {
    std::env::var("HAPFQ_GATEWAY_DNS_UPSTREAM")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| SocketAddr::from(([223, 5, 5, 5], 53)))
}

/// 解析守护传来的 DNS 上游：空 → dns_upstream() 环境回退；"IP" → IP:53；
/// "IP:端口" 原样；不合法明说错误（不静默回退，免得用户设了上游却没生效）。
fn resolve_dns_upstream(upstream: &str) -> Result<SocketAddr, String> {
    let s = upstream.trim();
    if s.is_empty() {
        return Ok(dns_upstream());
    }
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Ok(sa);
    }
    if let Ok(ip) = s.parse::<std::net::IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }
    if let Some(inner) = s.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
        if let Ok(ip) = inner.parse::<std::net::IpAddr>() {
            return Ok(SocketAddr::new(ip, 53));
        }
    }
    Err(format!("网关 DNS 上游不合法: {s}（应为 IP 或 IP:端口）"))
}

/// 应答校验：ID 与查询一致且 QR 位为应答，防串话与伪造应答
fn dns_response_matches(query: &[u8], resp: &[u8]) -> bool {
    query.len() >= 12 && resp.len() >= 12 && query[0] == resp[0] && query[1] == resp[1] && (resp[2] & 0x80) != 0
}

/// 一次 DNS 中继交换：把查询发给上游，收应答并校验（不匹配的包丢弃继续等，最多等满超时）
fn dns_exchange(query: &[u8], upstream: SocketAddr, timeout: Duration) -> Option<Vec<u8>> {
    // 按上游地址族绑本地口：IPv6 上游用 IPv4 socket connect 会直接失败、查询全丢
    let sock = if upstream.is_ipv6() {
        UdpSocket::bind((std::net::Ipv6Addr::UNSPECIFIED, 0)).ok()?
    } else {
        UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?
    };
    sock.connect(upstream).ok()?;
    sock.send(query).ok()?;
    let deadline = std::time::Instant::now() + timeout;
    let mut buf = [0u8; 4096];
    loop {
        let remain = deadline.checked_duration_since(std::time::Instant::now())?;
        sock.set_read_timeout(Some(remain)).ok()?;
        match sock.recv(&mut buf) {
            Ok(n) if dns_response_matches(query, &buf[..n]) => return Some(buf[..n].to_vec()),
            Ok(_) => continue,
            Err(_) => return None,
        }
    }
}

/// DNS 中继并发槽：Drop 时释放，线程 panic 也不漏计数
struct DnsSlot(Arc<AtomicUsize>);
impl Drop for DnsSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// DNS 中继主循环：每查询一线程但并发封顶 64（局域网设备刷查询时线程数有界），
/// stop 置位后 500ms 内退出；超额查询直接丢弃（客户端会重试）
fn run_dns_relay(sock: UdpSocket, upstream: SocketAddr, stop: Arc<AtomicBool>) {
    let sock = Arc::new(sock);
    let inflight = Arc::new(AtomicUsize::new(0));
    let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
    let mut buf = [0u8; 4096];
    while !stop.load(Ordering::Relaxed) {
        match sock.recv_from(&mut buf) {
            Ok((n, client)) => {
                if inflight.fetch_add(1, Ordering::Relaxed) >= 64 {
                    inflight.fetch_sub(1, Ordering::Relaxed);
                    continue;
                }
                let slot = DnsSlot(Arc::clone(&inflight));
                let query = buf[..n].to_vec();
                let sock2 = Arc::clone(&sock);
                std::thread::spawn(move || {
                    let _slot = slot;
                    if let Some(resp) = dns_exchange(&query, upstream, Duration::from_secs(5)) {
                        let _ = sock2.send_to(&resp, client);
                    }
                });
            }
            Err(_) => continue,
        }
    }
}

#[cfg_attr(target_os = "windows", allow(dead_code))]
struct GatewayRuntime {
    dns_stop: Arc<AtomicBool>,
    dns_thread: Option<std::thread::JoinHandle<()>>,
    lan_ip: String,
    /// 当前 DNS 中继上游（变化时重建中继，与 lan_ip 变化同路）
    upstream: SocketAddr,
}

impl GatewayRuntime {
    fn dns_running(&self) -> bool {
        !self.dns_stop.load(Ordering::Relaxed)
            && self.dns_thread.as_ref().map(|t| !t.is_finished()).unwrap_or(false)
    }

    fn stop_dns(&mut self) {
        self.dns_stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.dns_thread.take() {
            let _ = t.join();
        }
    }
}

/// IP 转发 sysctl 键（macOS / Linux；Windows 走 netsh，见 tun-run）
#[cfg(not(target_os = "windows"))]
fn forwarding_key() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "net.inet.ip.forwarding"
    }
    #[cfg(not(target_os = "macos"))]
    {
        "net.ipv4.ip_forward"
    }
}

/// 解析 sysctl 输出里的转发值：`sysctl -n key` 只回 "1"；`sysctl key` 回 "key: 1" / "key = 1"
#[cfg_attr(target_os = "windows", allow(dead_code))]
fn parse_sysctl_forwarding(out: &str) -> Option<bool> {
    let v = out.trim().rsplit([':', '=']).next()?.trim();
    match v {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

/// 读回 IP 转发状态（Unix：sysctl -n）
#[cfg(not(target_os = "windows"))]
fn forwarding_readback() -> Option<bool> {
    let out = Command::new("sysctl").args(["-n", forwarding_key()]).output().ok()?;
    parse_sysctl_forwarding(&String::from_utf8_lossy(&out.stdout))
}

/// 设置 IP 转发并读回验证：读回与目标不一致即报错（不假装成功）
#[cfg(not(target_os = "windows"))]
fn set_forwarding(on: bool) -> Result<bool, String> {
    let arg = format!("{}={}", forwarding_key(), if on { 1 } else { 0 });
    let out = Command::new("sysctl").args(["-w", &arg]).output().map_err(|e| format!("sysctl 执行失败: {e}"))?;
    let readback = forwarding_readback();
    if readback == Some(on) {
        Ok(on)
    } else {
        let msg = format!("{} {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        Err(format!(
            "IP 转发{}后读回为 {}（sysctl 输出：{}）",
            if on { "开启" } else { "关闭" },
            match readback {
                Some(true) => "开",
                Some(false) => "关",
                None => "无法读取",
            },
            msg.trim()
        ))
    }
}

/// tun.log 单份上限：写满轮转到 tun.log.1（与 core.log 同策略）。
const TUN_LOG_MAX_BYTES: u64 = 8 * 1024 * 1024;

/// 带轮转的同步日志写入器：sing-box 输出走管道由线程落盘，写满轮转；
/// 写失败转丢弃模式继续排空管道，不让 sing-box 因日志堵塞卡死。
struct TunLogWriter {
    path: PathBuf,
    file: Option<std::fs::File>,
    size: u64,
    discarding: bool,
}

impl TunLogWriter {
    fn new(path: PathBuf) -> Self {
        let file = std::fs::File::create(&path).ok();
        Self { path, file, size: 0, discarding: false }
    }
    fn write_chunk(&mut self, buf: &[u8]) {
        if self.discarding {
            return;
        }
        if self.size + buf.len() as u64 > TUN_LOG_MAX_BYTES && self.size > 0 {
            self.file = None;
            let mut prev = self.path.clone().into_os_string();
            prev.push(".1");
            let _ = std::fs::rename(&self.path, PathBuf::from(prev));
            self.file = std::fs::File::create(&self.path).ok();
            self.size = 0;
            if self.file.is_none() {
                self.discarding = true;
                return;
            }
        }
        match self.file.as_mut() {
            Some(f) => match f.write_all(buf).and_then(|_| f.flush()) {
                Ok(()) => self.size += buf.len() as u64,
                Err(_) => {
                    self.discarding = true;
                    self.file = None;
                }
            },
            None => self.discarding = true,
        }
    }
}

/// 把子进程 stdout/stderr 两路管道搬进轮转写入器，返回线程句柄（管道关闭即退出）。
fn spawn_tun_log_pumps(child: &mut Child, log_path: &Path) -> Vec<std::thread::JoinHandle<()>> {
    let writer = Arc::new(Mutex::new(TunLogWriter::new(log_path.to_path_buf())));
    let mut handles = Vec::new();
    if let Some(mut out) = child.stdout.take() {
        let w = Arc::clone(&writer);
        handles.push(std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match out.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Ok(mut g) = w.lock() {
                            g.write_chunk(&buf[..n]);
                        }
                    }
                }
            }
        }));
    }
    if let Some(mut err) = child.stderr.take() {
        let w = writer;
        handles.push(std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match err.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Ok(mut g) = w.lock() {
                            g.write_chunk(&buf[..n]);
                        }
                    }
                }
            }
        }));
    }
    handles
}

#[cfg_attr(target_os = "windows", allow(dead_code))]
struct HelperState {
    child: Option<Child>,
    gateway: Option<GatewayRuntime>,
    log_threads: Vec<std::thread::JoinHandle<()>>,
}

#[cfg_attr(target_os = "windows", allow(dead_code))]
/// sing-box check 带超时：check 卡死时持状态锁的 start 会把整个 helper 锁死
/// （stop/status 全堵），15 秒未结束杀掉报错。stderr 用线程排空防管道堵塞。
fn run_singbox_check(bin: &Path, cfg_path: &Path) -> Result<(), String> {
    let mut cmd = Command::new(bin);
    cmd.args(["check", "-c"]).arg(cfg_path).stdout(Stdio::null()).stderr(Stdio::piped());
    hapfq_core::no_window(&mut cmd);
    let mut child = cmd.spawn().map_err(|e| format!("sing-box 不可用: {}", exec_hint(&e)))?;
    let err_thread = child.stderr.take().map(|mut e| {
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = e.read_to_string(&mut text);
            text
        })
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if std::time::Instant::now() > deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(t) = err_thread {
                        let _ = t.join();
                    }
                    return Err("配置校验超时（sing-box check 15 秒未结束，已终止）".into());
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("配置校验失败: {e}")),
        }
    };
    let err_text = err_thread.map(|t| t.join().unwrap_or_default()).unwrap_or_default();
    if status.success() {
        Ok(())
    } else {
        let tail: String = err_text.chars().rev().take(400).collect::<String>().chars().rev().collect();
        Err(format!("配置校验失败: {}", tail.trim()))
    }
}

impl HelperState {
    fn running(&mut self) -> bool {
        match &mut self.child {
            Some(c) => matches!(c.try_wait(), Ok(None)),
            None => false,
        }
    }

    fn gateway_json(&mut self) -> Value {
        #[cfg(not(target_os = "windows"))]
        let forwarding = forwarding_readback();
        #[cfg(target_os = "windows")]
        let forwarding: Option<bool> = None;
        match &self.gateway {
            Some(g) => json!({
                "active": true,
                "forwarding": forwarding,
                "dnsRunning": g.dns_running(),
                "lanIp": g.lan_ip,
                "dnsUpstream": g.upstream.to_string(),
            }),
            None => json!({"active": false, "forwarding": forwarding, "dnsRunning": false, "lanIp": Value::Null, "dnsUpstream": Value::Null}),
        }
    }

    /// 开网关：先开 IP 转发（读回验证），再绑 DNS 中继；任一步失败回滚已开的部分
    #[cfg(not(target_os = "windows"))]
    fn gateway_on(&mut self, lan_ip: &str, upstream_str: &str) -> Result<Value, String> {
        if !self.running() {
            return Err("TUN 未运行：网关模式靠 TUN 分流，先开 TUN 再开网关".into());
        }
        let upstream = resolve_dns_upstream(upstream_str)?;
        if let Some(g) = &self.gateway {
            if g.lan_ip == lan_ip && g.upstream == upstream && g.dns_running() {
                return Ok(self.gateway_json());
            }
            // lan_ip 或上游变化：先关旧网关再重建 DNS 中继
            let _ = self.gateway_off();
        }
        let ip: Ipv4Addr = lan_ip.parse().map_err(|_| format!("局域网 IP 不合法: {lan_ip}"))?;
        set_forwarding(true)?;
        let sock = match UdpSocket::bind((ip, 53)) {
            Ok(s) => s,
            Err(e) => {
                let _ = set_forwarding(false);
                return Err(format!("DNS 转发服务绑定 {lan_ip}:53 失败（{e}）：53 端口可能被其他服务占用，已回滚 IP 转发"));
            }
        };
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::clone(&stop);
        let thread = std::thread::spawn(move || run_dns_relay(sock, upstream, stop2));
        self.gateway = Some(GatewayRuntime { dns_stop: stop, dns_thread: Some(thread), lan_ip: lan_ip.to_string(), upstream });
        Ok(self.gateway_json())
    }

    /// 关网关：按 GATEWAY_STOP_ORDER 先停 DNS 转发再关 IP 转发（读回验证）
    fn gateway_off(&mut self) -> Result<Value, String> {
        if let Some(mut g) = self.gateway.take() {
            g.stop_dns();
        }
        #[cfg(not(target_os = "windows"))]
        set_forwarding(false)?;
        Ok(self.gateway_json())
    }

    fn stop(&mut self) -> Result<(), String> {
        // TUN 停止即网关停止：先恢复网关（DNS+转发），再停 sing-box 恢复路由。
        // 网关恢复失败也照常停 sing-box，但把错误带回（不恒报成功掩盖转发残留）。
        let gw_result = self.gateway_off();
        if let Some(mut c) = self.child.take() {
            terminate_pid(c.id());
            let _ = c.wait();
        }
        // 子进程退出后管道关闭，日志线程自行结束；join 回收避免线程堆积
        for t in self.log_threads.drain(..) {
            let _ = t.join();
        }
        gw_result.map(|_| ())
    }

    fn start(&mut self, cfg: &Value) -> Result<(), String> {
        validate_config(cfg)?;
        let dir = helper_dir();
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let cfg_path = dir.join("tun.json");
        let text = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
        std::fs::write(&cfg_path, &text).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600));
        }
        let bin = singbox_path();
        run_singbox_check(&bin, &cfg_path)?;
        // 重启 TUN 前停旧实例：网关恢复失败不阻断新 TUN 启动（新网关按偏好重开时会再恢复）
        let _ = self.stop();
        let log_path = dir.join("tun.log");
        // 输出走管道由轮转写入器落盘（8MB 轮转 tun.log.1），长跑不无限增长
        let mut cmd = Command::new(&bin);
        cmd.args(["run", "-c"]).arg(&cfg_path).stdout(Stdio::piped()).stderr(Stdio::piped());
        hapfq_core::no_window(&mut cmd);
        let mut child = cmd.spawn().map_err(|e| format!("启动 sing-box 失败: {}", exec_hint(&e)))?;
        self.log_threads = spawn_tun_log_pumps(&mut child, &log_path);
        // 就绪等待：最多 3 秒。进程提前退出立刻报错；日志出现 TUN started 提前成功；
        // 3 秒后仍存活也算成功（路由设置慢的机器不误报，守护进程侧还有流量自检兜底）
        let mut ready = false;
        for _ in 0..30 {
            if let Ok(Some(status)) = child.try_wait() {
                // 等日志线程把尾巴写完再读，避免报错尾巴缺最后几行
                for t in self.log_threads.drain(..) {
                    let _ = t.join();
                }
                let tail = std::fs::read_to_string(&log_path).unwrap_or_default();
                let tail: String = tail.chars().rev().take(400).collect::<String>().chars().rev().collect();
                return Err(format!("sing-box 启动后退出 ({}): {}", status, tail.trim()));
            }
            let log_text = std::fs::read_to_string(&log_path).unwrap_or_default();
            // 只认整体启动完成行：socks 入站的 "started at" 在 TUN 创建失败前也会出现，
            // 拿它当就绪会把 FATAL 退出误报成功
            if log_text.contains("sing-box started") {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = ready;
        let child_pid = child.id();
        self.child = Some(child);
        // 看门狗：helper 若被强杀/崩溃，sing-box 子进程会成孤儿占着路由；
        // 看门狗发现 helper 不在了就终止 sing-box 让它恢复路由后退出
        // 看门狗起不来就宁可报错停掉子进程：无看门狗裸奔时 helper 一死 sing-box 成孤儿占路由
        let exe = std::env::current_exe().map_err(|e| format!("看门狗启动失败（取自身路径）: {e}"))?;
        let mut cmd = Command::new(exe);
        cmd.args(["tun-watchdog", &child_pid.to_string(), &std::process::id().to_string()]).stdout(Stdio::null()).stderr(Stdio::null());
        hapfq_core::no_window(&mut cmd);
        match cmd.spawn() {
            // wait 线程回收：看门狗退出后不留僵尸进程
            Ok(mut wd) => {
                std::thread::spawn(move || {
                    let _ = wd.wait();
                });
            }
            Err(e) => {
                let _ = self.stop();
                return Err(format!("看门狗启动失败，已停 TUN: {e}"));
            }
        }
        Ok(())
    }
}

/// macOS 更新结果文件路径（helper 写、守护经 update_result_raw 读）。
fn update_result_path() -> PathBuf {
    helper_dir().join("update-result.json")
}

/// 写 macOS 更新结果（形状与 Windows update-state 同构：state/exitCode/error/at/nonce，原子写）。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn write_update_result(state: &str, code: Option<i32>, err: &str, nonce: u64) {
    let _ = atomic_write_json(&update_result_path(), &update_state_json(state, code, err, nonce, epoch_secs()));
    // 守护以普通用户读结果文件：helper 目录在 /var/root 下，/var/root 默认 750
    // root:wheel，普通用户连目录都穿越不了，结果文件 644 也读不到。root 侧在此
    // 放行穿越：结果文件 644、helper 目录 755、/var/root 只补 others 执行位
    // （751：可按已知路径穿越、不可列目录，目录内其他文件仍受各自权限保护）。
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(update_result_path(), std::fs::Permissions::from_mode(0o644));
        let _ = std::fs::set_permissions(helper_dir(), std::fs::Permissions::from_mode(0o755));
        if helper_dir() == Path::new("/var/root/hapfq-helper") {
            if let Ok(meta) = std::fs::metadata("/var/root") {
                let mode = meta.permissions().mode();
                if mode & 0o001 == 0 {
                    let _ = std::fs::set_permissions("/var/root", std::fs::Permissions::from_mode(mode | 0o001));
                }
            }
        }
    }
}

/// 读日志尾巴摘要（更新失败时带进结果文件，守护可直接展示给用户）。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn log_tail_summary(path: &Path, max_chars: usize) -> String {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let tail: String = text.chars().rev().take(max_chars).collect::<String>().chars().rev().collect();
    tail.trim().replace(['\n', '\r'], " ")
}

/// macOS 本体在线更新：以 root 运行系统 installer 安装守护已下载校验好的 .pkg。
/// 路径先过 validate_installer_path（只接受数据目录 updates/ 下的 .pkg，防路径注入），
/// 再过特权侧校验（M3：属主 + GitHub digest，见 verify_release_digest）。
/// installer 以忽略 SIGTERM 的方式脱离启动：postinstall 会 bootout 本 helper，
/// 若 installer 随 helper 一起被终止，安装会半途而废。日志写 helper 目录 update.log；
/// 结果写 update-result.json：先 running（含 nonce），installer 退出后 done/failed
/// （含 exitCode 与日志尾巴摘要）。结果由 sh 包装与 wait 线程双写：postinstall
/// bootout helper 后 wait 线程随进程消失，sh 包装（忽略 TERM）仍能落终态。
#[cfg_attr(target_os = "windows", allow(dead_code))]
fn run_pkg_installer(pkg: &str, asset_name: &str, target_version: &str, nonce: u64) -> Result<(), String> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (pkg, asset_name, target_version, nonce);
        Err("当前系统不支持经 helper 安装（仅 macOS）".into())
    }
    #[cfg(target_os = "macos")]
    {
        let override_dir = std::env::var("HAPFQ_UPDATE_DIR").ok().map(PathBuf::from);
        let canon = hapfq_core::selfupdate::validate_installer_path(std::path::Path::new(pkg), "pkg", override_dir.as_deref())?;
        let _ = std::fs::create_dir_all(helper_dir());
        write_update_result("running", None, "", nonce);
        // M3 属主校验：pkg uid 须为控制台用户或 root（同 uid 恶意进程塞的包过不了这关：
        // 包由守护以控制台用户身份下载落盘，属主必然是控制台用户）
        {
            use std::os::unix::fs::MetadataExt;
            let uid = std::fs::metadata(&canon).map(|m| m.uid()).unwrap_or(u32::MAX);
            if !pkg_uid_allowed(uid, console_uid()) {
                let msg = format!("安装包属主校验失败：pkg 属主 uid={uid} 不是控制台用户（{:?}）也不是 root，已拒绝安装", console_uid());
                append_helper_log(&msg);
                write_update_result("failed", None, &msg, nonce);
                return Err(msg);
            }
        }
        // M3 GitHub digest 校验：API 可达且不符拒绝；不可达记日志凭属主校验放行
        if let Err(e) = verify_release_digest(&canon, asset_name, target_version) {
            append_helper_log(&e);
            write_update_result("failed", None, &e, nonce);
            return Err(e);
        }
        let log_path = helper_dir().join("update.log");
        let result_path = update_result_path();
        // sh 单引号转义：' -> '\''
        let esc = |p: &Path| p.display().to_string().replace('\'', "'\\''");
        let pkg_s = esc(&canon);
        let log_s = esc(&log_path);
        let result_s = esc(&result_path);
        // sh 包装：跑 installer、按退出码写结果文件（tmp+mv 原子替换，尾巴摘要去引号/换行防 JSON 破损）
        let script = format!(
            "trap '' TERM; /usr/sbin/installer -pkg '{pkg_s}' -target / >>'{log_s}' 2>&1; rc=$?; \
             tail=$(tail -c 400 '{log_s}' 2>/dev/null | tr '\\n\\r\\t\"\\\\' '     ' | cut -c1-400); \
             if [ $rc -eq 0 ]; then st=done; err=''; else st=failed; err=$tail; fi; \
             printf '{{\"state\":\"%s\",\"exitCode\":%s,\"error\":\"%s\",\"at\":%s,\"nonce\":{nonce}}}' \"$st\" \"$rc\" \"$err\" \"$(date +%s)\" > '{result_s}.tmp' && mv '{result_s}.tmp' '{result_s}'"
        );
        let mut installer = Command::new("/bin/sh")
            .args(["-c", &script])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| {
                let msg = format!("启动 installer 失败: {e}");
                write_update_result("failed", None, &msg, nonce);
                msg
            })?;
        // wait 线程：helper 存活期间 installer 结束不留僵尸，并写终态（与 sh 包装双写同终态）
        std::thread::spawn(move || {
            match installer.wait() {
                Ok(status) if status.success() => write_update_result("done", status.code(), "", nonce),
                Ok(status) => {
                    let tail = log_tail_summary(&log_path, 400);
                    let msg = if tail.is_empty() { format!("installer 退出码 {:?}", status.code()) } else { tail };
                    write_update_result("failed", status.code(), &msg, nonce);
                }
                Err(e) => write_update_result("failed", None, &format!("等待 installer 结束失败: {e}"), nonce),
            }
        });
        Ok(())
    }
}

#[cfg_attr(target_os = "windows", allow(dead_code))]
fn handle(state: &Arc<Mutex<HelperState>>, req: &Value) -> Value {
    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
    match req.get("cmd").and_then(|v| v.as_str()) {
        Some("start") => match req.get("config") {
            Some(cfg) => match st.start(cfg) {
                Ok(()) => json!({"ok": true, "running": true}),
                Err(e) => json!({"ok": false, "running": st.running(), "error": e}),
            },
            None => json!({"ok": false, "error": "缺少 config"}),
        },
        Some("stop") => match st.stop() {
            Ok(()) => json!({"ok": true, "running": false}),
            // 网关恢复失败（如 IP 转发关不掉）如实回报，不恒报成功
            Err(e) => json!({"ok": false, "running": st.running(), "error": e}),
        },
        Some("gateway") => {
            let on = req.get("on").and_then(|v| v.as_bool()).unwrap_or(false);
            if on {
                let lan_ip = req.get("lanIp").and_then(|v| v.as_str()).unwrap_or("");
                let upstream = req.get("dnsUpstream").and_then(|v| v.as_str()).unwrap_or("");
                #[cfg(target_os = "windows")]
                let _ = (lan_ip, upstream); // Windows 网关走计划任务通道，不用 lan_ip
                #[cfg(not(target_os = "windows"))]
                match st.gateway_on(lan_ip, upstream) {
                    Ok(g) => json!({"ok": true, "gateway": g}),
                    Err(e) => json!({"ok": false, "gateway": st.gateway_json(), "error": e}),
                }
                #[cfg(target_os = "windows")]
                json!({"ok": false, "error": "Windows 网关由计划任务通道处理"})
            } else {
                match st.gateway_off() {
                    Ok(g) => json!({"ok": true, "gateway": g}),
                    Err(e) => json!({"ok": false, "gateway": st.gateway_json(), "error": e}),
                }
            }
        }
        Some("update") => {
            let pkg = req.get("pkg").and_then(|v| v.as_str()).unwrap_or("");
            let asset_name = req.get("assetName").and_then(|v| v.as_str()).unwrap_or("");
            let target_version = req.get("targetVersion").and_then(|v| v.as_str()).unwrap_or("");
            let nonce = req.get("nonce").and_then(|v| v.as_u64()).unwrap_or(0);
            match run_pkg_installer(pkg, asset_name, target_version, nonce) {
                Ok(()) => json!({"ok": true, "started": true}),
                Err(e) => json!({"ok": false, "error": e}),
            }
        }
        Some("status") => {
            let running = st.running();
            let pid = st.child.as_ref().map(|c| c.id());
            // 带上 helper 自身版本：守护升级后特权目录里的 helper 副本不会自动更新，
            // 守护靠这个字段发现版本不一致并提示重新安装（旧 helper 无此字段同样视为旧版）。
            // caps 列出本 helper 支持的扩展命令：在线更新要求 "update"，
            // 旧 helper 无 caps 字段，守护据此提示先手动装一次新版包。
            json!({"ok": true, "running": running, "pid": pid, "version": env!("CARGO_PKG_VERSION"), "caps": ["gateway", "update"], "gateway": st.gateway_json()})
        }
        _ => json!({"ok": false, "error": "未知命令"}),
    }
}

/// 控制台用户 uid（/dev/console 的属主；macOS 上守护进程以该用户运行）。
#[cfg(unix)]
fn console_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/dev/console").ok().map(|m| m.uid())
}

/// 取 Unix socket 对端 uid（macOS getpeereid / Linux SO_PEERCRED，extern 直调不引依赖）。
#[cfg(unix)]
fn peer_uid(stream: &UnixStream) -> Option<u32> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn getpeereid(fd: i32, euid: *mut u32, egid: *mut u32) -> i32;
        }
        let (mut euid, mut egid) = (0u32, 0u32);
        if unsafe { getpeereid(fd, &mut euid, &mut egid) } == 0 {
            return Some(euid);
        }
        None
    }
    #[cfg(target_os = "linux")]
    {
        #[repr(C)]
        struct Ucred {
            pid: i32,
            uid: u32,
            gid: u32,
        }
        extern "C" {
            fn getsockopt(fd: i32, level: i32, optname: i32, optval: *mut std::ffi::c_void, optlen: *mut u32) -> i32;
        }
        let mut cred = Ucred { pid: 0, uid: 0, gid: 0 };
        let mut len = std::mem::size_of::<Ucred>() as u32;
        // SOL_SOCKET=1, SO_PEERCRED=17（Linux）
        if unsafe { getsockopt(fd, 1, 17, &mut cred as *mut Ucred as *mut std::ffi::c_void, &mut len) } == 0 {
            return Some(cred.uid);
        }
        None
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = fd;
        None
    }
}

/// 对端是否允许（fail-closed，判定见 peer_uid_decision）：
/// 取不到对端 uid 一律拒绝；控制台 uid 取不到时仅 root 放行。
/// 配置白名单仍是第二道防线，但身份不明时不再放行。
#[cfg(unix)]
fn peer_uid_allowed(stream: &UnixStream) -> bool {
    peer_uid_decision(peer_uid(stream), console_uid())
}

#[cfg_attr(target_os = "windows", allow(dead_code))]
fn serve_stream<S: Read + Write>(stream: S, state: Arc<Mutex<HelperState>>) {
    // 请求行上限 16MB：无上限 read_line 时对端不发换行可持续灌数据把 helper 内存吃满；
    // 合法 TUN 配置远小于此（规则集走本地文件引用，不内联大列表）
    const MAX_REQ_BYTES: u64 = 16 * 1024 * 1024;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let read = {
        let mut limited = (&mut reader).take(MAX_REQ_BYTES + 1);
        limited.read_line(&mut line)
    };
    if read.is_ok() && !line.trim().is_empty() {
        let resp = if line.len() as u64 > MAX_REQ_BYTES {
            json!({"ok": false, "error": "请求过大，已拒绝"})
        } else {
            match serde_json::from_str::<Value>(line.trim()) {
                Ok(req) => handle(&state, &req),
                Err(e) => json!({"ok": false, "error": format!("请求解析失败: {}", e)}),
            }
        };
        let mut w = reader.into_inner();
        let _ = w.write_all(resp.to_string().as_bytes());
        let _ = w.write_all(b"\n");
    }
}

/// helper 主循环（由 `hapfq tun-helper` 子命令进入，以管理员权限运行）。
#[allow(unreachable_code)] // cfg 分支提前 return 后其余平台代码在本平台不可达，属平台门控形态
pub fn run_helper() -> anyhow::Result<()> {
    let state = Arc::new(Mutex::new(HelperState { child: None, gateway: None, log_threads: Vec::new() }));
    #[cfg(unix)]
    {
        let sock = sock_path();
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock)?;
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o660));
            let _ = Command::new("chown").args(["root:admin"]).arg(&sock).status();
        }
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            // peer uid 校验：只接受 root 与控制台用户（守护进程的运行身份）。
            // 挡跨用户面；同 uid 恶意软件靠 validate_config 白名单兜底。
            if !peer_uid_allowed(&stream) {
                let mut s = stream;
                let _ = s.write_all("{\"ok\":false,\"error\":\"helper 拒绝了非控制台用户的连接\"}\n".as_bytes());
                continue;
            }
            let state = Arc::clone(&state);
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
                serve_stream(stream, state);
            });
        }
    }
    #[cfg(not(unix))]
    {
        let _ = state;
        anyhow::bail!("Windows 的 TUN 由计划任务运行 `hapfq tun-run`，不使用 tun-helper 常驻服务");
    }
    Ok(())
}

/// 看门狗进程：helper 死了就终止 sing-box（恢复路由）；sing-box 先死了就自己退出。
pub fn run_watchdog(singbox_pid: &str, helper_pid: &str) {
    loop {
        if !pid_alive(singbox_pid) {
            return;
        }
        if !pid_alive(helper_pid) {
            if let Ok(pid) = singbox_pid.parse::<u32>() {
                // Windows 先核镜像路径防 PID 复用误杀（sing-box 已退出、PID 被复用时不清杀）
                #[cfg(target_os = "windows")]
                terminate_tun_pid(pid);
                #[cfg(not(target_os = "windows"))]
                terminate_pid(pid);
            }
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

// ---------- 守护进程侧客户端 ----------

#[allow(unreachable_code)] // cfg 分支提前 return 后其余平台代码在本平台不可达，属平台门控形态
fn call(req: Value) -> Result<Value, String> {
    #[cfg(target_os = "windows")]
    {
        return win_call(req);
    }
    #[cfg(unix)]
    {
        let sock = sock_path();
        let mut stream = UnixStream::connect(&sock).map_err(|_| "TUN 辅助服务未安装或未运行".to_string())?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        stream.write_all(req.to_string().as_bytes()).map_err(|e| e.to_string())?;
        stream.write_all(b"\n").map_err(|e| e.to_string())?;
        let mut buf = String::new();
        stream.read_to_string(&mut buf).map_err(|e| e.to_string())?;
        let v: Value = serde_json::from_str(buf.trim()).map_err(|e| format!("辅助服务响应异常: {}", e))?;
        Ok(v)
    }
    #[cfg(not(unix))]
    {
        let _ = req;
        Err("TUN 辅助服务不支持当前系统".into())
    }
}

// ---------- Windows：计划任务 HapFQTun + tun-run 子命令 ----------
// 守护（普通用户）把配置写到 %ProgramData%\HapFQ\tun.json，schtasks /Run 触发
// 以 SYSTEM 最高权限运行的 `hapfq tun-run`；tun-run 拉起 sing-box 并写 tun-state.json，
// 守护靠状态文件 + 进程存活对账。停止：写 tun-stop 标志 + schtasks /End，tun-run 见标志后
// 终止 sing-box（路由由 sing-box 退出时恢复）。

#[cfg(target_os = "windows")]
pub const TUN_TASK: &str = "HapFQTun";

#[cfg(target_os = "windows")]
fn win_state_path() -> PathBuf {
    helper_dir().join("tun-state.json")
}

#[cfg(target_os = "windows")]
fn win_stop_flag() -> PathBuf {
    helper_dir().join("tun-stop")
}

/// 清理请求标志（3.1.6）：守护写此标志再 /Run 计划任务，新起的 tun-run
/// 以 SYSTEM 身份只做一件事——终止自家孤儿 TUN sing-box 后退出。
/// 解决 tun-run 已死、sing-box 成 SYSTEM 孤儿时普通用户守护杀不掉、
/// 只能让用户开管理员终端 rescue 的死锁。
#[cfg(target_os = "windows")]
fn win_cleanup_flag() -> PathBuf {
    helper_dir().join("tun-cleanup")
}

/// 解析 tasklist CSV 输出取 PID 列（第二列）。纯函数供单测。
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn parse_tasklist_pids(out: &str) -> Vec<u32> {
    out.lines()
        .filter_map(|line| {
            let mut cols = line.split("\",\"");
            let _name = cols.next()?;
            cols.next()?.trim().trim_matches('"').parse::<u32>().ok()
        })
        .collect()
}

/// 自家 TUN sing-box 的候选镜像路径（安装目录 / helper 目录）。
#[cfg(target_os = "windows")]
fn win_own_singbox_paths() -> Vec<String> {
    let mut v = vec![singbox_path().display().to_string(), helper_dir().join("hapfq-sing-box.exe").display().to_string()];
    if let Ok(pf) = std::env::var("ProgramFiles") {
        v.push(format!("{pf}\\HapFQ\\hapfq-sing-box.exe"));
    }
    v
}

/// 枚举自家 TUN sing-box 进程（镜像名 + 完整路径双核对，只认自家，
/// 不碰用户其他 sing-box）。SYSTEM 的 tun-run 与普通用户守护都能枚举；
/// 终止权限只有 SYSTEM/管理员有，守护侧只作最后尝试。
#[cfg(target_os = "windows")]
fn win_own_tun_pids() -> Vec<u32> {
    let mut cmd = Command::new("tasklist");
    cmd.args(["/FI", "IMAGENAME eq hapfq-sing-box.exe", "/FO", "CSV", "/NH"]);
    hapfq_core::no_window(&mut cmd);
    let Ok(out) = cmd.output() else { return Vec::new() };
    let paths = win_own_singbox_paths();
    parse_tasklist_pids(&String::from_utf8_lossy(&out.stdout))
        .into_iter()
        .filter(|pid| match win_process_image_path(*pid) {
            Some(image) => paths.iter().any(|p| image_path_matches(&image, p)),
            // 镜像取不到（SYSTEM 进程对普通用户）：名字已由 tasklist 过滤
            // 为 hapfq-sing-box.exe（自家专有命名），按自家处理
            None => true,
        })
        .collect()
}

/// 停 TUN 的统一算法（3.1.6 重写，start 停旧 / stop 共用）：
/// 1) 写停止标志等 tun-run 自行收尾（最长 8 秒——tun-run 内
///    terminate_pid 本身就要等 3 秒才强杀，旧版只等 2 秒就 /End
///    硬杀 tun-run，sing-box 成 SYSTEM 孤儿占路由，正是死锁根源）；
/// 2) 还没停：/End 掉 tun-run 后写清理标志再 /Run，新 tun-run 以
///    SYSTEM 终止自家孤儿 sing-box 后退出（无需管理员终端）；
/// 3) 仍没停：守护直杀状态 PID（镜像核对）作最后尝试；
/// 4) 自家 sing-box 已无进程时清状态文件按已停处理（PID 复用/
///    状态残留不冒充运行中）。
/// 返回是否确认停稳。
#[cfg(target_os = "windows")]
fn win_stop_tun() -> bool {
    if !win_running() && win_own_tun_pids().is_empty() {
        let _ = std::fs::remove_file(win_state_path());
        return true;
    }
    let _ = std::fs::write(win_stop_flag(), "stop");
    for _ in 0..80 {
        if !win_running() {
            let _ = std::fs::remove_file(win_state_path());
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    // tun-run 没响应停止标志（已死或卡住）：结束任务后走清理通道
    let mut cmd = Command::new("schtasks");
    cmd.args(["/End", "/TN", TUN_TASK]);
    hapfq_core::no_window(&mut cmd);
    let _ = run_cmd_timeout_sync(&mut cmd, Duration::from_secs(15));
    let _ = std::fs::write(win_cleanup_flag(), "cleanup");
    for attempt in 0..3 {
        let mut cmd = Command::new("schtasks");
        cmd.args(["/Run", "/TN", TUN_TASK]);
        hapfq_core::no_window(&mut cmd);
        let _ = run_cmd_timeout_sync(&mut cmd, Duration::from_secs(15));
        for _ in 0..40 {
            if !win_running() && win_own_tun_pids().is_empty() {
                let _ = std::fs::remove_file(win_state_path());
                let _ = std::fs::remove_file(win_cleanup_flag());
                let _ = std::fs::remove_file(win_stop_flag());
                return true;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if attempt == 2 {
            break;
        }
    }
    if let Some(pid) = win_read_state_pid() {
        terminate_tun_pid(pid);
    }
    for _ in 0..20 {
        if !win_running() || win_own_tun_pids().is_empty() {
            let _ = std::fs::remove_file(win_state_path());
            return win_own_tun_pids().is_empty();
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

#[cfg(target_os = "windows")]
fn win_read_state_pid() -> Option<u32> {
    let text = std::fs::read_to_string(win_state_path()).ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    v.get("pid").and_then(|p| p.as_u64()).map(|p| p as u32)
}

#[cfg(target_os = "windows")]
fn win_running() -> bool {
    // PID 复用防护：状态 PID 活着但镜像不是 TUN sing-box（PID 已被别的进程复用）
    // 按未运行处理；镜像取不到（权限等）时按存活处理，避免误判停机重复拉起
    win_read_state_pid()
        .map(|pid| {
            if !pid_alive(&pid.to_string()) {
                return false;
            }
            match win_process_image_path(pid) {
                Some(image) => image_path_matches(&image, &singbox_path().display().to_string()),
                None => true,
            }
        })
        .unwrap_or(false)
}

// ---------- Windows 网关：守护写 gateway.json 期望，tun-run（SYSTEM）执行并写 gateway-state.json ----------

#[cfg(target_os = "windows")]
fn win_gateway_desired_path() -> PathBuf {
    helper_dir().join("gateway.json")
}

#[cfg(target_os = "windows")]
fn win_gateway_state_path() -> PathBuf {
    helper_dir().join("gateway-state.json")
}

/// 解析 `netsh interface ipv4 show interfaces`：每行 Idx Met MTU 状态 名称（名称可含空格）
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn parse_netsh_interfaces(out: &str) -> Vec<(u32, String)> {
    let mut v = Vec::new();
    for line in out.lines() {
        let mut parts = line.split_whitespace();
        let Some(idx) = parts.next().and_then(|s| s.parse::<u32>().ok()) else { continue };
        let rest: Vec<&str> = parts.collect();
        if rest.len() < 3 {
            continue;
        }
        // rest = [Met, MTU, 状态, 名称...]
        let name = rest[3..].join(" ");
        v.push((idx, name));
    }
    v
}

/// 解析 `netsh interface ipv4 show interface <idx>` 的转发状态（英文/中文 Windows 都认）
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn parse_netsh_forwarding(out: &str) -> Option<bool> {
    for line in out.lines() {
        let lower = line.to_lowercase();
        if lower.contains("forwarding") || line.contains("转发") {
            if lower.contains("enabled") || line.contains("启用") {
                return Some(true);
            }
            if lower.contains("disabled") || line.contains("禁用") {
                return Some(false);
            }
        }
    }
    None
}

/// Windows 转发读回：任一非回环接口转发开着即 true（普通用户也能跑 netsh show）
#[cfg(target_os = "windows")]
fn win_forwarding_readback() -> Option<bool> {
    let mut cmd = Command::new("netsh");
    cmd.args(["interface", "ipv4", "show", "interfaces"]);
    hapfq_core::no_window(&mut cmd);
    let out = cmd.output().ok()?;
    let ifaces = parse_netsh_interfaces(&String::from_utf8_lossy(&out.stdout));
    let mut any = false;
    for (idx, name) in ifaces {
        if name.to_lowercase().contains("loopback") || name.contains("回环") {
            continue;
        }
        let mut cmd = Command::new("netsh");
        cmd.args(["interface", "ipv4", "show", "interface", &idx.to_string()]);
        hapfq_core::no_window(&mut cmd);
        let o = cmd.output().ok()?;
        if parse_netsh_forwarding(&String::from_utf8_lossy(&o.stdout)) == Some(true) {
            any = true;
        }
    }
    Some(any)
}

/// Windows 网关状态：优先读 tun-run 写的 gateway-state.json；TUN 没在跑时以 netsh 读回为准
#[cfg(target_os = "windows")]
fn win_gateway_json() -> Value {
    if win_running() {
        if let Ok(text) = std::fs::read_to_string(win_gateway_state_path()) {
            if let Ok(v) = serde_json::from_str::<Value>(&text) {
                return v;
            }
        }
        return json!({"active": false, "forwarding": win_forwarding_readback(), "dnsRunning": false, "lanIp": Value::Null});
    }
    json!({"active": false, "forwarding": win_forwarding_readback(), "dnsRunning": false, "lanIp": Value::Null})
}

#[cfg(target_os = "windows")]
fn win_call(req: Value) -> Result<Value, String> {
    match req.get("cmd").and_then(|v| v.as_str()) {
        Some("status") => {
            let running = win_running();
            let version = std::fs::read_to_string(helper_dir().join("helper-version.txt")).ok().map(|t| t.trim().to_string());
            Ok(json!({"ok": true, "running": running, "pid": win_read_state_pid(), "version": version, "gateway": win_gateway_json()}))
        }
        Some("gateway") => {
            let on = req.get("on").and_then(|v| v.as_bool()).unwrap_or(false);
            let lan_ip = req.get("lanIp").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let upstream = req.get("dnsUpstream").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if on && !win_running() {
                return Err("TUN 未运行：网关模式靠 TUN 分流，先开 TUN 再开网关".into());
            }
            let dir = helper_dir();
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            let trigger_at = epoch_secs();
            atomic_write_json(&win_gateway_desired_path(), &json!({"on": on, "lanIp": lan_ip, "dnsUpstream": upstream}))
                .map_err(|e| format!("写网关期望状态失败: {e}"))?;
            if !win_running() {
                // TUN 没在跑：tun-run 退出时已恢复转发与 DNS，这里只落期望文件
                return Ok(json!({"ok": true, "gateway": win_gateway_json()}));
            }
            let want_upstream = resolve_dns_upstream(&upstream).map(|u| u.to_string()).unwrap_or_default();
            // 等 tun-run 执行并写回状态（最多 8 秒）。成功须与本轮期望一致
            // （lanIp/上游对上才算生效）；error 只认本轮新状态（at 不早于触发时刻，
            // 给 tun-run 约 1 秒宽限把旧 error 刷掉），关网关恢复失败同样如实回报。
            for i in 0..40 {
                let g = win_gateway_json();
                let active = g.get("active").and_then(|v| v.as_bool()).unwrap_or(false);
                let err = g.get("error").and_then(|v| v.as_str()).unwrap_or("");
                let at = g.get("at").and_then(|v| v.as_i64()).unwrap_or(0);
                let fresh = at == 0 || at >= trigger_at - 1 || i >= 5;
                if on
                    && active
                    && g.get("forwarding").and_then(|v| v.as_bool()) == Some(true)
                    && g.get("dnsRunning").and_then(|v| v.as_bool()) == Some(true)
                    && g.get("lanIp").and_then(|v| v.as_str()) == Some(lan_ip.as_str())
                    && (want_upstream.is_empty() || g.get("dnsUpstream").and_then(|v| v.as_str()) == Some(want_upstream.as_str()))
                {
                    return Ok(json!({"ok": true, "gateway": g}));
                }
                if !on && !active && err.is_empty() {
                    return Ok(json!({"ok": true, "gateway": g}));
                }
                if !err.is_empty() && fresh && (!on || !active) {
                    return Err(err.to_string());
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            Err("网关状态未在 8 秒内生效：请查看 %ProgramData%\\HapFQ\\gateway-state.json 与 tun.log".into())
        }
        Some("start") => {
            let cfg = req.get("config").ok_or("缺少 config")?;
            validate_config(cfg)?;
            let dir = helper_dir();
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            // 已有 tun-run 在跑时先停旧实例再起新配置：任务 MultipleInstancesPolicy=IgnoreNew，
            // 直接 /Run 不会替换正在跑的旧实例，新配置不会生效。
            // 停旧实例先写停止标志等 tun-run 自行收尾 sing-box（干净恢复路由），
            // 不能标志与 /End 同时发：/End 硬杀 tun-run 会让 sing-box 成孤儿占着路由；
            // 等不到干净退出才 /End + 终止兜底，等满仍活着就报错而不是带病 /Run
            if win_running() || !win_own_tun_pids().is_empty() {
                if !win_stop_tun() {
                    return Err("旧 TUN 未能停止：已自动尝试清理自家 TUN 进程仍未停稳，请稍后重试或运行 hapfq rescue".into());
                }
            }
            let _ = std::fs::remove_file(win_cleanup_flag());
            let text = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
            std::fs::write(dir.join("tun.json"), text).map_err(|e| format!("写 TUN 配置失败: {e}"))?;
            let _ = std::fs::remove_file(win_stop_flag());
            let _ = std::fs::remove_file(dir.join("tun-error.txt"));
            let mut cmd = Command::new("schtasks");
            cmd.args(["/Run", "/TN", TUN_TASK]);
            hapfq_core::no_window(&mut cmd);
            let out = run_cmd_timeout_sync(&mut cmd, Duration::from_secs(15))?;
            if !out.status.success() {
                // schtasks 的错误信息在 stdout 还是 stderr 随版本而变，两边都带上免得报空错
                let msg = format!("{} {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
                let msg = msg.trim();
                return Err(format!("启动 TUN 计划任务失败: {}", if msg.is_empty() { "schtasks 无输出" } else { msg }));
            }
            // 等 tun-run 写状态并确认 sing-box 活着（最多 10 秒）；tun-run 失败会写 tun-error.txt
            for _ in 0..50 {
                if win_running() {
                    return Ok(json!({"ok": true, "running": true}));
                }
                if let Ok(err) = std::fs::read_to_string(dir.join("tun-error.txt")) {
                    if !err.trim().is_empty() {
                        return Err(err.trim().to_string());
                    }
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            Err("TUN 启动超时：sing-box 未在 10 秒内就绪，请查看 %ProgramData%\\HapFQ\\tun.log".into())
        }
        Some("stop") => {
            // 网关期望一并关掉：tun-run 退出时恢复转发；守护在 TUN 重新启动后
            // 按偏好重新发 gateway on，不靠残留期望文件擅自恢复
            let _ = atomic_write_json(&win_gateway_desired_path(), &json!({"on": false, "lanIp": "", "dnsUpstream": ""}));
            // 先写停止标志等 tun-run 自行终止 sing-box 并删状态文件（路由干净恢复），
            // /End 只作等不到干净退出时的兜底：/End 硬杀 tun-run 会让 sing-box 成孤儿占路由
            if !win_stop_tun() {
                // 状态文件保留：守护须如实显示 TUN 仍在运行，不能删了状态假装已停
                return Err("TUN 未能停止：已自动尝试清理自家 TUN 进程仍未停稳，请稍后重试或运行 hapfq rescue".into());
            }
            Ok(json!({"ok": true, "running": false}))
        }
        _ => Err("未知命令".into()),
    }
}

/// Windows TUN 执行体（由计划任务 HapFQTun 以 SYSTEM 最高权限运行）：
/// 读 tun.json -> sing-box check -> 拉起 sing-box -> 写状态文件 -> 盯停止标志/子进程退出。
#[cfg(target_os = "windows")]
pub fn run_tun_run() -> anyhow::Result<()> {
    let dir = helper_dir();
    std::fs::create_dir_all(&dir)?;
    // 清理模式（3.1.6）：清理标志在，或启动时停止标志已存在（用户已
    // 要求停 TUN），本实例只终止自家孤儿 TUN sing-box 后退出，不拉起
    // 新 TUN。SYSTEM 身份保证能杀掉孤儿，无需管理员终端 rescue。
    if win_cleanup_flag().exists() || win_stop_flag().exists() {
        for pid in win_own_tun_pids() {
            terminate_pid(pid);
        }
        let _ = std::fs::remove_file(win_state_path());
        let _ = std::fs::remove_file(win_cleanup_flag());
        let _ = std::fs::remove_file(win_stop_flag());
        return Ok(());
    }
    let cfg_path = dir.join("tun.json");
    let err_path = dir.join("tun-error.txt");
    let fail = |msg: String| -> anyhow::Result<()> {
        let _ = std::fs::write(&err_path, &msg);
        anyhow::bail!(msg)
    };
    let text = match std::fs::read_to_string(&cfg_path) {
        Ok(t) => t,
        Err(e) => return fail(format!("读取 TUN 配置失败: {e}")),
    };
    let cfg: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => return fail(format!("TUN 配置解析失败: {e}")),
    };
    if let Err(e) = validate_config(&cfg) {
        return fail(e);
    }
    let bin = singbox_path();
    if let Err(e) = run_singbox_check(&bin, &cfg_path) {
        return fail(e);
    }
    let log_path = dir.join("tun.log");
    let mut cmd = Command::new(&bin);
    cmd.args(["run", "-c"]).arg(&cfg_path).stdout(Stdio::piped()).stderr(Stdio::piped());
    hapfq_core::no_window(&mut cmd);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return fail(format!("启动 sing-box 失败: {e}")),
    };
    // 输出走管道由轮转写入器落盘（8MB 轮转 tun.log.1）；进程退出时管道关闭线程自退
    let _log_threads = spawn_tun_log_pumps(&mut child, &log_path);
    let _ = std::fs::write(dir.join("helper-version.txt"), env!("CARGO_PKG_VERSION"));
    let _ = std::fs::write(
        win_state_path(),
        json!({"pid": child.id(), "version": env!("CARGO_PKG_VERSION")}).to_string(),
    );
    let mut gateway = WinGateway::default();
    gateway.write_state();
    loop {
        if win_stop_flag().exists() {
            // 先恢复网关（DNS+转发），再停 sing-box 恢复路由
            let _ = gateway.restore();
            terminate_pid(child.id());
            let _ = child.wait();
            let _ = std::fs::remove_file(win_state_path());
            return Ok(());
        }
        gateway.poll();
        match child.try_wait() {
            Ok(Some(status)) => {
                let _ = gateway.restore();
                let tail = std::fs::read_to_string(&log_path).unwrap_or_default();
                let tail: String = tail.chars().rev().take(400).collect::<String>().chars().rev().collect();
                let _ = std::fs::remove_file(win_state_path());
                return fail(format!("sing-box 启动后退出 ({status}): {}", tail.trim()));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(300)),
            Err(e) => {
                let _ = gateway.restore();
                return fail(format!("sing-box 状态检查失败: {e}"));
            }
        }
    }
}

/// Windows 网关执行体（tun-run 内，SYSTEM 权限）：按 gateway.json 期望开/关
/// netsh 接口转发 + DNS 中继，状态写 gateway-state.json 供守护读回。
/// 只恢复自己开过的接口（开之前已是 enabled 的接口不动）。
#[cfg(target_os = "windows")]
#[derive(Default)]
struct WinGateway {
    active: bool,
    lan_ip: String,
    /// 当前 DNS 中继上游（期望上游变化时重建中继，与 lan_ip 变化同路）
    upstream: Option<SocketAddr>,
    dns: Option<GatewayRuntime>,
    /// 本次开启时由我们从 disabled 改成 enabled 的接口 idx（恢复时只关这些）
    enabled_idx: Vec<u32>,
    error: String,
    /// apply 失败退避：tun-run 主循环 300ms 一轮，失败后立刻重试会高频跑 netsh 写状态文件
    last_fail_at: Option<std::time::Instant>,
    fail_streak: u32,
}

#[cfg(target_os = "windows")]
impl WinGateway {
    fn write_state(&self) {
        let v = json!({
            "active": self.active,
            // 转发如实读回（恢复失败时仍为 true，不假装已关）
            "forwarding": win_forwarding_readback(),
            "dnsRunning": self.dns.as_ref().map(|d| d.dns_running()).unwrap_or(false),
            "lanIp": if self.lan_ip.is_empty() { Value::Null } else { json!(self.lan_ip) },
            "dnsUpstream": self.upstream.map(|u| u.to_string()),
            "error": self.error,
            // at 供守护区分本轮状态与旧残留（写期望后只认新状态）
            "at": epoch_secs(),
        });
        let _ = atomic_write_json(&win_gateway_state_path(), &v);
    }

    fn desired() -> (bool, String, String) {
        let Ok(text) = std::fs::read_to_string(win_gateway_desired_path()) else { return (false, String::new(), String::new()) };
        let Ok(v) = serde_json::from_str::<Value>(&text) else { return (false, String::new(), String::new()) };
        (
            v.get("on").and_then(|x| x.as_bool()).unwrap_or(false),
            v.get("lanIp").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            v.get("dnsUpstream").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        )
    }

    fn poll(&mut self) {
        let (on, lan_ip, upstream_str) = Self::desired();
        let want_upstream = resolve_dns_upstream(&upstream_str).ok();
        if on && (!self.active || self.lan_ip != lan_ip || self.upstream != want_upstream) {
            // 失败退避：5 秒起步、连败翻倍、上限 60 秒（成功或期望关闭后清零）
            if let Some(t) = self.last_fail_at {
                let delay = Duration::from_secs((5u64 << self.fail_streak.min(3)).min(60));
                if t.elapsed() < delay {
                    return;
                }
            }
            self.apply(&lan_ip, &upstream_str);
            if self.active {
                self.last_fail_at = None;
                self.fail_streak = 0;
            } else {
                self.last_fail_at = Some(std::time::Instant::now());
                self.fail_streak = self.fail_streak.saturating_add(1);
            }
        } else if !on && (self.active || !self.enabled_idx.is_empty() || !self.error.is_empty()) {
            // 恢复失败退避同上：恢复不成功时不每 300ms 高频跑 netsh
            if let Some(t) = self.last_fail_at {
                let delay = Duration::from_secs((5u64 << self.fail_streak.min(3)).min(60));
                if t.elapsed() < delay {
                    return;
                }
            }
            match self.restore() {
                Ok(()) => {
                    // 恢复成功清掉旧错误（restore 本身不清除，apply 回滚路径要保留原错误）
                    self.error.clear();
                    self.write_state();
                    self.last_fail_at = None;
                    self.fail_streak = 0;
                }
                Err(_) => {
                    self.last_fail_at = Some(std::time::Instant::now());
                    self.fail_streak = self.fail_streak.saturating_add(1);
                }
            }
        }
    }

    fn apply(&mut self, lan_ip: &str, upstream_str: &str) {
        let _ = self.restore();
        self.error.clear();
        let upstream = match resolve_dns_upstream(upstream_str) {
            Ok(u) => u,
            Err(e) => {
                self.error = e;
                self.write_state();
                return;
            }
        };
        let ip: Ipv4Addr = match lan_ip.parse() {
            Ok(ip) => ip,
            Err(_) => {
                self.error = format!("局域网 IP 不合法: {lan_ip}");
                self.write_state();
                return;
            }
        };
        // 接口转发：逐个非回环接口读状态，disabled 的改 enabled 并记账
        let mut cmd = Command::new("netsh");
        cmd.args(["interface", "ipv4", "show", "interfaces"]);
        hapfq_core::no_window(&mut cmd);
        let out = cmd.output();
        let ifaces = match out {
            Ok(o) => parse_netsh_interfaces(&String::from_utf8_lossy(&o.stdout)),
            Err(e) => {
                self.error = format!("netsh 列接口失败: {e}");
                self.write_state();
                return;
            }
        };
        let mut enabled_idx: Vec<u32> = Vec::new();
        for (idx, name) in ifaces {
            if name.to_lowercase().contains("loopback") || name.contains("回环") {
                continue;
            }
            let mut cmd = Command::new("netsh");
            cmd.args(["interface", "ipv4", "show", "interface", &idx.to_string()]);
            hapfq_core::no_window(&mut cmd);
            let show = cmd.output();
            let cur = show.ok().and_then(|o| parse_netsh_forwarding(&String::from_utf8_lossy(&o.stdout)));
            if cur == Some(true) {
                continue;
            }
            let mut cmd = Command::new("netsh");
            cmd.args(["interface", "ipv4", "set", "interface", &idx.to_string(), "forwarding=enabled"]);
            hapfq_core::no_window(&mut cmd);
            let set = cmd.output();
            match set {
                Ok(o) if o.status.success() => enabled_idx.push(idx),
                Ok(o) => {
                    self.error = format!("接口 {name} 开转发失败: {}", String::from_utf8_lossy(&o.stdout).trim());
                    self.enabled_idx = enabled_idx;
                    let _ = self.restore();
                    self.write_state();
                    return;
                }
                Err(e) => {
                    self.error = format!("接口 {name} 开转发失败: {e}");
                    self.enabled_idx = enabled_idx;
                    let _ = self.restore();
                    self.write_state();
                    return;
                }
            }
        }
        if win_forwarding_readback() != Some(true) {
            self.error = "IP 转发开启后读回仍为关（netsh 未生效）".into();
            self.enabled_idx = enabled_idx;
            let _ = self.restore();
            self.write_state();
            return;
        }
        // DNS 中继
        let sock = match UdpSocket::bind((ip, 53)) {
            Ok(s) => s,
            Err(e) => {
                self.error = format!("DNS 转发服务绑定 {lan_ip}:53 失败（{e}）：53 端口可能被其他服务占用，已回滚 IP 转发");
                self.enabled_idx = enabled_idx;
                let _ = self.restore();
                self.write_state();
                return;
            }
        };
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::clone(&stop);
        let thread = std::thread::spawn(move || run_dns_relay(sock, upstream, stop2));
        self.dns = Some(GatewayRuntime { dns_stop: stop, dns_thread: Some(thread), lan_ip: lan_ip.to_string(), upstream });
        self.enabled_idx = enabled_idx;
        self.lan_ip = lan_ip.to_string();
        self.upstream = Some(upstream);
        self.active = true;
        self.write_state();
    }

    /// 恢复：先停 DNS 再关自己开过的接口转发（GATEWAY_STOP_ORDER），关后逐接口读回验证。
    /// 自己开过的接口读回仍为转发开 → error 记入网关状态并返回 Err（不假装恢复成功）；
    /// 开网关前已是 enabled 的接口不在记账内，其转发保持开启不算恢复失败。
    /// 成功时不清除已有 error（apply 回滚路径靠它保留原失败原因，poll 关网关路径另行清除）。
    fn restore(&mut self) -> Result<(), String> {
        if let Some(mut d) = self.dns.take() {
            d.stop_dns();
        }
        let ours: Vec<u32> = self.enabled_idx.drain(..).collect();
        for idx in &ours {
            let mut cmd = Command::new("netsh");
            cmd.args(["interface", "ipv4", "set", "interface", &idx.to_string(), "forwarding=disabled"]);
            hapfq_core::no_window(&mut cmd);
            let _ = cmd.output();
        }
        // 读回验证：逐个复查自己开过的接口；逐个查不到时以全局读回兜底判定
        let mut still_on: Vec<u32> = Vec::new();
        let mut unreadable = false;
        for idx in &ours {
            let mut cmd = Command::new("netsh");
            cmd.args(["interface", "ipv4", "show", "interface", &idx.to_string()]);
            hapfq_core::no_window(&mut cmd);
            let cur = cmd.output().ok().and_then(|o| parse_netsh_forwarding(&String::from_utf8_lossy(&o.stdout)));
            match cur {
                Some(true) => still_on.push(*idx),
                Some(false) => {}
                None => unreadable = true,
            }
        }
        self.active = false;
        self.lan_ip.clear();
        self.upstream = None;
        if !still_on.is_empty() || (unreadable && !ours.is_empty() && win_forwarding_readback() == Some(true)) {
            // 未关掉的接口留账，poll 退避后重试恢复
            self.enabled_idx = if still_on.is_empty() { ours } else { still_on.clone() };
            let detail = if still_on.is_empty() {
                "IP 转发恢复后读回仍为开（接口状态无法逐个确认）".to_string()
            } else {
                format!("IP 转发恢复后读回仍为开（接口 {:?} 未关掉）", still_on)
            };
            self.error = if self.error.is_empty() { detail } else { format!("{}；{detail}", self.error) };
            self.write_state();
            return Err(self.error.clone());
        }
        self.write_state();
        Ok(())
    }
}

/// Windows TUN 任务是否存在（守护侧 installed 判定）
#[cfg(target_os = "windows")]
pub fn win_installed() -> bool {
    // 不能靠 schtasks /Query 判断：SYSTEM 建的任务默认安全描述符拒绝普通用户查询
    // （守护以普通用户运行，查到的是「拒绝访问」，会误判未安装）。改查安装脚本
    // 落盘的文件；任务本身的可运行性由任务 XML 的 SecurityDescriptor 保证。
    helper_dir().join("helper-version.txt").exists() && singbox_path().exists()
}

/// 安装前清掉版本标记：安装验证靠「标记被本次脚本重写为当前版本」判定成功，
/// 旧标记不清掉的话 UAC 被取消时也会误判安装成功（升级机上文件本就存在）
#[cfg(target_os = "windows")]
pub fn win_clear_version_marker() {
    let _ = std::fs::remove_file(helper_dir().join("helper-version.txt"));
}

// ---------- Windows 本体在线更新：计划任务 HapFQUpdate + update-run 子命令 ----------
// 与 TUN 同模式：任务以 SYSTEM 运行 `hapfq.exe update-run`，XML 带安全描述符
// （AU 可运行）；守护（普通用户）把请求写到 %ProgramData%\HapFQ\update-request.json
// 再 schtasks /Run 触发；update-run 校验安装包路径后静默运行 setup.exe 并写状态文件。
// 任务由 tun-setup.ps1 / 页面安装 TUN 辅助服务时一并创建，标记 update-task.txt
// 在任务建好后才写（守护靠它判定通道可用，不靠 schtasks 查询）。

#[cfg(target_os = "windows")]
pub const UPDATE_TASK: &str = "HapFQUpdate";

#[cfg(target_os = "windows")]
fn win_update_request_path() -> PathBuf {
    helper_dir().join("update-request.json")
}

#[cfg(target_os = "windows")]
fn win_update_state_path() -> PathBuf {
    helper_dir().join("update-state.json")
}

/// 读更新任务状态原文（守护安装期轮询用）：文件缺失/读失败返回 None。
/// 非 Windows 平台恒 None（守护的接管等待按通道分派，WinTask 分支在
/// 非 Windows 上不可达但需可编译）。
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn win_update_state_raw() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        std::fs::read_to_string(win_update_state_path()).ok()
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

/// 更新任务通道是否可用（标记文件存在 = 任务已由安装脚本建好）
#[cfg(target_os = "windows")]
pub fn win_update_task_ready() -> bool {
    helper_dir().join("update-task.txt").exists()
}

/// Windows：取文件属主 SID 字符串（GetNamedSecurityInfoW + ConvertSidToStringSidW）。
#[cfg(target_os = "windows")]
fn win_owner_sid_string(path: &Path) -> Result<String, String> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "advapi32")]
    extern "system" {
        fn GetNamedSecurityInfoW(
            name: *const u16,
            object_type: u32,
            security_info: u32,
            owner: *mut *mut std::ffi::c_void,
            group: *mut *mut std::ffi::c_void,
            dacl: *mut *mut std::ffi::c_void,
            sacl: *mut *mut std::ffi::c_void,
            sd: *mut *mut std::ffi::c_void,
        ) -> u32;
        fn ConvertSidToStringSidW(sid: *mut std::ffi::c_void, out: *mut *mut u16) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(mem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
    }
    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    unsafe {
        let mut owner: *mut std::ffi::c_void = std::ptr::null_mut();
        let mut sd: *mut std::ffi::c_void = std::ptr::null_mut();
        let rc = GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        );
        if rc != 0 || owner.is_null() {
            if !sd.is_null() {
                LocalFree(sd);
            }
            return Err(format!("读取属主失败（GetNamedSecurityInfoW 错误码 {rc}）: {}", path.display()));
        }
        let mut sid_str: *mut u16 = std::ptr::null_mut();
        let ok = ConvertSidToStringSidW(owner, &mut sid_str);
        let result = if ok != 0 && !sid_str.is_null() {
            let mut len = 0usize;
            while *sid_str.add(len) != 0 {
                len += 1;
            }
            Ok(String::from_utf16_lossy(std::slice::from_raw_parts(sid_str, len)))
        } else {
            Err(format!("属主 SID 转换失败: {}", path.display()))
        };
        if !sid_str.is_null() {
            LocalFree(sid_str as *mut std::ffi::c_void);
        }
        LocalFree(sd);
        result
    }
}

/// Windows M3 属主校验：setup 与更新请求文件属主各自须为数据目录（setup 祖父
/// .hapfq）属主、Administrators 组或 SYSTEM（判定见 win_update_owners_allowed；
/// 全新安装后守护带管理员令牌时两者属主为 Administrators 组，旧三方全等口径误拒）。
#[cfg(target_os = "windows")]
fn win_check_setup_owner(canon: &Path) -> Result<(), String> {
    let setup_sid = win_owner_sid_string(canon)?;
    let request_sid = win_owner_sid_string(&win_update_request_path())?;
    let data_dir = canon.parent().and_then(|p| p.parent()).ok_or("安装包路径无数据目录")?;
    let data_sid = win_owner_sid_string(data_dir)?;
    if win_update_owners_allowed(&setup_sid, &request_sid, &data_sid) {
        Ok(())
    } else {
        Err(format!(
            "安装包属主校验失败：setup 属主 {setup_sid}、更新请求属主 {request_sid}、数据目录属主 {data_sid} 不一致，已拒绝安装"
        ))
    }
}


/// 同步命令带超时（3.0.32）：schtasks 等系统命令卡死不挂住 TUN 开关/
/// 更新触发线程。超时杀进程并报错；输出经管道回收（小输出不堵管道）。
#[cfg(target_os = "windows")]
fn run_cmd_timeout_sync(cmd: &mut Command, timeout: Duration) -> Result<std::process::Output, String> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return child.wait_with_output().map_err(|e| e.to_string()),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("命令超时（{} 秒）", timeout.as_secs()));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// 守护侧触发在线更新：写请求文件 + schtasks /Run（普通用户靠任务 SD 的 AU GRGX 可运行）
#[cfg(target_os = "windows")]
pub fn win_request_update(setup: &str, target_version: &str, nonce: u64, ui_port: u16, asset_name: &str) -> Result<(), String> {
    atomic_write_json(&win_update_request_path(), &update_request_json(setup, target_version, nonce, ui_port, asset_name, epoch_secs()))
        .map_err(|e| format!("写更新请求失败: {e}"))?;
    let mut cmd = Command::new("schtasks");
    cmd.args(["/Run", "/TN", UPDATE_TASK]);
    hapfq_core::no_window(&mut cmd);
    let out = run_cmd_timeout_sync(&mut cmd, Duration::from_secs(15))?;
    if out.status.success() {
        Ok(())
    } else {
        let msg = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(format!("触发更新任务失败: {}{}", msg, if err.is_empty() { String::new() } else { format!(" {err}") }))
    }
}

/// 守护在存档页面口上以期望版本应答 /api/version 才算就绪（3.0.3：页面口可设置，读存档值）。
/// 只查 TCP 监听会误判：旧守护没被杀掉、或错身份（SYSTEM）守护占着端口，
/// 端口都通但跑的不是新守护（2026-12-17 审计）。版本以安装目录 VERSION 文件为准。
#[cfg(target_os = "windows")]
fn daemon_ready(port: u16) -> bool {
    use std::io::{Read, Write};
    let want = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|d| d.join("VERSION")))
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    // 探活 host：HAPFQ_ADDR 指定具体 IP 时连该 IP（守护可能绑局域网口），通配/缺失回环
    let host = probe_host_from_env(std::env::var("HAPFQ_ADDR").ok().as_deref());
    let ip: std::net::IpAddr = host.parse().unwrap_or_else(|_| std::net::IpAddr::from([127, 0, 0, 1]));
    let addr = std::net::SocketAddr::new(ip, port);
    let mut stream = match std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(500)) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(1500)));
    let host_header = if ip.is_ipv6() { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    if stream
        .write_all(format!("GET /api/version HTTP/1.0\r\nHost: {host_header}\r\nConnection: close\r\n\r\n").as_bytes())
        .is_err()
    {
        return false;
    }
    let mut body = String::new();
    if stream.read_to_string(&mut body).is_err() {
        return false;
    }
    if want.is_empty() {
        return body.contains("\"version\"");
    }
    body.contains(&format!("\"version\":\"{want}\"")) || body.contains(&format!("\"version\": \"{want}\""))
}

/// 交互用户 profile 下的 ui-port.txt 路径（update-run 以 SYSTEM 运行，
/// USERPROFILE 指向系统账户 profile，设置口文件不在那里）：按 explorer
/// 属主 SID 查 ProfileList 解析，与 launch-daemon.ps1 同口径。解析本身
/// 带 10 秒超时，PowerShell 卡死不拖住探活。
#[cfg(target_os = "windows")]
fn interactive_ui_port_file() -> Option<PathBuf> {
    let script = "$exp=Get-CimInstance Win32_Process -Filter \"Name='explorer.exe'\" | Select-Object -First 1; \
        if($exp){$sid=(Invoke-CimMethod -InputObject $exp -MethodName GetOwnerSid).Sid; \
        if($sid){(Get-ItemProperty -Path \"HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\$sid\" -Name ProfileImagePath -ErrorAction SilentlyContinue).ProfileImagePath}}";
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", script])
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    hapfq_core::no_window(&mut cmd);
    let mut child = cmd.spawn().ok()?;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if std::time::Instant::now() < deadline => std::thread::sleep(Duration::from_millis(100)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let mut out = String::new();
    if let Some(mut so) = child.stdout.take() {
        let _ = so.read_to_string(&mut out);
    }
    let profile = out.trim();
    if profile.is_empty() {
        return None;
    }
    Some(PathBuf::from(profile).join(".hapfq").join("ui-port.txt"))
}

/// 等守护以新版本就绪：多口探活（请求 uiPort / 1949 / ui-port.txt 现读 /
/// 存档现读），任一口以新版本应答即就绪。端口强制重置（3.0.26）后新守护
/// 在 1949、请求带旧口，只探旧口会误报安装失败（3.0.27）。
#[cfg(target_os = "windows")]
fn wait_daemon_ready(secs: u64, ui_port: u16) -> bool {
    let port_file = interactive_ui_port_file();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    loop {
        let file_port = port_file
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| parse_ui_port_text(&s));
        for port in probe_candidates(ui_port, file_port, hapfq_core::state::read_ui_port()) {
            if daemon_ready(port) {
                return true;
            }
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

/// 同名 setup 进程是否已在运行（tasklist 按镜像名查）：前一安装程序挂死
/// 占 Inno AppId 互斥锁时新 setup 只会退出码 1，跑之前先明示占用（3.0.27）。
/// tasklist 本身失败时不拦截（宁可让 setup 自己报，也不误拦正常更新）。
#[cfg(target_os = "windows")]
fn setup_already_running(image: &str) -> bool {
    let mut cmd = Command::new("tasklist");
    cmd.args(["/FI", &format!("IMAGENAME eq {image}"), "/NH", "/FO", "CSV"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    hapfq_core::no_window(&mut cmd);
    match cmd.output() {
        Ok(out) => tasklist_image_running(&String::from_utf8_lossy(&out.stdout), image),
        Err(_) => false,
    }
}

/// 安装日志尾部（setup 失败/超时并入 error 状态）：读不到或为空返回空串。
#[cfg(target_os = "windows")]
fn install_log_tail(log_path: &Path) -> String {
    match std::fs::read(log_path) {
        Ok(bytes) => log_tail(&String::from_utf8_lossy(&bytes), 15, 2000),
        Err(_) => String::new(),
    }
}

/// 在用户会话拉起守护。update-run 以 SYSTEM 运行，直接 wscript 拉起的守护也是
/// SYSTEM 身份：USERPROFILE 指向系统账户 profile，数据目录、HKCU 系统代理全错位
/// （2026-12-17 审计）。正路是触发 HapFQLaunch 任务（交互用户、最低权限）；
/// 任务缺失时跑安装目录的 launch-daemon.ps1，它会现场建任务再触发。
#[cfg(target_os = "windows")]
fn relaunch_daemon() {
    let mut cmd = Command::new("schtasks");
    cmd.args(["/Run", "/TN", "HapFQLaunch"]);
    hapfq_core::no_window(&mut cmd);
    let ran = run_cmd_timeout_sync(&mut cmd, Duration::from_secs(15)).map(|o| o.status.success()).unwrap_or(false);
    if ran {
        return;
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let ps1 = dir.join("launch-daemon.ps1");
            if ps1.exists() {
                let mut cmd = Command::new("powershell.exe");
                cmd.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File"]).arg(&ps1).current_dir(dir);
                hapfq_core::no_window(&mut cmd);
                let _ = cmd.status();
            }
        }
    }
}

/// 写 Windows 更新状态（原子写；at=写入时刻，守护只认本轮 nonce 且触发之后的状态）。
#[cfg(target_os = "windows")]
fn write_update_state(state: &str, code: Option<i32>, err: &str, nonce: u64) {
    let _ = atomic_write_json(&win_update_state_path(), &update_state_json(state, code, err, nonce, epoch_secs()));
}

/// update-run 主体（SYSTEM 运行）：读请求、校验路径与特权校验（M3）、静默运行 setup.exe、写状态。
/// setup.exe 的 PrepareToInstall 会杀掉守护与核心并覆盖安装，装完由安装器拉起新守护。
#[cfg(target_os = "windows")]
pub fn run_update_run() -> anyhow::Result<()> {
    // 先写 running 再读请求：任务只要真启动就留痕，守护能区分「任务没启动」
    // 与「任务启动后早期失败」；读/解析请求的失败也写 failed 带原因，不静默退出
    // （2026-12-20 事故：setup 从未运行且状态文件无痕，子因无从判定）。
    // 请求读到前 nonce 未知先写 0，读到后全程带本轮 nonce。
    write_update_state("running", None, "", 0);
    let text = match std::fs::read_to_string(win_update_request_path()) {
        Ok(t) => t,
        Err(e) => {
            let msg = format!("读更新请求失败: {e}");
            write_update_state("failed", None, &msg, 0);
            return Err(anyhow::anyhow!(msg));
        }
    };
    let req: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            let msg = format!("更新请求解析失败: {e}");
            write_update_state("failed", None, &msg, 0);
            return Err(anyhow::anyhow!(msg));
        }
    };
    let nonce = req.get("nonce").and_then(|v| v.as_u64()).unwrap_or(0);
    let ui_port = req
        .get("uiPort")
        .and_then(|v| v.as_u64())
        .filter(|p| (1..=65535).contains(p))
        .map(|p| p as u16)
        .unwrap_or_else(hapfq_core::state::read_ui_port);
    let asset_name = req.get("assetName").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let target_version = req.get("targetVersion").and_then(|v| v.as_str()).unwrap_or("").to_string();
    write_update_state("running", None, "", nonce);
    let setup = req.get("setup").and_then(|v| v.as_str()).unwrap_or("");
    let override_dir = std::env::var("HAPFQ_UPDATE_DIR").ok().map(PathBuf::from);
    let canon = match hapfq_core::selfupdate::validate_installer_path(std::path::Path::new(setup), "exe", override_dir.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            write_update_state("failed", None, &e, nonce);
            return Err(anyhow::anyhow!(e));
        }
    };
    // M3 特权侧校验：属主三方一致 + GitHub digest（API 可达且不符拒绝；不可达记日志放行）。
    // 校验失败时 setup 尚未运行、守护仍在，不拉守护（拉了反而可能重复）。
    if let Err(e) = win_check_setup_owner(&canon) {
        append_helper_log(&e);
        write_update_state("failed", None, &e, nonce);
        return Err(anyhow::anyhow!(e));
    }
    if let Err(e) = verify_release_digest(&canon, &asset_name, &target_version) {
        append_helper_log(&e);
        write_update_state("failed", None, &e, nonce);
        return Err(anyhow::anyhow!(e));
    }
    // 同名安装程序占用预检（3.0.27）：前一 setup 若挂死（[Code] MsgBox 在
    // SYSTEM 会话 0 弹出无人点，3.0.27 已改 SuppressibleMsgBox）占着 Inno
    // AppId 互斥锁，新 setup 初始化即失败退出码 1 且无从判定。跑之前查到
    // 占用就明示原因；此时 setup 未运行、守护仍在，不拉守护。
    let setup_image = canon.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    if !setup_image.is_empty() && setup_already_running(&setup_image) {
        let msg = format!("已有安装程序在运行（{setup_image}）：前一次安装可能挂死并占用安装锁，请等它结束，或在任务管理器结束该进程后重新更新");
        append_helper_log(&msg);
        write_update_state("failed", None, &msg, nonce);
        return Err(anyhow::anyhow!(msg));
    }
    let log_path = helper_dir().join("update-install.log");
    // 上一轮安装日志留底：新一轮 setup 的 /LOG 会覆盖，先改名 .prev 保住失败证据链
    if log_path.exists() {
        let prev = helper_dir().join("update-install.log.prev");
        let _ = std::fs::remove_file(&prev);
        let _ = std::fs::rename(&log_path, &prev);
    }
    let mut child = match Command::new(&canon)
        .args(["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"])
        .arg(format!("/LOG={}", log_path.display()))
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            let msg = format!("运行 setup.exe 失败: {e}");
            write_update_state("failed", None, &msg, nonce);
            return Err(anyhow::anyhow!(msg));
        }
    };
    // 心跳：setup 运行期间每 10 秒刷新 running 的 at，守护据此区分「安装中」与「任务卡死」
    let heartbeat_stop = Arc::new(AtomicBool::new(false));
    let heartbeat = {
        let stop = Arc::clone(&heartbeat_stop);
        std::thread::spawn(move || {
            let mut waited = Duration::ZERO;
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(100));
                waited += Duration::from_millis(100);
                if waited >= Duration::from_secs(10) && !stop.load(Ordering::Relaxed) {
                    write_update_state("running", None, "", nonce);
                    waited = Duration::ZERO;
                }
            }
        })
    };
    // setup 总超时 10 分钟（3.0.27）：安装器挂死（弹框无人点、脚本卡住）时
    // 不能无限等——超时杀进程树并报 distinct 错误，守护补拉回来，用户能重试。
    // 正常静默安装一分钟内完成，10 分钟是宽松上限不误杀慢盘机器。
    let setup_deadline = std::time::Instant::now() + Duration::from_secs(600);
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Ok(s),
            Ok(None) => {
                if std::time::Instant::now() >= setup_deadline {
                    timed_out = true;
                    // 杀进程树（setup 的 PowerShell 子进程一并结束），失败再 kill 本体
                    let mut kill = Command::new("taskkill");
                    kill.args(["/PID", &child.id().to_string(), "/T", "/F"]).stdout(Stdio::null()).stderr(Stdio::null());
                    hapfq_core::no_window(&mut kill);
                    let _ = kill.status();
                    let _ = child.kill();
                    break child.wait();
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            Err(e) => break Err(e),
        }
    };
    heartbeat_stop.store(true, Ordering::Relaxed);
    let _ = heartbeat.join();
    if timed_out {
        // 守护可能已被 PrepareToInstall 杀掉：补拉回来，不让用户停在连不上状态
        relaunch_daemon();
        let tail = install_log_tail(&log_path);
        let e = if tail.is_empty() {
            "setup.exe 运行超过 10 分钟未结束，已强制结束安装程序；旧守护已尝试拉回，请重新更新".to_string()
        } else {
            format!("setup.exe 运行超过 10 分钟未结束，已强制结束安装程序；旧守护已尝试拉回，请重新更新。安装日志尾部：\n{tail}")
        };
        append_helper_log(&e);
        write_update_state("failed", None, &e, nonce);
        return Err(anyhow::anyhow!(e));
    }
    match status {
        Ok(s) if s.success() => {
            // 装完必须确认新守护真的在监听：安装器 [Code] 拉起守护若失败，
            // 页面会一直连不上且无人兜底（2026-12-17 真机：安装中断后守护未起）。
            // 60 秒内没监听就补拉一次并复查，仍不行如实写 failed（文案带实际探活口）。
            if wait_daemon_ready(60, ui_port) {
                write_update_state("done", s.code(), "", nonce);
                return Ok(());
            }
            relaunch_daemon();
            if wait_daemon_ready(30, ui_port) {
                write_update_state("done", s.code(), "安装器未拉起守护，已由更新任务补拉", nonce);
                return Ok(());
            }
            let probe_host = probe_host_from_env(std::env::var("HAPFQ_ADDR").ok().as_deref());
            let e = format!("setup.exe 已完成但新守护未在 90 秒内以新版本应答探活（请求口 {probe_host}:{ui_port} 与 1949/ui-port.txt 现读口均试过）：请从开始菜单打开「HapFQ 紧急恢复」，或在 PowerShell 执行 & \"C:\\Program Files\\HapFQ\\hapfq.exe\" rescue");
            write_update_state("failed", s.code(), &e, nonce);
            Err(anyhow::anyhow!(e))
        }
        Ok(s) => {
            // setup 失败时守护可能已被 PrepareToInstall 杀掉：尝试把（旧）守护拉回来，
            // 不让用户停在页面连不上的状态
            relaunch_daemon();
            // 退出码之外把安装日志尾部并入 error（3.0.27）：页面直接能看到
            // Inno 失败原因（如互斥锁占用、文件占用），不必翻 ProgramData 日志
            let tail = install_log_tail(&log_path);
            let e = if tail.is_empty() {
                format!("setup.exe 退出码 {:?}", s.code())
            } else {
                format!("setup.exe 退出码 {:?}。安装日志尾部：\n{tail}", s.code())
            };
            write_update_state("failed", s.code(), &e, nonce);
            Err(anyhow::anyhow!(e))
        }
        Err(e) => {
            let msg = format!("等待 setup.exe 结束失败: {e}");
            write_update_state("failed", None, &msg, nonce);
            Err(anyhow::anyhow!(msg))
        }
    }
}

#[allow(unreachable_code)] // cfg 分支提前 return 后其余平台代码在本平台不可达，属平台门控形态
pub fn installed() -> bool {
    #[cfg(target_os = "windows")]
    {
        return win_installed();
    }
    #[cfg(unix)]
    {
        sock_path().exists() && call(json!({"cmd": "status"})).is_ok()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

pub fn status() -> Option<bool> {
    call(json!({"cmd": "status"})).ok().and_then(|v| v.get("running").and_then(|r| r.as_bool()))
}

/// status 全量响应（含 gateway 字段；旧 helper 无 gateway 字段时返回 None 部分）
pub fn status_full() -> Option<Value> {
    call(json!({"cmd": "status"})).ok()
}

/// 网关开关：返回 helper 读回的 gateway 对象（active/forwarding/dnsRunning/lanIp/dnsUpstream）。
/// dns_upstream 为空时 helper 侧用环境回退（HAPFQ_GATEWAY_DNS_UPSTREAM 或 223.5.5.5）。
pub fn gateway(on: bool, lan_ip: &str, dns_upstream: &str) -> Result<Value, String> {
    let v = call(json!({"cmd": "gateway", "on": on, "lanIp": lan_ip, "dnsUpstream": dns_upstream}))?;
    if v.get("ok").and_then(|o| o.as_bool()) == Some(true) {
        Ok(v.get("gateway").cloned().unwrap_or_else(|| json!({"active": false})))
    } else {
        Err(v.get("error").and_then(|e| e.as_str()).unwrap_or("网关操作失败").to_string())
    }
}

/// helper 自报版本；旧版 helper 的 status 不带 version 字段，返回 None（按旧版处理）
pub fn version() -> Option<String> {
    call(json!({"cmd": "status"})).ok().and_then(|v| v.get("version").and_then(|r| r.as_str()).map(|s| s.to_string()))
}

pub fn start(config: Value) -> Result<(), String> {
    let v = call(json!({"cmd": "start", "config": config}))?;
    if v.get("ok").and_then(|o| o.as_bool()) == Some(true) {
        Ok(())
    } else {
        Err(v.get("error").and_then(|e| e.as_str()).unwrap_or("TUN 启动失败").to_string())
    }
}

pub fn stop() -> Result<(), String> {
    let v = call(json!({"cmd": "stop"}))?;
    if v.get("ok").and_then(|o| o.as_bool()) == Some(true) {
        Ok(())
    } else {
        Err(v.get("error").and_then(|e| e.as_str()).unwrap_or("TUN 停止失败").to_string())
    }
}

/// helper 支持的扩展命令列表（status 的 caps 字段）；旧版 helper 无此字段返回空
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn caps() -> Vec<String> {
    status_full()
        .and_then(|v| v.get("caps").and_then(|c| c.as_array()).cloned())
        .map(|arr| arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default()
}

/// macOS 在线更新：请 helper 以 root 运行 installer 安装已下载校验好的 .pkg。
/// asset_name/target_version 供 helper 特权侧复核 GitHub digest，nonce 区分本轮结果。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn update(pkg: &str, asset_name: &str, target_version: &str, nonce: u64) -> Result<(), String> {
    let v = call(json!({"cmd": "update", "pkg": pkg, "assetName": asset_name, "targetVersion": target_version, "nonce": nonce}))?;
    if v.get("ok").and_then(|o| o.as_bool()) == Some(true) {
        Ok(())
    } else {
        Err(v.get("error").and_then(|e| e.as_str()).unwrap_or("在线安装启动失败").to_string())
    }
}

/// 读 macOS 更新结果原文（helper 写 update-result.json，守护安装期轮询用）：
/// 文件缺失/读失败返回 None。
pub fn update_result_raw() -> Option<String> {
    std::fs::read_to_string(update_result_path()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 白名单正例：生成器真实产出的 TUN 配置（链式/原生/端口共享/自定义 DNS）
    /// 必须全部通过校验——白名单漏项会让真机 TUN 起不来，此测试是防线。
    #[test]
    fn parse_tasklist_pids_csv() {
        let out = "\"hapfq-sing-box.exe\",\"1234\",\"Services\",\"0\",\"50,000 K\"\r\n\"hapfq-sing-box.exe\",\"5678\",\"Services\",\"0\",\"10,000 K\"\r\n";
        assert_eq!(parse_tasklist_pids(out), vec![1234, 5678]);
        assert!(parse_tasklist_pids("INFO: No tasks are running").is_empty());
        assert!(parse_tasklist_pids("").is_empty());
    }

    #[test]
    fn validate_config_accepts_generator_output() {
        use hapfq_core::rules::Rules;
        use hapfq_core::setting::{Ports, Setting};
        use hapfq_core::singbox_gen::{add_tun_inbound, generate_singbox, generate_singbox_tun_chain};
        let dir = std::path::Path::new("/nonexistent-rules");
        let rules = Rules::default();
        // 链式 TUN（Xray 家族）
        let chain = generate_singbox_tun_chain(&Setting::default(), 19490, &["203.0.113.7/32".into()], &["node.example.com".into()], &[("node.example.com".into(), vec!["203.0.113.7".into()])], dir, &rules, &[]);
        assert!(validate_config(&chain).is_ok(), "链式 TUN 配置被误拒: {:?}", validate_config(&chain));
        // 原生 TUN（sing-box 家族单节点 + TUN 入站）
        let node = hapfq_core::parse_link("anytls://pass123@1.2.3.4:443?sni=example.com#T").unwrap();
        let native = add_tun_inbound(generate_singbox(&node, &Setting::default(), &Ports::default(), dir, &rules, &[]).unwrap(), &Setting::default(), dir, &rules);
        assert!(validate_config(&native).is_ok(), "原生 TUN 配置被误拒: {:?}", validate_config(&native));
        // 端口共享（入站 listen 0.0.0.0）+ 自定义 DNS + DNS hosts
        let s = Setting { port_sharing: true, dns_mode: "custom".into(), dns_servers: "223.5.5.5\nhttps://dns.google/dns-query".into(), dns_hosts: "router.local=192.168.1.1".into(), ..Default::default() };
        let native2 = add_tun_inbound(generate_singbox(&node, &s, &Ports::default(), dir, &rules, &[]).unwrap(), &s, dir, &rules);
        assert!(validate_config(&native2).is_ok(), "端口共享/自定义 DNS 配置被误拒: {:?}", validate_config(&native2));
        // 2.5.0：文本规则集（source .json）+ 进程规则的链式 TUN 配置
        use hapfq_core::chain::GenCtx;
        use hapfq_core::rules::parse_rules;
        use hapfq_core::ruleset::{ResolvedRuleset, RulesetFile};
        use hapfq_core::singbox_gen::generate_singbox_tun_chain_ctx;
        let prules = parse_rules("ruleset:ads -> block\nprocess:WeChat -> direct\ndefault -> proxy\n").unwrap();
        let rs = vec![ResolvedRuleset {
            name: "ads".into(),
            tag: "user-ads".into(),
            file: Some(RulesetFile { path: std::path::PathBuf::from("/Users/x/.hapfq/rulesets/ads.json"), binary: false }),
            entries: None,
            matcher: None,
            entries_error: String::new(),
            unsupported: 0,
            xray_dropped: 0,
            warning: String::new(),
        }];
        let ctx = GenCtx { rulesets: &rs, chain: None, process_rules: &[] };
        let chain2 = generate_singbox_tun_chain_ctx(&Setting::default(), 19490, &[], &[], &[], dir, &prules, &[], &ctx);
        assert!(validate_config(&chain2).is_ok(), "文本规则集 TUN 配置被误拒: {:?}", validate_config(&chain2));
        // .srs 二进制规则集同样放行
        let rs2 = vec![ResolvedRuleset {
            name: "ads".into(),
            tag: "user-ads".into(),
            file: Some(RulesetFile { path: std::path::PathBuf::from("/Users/x/.hapfq/rulesets/ads.srs"), binary: true }),
            entries: None,
            matcher: None,
            entries_error: String::new(),
            unsupported: 0,
            xray_dropped: 0,
            warning: String::new(),
        }];
        let ctx2 = GenCtx { rulesets: &rs2, chain: None, process_rules: &[] };
        let chain3 = generate_singbox_tun_chain_ctx(&Setting::default(), 19490, &[], &[], &[], dir, &prules, &[], &ctx2);
        assert!(validate_config(&chain3).is_ok(), ".srs 规则集 TUN 配置被误拒: {:?}", validate_config(&chain3));
    }

    /// 白名单负例：提权面字段必须被拒。
    #[test]
    fn validate_config_rejects_dangerous_fields() {
        let base = json!({
            "log": {"level": "info"},
            "inbounds": [{"type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"], "auto_route": true, "stack": "system"}],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"rules": [], "final": "direct"}
        });
        assert!(validate_config(&base).is_ok());
        let mut bad = base.clone();
        bad["log"]["output"] = json!("/etc/cron.d/evil");
        assert!(validate_config(&bad).is_err(), "log.output 必须被拒");
        let mut bad = base.clone();
        bad["experimental"] = json!({"cache_file": {"enabled": true, "path": "/tmp/x.db"}});
        assert!(validate_config(&bad).is_err(), "cache_file 必须被拒");
        let mut bad = base.clone();
        bad["experimental"] = json!({"clash_api": {"external_controller": "0.0.0.0:20174"}});
        assert!(validate_config(&bad).is_err(), "clash_api 非回环必须被拒");
        let mut bad = base.clone();
        bad["route"]["rule_set"] = json!([{"type": "remote", "tag": "x", "url": "https://evil.example/x.srs"}]);
        assert!(validate_config(&bad).is_err(), "remote rule_set 必须被拒");
        let mut bad = base.clone();
        bad["route"]["rule_set"] = json!([{"type": "local", "tag": "x", "format": "binary", "path": "/tmp/../../etc/passwd.srs"}]);
        assert!(validate_config(&bad).is_err(), "rule_set 路径穿越必须被拒");
        let mut bad = base.clone();
        bad["outbounds"] = json!([{"type": "ssh", "tag": "x", "server": "1.2.3.4"}]);
        assert!(validate_config(&bad).is_err(), "未知 outbound 必须被拒");
        let mut bad = base.clone();
        bad["inbounds"][0]["platform"] = json!({"http_proxy": {"enabled": true, "server": "127.0.0.1", "server_port": 19491}});
        assert!(validate_config(&bad).is_err(), "tun.platform 必须被拒");
        let mut bad = base.clone();
        bad["inbounds"].as_array_mut().unwrap().push(json!({"type": "socks", "tag": "s", "listen": "192.168.1.5", "listen_port": 1080}));
        assert!(validate_config(&bad).is_err(), "代理入站绑具体外网 IP 必须被拒");
        let mut bad = base.clone();
        bad["ntp"] = json!({"enabled": true});
        assert!(validate_config(&bad).is_err(), "未知顶层字段必须被拒");
    }

    #[test]
    fn loopback_controller_parse() {
        assert!(is_loopback_controller("127.0.0.1:20174"));
        assert!(is_loopback_controller("[::1]:20174"));
        assert!(is_loopback_controller("localhost:20174"));
        assert!(!is_loopback_controller("0.0.0.0:20174"));
        assert!(!is_loopback_controller("192.168.1.5:20174"));
        assert!(!is_loopback_controller("garbage"));
    }

    #[test]
    fn sysctl_forwarding_parse() {
        assert_eq!(parse_sysctl_forwarding("1\n"), Some(true));
        assert_eq!(parse_sysctl_forwarding("0"), Some(false));
        assert_eq!(parse_sysctl_forwarding("net.inet.ip.forwarding: 1"), Some(true));
        assert_eq!(parse_sysctl_forwarding("net.ipv4.ip_forward = 0"), Some(false));
        assert_eq!(parse_sysctl_forwarding("garbage"), None);
    }

    #[test]
    fn netsh_parse() {
        let ifaces = parse_netsh_interfaces(
            "\nIdx     Met         MTU          State                Name\n---  ----------  ----------  ------------  ---------------------------\n  1          75  4294967295  connected     Loopback Pseudo-Interface 1\n 12          25        1500  connected     Ethernet\n 15          35        1500  disconnected  Wi-Fi\n",
        );
        assert_eq!(ifaces.len(), 3);
        assert_eq!(ifaces[1], (12, "Ethernet".to_string()));
        assert_eq!(ifaces[0].1, "Loopback Pseudo-Interface 1");
        // 英文与中文转发状态
        assert_eq!(parse_netsh_forwarding("Forwarding                : enabled"), Some(true));
        assert_eq!(parse_netsh_forwarding("Forwarding                : disabled"), Some(false));
        assert_eq!(parse_netsh_forwarding("转发                        : 已启用"), Some(true));
        assert_eq!(parse_netsh_forwarding("转发                        : 已禁用"), Some(false));
        assert_eq!(parse_netsh_forwarding("MTU : 1500"), None);
    }

    #[test]
    fn peer_uid_decision_fail_closed() {
        // root 与控制台用户放行
        assert!(peer_uid_decision(Some(0), Some(501)));
        assert!(peer_uid_decision(Some(501), Some(501)));
        // 其他用户拒绝
        assert!(!peer_uid_decision(Some(502), Some(501)));
        // 控制台 uid 取不到：仅 root 放行
        assert!(peer_uid_decision(Some(0), None));
        assert!(!peer_uid_decision(Some(501), None));
        // 对端 uid 取不到：拒绝（fail-closed，不再放行）
        assert!(!peer_uid_decision(None, Some(501)));
        assert!(!peer_uid_decision(None, None));
    }

    #[test]
    fn tun_image_path_matching() {
        // 完整路径：大小写与分隔符等价、\\?\ 前缀忽略
        assert!(image_path_matches("C:\\ProgramData\\HapFQ\\hapfq-sing-box.exe", "c:/programdata/hapfq/hapfq-sing-box.exe"));
        assert!(image_path_matches("\\\\?\\C:\\ProgramData\\HapFQ\\hapfq-sing-box.exe", "C:\\ProgramData\\HapFQ\\hapfq-sing-box.exe"));
        // PID 复用：别的进程镜像不符
        assert!(!image_path_matches("C:\\Windows\\explorer.exe", "C:\\ProgramData\\HapFQ\\hapfq-sing-box.exe"));
        assert!(!image_path_matches("C:\\ProgramData\\HapFQ\\sing-box.exe", "C:\\ProgramData\\HapFQ\\hapfq-sing-box.exe"));
        // 期望为裸文件名时按文件名比对
        assert!(image_path_matches("C:\\x\\hapfq-sing-box.exe", "hapfq-sing-box.exe"));
        assert!(!image_path_matches("", "hapfq-sing-box.exe"));
        assert!(!image_path_matches("C:\\x\\a.exe", ""));
    }

    #[test]
    fn pkg_owner_and_upstream_and_probe_host() {
        assert!(pkg_uid_allowed(0, Some(501)));
        assert!(pkg_uid_allowed(501, Some(501)));
        assert!(!pkg_uid_allowed(502, Some(501)));
        assert!(!pkg_uid_allowed(501, None));
        // Windows 更新属主判定矩阵：数据目录属主/Administrators/SYSTEM 可信，
        // 其他普通用户任一处出现即拒绝（真机全新安装后 setup+请求属主为
        // Administrators 组、数据目录为交互用户，须放行）
        let user = "S-1-5-21-1423704039-2183796036-389393880-1001";
        let other = "S-1-5-21-1423704039-2183796036-389393880-1002";
        assert!(win_update_owners_allowed(user, user, user));
        assert!(win_update_owners_allowed("S-1-5-32-544", "S-1-5-32-544", user));
        assert!(win_update_owners_allowed("S-1-5-18", "S-1-5-18", user));
        assert!(win_update_owners_allowed("S-1-5-32-544", user, user));
        assert!(win_update_owners_allowed(user, "S-1-5-18", user));
        assert!(!win_update_owners_allowed(other, other, user));
        assert!(!win_update_owners_allowed(other, user, user));
        assert!(!win_update_owners_allowed(user, other, user));
        assert!(!win_update_owners_allowed("S-1-5-32-545", user, user));
        // 上游解析：IP 补 53、IP:端口原样、不合法报错、空走回退
        assert_eq!(resolve_dns_upstream("1.1.1.1").unwrap(), SocketAddr::from(([1, 1, 1, 1], 53)));
        assert_eq!(resolve_dns_upstream("1.1.1.1:5353").unwrap(), SocketAddr::from(([1, 1, 1, 1], 5353)));
        assert!(resolve_dns_upstream("not-an-ip").is_err());
        assert_eq!(resolve_dns_upstream("").unwrap(), dns_upstream());
        // 探活 host：具体 IP 用之，通配/缺失/不合法回环
        assert_eq!(probe_host_from_env(Some("192.168.1.5:1949")), "192.168.1.5");
        assert_eq!(probe_host_from_env(Some("0.0.0.0:1949")), "127.0.0.1");
        assert_eq!(probe_host_from_env(Some("[::]:1949")), "127.0.0.1");
        assert_eq!(probe_host_from_env(Some("[::1]:1949")), "::1");
        assert_eq!(probe_host_from_env(None), "127.0.0.1");
        assert_eq!(probe_host_from_env(Some("garbage")), "127.0.0.1");
    }

    #[test]
    fn update_run_guards_pure() {
        // tasklist CSV：同名 setup 在跑才算占用，前缀相近不误判，无任务提示行不误判
        let csv = "\"HapFQ-3.0.26-windows-x86_64-setup.exe\",\"1234\",\"Services\",\"0\",\"12,345 K\"\r\n";
        assert!(tasklist_image_running(csv, "HapFQ-3.0.26-windows-x86_64-setup.exe"));
        assert!(tasklist_image_running(csv, "hapfq-3.0.26-windows-x86_64-setup.exe"));
        assert!(!tasklist_image_running(csv, "HapFQ-3.0.27-windows-x86_64-setup.exe"));
        assert!(!tasklist_image_running("INFO: No tasks are running which match the specified criteria.\r\n", "setup.exe"));
        assert!(!tasklist_image_running("", "setup.exe"));
        // 日志尾：取最后 N 非空行；超长从头截断带省略号
        assert_eq!(log_tail("a\n\nb\nc\nd\n", 2, 100), "c\nd");
        assert_eq!(log_tail("", 15, 2000), "");
        let long = log_tail(&"x".repeat(50), 15, 10);
        assert_eq!(long.chars().count(), 11);
        assert!(long.starts_with('…'));
        // 探活候选：请求口→1949→文件口→存档口，去重保序，0 口剔除
        assert_eq!(probe_candidates(2017, Some(1949), 2017), vec![2017, 1949]);
        assert_eq!(probe_candidates(1950, Some(1951), 1952), vec![1950, 1949, 1951, 1952]);
        assert_eq!(probe_candidates(1949, None, 1949), vec![1949]);
        assert_eq!(probe_candidates(0, Some(0), 0), vec![1949]);
        // ui-port.txt 解析
        assert_eq!(parse_ui_port_text("1949\n"), Some(1949));
        assert_eq!(parse_ui_port_text(" 1950 "), Some(1950));
        assert_eq!(parse_ui_port_text("0"), None);
        assert_eq!(parse_ui_port_text("abc"), None);
        assert_eq!(parse_ui_port_text(""), None);
    }

    #[test]
    fn update_json_shapes_and_atomic_write() {
        let req = update_request_json("C:\\x\\setup.exe", "3.0.5", 42, 1949, "HapFQ-3.0.5-windows-x86_64-setup.exe", 1000);
        assert_eq!(req["setup"], "C:\\x\\setup.exe");
        assert_eq!(req["targetVersion"], "3.0.5");
        assert_eq!(req["at"], 1000);
        assert_eq!(req["nonce"], 42);
        assert_eq!(req["uiPort"], 1949);
        assert_eq!(req["assetName"], "HapFQ-3.0.5-windows-x86_64-setup.exe");
        let st = update_state_json("running", None, "", 42, 1001);
        assert_eq!(st["state"], "running");
        assert!(st["exitCode"].is_null());
        assert_eq!(st["nonce"], 42);
        // 原子写：落盘可读回、临时文件不残留、覆盖替换生效
        let dir = std::env::temp_dir().join(format!("hapfq-helper-atomic-{}", std::process::id()));
        let path = dir.join("update-state.json");
        atomic_write_json(&path, &st).unwrap();
        let back: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(back["nonce"], 42);
        atomic_write_json(&path, &update_state_json("done", Some(0), "", 42, 1002)).unwrap();
        let back: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(back["state"], "done");
        let leftovers: Vec<_> = std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().contains(".tmp-")).collect();
        assert!(leftovers.is_empty(), "原子写不得残留临时文件");
        let _ = std::fs::remove_dir_all(&dir);
        // GitHub API 地址：默认与覆盖、v 前缀去重
        assert_eq!(github_release_api_url(None, "3.0.5"), "https://api.github.com/repos/dardiao/HapFQ/releases/tags/v3.0.5");
        assert_eq!(github_release_api_url(Some("http://127.0.0.1:9999/"), "v3.0.5"), "http://127.0.0.1:9999/repos/dardiao/HapFQ/releases/tags/v3.0.5");
    }

    #[test]
    fn dns_response_matching() {
        let mut q = vec![0u8; 12];
        q[0] = 0x12;
        q[1] = 0x34;
        let mut r = q.clone();
        r[2] = 0x81; // QR=1
        assert!(dns_response_matches(&q, &r));
        // ID 不符
        let mut bad = r.clone();
        bad[1] = 0x35;
        assert!(!dns_response_matches(&q, &bad));
        // QR 未置位（是查询不是应答）
        let mut bad2 = r.clone();
        bad2[2] = 0x01;
        assert!(!dns_response_matches(&q, &bad2));
        // 截断包
        assert!(!dns_response_matches(&q, &r[..8]));
    }
}
