# HapFQ

HapFQ 是运行在 macOS 与 Windows 上的代理客户端管理程序：以守护服务方式运行，
通过应用窗口管理外部 Xray / sing-box 核心，支持订阅与节点管理、
自动选最快、分流规则、TUN 全机代理与在线更新。

本项目不自研代理协议握手，真正跑流量的是外部核心子进程（官方 Xray / sing-box）。
HapFQ 只做管理面：节点与订阅管理、配置生成、进程与系统代理 / TUN 编排。

当前版本：3.0.32。各版本变更见 [CHANGELOG.md](CHANGELOG.md)。

## 核心功能

- **节点与订阅**：vmess / vless / trojan / ss / socks / http / hysteria2 / tuic / anytls / juicity / wireguard 链接导入（多行、二维码图片）；订阅 URL（base64 / Clash YAML / sing-box JSON）导入与自动更新，订阅流量与到期显示；手动节点分组；真测速与 TCPing 分开显示，一键清理超时节点。
- **自动选最快**：按真测速排名取候选入组，核心内部持续探测自动切换（最快 / 随机 / 轮询 / 最少连接四种策略），页面显示当前出口与延迟。
- **分流规则**：自研行式规则语言（如 `suffix:cn -> direct`）；白名单 / 黑名单 / GFWList / 全局 / 自定义五种模式一键切换；Geo 数据与 GFWList 一键更新；DNS 模式（系统 / 远程 DoH / 自定义）与 DNS 劫持。
- **系统代理与 TUN**：系统代理（规则 / 全局两档）与 TUN 透明代理二选一，互斥切换一键完成、失败自动回滚；TUN 捕获全机流量，停核自动关 TUN 恢复路由；IP 转发网关模式让局域网设备经本机分流出网。
- **托盘快捷控制**：菜单栏 / 系统托盘常驻图标（四色状态：灰=核心关、蓝=核心开、绿=TUN 开、黄=TUN 恢复中），菜单里开关核心 / TUN / 系统代理、切换节点、打开页面、重启守护。
- **应用窗口**：页面只在独立应用窗口打开（内嵌系统 webview：macOS WKWebView / Windows WebView2，不打包浏览器），托盘菜单与桌面图标都开应用窗口；浏览器直接打开页面地址只能看到提示页。窗口尺寸位置自动记忆，更新接管后窗口自动恢复；应用窗口创建失败（如缺 WebView2）时自动回退浏览器打开，恢复后收回。
- **在线更新**：本体一键下载校验、确认后安装升级，装完自动恢复核心 / TUN / 系统代理；Xray / sing-box 在线查版与更新（校验 + 失败回滚）；GitHub 加速镜像与应用内代理，无 VPN 时也能下载更新；配置备份导出 / 恢复。
- **连接与流量**：当前连接列表（目标 / 出口 / 命中规则 / 字节）、流量趋势与按节点排行、流媒体解锁检测。

## 系统要求

- **macOS**：Apple Silicon（arm64）。使用系统自带 WKWebView，无额外运行时依赖。
- **Windows**：Windows 10 及以上（x86_64）。应用窗口使用系统 WebView2 运行时（Windows 11 自带，Windows 10 多数已随 Edge 预装）；若系统缺少 WebView2，应用窗口创建失败时会自动回退到浏览器打开并提示原因，不影响核心与代理功能。

## 安装

从 GitHub Releases 下载对应平台的安装包：

- **macOS**：双击 `HapFQ-<版本>-macos-arm64.pkg` 安装（未签名，首次打开需右键 → 打开放行）。安装后在「应用程序」中有 HapFQ.app 入口（Spotlight 可搜），双击即可拉起守护并打开页面；装完自动打开页面，首次使用注册账户后登录。
- **Windows**：双击 `HapFQ-<版本>-windows-x86_64-setup.exe` 安装（未签名，SmartScreen 弹出时点「更多信息」→「仍要运行」）。安装会创建 TUN 计划任务，开启 TUN 时 Windows 可能弹 UAC 授权，属正常。装完自动启动守护并打开页面，登录时自动启动（可在安装向导里取消）。另有免安装的 portable zip，TUN 需以管理员身份运行包内 `tun-setup.ps1` 一次。Windows 仅支持 x64，ARM64 Windows 不支持（TUN 驱动不兼容）。

日常使用顺序：打开页面 → 选节点或自动选最快 → 启动核心 → TUN 或系统代理二选一；停核心一步全关。

页面打不开或断网时一键恢复直连：macOS 在终端执行 `/usr/local/hapfq/hapfq rescue`；Windows 从开始菜单打开「HapFQ 紧急恢复」，或在 PowerShell 执行 `"C:\Program Files\HapFQ\hapfq.exe" rescue`。恢复会停 TUN、停核心、关系统代理、拉起守护并打开页面，不依赖页面与外网。

### 数据目录与卸载

- 数据目录：macOS `~/.hapfq`，Windows `%USERPROFILE%\.hapfq`。账号、订阅、节点、设置与核心都存在这里；安装包只含程序、核心、Geo 数据与规则集，不含任何账号数据。转交他人前请删除数据目录。
- 卸载：macOS 运行安装包内的卸载脚本（`packaging/macos/uninstall.sh`）或手动停守护后删除 `/usr/local/hapfq` 与 `/Applications/HapFQ.app`；Windows 在「设置 → 应用」中卸载。卸载保留数据目录，彻底删除请手动删 `~/.hapfq`。

## 从源码编译

需要 Rust 工具链（stable，edition 2021）。工作区两个 crate：`hapfq-core`（解析、规则、配置生成、状态、测速）与 `hapfq-server`（守护服务、内嵌 Web UI、托盘与应用窗口）。

```sh
cargo test            # 全部单元测试
cargo build --release # 产物 target/release/hapfq
```

本地直接运行（需自备 xray / sing-box 核心，放到 PATH 或数据目录，或用 `HAPFQ_CORE` 指定路径）：

```sh
HAPFQ_CORE=/path/to/xray ./target/release/hapfq
# 打开 http://127.0.0.1:1949 ，首次注册账户后登录（已有安装保持原页面口）
```

打包安装包：

- **macOS**：`zsh build-pkg-local.sh`，产物 `HapFQ-<版本>-macos-arm64.pkg` 输出到源码目录上级；脚本自动复用已有核心（`~/.hapfq` → 已装 payload → 下载）并生成 HapFQ.app 入口壳。
- **Windows / 正式发布**：由 GitHub Actions 的 `.github/workflows/release.yml` 构建——手动触发（workflow_dispatch）只构建验证、产出 artifact；推送 `v*` 标签时构建 macOS pkg、Windows setup.exe 与 portable zip 并发布到 GitHub Releases。

## 端口与数据说明

| 端口 | 用途 |
|---|---|
| 1949 | 管理页面与 API（默认只监听本机 127.0.0.1，可在设置页开局域网访问，首次注册始终只允许本机） |
| 19490 | SOCKS5 代理口 |
| 19491 | HTTP 代理口 |
| 19492 | 规则口（HTTP 代理 + PAC） |

代理端口可在设置页「本地端口」修改，改后核心与系统代理自动跟随。

状态存 SQLite（`~/.hapfq/hapfq.db`，密码 Argon2id 哈希），守护日志 `~/.hapfq/daemon.log`、托盘日志 `~/.hapfq/tray-menu.log`。

环境变量（一般不需要改）：

| 变量 | 默认 | 说明 |
|---|---|---|
| `HAPFQ_ADDR` | `0.0.0.0:1949` | Web / API 监听地址（局域网开关以设置页为准） |
| `HAPFQ_DATA` | `~/.hapfq` | 数据目录 |
| `HAPFQ_CORE` | 自动查找 | 核心路径（查找顺序：设置中的 corePath → 此变量 → 数据目录 / 安装目录 / PATH 中的 xray、sing-box） |

## 更新日志

见 [CHANGELOG.md](CHANGELOG.md)。

## 许可证

本仓库按 **MIT** 发布（见 LICENSE）。随附的 Xray（MPL-2.0）与 sing-box（GPL-3.0）
为独立二进制，按各自许可证分发。许可证说明见 `docs/LICENSE-AUDIT.md`。
