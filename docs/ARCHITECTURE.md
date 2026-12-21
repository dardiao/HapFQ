# HapFQ 架构

HapFQ 是 macOS 上的代理客户端管理面：守护服务 + 内嵌 Web UI + 外部核心子进程。
协议握手不自研，Xray（vmess/vless/trojan/ss 等）与 sing-box（anytls/hysteria2/tuic、TUN）
以独立二进制子进程运行，HapFQ 只负责节点与订阅管理、配置生成、进程与系统代理/TUN 编排。

## 分层

- `hapfq-core`（业务库，无 UI 依赖）
  - `node` / `link` / `subscription`：节点模型、分享链接与订阅解析
  - `rules`：自研行式分流规则语言（`suffix:cn -> direct`）
  - `xray_gen` / `singbox_gen`：把状态与规则翻译成核心 JSON 配置（纯函数，可单测）
  - `state` / `setting`：持久状态（SQLite 单行 JSON）与端口设置
  - `core_mgr` / `speedtest`：核心子进程管理与延迟探测
- `hapfq-server`（守护）
  - axum API（自有命名，信封 `{ok,data}` / `{ok:false,error}`，Bearer 鉴权）
  - 核心生命周期、sing-box/规则集下载、macOS 系统代理、TUN 客户端、存活巡检与启动对账
  - `helper.rs`：独立特权进程（Unix socket），只负责以 root 拉起 sing-box TUN 并看守
  - `ui.html`：内嵌单文件 Web UI

## 数据流

导入（链接/订阅 → Node → State → SQLite）→ 启动（State + 规则 → 配置 JSON → 拉起核心）→
流量（SOCKS/HTTP/规则口入站，端口取设置，新装默认 19490/19491/19492；TUN 模式下 sing-box 捕获全机流量，链式经本地 SOCKS 进 Xray）。

节点定位统一用 locator 字符串（`server:N`、`sub:M:N`、`auto:sub:N`、`auto:grp:N`，N 从 1 起），
订阅更新后按节点身份重新定位连接。

## 设计取舍

- 状态整存一份 JSON 进 SQLite：简单、易迁移，数据量小无性能问题。
- 配置生成与进程管理分离：生成器是纯函数，配置错误在单测阶段暴露。
- root 权限只进 helper 小进程，守护本体始终普通用户权限。
- 核心缺失自动下载（本地包优先 → 本机代理 → 直连，分段并行），安装包随附核心免首次联网。

## 许可证

MIT。来源审计见 `docs/LICENSE-AUDIT.md`。随附 Xray（MPL-2.0）/ sing-box（GPL-3.0）
为独立二进制聚合分发。
