# HapFQ 打包分发方案（macOS）

目标：普通用户双击安装，不需要 Rust 工具链、不需要手输命令；装完自动打开 HapFQ 页面。

## 安装包构成

- hapfq 二进制（release 构建，strip）
- 随附核心：Xray v26.11.9（含 geoip.dat/geosite.dat）、sing-box v1.14.9
- 随附规则集：rules/*.srs（与源码包一致）
- 守护进程查找顺序已适配打包布局：数据目录 > exe 同目录 > 系统目录 > PATH；
  规则集缺失时先从 exe 同目录 rules/ 拷贝，再联网下载

随附核心的理由：首次安装时用户还没有代理，GitHub 直连在国内常失败，
"装完还要联网下核心"会卡死第一步。安装包因此约 60-80MB，可接受。

## macOS（.pkg，arm64 + x86_64）

- payload：/usr/local/hapfq/{hapfq,xray,geoip.dat,geosite.dat,sing-box,rules/}
- postinstall（root）：装 LaunchAgent（/Library/LaunchAgents/com.hapfq.plist，
  登录自启、数据目录 ~/.hapfq 不变）；装 TUN helper（/Library/PrivilegedHelperTools/
  com.hapfq.helper + hapfq-sing-box + LaunchDaemon，与页面一键安装同布局）；
  为当前登录用户启动守护并打开页面
- 卸载：/usr/local/hapfq/uninstall.sh（停守护、卸 helper、删文件；保留 ~/.hapfq 数据）

## 签名现状（先说清）

- 无 Apple Developer ID：.pkg 未公证，首次打开需右键「打开」放行（Gatekeeper 提示）
- 这是付费证书问题，不影响功能；有证书后 CI 加签名/公证步骤即可

## 构建路线（二选一）

A. GitHub Actions（推荐）：推 tag 触发，矩阵构建 macOS arm64/x86_64，
   自动打包并发布 GitHub Release。本地零负担，版本与仓库天然一致。
B. 本机手动构建：Mac mini 出 .pkg，脚本在 packaging/ 下，手动上传 Release。
   无需 CI，但每次发版要在本机跑一遍。

## 版本与验证

- 验证：干净虚拟机/新用户账户双击安装 → 页面打开 →
  注册 → 导入订阅 → 启动核心 → TUN 双 curl；卸载后无残留进程/任务
- 升级：覆盖安装保留数据目录（与现行 zip 升级语义一致）；helper 版本握手提示重装
