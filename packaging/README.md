# HapFQ 打包分发方案（macOS + Windows）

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

## Windows（Inno Setup，x86_64）

- payload：{app}\{hapfq.exe,xray.exe,geoip.dat,geosite.dat,sing-box.exe,wintun.dll,VERSION,rules/,run-hidden.vbs,tun-setup.ps1,tun-remove.ps1}
- 安装（管理员）：覆盖前先停旧进程（PrepareToInstall）；tun-setup.ps1 建
  %ProgramData%\HapFQ（Users 可写配置）、复制 hapfq-sing-box.exe + wintun.dll、
  写 helper-version.txt、创建计划任务 HapFQTun（SYSTEM、最高权限、ONCE 远期日期只手动触发）；
  HKCU Run 登录自启（wscript 隐藏启动，可在向导取消）；装完启动守护并打开页面
- TUN 运行：守护写 %ProgramData%\HapFQ\tun.json → schtasks /Run HapFQTun →
  `hapfq.exe tun-run`（SYSTEM）校验配置、拉起 sing-box、写 tun-state.json；
  停止写 tun-stop 标志 + schtasks /End，tun-run 终止 sing-box 恢复路由；
  守护靠状态文件 + 进程存活对账（与 macOS helper 相同接口语义）
- 系统代理：HKCU Internet Settings 注册表（ProxyEnable/ProxyServer/ProxyOverride）
  + WinINet 广播刷新；规则模式 http=规则口;https=规则口，全局 socks=socks 口
- 卸载：tun-remove.ps1 停任务/杀残留/删任务与 ProgramData 的 TUN 文件；
  HKCU Run 值随卸载删除；保留 %USERPROFILE%\.hapfq 数据
- portable zip：同 payload 免安装；TUN 需管理员运行一次 tun-setup.ps1
- 脚本规则：所有 .ps1 必须带 UTF-8 BOM（PowerShell 5.1 否则按 ANSI 解码乱码）
- 未签名：SmartScreen 需「更多信息」→「仍要运行」；TUN 计划任务创建与首次开启可能弹 UAC

## 签名现状（先说清）

- 无 Apple Developer ID：.pkg 未公证，首次打开需右键「打开」放行（Gatekeeper 提示）
- 这是付费证书问题，不影响功能；有证书后 CI 加签名/公证步骤即可

## 构建路线（二选一）

A. GitHub Actions（推荐）：推 tag 触发，矩阵构建 macOS arm64/x86_64 +
   Windows x86_64（windows-2025，Inno Setup + portable zip），
   自动打包并发布 GitHub Release；workflow_dispatch 可手动触发只构建验证不发布。
   本地零负担，版本与仓库天然一致。Windows 包只在 CI 构建，开发机不做 Windows 编译。
B. 本机手动构建：Mac mini 出 .pkg，脚本在 packaging/ 下，手动上传 Release。
   无需 CI，但每次发版要在本机跑一遍。

## 版本与验证

- 验证：干净虚拟机/新用户账户双击安装 → 页面打开 →
  注册 → 导入订阅 → 启动核心 → TUN 双 curl；卸载后无残留进程/任务
- 升级：覆盖安装保留数据目录（与现行 zip 升级语义一致）；helper 版本握手提示重装
