#!/bin/zsh
# HapFQ TUN 辅助服务安装（兜底脚本）：页面按钮装不上时，用 sudo 跑这个。
# 用法：sudo zsh ~/Downloads/HapFQ/tun-install.sh
# 作用：把 hapfq 以 tun-helper 模式装成 LaunchDaemon（root），供守护进程启停 TUN 核心。
set -e
BIN="$HOME/.hapfq/bin/hapfq"
SB="$HOME/.hapfq/sing-box"
if [ "$EUID" -ne 0 ]; then
  echo "请用 sudo 运行：sudo zsh ~/Downloads/HapFQ/tun-install.sh"
  exit 1
fi
# sudo 下 HOME 是 /var/root，找回真实用户目录
REAL_HOME=$(eval echo "~${SUDO_USER:-$USER}")
BIN="$REAL_HOME/.hapfq/bin/hapfq"
SB="$REAL_HOME/.hapfq/sing-box"
if [ ! -x "$BIN" ]; then echo "找不到 $BIN，先跑一次 deploy-mac.sh"; exit 1; fi
if [ ! -x "$SB" ]; then echo "找不到 $SB，先在页面启动一次核心让它自动下载 sing-box"; exit 1; fi
mkdir -p /Library/PrivilegedHelperTools
cp "$BIN" /Library/PrivilegedHelperTools/com.hapfq.helper
cp "$SB" /Library/PrivilegedHelperTools/hapfq-sing-box
chmod 755 /Library/PrivilegedHelperTools/com.hapfq.helper /Library/PrivilegedHelperTools/hapfq-sing-box
xattr -dr com.apple.quarantine /Library/PrivilegedHelperTools/hapfq-sing-box /Library/PrivilegedHelperTools/com.hapfq.helper 2>/dev/null || true
/Library/PrivilegedHelperTools/hapfq-sing-box version >/dev/null 2>&1 && echo "sing-box version ok" || echo "WARN: sing-box version check failed"
cat > /Library/LaunchDaemons/com.hapfq.helper.plist <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.hapfq.helper</string>
<key>ProgramArguments</key><array><string>/Library/PrivilegedHelperTools/com.hapfq.helper</string><string>tun-helper</string></array>
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
<key>StandardOutPath</key><string>/var/log/hapfq-helper.log</string>
<key>StandardErrorPath</key><string>/var/log/hapfq-helper.log</string>
</dict></plist>
PLIST
launchctl bootout system/com.hapfq.helper 2>/dev/null || true
launchctl bootstrap system /Library/LaunchDaemons/com.hapfq.helper.plist
sleep 1
if [ -S /var/run/hapfq-helper.sock ]; then
  echo "TUN 辅助服务安装成功（socket 已就绪）。回页面点「开启 TUN」。"
else
  echo "已安装但 socket 未出现，看日志：cat /var/log/hapfq-helper.log"
  exit 1
fi
