#!/bin/sh
# HapFQ 卸载：停守护与 TUN helper、删安装文件；保留 ~/.hapfq 数据（账号/订阅/节点）
set -e
UID_NUM=$(id -u)
launchctl bootout "gui/$UID_NUM/com.hapfq" 2>/dev/null || true
sudo launchctl bootout system/com.hapfq.helper 2>/dev/null || true
sudo rm -f /Library/LaunchAgents/com.hapfq.plist /Library/LaunchDaemons/com.hapfq.helper.plist
sudo rm -f /Library/PrivilegedHelperTools/com.hapfq.helper /Library/PrivilegedHelperTools/hapfq-sing-box
sudo rm -rf /usr/local/hapfq
sudo rm -rf /Applications/HapFQ.app
sudo pkgutil --forget com.hapfq 2>/dev/null || true
echo "HapFQ 已卸载。数据保留在 ~/.hapfq，彻底删除请手动 rm -rf ~/.hapfq"
