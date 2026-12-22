#!/bin/sh
# HapFQ 卸载：停守护与 TUN helper、关指向 HapFQ 的系统代理、删安装文件与入口；
# 保留 ~/.hapfq 数据（账号/订阅/节点）
set -e
UID_NUM=$(id -u)
# 先经 helper socket 正规停 TUN（helper 会等 sing-box 退出、路由正常回收），再 bootout；
# socket 路径与 helper.rs sock_path 一致（HAPFQ_HELPER_SOCK 可覆盖，默认 /var/run/hapfq-helper.sock）。
# 发送失败不阻断卸载（helper 可能已停）。
SOCK=${HAPFQ_HELPER_SOCK:-/var/run/hapfq-helper.sock}
if [ -S "$SOCK" ]; then
  if command -v nc >/dev/null 2>&1; then
    printf '{"cmd":"stop"}\n' | nc -U "$SOCK" >/dev/null 2>&1 || true
  elif command -v python3 >/dev/null 2>&1; then
    SOCK="$SOCK" python3 -c 'import os,socket; s=socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(os.environ["SOCK"]); s.sendall(b"{\"cmd\":\"stop\"}\n"); s.close()' >/dev/null 2>&1 || true
  fi
  # 等 TUN sing-box 真退出（看门狗回收最长约 3 秒），超时继续卸载（bootout 后进程随 job 终止）
  i=0
  while pgrep -f hapfq-sing-box >/dev/null 2>&1 && [ $i -lt 25 ]; do
    sleep 0.2
    i=$((i+1))
  done
fi
launchctl bootout "gui/$UID_NUM/com.hapfq" 2>/dev/null || true
sudo launchctl bootout system/com.hapfq.helper 2>/dev/null || true
# 系统代理若指向 HapFQ 端口必须关闭，否则卸载后浏览器指向已删除的代理、全机断网；
# 只关 Server=127.0.0.1 且 Port 命中守护落盘三口（~/.hapfq/ports.txt，读不到回退
# 新旧默认六口）的代理，别家本地代理不动。逐服务读 web/secure/socks 三类代理判定。
HAP_PORTS=""
if [ -f "$HOME/.hapfq/ports.txt" ]; then
  HAP_PORTS=$(sed -n '/^[0-9][0-9]*$/p' "$HOME/.hapfq/ports.txt" | tr '\n' ' ')
fi
case "$HAP_PORTS" in
  *[!0-9\ ]*|'') HAP_PORTS="19490 19491 19492 20170 20171 20172" ;;
esac
# 判定单类代理是否指向 HapFQ：输出含 "Server: 127.0.0.1" 且 "Port: <三口之一>"
proxy_is_hapfq() {
  _out=$(networksetup "$1" "$2" 2>/dev/null || echo "")
  _server=$(printf '%s\n' "$_out" | sed -n 's/^Server: //p' | head -n 1)
  _port=$(printf '%s\n' "$_out" | sed -n 's/^Port: //p' | head -n 1)
  [ "$_server" = "127.0.0.1" ] || return 1
  for _hp in $HAP_PORTS; do
    if [ "$_port" = "$_hp" ]; then return 0; fi
  done
  return 1
}
networksetup -listallnetworkservices | tail -n +2 | while IFS= read -r svc; do
  case "$svc" in \**) svc=${svc#?} ;; esac
  [ -n "$svc" ] || continue
  if proxy_is_hapfq -getwebproxy "$svc"; then
    networksetup -setwebproxystate "$svc" off || true
  fi
  if proxy_is_hapfq -getsecurewebproxy "$svc"; then
    networksetup -setsecurewebproxystate "$svc" off || true
  fi
  if proxy_is_hapfq -getsocksfirewallproxy "$svc"; then
    networksetup -setsocksfirewallproxystate "$svc" off || true
  fi
done
sudo rm -f /Library/LaunchAgents/com.hapfq.plist /Library/LaunchDaemons/com.hapfq.helper.plist
sudo rm -f /Library/PrivilegedHelperTools/com.hapfq.helper /Library/PrivilegedHelperTools/hapfq-sing-box
sudo rm -rf /usr/local/hapfq
sudo rm -rf /Applications/HapFQ.app
# 紧急恢复入口（桌面 + /Applications 保底正本）一并删除
rm -f "$HOME/Desktop/HapFQ紧急恢复.command"
sudo rm -f "/Applications/HapFQ紧急恢复.command"
sudo pkgutil --forget com.hapfq 2>/dev/null || true
echo "HapFQ 已卸载。数据保留在 ~/.hapfq，彻底删除请手动 rm -rf ~/.hapfq"
