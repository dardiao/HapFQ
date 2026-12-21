#!/bin/sh
# HapFQ — macOS 系统代理兜底脚本
# 用途：Web 界面「系统代理」开关因权限失败时，用本脚本以 sudo 运行达到同样效果。
# 用法：
#   sudo sh system-proxy.sh on-global   # 全机走 socks 全局口（新装默认 19490）
#   sudo sh system-proxy.sh on-rule     # 全机走 http 规则口（新装默认 19492，国内直连）
#   sudo sh system-proxy.sh off         # 关闭全部系统代理
#   sh system-proxy.sh status           # 查看当前状态（不需要 sudo）
# 端口可用环境变量覆盖：SOCKS_PORT=19490 RULE_PORT=19492（已有安装按设置页端口传）
set -eu

SOCKS_PORT="${SOCKS_PORT:-19490}"
RULE_PORT="${RULE_PORT:-19492}"
CMD="${1:-status}"

services() {
  # 列出全部网络服务，跳过首行说明与 * 开头的禁用服务
  networksetup -listallnetworkservices | tail -n +2 | grep -v '^\*' | grep -v '^$'
}

case "$CMD" in
  on-global)
    services | while IFS= read -r svc; do
      networksetup -setsocksfirewallproxy "$svc" 127.0.0.1 "$SOCKS_PORT"
      networksetup -setsocksfirewallproxystate "$svc" on
      networksetup -setwebproxystate "$svc" off
      networksetup -setsecurewebproxystate "$svc" off
      echo "$svc: socks 127.0.0.1:$SOCKS_PORT on"
    done
    ;;
  on-rule)
    services | while IFS= read -r svc; do
      networksetup -setwebproxy "$svc" 127.0.0.1 "$RULE_PORT"
      networksetup -setwebproxystate "$svc" on
      networksetup -setsecurewebproxy "$svc" 127.0.0.1 "$RULE_PORT"
      networksetup -setsecurewebproxystate "$svc" on
      networksetup -setsocksfirewallproxystate "$svc" off
      echo "$svc: web/secureweb 127.0.0.1:$RULE_PORT on"
    done
    ;;
  off)
    services | while IFS= read -r svc; do
      networksetup -setsocksfirewallproxystate "$svc" off
      networksetup -setwebproxystate "$svc" off
      networksetup -setsecurewebproxystate "$svc" off
      echo "$svc: all off"
    done
    ;;
  status)
    services | while IFS= read -r svc; do
      echo "== $svc =="
      echo "-- socks --"; networksetup -getsocksfirewallproxy "$svc"
      echo "-- web --"; networksetup -getwebproxy "$svc"
      echo "-- secureweb --"; networksetup -getsecurewebproxy "$svc"
    done
    ;;
  *)
    echo "用法: sudo sh system-proxy.sh on-global|on-rule|off|status" >&2
    exit 1
    ;;
esac
