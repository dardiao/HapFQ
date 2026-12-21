#!/bin/zsh
# HapFQ 诊断：收集定位 Google 不通所需的证据（不含任何密码/UUID/订阅链接）
# 用法：zsh ~/Downloads/diag.sh 然后把全部输出贴回聊天
DATA="${HAPFQ_DATA:-$HOME/.hapfq}"
API="http://${HAPFQ_ADDR:-127.0.0.1:1949}/api"

echo "===== 1. 版本 ====="
curl -s -m 5 "$API/version"; echo ""

echo "===== 2. 当前连接的节点（已隐去凭据）====="
python3 - "$DATA" <<'PYEOF'
import json, os, sqlite3, sys
data = sys.argv[1]
st = None
db = os.path.join(data, "hapfq.db")
if os.path.exists(db):
    try:
        row = sqlite3.connect(db).execute("SELECT json FROM state WHERE id = 1").fetchone()
        if row:
            st = json.loads(row[0])
    except Exception as e:
        print("读 hapfq.db 失败:", e)
if st is None:
    for name in ("state.json", "state.json.bak"):
        p = os.path.join(data, name)
        if os.path.exists(p):
            st = json.load(open(p))
            break
if st is None:
    print("(没有找到状态存储)")
    sys.exit(0)
subs = st.get("subscriptions", [])
print("订阅数:", len(subs), "| 独立节点数:", len(st.get("servers", [])))
for i, s in enumerate(subs, 1):
    print(f"订阅{i}: {len(s.get('servers', []))} 个节点")
loc = st.get("connected") or ""
print("connected:", loc or "(未连接)")
node = None
parts = loc.split(":")
try:
    if parts[0] == "server":
        node = st["servers"][int(parts[1]) - 1]
    elif parts[0] == "sub":
        node = subs[int(parts[1]) - 1]["servers"][int(parts[2]) - 1]
except Exception:
    pass
if node:
    for k in ["name", "protocol", "address", "port", "network", "security", "tls", "sni", "path", "host", "flow", "method", "alter_id", "allow_insecure", "fingerprint"]:
        print(f"  {k} = {node.get(k, '')!r}")
    print("  public_key_set =", bool(node.get("public_key")), "| short_id_set =", bool(node.get("short_id")), "| cert_pin_set =", bool(node.get("cert_pin")))
    open("/tmp/raya-diag-node.txt", "w").write(f"{node.get('address','')} {node.get('port','')}")
else:
    print("  (无法解析已连接节点)")
ports = st.get("ports", {})
print("ports:", ports)
print("tun_enabled:", st.get("tunEnabled", st.get("tun_enabled")), "| sys_proxy_on:", st.get("sysProxyOn", st.get("sys_proxy_on")))
PYEOF

echo "===== 3. 直连节点服务器 TCP 连通性 ====="
if [ -f /tmp/raya-diag-node.txt ]; then
  read NHOST NPORT < /tmp/raya-diag-node.txt
  echo "目标: $NHOST:$NPORT"
  nc -vz -w 5 "$NHOST" "$NPORT" 2>&1
else
  echo "(无节点信息，跳过)"
fi

echo "===== 4. 核心监听端口 ====="
lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | grep -E "1949|19490|19491|19492|2017|20170|20171|20172|xray" || echo "(lsof 无结果)"

echo "===== 5. 代理连通性测试 ====="
echo "--- socks 19490 -> google ---"
curl -sS -I -m 10 -x socks5h://127.0.0.1:19490 "https://www.google.com" 2>&1 | head -3
echo "--- http 19491 -> google ---"
curl -sS -I -m 10 -x http://127.0.0.1:19491 "https://www.google.com" 2>&1 | head -3
echo "--- 规则口 19492 -> google ---"
curl -sS -I -m 10 -x http://127.0.0.1:19492 "https://www.google.com" 2>&1 | head -3
echo "--- socks 19490 -> baidu ---"
curl -sS -I -m 10 -x socks5h://127.0.0.1:19490 "https://www.baidu.com" 2>&1 | head -3

echo "===== 6. core.log 最后 40 行 ====="
tail -n 40 "$DATA/core.log" 2>/dev/null || echo "(无 core.log)"

echo "===== 7. daemon.log 最后 15 行 ====="
tail -n 15 "$DATA/daemon.log" 2>/dev/null || echo "(无 daemon.log)"

echo "===== 8. TUN 透明代理 ====="
if [ -S /var/run/hapfq-helper.sock ]; then echo "helper socket: 存在"; else echo "helper socket: 不存在（辅助服务未安装或未运行）"; fi
launchctl print system/com.hapfq.helper 2>&1 | grep -E "state|pid|last exit" | head -5 || echo "(launchctl 无 com.hapfq.helper)"
echo "--- utun 接口 ---"
ifconfig 2>/dev/null | grep -A2 "^utun" | head -20 || echo "(无 utun)"
echo "--- 默认路由 ---"
netstat -rn -f inet 2>/dev/null | grep -E "^default" | head -5
echo "--- 不带代理直连（TUN 开时应经 TUN 出去）---"
curl -sS -I -m 10 --noproxy "*" "https://www.google.com" 2>&1 | head -3
curl -sS -I -m 10 --noproxy "*" "https://www.baidu.com" 2>&1 | head -3
echo "--- tun.log 最后 30 行（需 sudo，失败不影响上面）---"
sudo -n tail -n 30 /var/root/hapfq-helper/tun.log 2>/dev/null || echo "(读不到 tun.log：可手动跑 sudo tail -n 30 /var/root/hapfq-helper/tun.log)"
echo "===== 诊断结束，把以上全部输出贴回聊天 ====="

echo
echo "== 8. TUN 辅助服务 =="
ls -la /var/run/hapfq-helper.sock 2>/dev/null || echo "socket 不存在（辅助服务未安装或未运行）"
launchctl print system/com.hapfq.helper 2>/dev/null | grep -E "state|pid" | head -3 || echo "LaunchDaemon 未加载"
echo "-- 安装日志尾巴 --"; tail -15 /tmp/hapfq-tun-install.log 2>/dev/null || echo "（无）"
echo "-- helper 日志尾巴 --"; tail -10 /var/log/hapfq-helper.log 2>/dev/null || echo "（无）"
