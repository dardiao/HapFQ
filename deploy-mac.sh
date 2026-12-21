#!/bin/zsh
# HapFQ — Mac (Apple Silicon) 通用部署脚本（不绑定版本，以后不用换）
# 作用：自动找 Downloads 里最新的 hapfq-*.zip -> 解压 -> 编译 -> 装 Xray -> 装 launchd 自启 -> 健康检查
# 用法：zsh ~/Downloads/HapFQ/deploy-mac.sh [可选：指定 zip 路径]（zip 放 Downloads 或 Downloads/HapFQ 都能找到）
set -euo pipefail

DATA="$HOME/.hapfq"
XRAY_VER="v26.11.9"
XRAY_URL="https://github.com/XTLS/Xray-core/releases/download/${XRAY_VER}/Xray-macos-arm64-v8a.zip"

echo "== 1/6 检查架构与 cargo =="
ARCH="$(uname -m)"
if [ "$ARCH" != "arm64" ]; then
  echo "当前架构是 $ARCH，不是 arm64。请在系统自带 Terminal 里运行，不要用 ShellRS 终端（Rosetta x86_64）。"
  exit 1
fi
command -v cargo >/dev/null || { echo "没找到 cargo，先装 Rust: https://rustup.rs"; exit 1; }
cargo --version

echo "== 2/6 找最新源码包并解压 =="
if [ $# -ge 1 ]; then
  ZIP="$1"
else
  # 排除 *-patch.zip（增量包不是完整源码包，误选会解压失败）
  ZIP="$(for f in "$HOME"/Downloads/hapfq-*.zip(N) "$HOME"/Downloads/HapFQ/hapfq-*.zip(N); do [ -f "$f" ] && echo "$f"; done | grep -v -- '-patch\.zip$' | awk -F/ '{print $NF"\t"$0}' | sort -V | tail -1 | cut -f2)"
fi
if [ -z "${ZIP:-}" ] || [ ! -f "$ZIP" ]; then
  echo "没找到 hapfq-*.zip，先把源码包下载到 Downloads 或 Downloads/HapFQ"
  exit 1
fi
ZIPDIR="$(dirname "$ZIP")"
SRC="$ZIPDIR/$(basename "$ZIP" .zip)"
echo "使用源码包: $ZIP"
unzip -o "$ZIP" -d "$ZIPDIR" >/dev/null
test -f "$SRC/Cargo.toml" || { echo "解压后源码不在 $SRC，zip 结构不对"; exit 1; }

echo "== 3/6 编译（首次约几分钟，升级增量更快）=="
cd "$SRC"
cargo build --release

echo "== 4/6 Xray 核心 ${XRAY_VER} =="
mkdir -p "$DATA/bin"
if [ -x "$DATA/xray" ] && "$DATA/xray" version 2>/dev/null | head -1 | grep -q "26.11.9"; then
  echo "Xray 已是 ${XRAY_VER}，跳过下载"
else
  TMP="$(mktemp -d)"
  curl -fL "$XRAY_URL" -o "$TMP/xray.zip"
  unzip -o "$TMP/xray.zip" xray geoip.dat geosite.dat -d "$DATA" >/dev/null
  chmod +x "$DATA/xray"
  xattr -dr com.apple.quarantine "$DATA/xray" 2>/dev/null || true
fi
"$DATA/xray" version | head -1
cp "$SRC/target/release/hapfq" "$DATA/bin/hapfq"
# 规则集随包自带：拷入数据目录（已有不覆盖），TUN 分流不用联网下载
mkdir -p "$DATA/rules"
for f in "$SRC"/rules/*.srs(N); do
  base="$(basename "$f")"
  # 已有且带 SRS 魔数才保留；残缺文件（下载中断留下）用包内完好版覆盖
  if [ -f "$DATA/rules/$base" ] && [ "$(head -c 3 "$DATA/rules/$base")" = "SRS" ]; then
    continue
  fi
  cp "$f" "$DATA/rules/$base"
done
echo "规则集已就绪: $(ls "$DATA/rules" | tr '\n' ' ')"

echo "== 5/6 装 launchd 自启 =="
PLIST="$HOME/Library/LaunchAgents/com.hapfq.plist"
mkdir -p "$HOME/Library/LaunchAgents"
cat > "$PLIST" <<PLISTEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.hapfq</string>
  <key>ProgramArguments</key>
  <array><string>$DATA/bin/hapfq</string></array>
  <key>EnvironmentVariables</key>
  <dict><key>HAPFQ_CORE</key><string>$DATA/xray</string></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>$DATA/daemon.log</string>
  <key>StandardErrorPath</key><string>$DATA/daemon.log</string>
</dict>
</plist>
PLISTEOF
# 先发 SIGTERM 让守护优雅停机（停核心/TUN/系统代理），等它退出再 bootout，避免升级留孤儿核心
launchctl kill TERM "gui/$(id -u)/com.hapfq" 2>/dev/null || true
for i in $(seq 1 50); do
  pgrep -f "$DATA/bin/hapfq" >/dev/null 2>&1 || break
  sleep 0.2
done
launchctl bootout "gui/$(id -u)/com.hapfq" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$PLIST"

echo "== 6/6 健康检查 =="
sleep 2
PORT=1949
curl -sf "http://127.0.0.1:$PORT/api/version" >/dev/null 2>&1 || PORT=2017
curl -s "http://127.0.0.1:$PORT/api/version" || { echo "服务没起来，看日志: $DATA/daemon.log"; exit 1; }
echo ""
echo "部署完成。正在打开 HapFQ 页面 http://127.0.0.1:$PORT （数据在 $DATA，升级不丢；已有安装保持原页面口）。"
open "http://127.0.0.1:$PORT"
echo "停止服务: launchctl bootout gui/$(id -u)/com.hapfq"
