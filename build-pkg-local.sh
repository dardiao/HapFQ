#!/bin/zsh
# HapFQ 本地打包：在本机直接构建 .pkg，不走 GitHub Actions。
# 用法：在仓库根目录执行  zsh build-pkg-local.sh
# 产物：仓库上级目录的 HapFQ-<版本>-macos-arm64.pkg（或 x86_64，按本机架构）
# 中间文件（stage/pkgroot/下载包）全部放临时目录，源码目录保持干净，可直接 git 提交。
set -e
cd "$(dirname "$0")"
SRC="$PWD"
OUT_DIR="$(dirname "$SRC")"

VERSION=$(grep -m1 '^version = ' Cargo.toml | sed 's/version = "//; s/"//')
ARCH=$(uname -m)
case "$ARCH" in
  arm64)  XRAY_ASSET=Xray-macos-arm64-v8a.zip; SB_ASSET=sing-box-1.14.9-darwin-arm64.tar.gz; JU_ASSET=juicity-macos-arm64.zip; PKG_ARCH=arm64 ;;
  x86_64) XRAY_ASSET=Xray-macos-64.zip;       SB_ASSET=sing-box-1.14.9-darwin-amd64.tar.gz; JU_ASSET=juicity-macos-x86_64.zip; PKG_ARCH=x86_64 ;;
  *) echo "不支持的架构: $ARCH"; exit 1 ;;
esac
echo "== HapFQ $VERSION 本地打包 ($PKG_ARCH) =="

WORK=$(mktemp -d /tmp/hapfq-pkg.XXXXXX)
trap 'rm -rf "$WORK"' EXIT
STAGE="$WORK/stage"
mkdir -p "$STAGE/rules"

echo "== [1/5] cargo test =="
cargo test

echo "== [2/5] cargo build --release =="
cargo build --release

echo "== [3/5] 准备核心（优先复用 ~/.hapfq 里已有的，缺了再下载）=="
cp rules/*.srs "$STAGE/rules/"
cp target/release/hapfq "$STAGE/hapfq"
strip "$STAGE/hapfq" || true
for f in xray geoip.dat geosite.dat sing-box juicity-client; do
  if [ -f "$HOME/.hapfq/$f" ]; then cp "$HOME/.hapfq/$f" "$STAGE/$f"; echo "复用 ~/.hapfq/$f"; fi
done
if [ ! -f "$STAGE/xray" ]; then
  echo "下载 Xray v26.11.9 ..."
  curl -fL -o "$WORK/xray.zip" "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/$XRAY_ASSET"
  curl -fL -o "$WORK/xray.zip.dgst" "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/$XRAY_ASSET.dgst"
  python3 -c "import hashlib,re,sys; exp=re.search(r'SHA2-256=\s*([0-9a-fA-F]+)', open('$WORK/xray.zip.dgst').read()).group(1).lower(); got=hashlib.sha256(open('$WORK/xray.zip','rb').read()).hexdigest(); print('xray sha256', got); sys.exit(0 if got==exp else 'xray sha256 mismatch')"
  mkdir -p "$WORK/xrayx" && python3 -m zipfile -e "$WORK/xray.zip" "$WORK/xrayx"
  cp "$WORK/xrayx/xray" "$WORK/xrayx/geoip.dat" "$WORK/xrayx/geosite.dat" "$STAGE/"
fi
if [ ! -f "$STAGE/sing-box" ]; then
  echo "下载 sing-box v1.14.9 ..."
  curl -fL -o "$WORK/singbox.tar.gz" "https://github.com/SagerNet/sing-box/releases/download/v1.14.9/$SB_ASSET"
  mkdir -p "$WORK/sbx" && tar -xzf "$WORK/singbox.tar.gz" -C "$WORK/sbx"
  cp "$WORK"/sbx/*/sing-box "$STAGE/"
fi
if [ ! -f "$STAGE/juicity-client" ]; then
  echo "下载 juicity v0.5.0 ..."
  curl -fL -o "$WORK/juicity.zip" "https://github.com/juicity/juicity/releases/download/v0.5.0/$JU_ASSET"
  mkdir -p "$WORK/jux" && python3 -m zipfile -e "$WORK/juicity.zip" "$WORK/jux"
  cp "$WORK/jux/juicity-client" "$STAGE/"
fi
chmod +x "$STAGE/hapfq" "$STAGE/xray" "$STAGE/sing-box" "$STAGE/juicity-client"
ls -la "$STAGE" "$STAGE/rules"

echo "== [4/5] pkgbuild =="
chmod +x packaging/macos/scripts/postinstall packaging/macos/uninstall.sh
PKGROOT="$WORK/pkgroot"
mkdir -p "$PKGROOT/usr/local/hapfq"
# cp -X 不复制扩展属性：com.apple.provenance 等属性 xattr 删不掉，pkgbuild 写入时会报 write: Permission denied
cp -R -X "$STAGE"/* "$PKGROOT/usr/local/hapfq/"
cp -X packaging/macos/uninstall.sh "$PKGROOT/usr/local/hapfq/"
echo "$VERSION" > "$PKGROOT/usr/local/hapfq/VERSION"
chmod +x "$PKGROOT/usr/local/hapfq/uninstall.sh"
# 去掉隔离等扩展属性，避免 pkgbuild 写属性时报 write: Permission denied
xattr -cr "$PKGROOT" 2>/dev/null || true
SCRIPTS="$WORK/scripts"
mkdir -p "$SCRIPTS"
cp -X packaging/macos/scripts/postinstall "$SCRIPTS/"
chmod +x "$SCRIPTS/postinstall"
PKG="$OUT_DIR/HapFQ-$VERSION-macos-$PKG_ARCH.pkg"
pkgbuild --root "$PKGROOT" --scripts "$SCRIPTS" \
  --identifier com.hapfq --version "$VERSION" \
  --install-location / "$PKG"

echo "== [5/5] 完成 =="
ls -la "$PKG"
echo "安装包在源码目录外：$PKG"
echo "双击安装包即可（未签名需右键打开放行）；安装脚本会自动停 TUN、拉起守护并打开页面。"
echo "装完核对： curl -s http://127.0.0.1:2017/api/version"
