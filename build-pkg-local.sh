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
# Xray 钉值（三平台资产 SHA-256，取自官方 v26.11.9 release 的 .dgst 实查；
# 与 release.yml 的 XRAY_SHA256_* 及 deploy-mac.sh 的 XRAY_VER 须一致，CI 有一致性断言）
XRAY_VER=v26.11.9
XRAY_VER_NUM=${XRAY_VER#v}
XRAY_SHA_MACOS_ARM64=233f0c66681cd0726f81a6b2b6ed6a5710869e312047b522e46ed53035bebd26
XRAY_SHA_MACOS_X64=488963e676e06f5e48547f9dd38116aaca8de4234959b4272ae8f284e658dfd0
XRAY_SHA_WINDOWS_X64=1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d
ARCH=$(uname -m)
case "$ARCH" in
  arm64)  XRAY_ASSET=Xray-macos-arm64-v8a.zip; XRAY_SHA=$XRAY_SHA_MACOS_ARM64; SB_ASSET=sing-box-1.14.9-darwin-arm64.tar.gz; SB_SHA=eabde74438348b7e4566515eb76a7b575578fd38578189ecbd98586e50c462b5; SB_BIN_SHA=6024a94629970495a6ccbb610b30ea5a68a0f6bf491143ae4003a2f2ab384c97; JU_ASSET=juicity-macos-arm64.zip; JU_SHA=75f5a5ff8cdfd6872fa63479e6bc1ec517fb6ddbe807c39e7657abb4e20f0595; JU_BIN_SHA=f2491065881fb2492d39f31019a919abcf9036b09912e8c15345225bb9dfc464; PKG_ARCH=arm64 ;;
  x86_64) XRAY_ASSET=Xray-macos-64.zip;       XRAY_SHA=$XRAY_SHA_MACOS_X64;   SB_ASSET=sing-box-1.14.9-darwin-amd64.tar.gz; SB_SHA=fd04b6a862e146e63d0669d2f94d390e128023a6a0290f25a16f243457d1a4c6; SB_BIN_SHA=52bbe8e93d079bb4209559a187b7500d9637b2ffd0be523e51dce99b351bfefb; JU_ASSET=juicity-macos-x86_64.zip; JU_SHA=0b97edf3f790ecc26e123156c54fc874a764f79f101a642e13455a0416019f8a; JU_BIN_SHA=85716c070c1a1d7061edddff7e94e109e77ea8e3acf2bbe6da288e4c8077fe53; PKG_ARCH=x86_64 ;;
  *) echo "不支持的架构: $ARCH"; exit 1 ;;
esac
# 钉值校验（与 main.rs SINGBOX_SHA256/JUICITY_SHA256 同步，升级核心版本时三处一起改）
verify_sha() { # verify_sha <文件> <期望哈希> <名称>
  python3 -c "import hashlib,sys; got=hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest(); print(sys.argv[3], 'sha256', got); sys.exit(0 if got==sys.argv[2] else sys.argv[3]+' sha256 mismatch')" "$1" "$2" "$3"
}
echo "== HapFQ $VERSION 本地打包 ($PKG_ARCH) =="

WORK=$(mktemp -d /tmp/hapfq-pkg.XXXXXX)
trap 'rm -rf "$WORK"' EXIT
STAGE="$WORK/stage"
mkdir -p "$STAGE/rules"

echo "== [1/5] cargo test =="
cargo test

echo "== [2/5] cargo build --release =="
cargo build --release

echo "== [3/5] 准备核心（复用顺序：~/.hapfq -> /usr/local/hapfq 已装 payload -> 下载）=="
cp rules/*.srs "$STAGE/rules/"
cp target/release/hapfq "$STAGE/hapfq"
strip "$STAGE/hapfq" || true
for f in xray geoip.dat geosite.dat sing-box juicity-client; do
  if [ -f "$HOME/.hapfq/$f" ]; then
    cp "$HOME/.hapfq/$f" "$STAGE/$f"; echo "复用 ~/.hapfq/$f"
  elif [ -f "/usr/local/hapfq/$f" ]; then
    cp "/usr/local/hapfq/$f" "$STAGE/$f"; echo "复用 /usr/local/hapfq/$f（已装 payload）"
  fi
done
# 复用核心先校验再用（复用文件可能是旧版本/错架构/被换过的文件）：
# sing-box/juicity 复用二进制 sha256 须等于二进制钉值（SB_BIN_SHA/JU_BIN_SHA，
# 由官方归档解压实测；SB_SHA/JU_SHA 是归档钉值，下载分支用）；xray 复用二进制
# 跑 version 首行须含钉值版本。任一不过 -> 删掉 stage 里的复用件改走下载分支并打印原因。
if [ -f "$STAGE/sing-box" ]; then
  if ! verify_sha "$STAGE/sing-box" "$SB_BIN_SHA" "sing-box（复用）"; then
    echo "复用 sing-box 校验不通过（与钉值不符），改走下载分支"
    rm -f "$STAGE/sing-box"
  fi
fi
if [ -f "$STAGE/juicity-client" ]; then
  if ! verify_sha "$STAGE/juicity-client" "$JU_BIN_SHA" "juicity-client（复用）"; then
    echo "复用 juicity-client 校验不通过（与钉值不符），改走下载分支"
    rm -f "$STAGE/juicity-client"
  fi
fi
if [ -f "$STAGE/xray" ]; then
  chmod +x "$STAGE/xray" 2>/dev/null || true
  XRAY_FIRST=$("$STAGE/xray" version 2>/dev/null | head -n 1 || echo "")
  case "$XRAY_FIRST" in
    *"$XRAY_VER_NUM"*) echo "复用 xray 版本校验通过：$XRAY_FIRST" ;;
    *)
      echo "复用 xray 版本校验不通过（首行：${XRAY_FIRST:-无输出}，期望含 $XRAY_VER_NUM），改走下载分支"
      rm -f "$STAGE/xray" "$STAGE/geoip.dat" "$STAGE/geosite.dat"
      ;;
  esac
fi
if [ -f "$STAGE/xray" ]; then
  if [ ! -f "$STAGE/geoip.dat" ] || [ ! -f "$STAGE/geosite.dat" ]; then
    echo "复用 xray 缺 geoip/geosite 数据，改走下载分支"
    rm -f "$STAGE/xray" "$STAGE/geoip.dat" "$STAGE/geosite.dat"
  fi
fi
# 下载统一走 HTTP/1.1 + 重试：GitHub 直连偶发 HTTP/2 PROTOCOL_ERROR 中途断流（2026-12-17 真机实证）
fetch() { # fetch <url> <dest> <名称> <手动放置路径提示>
  if curl -fL --http1.1 --retry 3 --retry-delay 2 -o "$2" "$1"; then return 0; fi
  echo "下载 $3 失败：$1" >&2
  echo "兜底：手动下载该文件放到 $4 后重跑本脚本（脚本会优先复用）；或打开 HapFQ 核心/TUN 后重试。" >&2
  return 1
}
if [ ! -f "$STAGE/xray" ]; then
  echo "下载 Xray $XRAY_VER ..."
  fetch "https://github.com/XTLS/Xray-core/releases/download/$XRAY_VER/$XRAY_ASSET" "$WORK/xray.zip" "Xray" "~/.hapfq/xray（及 geoip.dat/geosite.dat）"
  # 校验以仓库钉值 XRAY_SHA 为判据；.dgst 仅作参考打印，不再作判据
  # （.dgst 与包同源同站下载，被换包时 .dgst 也会被换，钉值才是信任锚）
  fetch "https://github.com/XTLS/Xray-core/releases/download/$XRAY_VER/$XRAY_ASSET.dgst" "$WORK/xray.zip.dgst" "Xray 校验文件（参考）" "~/.hapfq/xray（及 geoip.dat/geosite.dat）" || echo "（.dgst 参考文件下载失败，忽略，校验以钉值为准）"
  if [ -f "$WORK/xray.zip.dgst" ]; then
    python3 -c "import re,sys; m=re.search(r'SHA2-256=\s*([0-9a-fA-F]+)', open('$WORK/xray.zip.dgst').read()); print('xray .dgst 参考 sha256', m.group(1).lower() if m else '（解析不到）')"
  fi
  verify_sha "$WORK/xray.zip" "$XRAY_SHA" "xray"
  mkdir -p "$WORK/xrayx" && python3 -m zipfile -e "$WORK/xray.zip" "$WORK/xrayx"
  cp "$WORK/xrayx/xray" "$WORK/xrayx/geoip.dat" "$WORK/xrayx/geosite.dat" "$STAGE/"
fi
if [ ! -f "$STAGE/sing-box" ]; then
  echo "下载 sing-box v1.14.9 ..."
  fetch "https://github.com/SagerNet/sing-box/releases/download/v1.14.9/$SB_ASSET" "$WORK/singbox.tar.gz" "sing-box" "~/.hapfq/sing-box"
  verify_sha "$WORK/singbox.tar.gz" "$SB_SHA" "sing-box"
  mkdir -p "$WORK/sbx"
  if ! tar -xzf "$WORK/singbox.tar.gz" -C "$WORK/sbx"; then
    echo "sing-box 压缩包解压失败（下载可能不完整）：手动下载 https://github.com/SagerNet/sing-box/releases/download/v1.14.9/$SB_ASSET 解压后把 sing-box 放到 ~/.hapfq/sing-box 再重跑本脚本。" >&2
    exit 1
  fi
  cp "$WORK"/sbx/*/sing-box "$STAGE/"
fi
if [ ! -f "$STAGE/juicity-client" ]; then
  echo "下载 juicity v0.5.0 ..."
  JU_URL="https://github.com/juicity/juicity/releases/download/v0.5.0/$JU_ASSET"
  # 断点续传：中途断流后重试从断点接着下；续传文件靠解压校验，坏了删掉全量重下一次
  if ! curl -fL --http1.1 --retry 3 --retry-delay 2 -C - -o "$WORK/juicity.zip" "$JU_URL"; then
    echo "下载 juicity 失败：$JU_URL" >&2
    echo "兜底：手动下载该文件解压后把 juicity-client 放到 ~/.hapfq/juicity-client 再重跑本脚本；或打开 HapFQ 核心/TUN 后重试。" >&2
    exit 1
  fi
  mkdir -p "$WORK/jux"
  if ! verify_sha "$WORK/juicity.zip" "$JU_SHA" "juicity"; then
    echo "juicity 压缩包校验不通过（续传文件可能损坏），删除后全量重下一次 ..."
    rm -f "$WORK/juicity.zip"; rm -rf "$WORK/jux"; mkdir -p "$WORK/jux"
    fetch "$JU_URL" "$WORK/juicity.zip" "juicity" "~/.hapfq/juicity-client"
    verify_sha "$WORK/juicity.zip" "$JU_SHA" "juicity"
  fi
  python3 -m zipfile -e "$WORK/juicity.zip" "$WORK/jux"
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
# HapFQ.app 入口壳（Spotlight/Launchpad 可见，双击开窗；与 CI 共用同一脚本）
sh packaging/macos/make-app.sh "$PKGROOT" "$VERSION"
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
echo "装完核对： curl -s http://127.0.0.1:1949/api/version （页面口默认 1949；3.0.25 首次启动会把存档四口一次性强制重置为 1949 系）"
