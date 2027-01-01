#!/bin/sh
# 生成 HapFQ.app 入口壳（3.0.0-rc.1）：/Applications 下的最小启动器，
# Spotlight/Launchpad 可见；双击 = /usr/local/hapfq/hapfq open
# （守护未跑先拉起守护与托盘，再用系统浏览器打开页面；LSUIElement 不进 Dock）。
# .app 只是入口壳，不改变 launchd 守护形态。
# 用法：sh packaging/macos/make-app.sh <pkgroot> <version>（在仓库根目录执行）
set -e
PKGROOT="$1"
VERSION="$2"
if [ -z "$PKGROOT" ] || [ -z "$VERSION" ]; then
  echo "用法: sh packaging/macos/make-app.sh <pkgroot> <version>" >&2
  exit 1
fi
APPBUNDLE="$PKGROOT/Applications/HapFQ.app"
# CFBundleVersion 须为纯数字点分（LaunchServices 版本比较）：
# 剥掉 -rc.N 等预发布后缀，完整版本留 CFBundleShortVersionString
BUNDLE_VERSION=$(printf '%s' "$VERSION" | sed 's/-.*//')
mkdir -p "$APPBUNDLE/Contents/MacOS" "$APPBUNDLE/Contents/Resources"
cat > "$APPBUNDLE/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>HapFQ</string>
<key>CFBundleDisplayName</key><string>HapFQ</string>
<key>CFBundleIdentifier</key><string>com.hapfq.app</string>
<key>CFBundleVersion</key><string>$BUNDLE_VERSION</string>
<key>CFBundleShortVersionString</key><string>$VERSION</string>
<key>CFBundleExecutable</key><string>hapfq-launcher</string>
<key>CFBundleIconFile</key><string>HapFQ</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>LSUIElement</key><true/>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
# 启动器：真 Mach-O stub（rc.4）。脚本型 CFBundleExecutable 会被
# macOS 显示为黑色「exec」通用图标（rc.1 真机：Dock 出现 exec
# 图标）；stub 编译为原生二进制后图标走 HapFQ.icns。stub 只做
# 一件事：execv /usr/local/hapfq/hapfq open（守护未跑先拉起，
# 再用系统浏览器打开页面），exec 后进程即 hapfq open
# 短命进程，LSUIElement 后台型不在 Dock 留图标。cc 不可用或
# 编译失败回退脚本启动器并警告（功能不变，仅图标退化）
LAUNCHER="$APPBUNDLE/Contents/MacOS/hapfq-launcher"
STUB_TMP=$(mktemp -d /tmp/hapfq-stub.XXXXXX)
cat > "$STUB_TMP/launcher.c" <<'STUB'
#include <unistd.h>
int main(void) {
    char *const argv[] = {"/usr/local/hapfq/hapfq", "open", (char *)0};
    execv(argv[0], argv);
    return 1;
}
STUB
if command -v cc >/dev/null 2>&1 \
  && cc -O2 -mmacosx-version-min=11.0 -o "$LAUNCHER" "$STUB_TMP/launcher.c" 2>/dev/null; then
  echo "HapFQ.app 启动器已编译为 Mach-O stub"
else
  echo "WARN: cc 不可用或 stub 编译失败，回退脚本启动器（Dock 可能显示 exec 通用图标）"
  printf '#!/bin/sh\nexec /usr/local/hapfq/hapfq open\n' > "$LAUNCHER"
fi
chmod +x "$LAUNCHER"
rm -rf "$STUB_TMP"
# 图标：1024px 圆角透明源图（assets/app-icon-1024.png，FQ 纵向
# 渐变定版）经 sips+iconutil 生成 .icns；生成失败只警告（.app
# 退化为通用图标），不阻断打包
ICON_TMP=$(mktemp -d /tmp/hapfq-icon.XXXXXX)
ICONSET="$ICON_TMP/HapFQ.iconset"
mkdir -p "$ICONSET"
ICON_SRC="assets/app-icon-1024.png"
ICON_OK=""
if sips -z 16 16 "$ICON_SRC" --out "$ICONSET/icon_16x16.png" >/dev/null 2>&1 \
  && sips -z 32 32 "$ICON_SRC" --out "$ICONSET/icon_16x16@2x.png" >/dev/null 2>&1 \
  && sips -z 32 32 "$ICON_SRC" --out "$ICONSET/icon_32x32.png" >/dev/null 2>&1 \
  && sips -z 64 64 "$ICON_SRC" --out "$ICONSET/icon_32x32@2x.png" >/dev/null 2>&1 \
  && sips -z 128 128 "$ICON_SRC" --out "$ICONSET/icon_128x128.png" >/dev/null 2>&1 \
  && sips -z 256 256 "$ICON_SRC" --out "$ICONSET/icon_128x128@2x.png" >/dev/null 2>&1 \
  && sips -z 256 256 "$ICON_SRC" --out "$ICONSET/icon_256x256.png" >/dev/null 2>&1 \
  && sips -z 512 512 "$ICON_SRC" --out "$ICONSET/icon_256x256@2x.png" >/dev/null 2>&1 \
  && sips -z 512 512 "$ICON_SRC" --out "$ICONSET/icon_512x512.png" >/dev/null 2>&1 \
  && sips -z 1024 1024 "$ICON_SRC" --out "$ICONSET/icon_512x512@2x.png" >/dev/null 2>&1 \
  && iconutil -c icns "$ICONSET" -o "$APPBUNDLE/Contents/Resources/HapFQ.icns" >/dev/null 2>&1; then
  ICON_OK=1
  echo "HapFQ.app 图标已生成"
else
  echo "WARN: HapFQ.icns 生成失败，.app 将显示通用图标（不阻断打包）"
fi
rm -rf "$ICON_TMP"
echo "HapFQ.app 入口壳已生成: $APPBUNDLE"
