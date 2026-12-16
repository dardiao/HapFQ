# HapFQ 安装后打开页面：先等守护监听 2017（启动对账要几秒），直接开 URL 会撞上连接被拒绝
$ErrorActionPreference = 'SilentlyContinue'
for ($i = 0; $i -lt 60; $i++) {
  try {
    $r = Invoke-WebRequest -Uri 'http://127.0.0.1:2017/' -UseBasicParsing -TimeoutSec 2
    if ($r.StatusCode -eq 200) { break }
  } catch { Start-Sleep -Milliseconds 500 }
}
Start-Process 'http://127.0.0.1:2017'
