# HapFQ 安装后打开应用窗口：先等守护按 VERSION 应答（启动对账要几秒），
# 再走 hapfq.exe open 显示应用窗口（页面只在应用窗口打开，浏览器直开
# 地址只见提示页；窗口创建失败时 hapfq open 内回退浏览器）。等不到也
# 照开（open 自带拉守护与等待），结果写日志留证。
$ErrorActionPreference = 'SilentlyContinue'
$app = Split-Path -Parent $MyInvocation.MyCommand.Path
$logFile = Join-Path (Join-Path $env:ProgramData 'HapFQ') 'install-launch.log'
$expected = ''
try { $expected = (Get-Content (Join-Path $app 'VERSION') -Raw).Trim() } catch {}
$up = $false
# 探活顺序 [设置口,1949] 去重：设置口读守护落盘的 ui-port.txt（纯数字才认）
$probePorts = @()
$uiPortFile = Join-Path $env:USERPROFILE '.hapfq\ui-port.txt'
if (Test-Path $uiPortFile) {
  $raw = (Get-Content $uiPortFile -Raw -ErrorAction SilentlyContinue)
  if ($raw -and $raw.Trim() -match '^\d+$') {
    $setPort = [int]$raw.Trim()
    if ($setPort -ge 1 -and $setPort -le 65535) { $probePorts += $setPort }
  }
}
foreach ($p in @(1949)) { if ($probePorts -notcontains $p) { $probePorts += $p } }
$port = $probePorts[0]
for ($i = 0; $i -lt 60; $i++) {
  $resp = $null
  $curl = Get-Command curl.exe -ErrorAction SilentlyContinue
  foreach ($p in $probePorts) {
    if ($curl) {
      $out = & curl.exe --noproxy '*' -s --max-time 2 "http://127.0.0.1:$p/api/version" 2>$null
      if ($out) { $resp = ($out -join ''); $port = $p; break }
    } else {
      try {
        $r = Invoke-WebRequest -Uri "http://127.0.0.1:$p/api/version" -UseBasicParsing -TimeoutSec 2
        $resp = $r.Content; $port = $p; break
      } catch {}
    }
  }
  if ($resp -and ($expected -eq '' -or $resp.Contains('"version":"' + $expected + '"'))) { $up = $true; break }
  Start-Sleep -Seconds 1
}
try {
  Add-Content -Path $logFile -Value ("{0} open-page: daemon up={1} expected={2}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $up, $expected) -Encoding UTF8
} catch {}
Start-Process -FilePath (Join-Path $app 'hapfq.exe') -ArgumentList 'open' -WindowStyle Hidden
