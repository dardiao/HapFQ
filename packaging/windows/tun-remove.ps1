# HapFQ TUN 卸载：停任务、杀残留进程、删计划任务与 ProgramData 的 TUN 文件（保留用户数据 .hapfq）
$ErrorActionPreference = 'SilentlyContinue'
# 外部命令带超时（3.0.32，与 tun-setup.ps1 同口径）：schtasks/taskkill 卡死
# 不挂死卸载/拉起；Start-Process 拉起后立即缓存 Handle（PS 5.1 退出码坑）。
function Invoke-NativeTimeout {
  param([string]$File, [string[]]$Arguments, [int]$TimeoutSec = 30)
  $outFile = Join-Path $env:TEMP ("hapfq-native-" + [guid]::NewGuid().ToString('N') + '.log')
  try {
    $p = Start-Process -FilePath $File -ArgumentList $Arguments -PassThru -WindowStyle Hidden -RedirectStandardOutput $outFile -RedirectStandardError "$outFile.err"
    $null = $p.Handle
    if (-not $p.WaitForExit($TimeoutSec * 1000)) {
      try { $p.Kill() } catch {}
      throw "$File timed out after ${TimeoutSec}s"
    }
    $p.WaitForExit()
    return $p.ExitCode
  } finally {
    Remove-Item $outFile, "$outFile.err" -Force -ErrorAction SilentlyContinue
  }
}
try { Invoke-NativeTimeout 'schtasks.exe' @('/End','/TN','HapFQTun') 15 | Out-Null } catch {}
try { Invoke-NativeTimeout 'taskkill.exe' @('/IM','hapfq-sing-box.exe','/T','/F') 15 | Out-Null } catch {}
# sing-box/xray 按 ExecutablePath 限定终止（脚本目录即 {app}，另加 ProgramData\HapFQ）：
# 按镜像名全杀会误杀其他代理软件（如 v2rayN）的同名核心；hapfq.exe/hapfq-sing-box.exe
# 是 HapFQ 专有镜像名保留 taskkill（/T 连带清掉守护拉起的数据目录核心子进程）
$scriptDir = $PSScriptRoot
if (-not $scriptDir) { $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
$coreDirs = @("$scriptDir\", (Join-Path $env:ProgramData 'HapFQ\'))
Get-CimInstance Win32_Process -OperationTimeoutSec 15 | Where-Object { $p = $_; @('sing-box.exe', 'xray.exe') -contains $p.Name -and $p.ExecutablePath -and (@($coreDirs | Where-Object { $p.ExecutablePath.StartsWith($_, [System.StringComparison]::OrdinalIgnoreCase) }).Count -gt 0) } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
try { Invoke-NativeTimeout 'taskkill.exe' @('/IM','hapfq.exe','/T','/F') 15 | Out-Null } catch {}
try { Invoke-NativeTimeout 'schtasks.exe' @('/Delete','/TN','HapFQTun','/F') 15 | Out-Null } catch {}
try { Invoke-NativeTimeout 'schtasks.exe' @('/End','/TN','HapFQUpdate') 15 | Out-Null } catch {}
try { Invoke-NativeTimeout 'schtasks.exe' @('/Delete','/TN','HapFQUpdate','/F') 15 | Out-Null } catch {}
try { Invoke-NativeTimeout 'schtasks.exe' @('/Delete','/TN','HapFQLaunch','/F') 15 | Out-Null } catch {}
# 系统代理若指向 HapFQ 端口必须关闭，否则卸载后浏览器指向已删除的代理、全机断网；
# 只关指向 HapFQ 实际端口的（守护落盘的 ports.txt，读不到回退默认三端口），别家本地代理不动
$inet = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$server = (Get-ItemProperty -Path $inet -Name ProxyServer -ErrorAction SilentlyContinue).ProxyServer
$hapPorts = @('19490', '19491', '19492')
$portsFile = Join-Path $env:USERPROFILE '.hapfq\ports.txt'
if (Test-Path $portsFile) {
  $fromFile = @(Get-Content $portsFile | Where-Object { $_ -match '^\d+$' })
  if ($fromFile.Count -gt 0) { $hapPorts = $fromFile }
}
$portPattern = '127\.0\.0\.1:(' + ($hapPorts -join '|') + ')(?!\d)'
if ($server -match $portPattern) {
  Set-ItemProperty -Path $inet -Name ProxyEnable -Value 0
  Add-Type -Namespace WinINet -Name Native -MemberDefinition '[DllImport("wininet.dll")] public static extern bool InternetSetOption(IntPtr h, int o, IntPtr b, int l);'
  [WinINet.Native]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0) | Out-Null
  [WinINet.Native]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0) | Out-Null
}
$dir = Join-Path $env:ProgramData 'HapFQ'
Remove-Item (Join-Path $dir 'hapfq-sing-box.exe') -Force
Remove-Item (Join-Path $dir 'wintun.dll') -Force
Remove-Item (Join-Path $dir 'tun.json') -Force
Remove-Item (Join-Path $dir 'tun-state.json') -Force
Remove-Item (Join-Path $dir 'tun-stop') -Force
Remove-Item (Join-Path $dir 'task.xml') -Force
Remove-Item (Join-Path $dir 'update-task.xml') -Force
Remove-Item (Join-Path $dir 'launch-task.xml') -Force
Remove-Item (Join-Path $dir 'update-task.txt') -Force
# 更新失败证据保全：删请求前若状态为 failed，把状态与安装日志尾 100 行拷到
# %USERPROFILE%\.hapfq\update-failure-evidence\<时间戳>\（卸载/重装后仍可取证）；
# update-state.json 本身不再删除（重装后守护/人工可据此判定上次更新结果）
$stateFile = Join-Path $dir 'update-state.json'
$stateFailed = $false
if (Test-Path $stateFile) {
  try {
    $st = Get-Content $stateFile -Raw | ConvertFrom-Json
    if ($st.state -eq 'failed') { $stateFailed = $true }
  } catch {}
}
if ($stateFailed) {
  $evidenceDir = Join-Path $env:USERPROFILE ('.hapfq\update-failure-evidence\' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
  New-Item -ItemType Directory -Force -Path $evidenceDir | Out-Null
  Copy-Item $stateFile (Join-Path $evidenceDir 'update-state.json') -Force
  $installLog = Join-Path $dir 'update-install.log'
  if (Test-Path $installLog) {
    Get-Content $installLog -Tail 100 | Set-Content -Path (Join-Path $evidenceDir 'update-install.log') -Encoding UTF8
  }
}
Remove-Item (Join-Path $dir 'update-request.json') -Force
Remove-Item (Join-Path $dir 'helper-version.txt') -Force
Write-Output 'REMOVE_OK'
