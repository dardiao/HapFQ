# HapFQ 拉起守护（安装器 [Run] 与更新任务补拉共用）
# 在线更新时 setup.exe 由 SYSTEM 的更新任务启动，安装器直接 wscript 拉起的守护
# 同为 SYSTEM 身份：USERPROFILE 指向系统账户 profile，数据目录与 HKCU 系统代理
# 全错位（页面像数据丢失）。所以 SYSTEM 身份时必须经 HapFQLaunch 任务
# （交互用户、最低权限）在用户会话拉起；普通用户/管理员身份则直接拉起。
# 安装链硬化（2.6.0）：拉起后按 VERSION 校验新守护真起来（60s 窗口、最多 3 次
# 触发重试），每轮结果写 %ProgramData%\HapFQ\install-launch.log；
# 最终未起来以退出码 1 明示失败，不再触发完就报成功。
$ErrorActionPreference = 'SilentlyContinue'
$app = Split-Path -Parent $MyInvocation.MyCommand.Path
$vbs = Join-Path $app 'run-hidden.vbs'
$logDir = Join-Path $env:ProgramData 'HapFQ'
$logFile = Join-Path $logDir 'install-launch.log'

function Write-LaunchLog($msg) {
  try {
    New-Item -ItemType Directory -Force -Path $logDir | Out-Null
    Add-Content -Path $logFile -Value ("{0} {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg) -Encoding UTF8
  } catch {}
}

function Get-ProbePorts {
  # 探活顺序 [设置口,1949] 去重：设置口读守护落盘的 ui-port.txt（纯数字才认）
  $ports = @()
  $candidates = @((Join-Path $env:USERPROFILE '.hapfq\ui-port.txt'))
  # SYSTEM 身份时 USERPROFILE 指向系统账户 profile，设置口文件不在那里：
  # 再按 explorer 属主 SID 查 ProfileList 找交互用户 profile 兜底
  try {
    $exp = Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" -OperationTimeoutSec 15 | Select-Object -First 1
    if ($exp) {
      $sid = (Invoke-CimMethod -InputObject $exp -MethodName GetOwnerSid).Sid
      if ($sid) {
        $profilePath = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid" -Name ProfileImagePath -ErrorAction SilentlyContinue).ProfileImagePath
        if ($profilePath) { $candidates += (Join-Path $profilePath '.hapfq\ui-port.txt') }
      }
    }
  } catch {}
  foreach ($uiPortFile in $candidates) {
    if (Test-Path $uiPortFile) {
      $raw = (Get-Content $uiPortFile -Raw -ErrorAction SilentlyContinue)
      if ($raw -and $raw.Trim() -match '^\d+$') {
        $setPort = [int]$raw.Trim()
        if ($setPort -ge 1 -and $setPort -le 65535) { $ports += $setPort; break }
      }
    }
  }
  foreach ($p in @(1949)) { if ($ports -notcontains $p) { $ports += $p } }
  return $ports
}

function Get-DaemonVersion {
  # curl.exe 优先并绕系统代理（安装期系统代理可能指向死端口）；无 curl 回退 Invoke-WebRequest
  # 页面口按探活顺序逐个试（设置口优先，默认 1949 兜底）
  $curl = Get-Command curl.exe -ErrorAction SilentlyContinue
  foreach ($port in (Get-ProbePorts)) {
    if ($curl) {
      $out = & curl.exe --noproxy '*' -s --max-time 2 "http://127.0.0.1:$port/api/version" 2>$null
      if ($out) { return ($out -join '') }
    } else {
      try {
        $r = Invoke-WebRequest -Uri "http://127.0.0.1:$port/api/version" -UseBasicParsing -TimeoutSec 2
        return $r.Content
      } catch {}
    }
  }
  return $null
}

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
function Invoke-DaemonTrigger {
  $me = [System.Security.Principal.WindowsIdentity]::GetCurrent()
  $isSystem = ($me.User.Value -eq 'S-1-5-18')
  if (-not $isSystem) {
    Start-Process wscript.exe -ArgumentList ('"' + $vbs + '"')
    return $true
  }
  # SYSTEM：触发用户会话任务；任务缺失或触发失败时现场建任务再触发
  try { if ((Invoke-NativeTimeout 'schtasks.exe' @('/Run','/TN','HapFQLaunch') 15) -eq 0) { return $true } } catch {}
  $owner = $null
  $exp = Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" -OperationTimeoutSec 15 | Select-Object -First 1
  if ($exp) {
    $o = Invoke-CimMethod -InputObject $exp -MethodName GetOwner
    if ($o.User) { $owner = if ($o.Domain) { "$($o.Domain)\$($o.User)" } else { $o.User } }
  }
  if (-not $owner) { return $false }
  $dir = Join-Path $env:ProgramData 'HapFQ'
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  $wscript = Join-Path $env:SystemRoot 'System32\wscript.exe'
  $wEsc = [System.Security.SecurityElement]::Escape($wscript)
  $vEsc = [System.Security.SecurityElement]::Escape($vbs)
  $uEsc = [System.Security.SecurityElement]::Escape($owner)
  $xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<RegistrationInfo><Description>HapFQ daemon launch in user session</Description><SecurityDescriptor>D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;AU)</SecurityDescriptor></RegistrationInfo>
<Triggers><TimeTrigger><StartBoundary>2099-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers>
<Principals><Principal id="Author"><UserId>$uEsc</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowHardTerminate>true</AllowHardTerminate><StartWhenAvailable>false</StartWhenAvailable><RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><Hidden>false</Hidden><ExecutionTimeLimit>PT1M</ExecutionTimeLimit><Priority>7</Priority></Settings>
<Actions Context="Author"><Exec><Command>$wEsc</Command><Arguments>"$vEsc"</Arguments></Exec></Actions>
</Task>
"@
  Set-Content -Path (Join-Path $dir 'launch-task.xml') -Value $xml -Encoding Unicode
  try {
    if ((Invoke-NativeTimeout 'schtasks.exe' @('/Create','/TN','HapFQLaunch','/XML',('"' + (Join-Path $dir 'launch-task.xml') + '"'),'/F') 15) -ne 0) { return $false }
    return ((Invoke-NativeTimeout 'schtasks.exe' @('/Run','/TN','HapFQLaunch') 15) -eq 0)
  } catch { return $false }
}

$expected = ''
try { $expected = (Get-Content (Join-Path $app 'VERSION') -Raw).Trim() } catch {}
Write-LaunchLog "launch-daemon start (expected version: $expected)"
$triggers = 0
$deadline = (Get-Date).AddSeconds(60)
$nextTrigger = Get-Date
while ((Get-Date) -lt $deadline) {
  if ((Get-Date) -ge $nextTrigger -and $triggers -lt 3) {
    $triggers++
    $ok = Invoke-DaemonTrigger
    Write-LaunchLog "trigger $triggers result: $ok"
    $nextTrigger = (Get-Date).AddSeconds(20)
  }
  $resp = Get-DaemonVersion
  if ($resp) {
    if ($expected -eq '' -or $resp.Contains('"version":"' + $expected + '"')) {
      Write-LaunchLog "daemon $expected up (triggers: $triggers)"
      exit 0
    }
  }
  Start-Sleep -Seconds 1
}
Write-LaunchLog "FAIL: daemon $expected not up after 60s (triggers: $triggers)"
exit 1
