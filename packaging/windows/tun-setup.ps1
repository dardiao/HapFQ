# HapFQ TUN 安装：建 ProgramData 目录、复制 sing-box/wintun、创建计划任务 HapFQTun
# 任务用 XML 创建：schtasks /TR 引号与 /SD 日期格式受区域设置影响（中文系统可能被拒），
# XML 的 ISO 日期无此问题；ExecutionTimeLimit PT0S 取消默认 72 小时上限（tun-run 常驻）
$ErrorActionPreference = 'Stop'
try { Start-Transcript -Path (Join-Path $env:ProgramData 'HapFQ\tun-setup.log') -Force | Out-Null } catch {}
$app = Split-Path -Parent $MyInvocation.MyCommand.Path
$dir = Join-Path $env:ProgramData 'HapFQ'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Copy-Item (Join-Path $app 'sing-box.exe') (Join-Path $dir 'hapfq-sing-box.exe') -Force
Copy-Item (Join-Path $app 'wintun.dll') (Join-Path $dir 'wintun.dll') -Force
$version = (Get-Content (Join-Path $app 'VERSION') -Raw).Trim()
# ACL 收紧：ProgramData\HapFQ 里有 SYSTEM 任务读的 TUN 配置与更新请求，
# BUILTIN\Users 可写等于任意本地用户可塞配置/请求。收紧为 SYSTEM/Administrators
# 完全控制 + 当前交互用户 Modify（守护以交互用户写 tun.json/gateway.json/更新请求）。
# 交互用户 SID 解析失败时保留原 ACL（Users Modify）并写日志警告，不阻断安装。
$aclTightened = $false
try {
  $interactiveUser = (Get-CimInstance Win32_ComputerSystem).UserName
  if (-not $interactiveUser) { throw 'no interactive user' }
  $userSid = (New-Object System.Security.Principal.NTAccount($interactiveUser)).Translate([System.Security.Principal.SecurityIdentifier]).Value
  icacls $dir /inheritance:r | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "icacls inheritance failed: $LASTEXITCODE" }
  icacls $dir /remove:g 'BUILTIN\Users' | Out-Null
  icacls $dir /remove:g 'NT AUTHORITY\Authenticated Users' | Out-Null
  icacls $dir /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*$userSid:(OI)(CI)M" | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "icacls grant failed: $LASTEXITCODE" }
  $aclTightened = $true
} catch {
  $aclWarn = "ACL tighten failed, keeping original ACL: $_"
  Write-Warning $aclWarn
  try { Add-Content -Path (Join-Path $dir 'tun-setup.log') -Value ("{0} {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $aclWarn) -Encoding UTF8 } catch {}
}
if (-not $aclTightened) {
  icacls $dir /grant 'Users:(OI)(CI)M' | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "icacls failed: $LASTEXITCODE" }
}
$exeEsc = [System.Security.SecurityElement]::Escape((Join-Path $app 'hapfq.exe'))
$workEsc = [System.Security.SecurityElement]::Escape($app)
$xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<RegistrationInfo><Description>HapFQ TUN helper</Description><SecurityDescriptor>D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;AU)</SecurityDescriptor></RegistrationInfo>
<Triggers><TimeTrigger><StartBoundary>2099-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers>
<Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowHardTerminate>true</AllowHardTerminate><StartWhenAvailable>false</StartWhenAvailable><RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><Hidden>false</Hidden><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>7</Priority></Settings>
<Actions Context="Author"><Exec><Command>$exeEsc</Command><Arguments>tun-run</Arguments><WorkingDirectory>$workEsc</WorkingDirectory></Exec></Actions>
</Task>
"@
Set-Content -Path (Join-Path $dir 'task.xml') -Value $xml -Encoding Unicode
schtasks /Create /TN HapFQTun /XML (Join-Path $dir 'task.xml') /F | Out-Null
if ($LASTEXITCODE -ne 0) { throw "schtasks create failed: $LASTEXITCODE" }
# 在线更新任务 HapFQUpdate：SYSTEM 运行 hapfq.exe update-run 静默装新版 setup.exe，
# 同安全描述符（AU 可运行）；守护靠 update-task.txt 标记判定通道可用
$uxml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<RegistrationInfo><Description>HapFQ self update</Description><SecurityDescriptor>D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;AU)</SecurityDescriptor></RegistrationInfo>
<Triggers><TimeTrigger><StartBoundary>2099-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers>
<Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowHardTerminate>true</AllowHardTerminate><StartWhenAvailable>false</StartWhenAvailable><RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><Hidden>false</Hidden><ExecutionTimeLimit>PT2H</ExecutionTimeLimit><Priority>7</Priority></Settings>
<Actions Context="Author"><Exec><Command>$exeEsc</Command><Arguments>update-run</Arguments><WorkingDirectory>$workEsc</WorkingDirectory></Exec></Actions>
</Task>
"@
Set-Content -Path (Join-Path $dir 'update-task.xml') -Value $uxml -Encoding Unicode
schtasks /Create /TN HapFQUpdate /XML (Join-Path $dir 'update-task.xml') /F | Out-Null
if ($LASTEXITCODE -ne 0) { throw "schtasks update task create failed: $LASTEXITCODE" }
Set-Content -Path (Join-Path $dir 'update-task.txt') -Value $version -Encoding ASCII
# 用户会话拉起任务 HapFQLaunch：在线更新时 setup.exe 由 SYSTEM 的更新任务启动，
# 安装器直接拉起的守护同为 SYSTEM 身份（数据目录错位到系统账户 profile）。
# 本任务以交互用户、最低权限运行 wscript 拉起守护，安装器与更新任务都经它拉起。
# 交互用户取 explorer.exe 的属主（安装器可能是 SYSTEM，GetCurrent 不可信）；
# 建任务失败只警告不阻断 TUN 安装（launch-daemon.ps1 会在拉起时现场补建）。
try {
  $owner = $null
  $exp = Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" | Select-Object -First 1
  if ($exp) {
    $o = Invoke-CimMethod -InputObject $exp -MethodName GetOwner
    if ($o.User) { $owner = if ($o.Domain) { "$($o.Domain)\$($o.User)" } else { $o.User } }
  }
  if ($owner) {
    $wEsc = [System.Security.SecurityElement]::Escape((Join-Path $env:SystemRoot 'System32\wscript.exe'))
    $vEsc = [System.Security.SecurityElement]::Escape((Join-Path $app 'run-hidden.vbs'))
    $uEsc = [System.Security.SecurityElement]::Escape($owner)
    $lxml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<RegistrationInfo><Description>HapFQ daemon launch in user session</Description><SecurityDescriptor>D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;AU)</SecurityDescriptor></RegistrationInfo>
<Triggers><TimeTrigger><StartBoundary>2099-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers>
<Principals><Principal id="Author"><UserId>$uEsc</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowHardTerminate>true</AllowHardTerminate><StartWhenAvailable>false</StartWhenAvailable><RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><Hidden>false</Hidden><ExecutionTimeLimit>PT1M</ExecutionTimeLimit><Priority>7</Priority></Settings>
<Actions Context="Author"><Exec><Command>$wEsc</Command><Arguments>"$vEsc"</Arguments></Exec></Actions>
</Task>
"@
    Set-Content -Path (Join-Path $dir 'launch-task.xml') -Value $lxml -Encoding Unicode
    schtasks /Create /TN HapFQLaunch /XML (Join-Path $dir 'launch-task.xml') /F | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Warning "HapFQLaunch create failed: $LASTEXITCODE" }
  } else {
    Write-Warning 'no interactive user found, HapFQLaunch not created'
  }
} catch {
  Write-Warning "HapFQLaunch setup failed: $_"
}
# 版本标记最后写：守护靠它判定安装成功，任务没建好就不能写（原生命令失败不抛错，须查 LASTEXITCODE）
Set-Content -Path (Join-Path $dir 'helper-version.txt') -Value $version -Encoding ASCII
Write-Output 'INSTALL_OK'
