# HapFQ 拉起守护（安装器 [Run] 与更新任务补拉共用）
# 在线更新时 setup.exe 由 SYSTEM 的更新任务启动，安装器直接 wscript 拉起的守护
# 同为 SYSTEM 身份：USERPROFILE 指向系统账户 profile，数据目录与 HKCU 系统代理
# 全错位（页面像数据丢失）。所以 SYSTEM 身份时必须经 HapFQLaunch 任务
# （交互用户、最低权限）在用户会话拉起；普通用户/管理员身份则直接拉起。
$ErrorActionPreference = 'SilentlyContinue'
$app = Split-Path -Parent $MyInvocation.MyCommand.Path
$vbs = Join-Path $app 'run-hidden.vbs'
$me = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$isSystem = ($me.User.Value -eq 'S-1-5-18')
if (-not $isSystem) {
  Start-Process wscript.exe -ArgumentList ('"' + $vbs + '"')
  exit 0
}
# SYSTEM：触发用户会话任务；任务缺失或触发失败时现场建任务再触发
schtasks /Run /TN HapFQLaunch | Out-Null
if ($LASTEXITCODE -eq 0) { exit 0 }
$owner = $null
$exp = Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" | Select-Object -First 1
if ($exp) {
  $o = Invoke-CimMethod -InputObject $exp -MethodName GetOwner
  if ($o.User) { $owner = if ($o.Domain) { "$($o.Domain)\$($o.User)" } else { $o.User } }
}
if (-not $owner) { exit 1 }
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
schtasks /Create /TN HapFQLaunch /XML (Join-Path $dir 'launch-task.xml') /F | Out-Null
if ($LASTEXITCODE -ne 0) { exit 1 }
schtasks /Run /TN HapFQLaunch | Out-Null
if ($LASTEXITCODE -eq 0) { exit 0 }
exit 1
