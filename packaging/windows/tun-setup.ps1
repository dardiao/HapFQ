# HapFQ TUN 安装：建 ProgramData 目录、复制 sing-box/wintun、创建计划任务 HapFQTun
# 任务用 XML 创建：schtasks /TR 引号与 /SD 日期格式受区域设置影响（中文系统可能被拒），
# XML 的 ISO 日期无此问题；ExecutionTimeLimit PT0S 取消默认 72 小时上限（tun-run 常驻）
$ErrorActionPreference = 'Stop'
$app = Split-Path -Parent $MyInvocation.MyCommand.Path
$dir = Join-Path $env:ProgramData 'HapFQ'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Copy-Item (Join-Path $app 'sing-box.exe') (Join-Path $dir 'hapfq-sing-box.exe') -Force
Copy-Item (Join-Path $app 'wintun.dll') (Join-Path $dir 'wintun.dll') -Force
$version = (Get-Content (Join-Path $app 'VERSION') -Raw).Trim()
icacls $dir /grant 'Users:(OI)(CI)M' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed: $LASTEXITCODE" }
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
# 版本标记最后写：守护靠它判定安装成功，任务没建好就不能写（原生命令失败不抛错，须查 LASTEXITCODE）
Set-Content -Path (Join-Path $dir 'helper-version.txt') -Value $version -Encoding ASCII
Write-Output 'INSTALL_OK'
