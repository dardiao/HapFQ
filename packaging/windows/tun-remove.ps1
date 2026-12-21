# HapFQ TUN 卸载：停任务、杀残留进程、删计划任务与 ProgramData 的 TUN 文件（保留用户数据 .hapfq）
$ErrorActionPreference = 'SilentlyContinue'
schtasks /End /TN HapFQTun | Out-Null
taskkill /IM hapfq-sing-box.exe /T /F | Out-Null
taskkill /IM sing-box.exe /T /F | Out-Null
taskkill /IM xray.exe /T /F | Out-Null
taskkill /IM hapfq.exe /T /F | Out-Null
schtasks /Delete /TN HapFQTun /F | Out-Null
schtasks /End /TN HapFQUpdate | Out-Null
schtasks /Delete /TN HapFQUpdate /F | Out-Null
schtasks /Delete /TN HapFQLaunch /F | Out-Null
# 系统代理若指向 HapFQ 端口必须关闭，否则卸载后浏览器指向已删除的代理、全机断网；
# 只关指向 HapFQ 实际端口的（守护落盘的 ports.txt，读不到回退默认三端口），别家本地代理不动
$inet = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$server = (Get-ItemProperty -Path $inet -Name ProxyServer -ErrorAction SilentlyContinue).ProxyServer
$hapPorts = @('19490', '19491', '19492', '20170', '20171', '20172')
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
Remove-Item (Join-Path $dir 'update-request.json') -Force
Remove-Item (Join-Path $dir 'update-state.json') -Force
Remove-Item (Join-Path $dir 'helper-version.txt') -Force
Write-Output 'REMOVE_OK'
