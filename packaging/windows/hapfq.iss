; HapFQ Windows 安装包（Inno Setup 6）
; 构建：ISCC /DMyAppVersion=<版本> hapfq.iss（CI 在 stage 目录旁运行，stage 为随附文件目录）
#ifndef MyAppVersion
  #define MyAppVersion "1.6.0"
#endif
#define MyAppName "HapFQ"
#define MyAppExeName "hapfq.exe"

[Setup]
AppId={{8F3A2C41-6B7D-4E2A-9C15-48D2F7A91B60}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher=gnotihz
DefaultDirName={autopf}\HapFQ
DefaultGroupName=HapFQ
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=.
OutputBaseFilename=HapFQ-{#MyAppVersion}-windows-x86_64-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\{#MyAppExeName}

[Languages]
Name: "chinesesimplified"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式"; GroupDescription: "附加任务："; Flags: unchecked
Name: "autostart"; Description: "登录时自动启动 HapFQ"; GroupDescription: "附加任务："

[Files]
Source: "stage\hapfq.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "stage\xray.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "stage\geoip.dat"; DestDir: "{app}"; Flags: ignoreversion
Source: "stage\geosite.dat"; DestDir: "{app}"; Flags: ignoreversion
Source: "stage\sing-box.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "stage\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "stage\VERSION"; DestDir: "{app}"; Flags: ignoreversion
Source: "stage\rules\*.srs"; DestDir: "{app}\rules"; Flags: ignoreversion
Source: "run-hidden.vbs"; DestDir: "{app}"; Flags: ignoreversion
Source: "tun-setup.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "tun-remove.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "open-page.ps1"; DestDir: "{app}"; Flags: ignoreversion

[Registry]
; 登录自启（HKCU Run，经 wscript 隐藏启动守护）；卸载时删值
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "HapFQ"; ValueData: """{sys}\wscript.exe"" ""{app}\run-hidden.vbs"""; Flags: uninsdeletevalue; Tasks: autostart

[Icons]
Name: "{group}\HapFQ"; Filename: "{sys}\wscript.exe"; Parameters: """{app}\run-hidden.vbs"""; WorkingDir: "{app}"
Name: "{group}\打开 HapFQ 页面"; Filename: "http://127.0.0.1:2017"
Name: "{group}\卸载 HapFQ"; Filename: "{uninstallexe}"
Name: "{autodesktop}\HapFQ"; Filename: "{sys}\wscript.exe"; Parameters: """{app}\run-hidden.vbs"""; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
; 装 TUN 计划任务（安装器已是管理员权限，直接运行）
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\tun-setup.ps1"""; Flags: runhidden waituntilterminated; StatusMsg: "正在安装 TUN 辅助服务…"
; 启动守护并打开页面
Filename: "{sys}\wscript.exe"; Parameters: """{app}\run-hidden.vbs"""; Flags: nowait postinstall skipifsilent; Description: "启动 HapFQ"
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""{app}\open-page.ps1"""; Flags: nowait postinstall skipifsilent; Description: "打开 HapFQ 页面"

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\tun-remove.ps1"""; Flags: runhidden waituntilterminated; RunOnceId: "HapFQTunRemove"

[Code]
// 覆盖安装前先停旧进程，否则 exe 被占用写不进去（升级时 TUN 路由也会被 sing-box 退出恢复）
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
  ProxyServer: String;
begin
  // 系统代理若指向 HapFQ 端口先关闭：守护被杀后代理会指向死端口，新守护启动对账也会关，
  // 但安装中途断网会让用户误以为装坏了；只关 HapFQ 自己的：守护写的是 socks=/http= 形式
  // （自定义端口也覆盖），另兼容默认端口的旧写法
  if RegQueryStringValue(HKEY_CURRENT_USER, 'Software\Microsoft\Windows\CurrentVersion\Internet Settings', 'ProxyServer', ProxyServer) then
    if (Pos('socks=127.0.0.1:', ProxyServer) > 0) or (Pos('http=127.0.0.1:', ProxyServer) > 0) or (Pos('127.0.0.1:2017', ProxyServer) > 0) then
      RegWriteDWordValue(HKEY_CURRENT_USER, 'Software\Microsoft\Windows\CurrentVersion\Internet Settings', 'ProxyEnable', 0);
  Exec('schtasks.exe', '/End /TN HapFQTun', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/IM hapfq-sing-box.exe /T /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/IM sing-box.exe /T /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/IM xray.exe /T /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/IM hapfq.exe /T /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(800);
  Result := '';
end;
