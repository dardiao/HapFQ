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
AppPublisher=Hap Series Inc.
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
UninstallDisplayIcon={app}\hapfq.ico
SetupIconFile=stage\hapfq.ico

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
Source: "stage\juicity-client.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "stage\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "stage\VERSION"; DestDir: "{app}"; Flags: ignoreversion
Source: "stage\hapfq.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "stage\rules\*.srs"; DestDir: "{app}\rules"; Flags: ignoreversion
Source: "run-hidden.vbs"; DestDir: "{app}"; Flags: ignoreversion
Source: "open-hidden.vbs"; DestDir: "{app}"; Flags: ignoreversion
Source: "tun-setup.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "tun-remove.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "open-page.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "launch-daemon.ps1"; DestDir: "{app}"; Flags: ignoreversion

[Registry]
; 登录自启（HKCU Run，经 wscript 隐藏启动守护）；卸载时删值
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "HapFQ"; ValueData: """{sys}\wscript.exe"" ""{app}\run-hidden.vbs"""; Flags: uninsdeletevalue; Tasks: autostart

[Icons]
Name: "{group}\HapFQ"; Filename: "{sys}\wscript.exe"; Parameters: """{app}\open-hidden.vbs"""; WorkingDir: "{app}"; IconFilename: "{app}\hapfq.ico"
Name: "{group}\打开 HapFQ 页面"; Filename: "{sys}\wscript.exe"; Parameters: """{app}\open-hidden.vbs"""; WorkingDir: "{app}"; IconFilename: "{app}\hapfq.ico"
Name: "{group}\卸载 HapFQ"; Filename: "{uninstallexe}"
Name: "{autodesktop}\HapFQ"; Filename: "{sys}\wscript.exe"; Parameters: """{app}\open-hidden.vbs"""; WorkingDir: "{app}"; Tasks: desktopicon; IconFilename: "{app}\hapfq.ico"
Name: "{group}\HapFQ 紧急恢复"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -WindowStyle Hidden -Command ""Start-Process '{app}\hapfq.exe' -ArgumentList rescue -Verb RunAs"""; WorkingDir: "{app}"; IconFilename: "{app}\hapfq.ico"
Name: "{autodesktop}\HapFQ 紧急恢复"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -WindowStyle Hidden -Command ""Start-Process '{app}\hapfq.exe' -ArgumentList rescue -Verb RunAs"""; WorkingDir: "{app}"; IconFilename: "{app}\hapfq.ico"

[Run]
; 装 TUN 计划任务（安装器已是管理员权限，直接运行）
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\tun-setup.ps1"""; Flags: runhidden waituntilterminated; StatusMsg: "正在安装 TUN 辅助服务…"
; 启动守护并打开页面（守护启动不带 skipifsilent：在线更新走静默安装时也要把新守护拉起来，
; 否则更新完页面探活不到新守护；打开页面保持 skipifsilent，静默更新时已有页面在探活）
; 守护经 launch-daemon.ps1 拉起：在线更新时本安装器以 SYSTEM 身份运行，直接 wscript
; 拉起的守护同为 SYSTEM（数据目录错位到系统账户 profile），脚本会改走 HapFQLaunch
; 任务在用户会话拉起；手动安装（用户身份）时脚本直接拉起。
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""{app}\launch-daemon.ps1"""; Flags: runhidden waituntilterminated postinstall; Description: "启动 HapFQ"
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""{app}\open-page.ps1"""; Flags: nowait postinstall skipifsilent; Description: "打开 HapFQ 页面"

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\tun-remove.ps1"""; Flags: runhidden waituntilterminated; RunOnceId: "HapFQTunRemove"

[Code]
// 安装/覆盖更新后刷新 Windows 图标缓存：资源管理器按快捷方式路径缓存图标，
// 2.2.4 时代创建的桌面快捷方式在在线更新到新版后仍显示旧图标（四周白底），
// ie4uinit -show 是系统支持的缓存刷新入口（静默安装同样执行）。
procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if CurStep = ssPostInstall then
    Exec(ExpandConstant('{sys}\ie4uinit.exe'), '-show', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

// ProxyServer 是否指向给定端口（端口后须是非数字或串尾，避免端口前缀误配）
function ProxyPointsToPort(const ProxyServer, Port: String): Boolean;
var
  P: Integer;
  After: String;
begin
  P := Pos('127.0.0.1:' + Port, ProxyServer);
  if P = 0 then
    Result := False
  else
  begin
    After := Copy(ProxyServer, P + 10 + Length(Port), 1);
    Result := (After = '') or ((After < '0') or (After > '9'));
  end;
end;

// 覆盖安装前先停旧进程，否则 exe 被占用写不进去（升级时 TUN 路由也会被 sing-box 退出恢复）
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
  Residual: Integer;
  ProxyServer: String;
  PortLines: TArrayOfString;
  I: Integer;
  IsHapFqProxy: Boolean;
begin
  // 系统代理若指向 HapFQ 端口先关闭：守护被杀后代理会指向死端口，新守护启动对账也会关，
  // 但安装中途断网会让用户误以为装坏了；只关指向 HapFQ 实际端口的（守护落盘 ports.txt，
  // 读不到回退默认三端口），别家本地代理不动
  if RegQueryStringValue(HKEY_CURRENT_USER, 'Software\Microsoft\Windows\CurrentVersion\Internet Settings', 'ProxyServer', ProxyServer) then
  begin
    IsHapFqProxy := ProxyPointsToPort(ProxyServer, '19490') or ProxyPointsToPort(ProxyServer, '19491') or ProxyPointsToPort(ProxyServer, '19492') or ProxyPointsToPort(ProxyServer, '20170') or ProxyPointsToPort(ProxyServer, '20171') or ProxyPointsToPort(ProxyServer, '20172');
    if LoadStringsFromFile(ExpandConstant('{%USERPROFILE}\.hapfq\ports.txt'), PortLines) then
      for I := 0 to GetArrayLength(PortLines) - 1 do
        if Trim(PortLines[I]) <> '' then
          IsHapFqProxy := IsHapFqProxy or ProxyPointsToPort(ProxyServer, Trim(PortLines[I]));
    if IsHapFqProxy then
      RegWriteDWordValue(HKEY_CURRENT_USER, 'Software\Microsoft\Windows\CurrentVersion\Internet Settings', 'ProxyEnable', 0);
  end;
  Exec('schtasks.exe', '/End /TN HapFQTun', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/IM hapfq-sing-box.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/IM sing-box.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/IM xray.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  // 杀守护但排除 update-run：在线更新时 setup.exe 是 update-run（hapfq.exe）的子进程，
  // taskkill /IM hapfq.exe /T 会连 setup 自己一起杀掉，安装半途而废且守护不恢复
  // （2026-12-17 Windows 真机首测实证）。按命令行排除 update-run，且不用 /T 树杀。
  // 杀后复查进程真退出（PowerShell 退出码 = 残留进程数），最多 3 轮：
  // 守护没死透就覆盖 exe 会撞文件占用，静默安装下只会半途失败。
  Residual := -1;
  for I := 1 to 3 do
  begin
    Exec('powershell.exe', '-NoProfile -NonInteractive -Command "Get-CimInstance Win32_Process -Filter \"Name=''hapfq.exe''\" | Where-Object { $_.CommandLine -notlike ''*update-run*'' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Sleep(800);
    Exec('powershell.exe', '-NoProfile -NonInteractive -Command "$c=@(Get-CimInstance Win32_Process -Filter \"Name=''hapfq.exe''\" | Where-Object { $_.CommandLine -notlike ''*update-run*'' }).Count; exit $c"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Residual := ResultCode;
    Log(Format('PrepareToInstall: kill round %d, residual hapfq.exe (excl. update-run): %d', [I, Residual]));
    if Residual = 0 then
      Break;
  end;
  if Residual <> 0 then
  begin
    // 残留未清就覆盖 exe 会撞文件占用、静默回滚且无声失败（2026-12-20 真机：
    // 在线更新装了个寂寞，页面只剩等待接管）：宁可中止安装并明示原因，
    // update-run 会把旧守护拉回来，用户手动结束进程后重装即可。
    Result := 'HapFQ 守护进程未能结束（仍有 ' + IntToStr(Residual) + ' 个 hapfq.exe 残留），安装中止以免文件占用损坏。请在任务管理器结束 hapfq.exe 后重新运行安装包。';
    Exit;
  end;
  Result := '';
end;
