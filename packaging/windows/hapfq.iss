; HapFQ Windows 安装包（Inno Setup 6）
; 构建：ISCC /DMyAppVersion=<版本> hapfq.iss（CI 在 stage 目录旁运行，stage 为随附文件目录）
#ifndef MyAppVersion
  #error 必须传 /DMyAppVersion=<版本>（CI 以 Cargo.toml 版本传入，禁止回退写死旧版本）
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
Name: "{group}\HapFQ 紧急恢复"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -WindowStyle Hidden -Command ""if (Test-Path '{app}\hapfq.exe') {{ Start-Process '{app}\hapfq.exe' -ArgumentList rescue -Verb RunAs } else {{ Set-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -Name ProxyEnable -Value 0; Add-Type -Namespace WinINet -Name Native -MemberDefinition ('[DllImport(' + [char]34 + 'wininet.dll' + [char]34 + ')] public static extern bool InternetSetOption(IntPtr h, int o, IntPtr b, int l);'); [WinINet.Native]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0); [WinINet.Native]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0); Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.MessageBox]::Show('HapFQ 程序文件缺失，系统代理已关闭恢复直连，请重新安装 HapFQ','HapFQ 紧急恢复') }"""; WorkingDir: "{app}"; IconFilename: "{app}\hapfq.ico"
Name: "{autodesktop}\HapFQ 紧急恢复"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -WindowStyle Hidden -Command ""if (Test-Path '{app}\hapfq.exe') {{ Start-Process '{app}\hapfq.exe' -ArgumentList rescue -Verb RunAs } else {{ Set-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -Name ProxyEnable -Value 0; Add-Type -Namespace WinINet -Name Native -MemberDefinition ('[DllImport(' + [char]34 + 'wininet.dll' + [char]34 + ')] public static extern bool InternetSetOption(IntPtr h, int o, IntPtr b, int l);'); [WinINet.Native]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0); [WinINet.Native]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0); Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.MessageBox]::Show('HapFQ 程序文件缺失，系统代理已关闭恢复直连，请重新安装 HapFQ','HapFQ 紧急恢复') }"""; WorkingDir: "{app}"; IconFilename: "{app}\hapfq.ico"

[Run]
; TUN 计划任务安装（tun-setup.ps1）与守护拉起（launch-daemon.ps1）已移到 Code 段
; CurStepChanged(ssPostInstall) 执行并校验退出码（[Run] 段无法查 ResultCode，
; 失败会被静默吞掉）；此处只留打开页面（skipifsilent：静默更新时已有页面在探活）
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""{app}\open-page.ps1"""; Flags: nowait postinstall skipifsilent; Description: "打开 HapFQ 页面"

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\tun-remove.ps1"""; Flags: runhidden waituntilterminated; RunOnceId: "HapFQTunRemove"

[Code]
// PowerShell 脚本体带超时执行（3.0.27）：脚本写临时 .ps1，包装进程
// Start-Process 拉起并 WaitForExit，超时杀进程返回 124，正常透传退出码。
// PrepareToInstall 的 CIM 查询/杀进程或安装脚本若卡死，无超时会让 setup
// 挂死占 AppId 互斥锁，后续在线更新全部退出码 1（2026-12-23 真机）。
function ExecPsTimeout(const ScriptBody: String; TimeoutMs: Integer): Integer;
var
  InnerFile: String;
  Wrapper: String;
  ResultCode: Integer;
begin
  InnerFile := ExpandConstant('{tmp}\hapfq-prep-inner.ps1');
  SaveStringToFile(InnerFile, ScriptBody, False);
  // InnerFile 路径双引号包裹（[char]34 拼，避免字面双引号被 -Command 外层剥掉）：
  // {tmp} 含空格（用户名带空格）时 Start-Process -ArgumentList 不自动加引号会断路径。
  // $null=$p.Handle 预缓存句柄：PS 5.1 不缓存则进程退出后 ExitCode 为 $null，
  // exit $null 按 0 处理会把内层失败误报成功（与 tun-setup.ps1 同坑，3.0.28）。
  Wrapper := '$p=Start-Process powershell.exe -ArgumentList ''-NoProfile'',''-NonInteractive'',''-ExecutionPolicy'',''Bypass'',''-File'',([char]34+''' + InnerFile + '''+[char]34) -PassThru -WindowStyle Hidden; $null=$p.Handle; if($p.WaitForExit(' + IntToStr(TimeoutMs) + ')){exit $p.ExitCode}else{try{$p.Kill()}catch{}; exit 124}';
  if Exec('powershell.exe', '-NoProfile -NonInteractive -Command "' + Wrapper + '"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    Result := ResultCode
  else
    Result := -1;
end;

// 交互用户 SID 与 ports.txt（3.0.27）：在线更新时 setup 以 SYSTEM 运行，
// {%USERPROFILE} 与 HKCU 都是系统账户的，读不到交互用户的 ports.txt、
// 也看不到其系统代理。按 explorer 属主 SID 查 ProfileList 解析（与
// launch-daemon.ps1 同口径）：脚本把 SID 写首行、ports.txt 内容续行。
function LoadInteractiveUserInfo(var Sid: String; var PortLines: TArrayOfString): Boolean;
var
  InfoFile: String;
  Lines: TArrayOfString;
  I: Integer;
  Script: String;
begin
  Sid := '';
  SetArrayLength(PortLines, 0);
  InfoFile := ExpandConstant('{tmp}\hapfq-userinfo.txt');
  DeleteFile(InfoFile);
  Script := '$ErrorActionPreference=''SilentlyContinue''; $exp=Get-CimInstance Win32_Process -Filter "Name=''explorer.exe''" | Select-Object -First 1; if($exp){$sid=(Invoke-CimMethod -InputObject $exp -MethodName GetOwnerSid).Sid; if($sid){$lines=@($sid); $pp=(Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid" -Name ProfileImagePath).ProfileImagePath; if($pp){$pf=Join-Path $pp ''.hapfq\ports.txt''; if(Test-Path $pf){$lines+=Get-Content $pf}}; Set-Content -Path ''' + InfoFile + ''' -Value $lines -Encoding ASCII}}';
  ExecPsTimeout(Script, 30000);
  Result := False;
  if LoadStringsFromFile(InfoFile, Lines) then
    if GetArrayLength(Lines) > 0 then
    begin
      Sid := Trim(Lines[0]);
      if Sid <> '' then
      begin
        Result := True;
        SetArrayLength(PortLines, GetArrayLength(Lines) - 1);
        for I := 1 to GetArrayLength(Lines) - 1 do
          PortLines[I - 1] := Lines[I];
      end;
    end;
end;

// 安装/覆盖更新后刷新 Windows 图标缓存：资源管理器按快捷方式路径缓存图标，
// 2.2.4 时代创建的桌面快捷方式在在线更新到新版后仍显示旧图标（四周白底），
// ie4uinit -show 是系统支持的缓存刷新入口（静默安装同样执行）。
procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
  Pv: String;
  HasWebView2: Boolean;
begin
  if CurStep = ssPostInstall then
  begin
    Exec(ExpandConstant('{sys}\ie4uinit.exe'), '-show', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    // WebView2 运行时检测：缺失只提示不阻断（应用窗口不可用时守护自动回退浏览器）。
    // EdgeUpdate 客户端注册在 WOW6432Node（32 位注册表视图），64 位视图作兜底同查。
    HasWebView2 := RegQueryStringValue(HKEY_LOCAL_MACHINE, 'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Pv) and (Pv <> '') and (Pv <> '0.0.0.0');
    if not HasWebView2 then
      HasWebView2 := RegQueryStringValue(HKEY_LOCAL_MACHINE, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Pv) and (Pv <> '') and (Pv <> '0.0.0.0');
    if not HasWebView2 then
      SuppressibleMsgBox('未检测到 WebView2 运行时，应用窗口将不可用（会自动回退浏览器打开），建议安装：https://developer.microsoft.com/microsoft-edge/webview2/', mbInformation, MB_OK, IDOK);
    // 装 TUN 计划任务：查退出码，失败明示步骤与日志路径。提示必须用
    // SuppressibleMsgBox：Code 段 MsgBox 不受 /SUPPRESSMSGBOXES 抑制，
    // 在线更新时 setup 以 SYSTEM 在会话 0 运行，弹框无人点会挂死并占
    // AppId 互斥锁，后续更新全部初始化失败退出码 1（2026-12-23 真机）。
    // 静默安装时 SuppressibleMsgBox 直接返回 IDOK，结果仍写安装日志，
    // 在线更新由 update-run 的守护探活兜底判定。
    Log('CurStepChanged: running tun-setup.ps1');
    ResultCode := ExecPsTimeout('& ''' + ExpandConstant('{app}\tun-setup.ps1') + '''', 180000);
    if ResultCode <> 0 then
    begin
      Log(Format('CurStepChanged: tun-setup.ps1 failed, exit code %d', [ResultCode]));
      SuppressibleMsgBox('TUN 辅助服务安装失败（tun-setup.ps1 退出码 ' + IntToStr(ResultCode) + '）。HapFQ 本体已安装，可稍后在页面重试安装 TUN。日志：%ProgramData%\HapFQ\tun-setup.log 与安装日志。', mbError, MB_OK, IDOK);
    end;
    // 拉起守护：经 launch-daemon.ps1（在线更新时本安装器以 SYSTEM 身份运行，直接 wscript
    // 拉起的守护同为 SYSTEM、数据目录错位，脚本改走 HapFQLaunch 任务在用户会话拉起；
    // 脚本按 VERSION 探活校验新守护真起来，失败退出码非零）
    Log('CurStepChanged: running launch-daemon.ps1');
    ResultCode := ExecPsTimeout('& ''' + ExpandConstant('{app}\launch-daemon.ps1') + '''', 120000);
    if ResultCode <> 0 then
    begin
      Log(Format('CurStepChanged: launch-daemon.ps1 failed, exit code %d', [ResultCode]));
      SuppressibleMsgBox('HapFQ 守护启动失败（launch-daemon.ps1 退出码 ' + IntToStr(ResultCode) + '）。日志：%ProgramData%\HapFQ\install-launch.log。请从开始菜单打开「HapFQ 紧急恢复」重试。', mbError, MB_OK, IDOK);
    end;
  end;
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

// 核心进程按路径过滤的 PowerShell 管道片段：只认 ExecutablePath 位于安装目录或
// %ProgramData%\HapFQ 下的 sing-box/hapfq-sing-box/xray/juicity-client。
// 按镜像名全杀会误杀用户其他代理软件（如 v2rayN）的同名核心；文件占用风险只来自
// {app} 内的核心文件与 ProgramData 的 TUN 副本，数据目录核心由新守护启动对账清理。
function CoreProcessPipeline: String;
begin
  Result := '$names=@(''sing-box.exe'',''hapfq-sing-box.exe'',''xray.exe'',''juicity-client.exe''); $dirs=@(''' + ExpandConstant('{app}') + '\'',''' + ExpandConstant('{%ProgramData}') + '\HapFQ\''); Get-CimInstance Win32_Process | Where-Object { $p=$_; $names -contains $p.Name -and $p.ExecutablePath -and (@($dirs | Where-Object { $p.ExecutablePath.StartsWith($_, [System.StringComparison]::OrdinalIgnoreCase) }).Count -gt 0) }';
end;

// 覆盖安装前先停旧进程，否则 exe 被占用写不进去（升级时 TUN 路由也会被 sing-box 退出恢复）
// 本函数全部 PowerShell 调用经 ExecPsTimeout 包超时（3.0.27）：CIM 查询/杀进程
// 卡死不能让 setup 挂死占互斥锁；超时退出码 124 按残留非零同口径中止并明示。
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Residual: Integer;
  CoreResidual: Integer;
  ProxyServer: String;
  PortLines: TArrayOfString;
  I: Integer;
  IsHapFqProxy: Boolean;
  Sid: String;
  ProxyKey: String;
  AbortMsg: String;
begin
  // 系统代理若指向 HapFQ 端口先关闭：守护被杀后代理会指向死端口，新守护启动对账也会关，
  // 但安装中途断网会让用户误以为装坏了；只关指向 HapFQ 实际端口的（守护落盘 ports.txt，
  // 读不到回退默认三端口），别家本地代理不动。在线更新时 setup 以 SYSTEM 运行，
  // {%USERPROFILE} 与 HKCU 都是系统账户的：ports.txt 与系统代理都须按 explorer
  // 属主 SID 解析交互用户（ports.txt 经其 profile、代理经 HKU\<SID>），解析不到
  // 才回退本进程 USERPROFILE/HKCU（交互管理员安装同口径）。
  LoadInteractiveUserInfo(Sid, PortLines);
  if GetArrayLength(PortLines) = 0 then
    LoadStringsFromFile(ExpandConstant('{%USERPROFILE}\.hapfq\ports.txt'), PortLines);
  if Sid <> '' then
    ProxyKey := Sid + '\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
  else
    ProxyKey := '';
  if ((ProxyKey <> '') and RegQueryStringValue(HKEY_USERS, ProxyKey, 'ProxyServer', ProxyServer)) or
     ((ProxyKey = '') and RegQueryStringValue(HKEY_CURRENT_USER, 'Software\Microsoft\Windows\CurrentVersion\Internet Settings', 'ProxyServer', ProxyServer)) then
  begin
    IsHapFqProxy := ProxyPointsToPort(ProxyServer, '19490') or ProxyPointsToPort(ProxyServer, '19491') or ProxyPointsToPort(ProxyServer, '19492');
    for I := 0 to GetArrayLength(PortLines) - 1 do
      if Trim(PortLines[I]) <> '' then
        IsHapFqProxy := IsHapFqProxy or ProxyPointsToPort(ProxyServer, Trim(PortLines[I]));
    if IsHapFqProxy then
      if ProxyKey <> '' then
        RegWriteDWordValue(HKEY_USERS, ProxyKey, 'ProxyEnable', 0)
      else
        RegWriteDWordValue(HKEY_CURRENT_USER, 'Software\Microsoft\Windows\CurrentVersion\Internet Settings', 'ProxyEnable', 0);
  end;
  ExecPsTimeout('schtasks.exe /End /TN HapFQTun; exit $LASTEXITCODE', 30000);
  // 核心进程按路径限定终止（{app} 与 ProgramData\HapFQ），别家同名核心不动
  ExecPsTimeout(CoreProcessPipeline + ' | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }', 60000);
  // 杀守护但排除 update-run：在线更新时 setup.exe 是 update-run（hapfq.exe）的子进程，
  // taskkill /IM hapfq.exe /T 会连 setup 自己一起杀掉，安装半途而废且守护不恢复
  // （2026-12-17 Windows 真机首测实证）。按命令行排除 update-run，且不用 /T 树杀。
  // 杀后复查进程真退出（PowerShell 退出码 = 残留进程数），最多 3 轮：
  // 守护没死透就覆盖 exe 会撞文件占用，静默安装下只会半途失败。
  Residual := -1;
  for I := 1 to 3 do
  begin
    ExecPsTimeout('Get-CimInstance Win32_Process -Filter "Name=''hapfq.exe''" | Where-Object { $_.CommandLine -notlike ''*update-run*'' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }', 60000);
    Sleep(800);
    Residual := ExecPsTimeout('$c=@(Get-CimInstance Win32_Process -Filter "Name=''hapfq.exe''" | Where-Object { $_.CommandLine -notlike ''*update-run*'' }).Count; exit $c', 60000);
    Log(Format('PrepareToInstall: kill round %d, residual hapfq.exe (excl. update-run): %d', [I, Residual]));
    if Residual = 0 then
      Break;
  end;
  if Residual <> 0 then
  begin
    // 残留未清就覆盖 exe 会撞文件占用、静默回滚且无声失败（2026-12-20 真机：
    // 在线更新装了个寂寞，页面只剩等待接管）：宁可中止安装并明示原因。
    // 中止前先拉起旧守护（旧 exe 尚未覆盖，守护已被上面的杀进程轮次停掉，
    // 不拉回来用户就停在页面连不上、代理指向死端口的状态）
    Log('PrepareToInstall: daemon residual nonzero, aborting install; relaunching old daemon via launch-daemon.ps1');
    if FileExists(ExpandConstant('{app}\launch-daemon.ps1')) then
      ExecPsTimeout('& ''' + ExpandConstant('{app}\launch-daemon.ps1') + '''', 120000);
    if Residual = 124 then
      AbortMsg := 'HapFQ 守护进程结束检查超时（PowerShell 查询 60 秒未返回），安装中止以免文件占用损坏。旧守护已尝试重新拉起；请稍后重新运行安装包。'
    else
      AbortMsg := 'HapFQ 守护进程未能结束（仍有 ' + IntToStr(Residual) + ' 个 hapfq.exe 残留），安装中止以免文件占用损坏。旧守护已尝试重新拉起；请在任务管理器结束 hapfq.exe 后重新运行安装包。';
    Result := AbortMsg;
    Exit;
  end;
  // 守护清零后再按路径杀一轮核心进程并同口径复查残留：{app} 内核心文件与
  // ProgramData 的 TUN 副本被占就覆盖会撞文件占用；别家同名核心与数据目录
  // 核心不在此列（后者由新守护启动对账清理），不误杀、不误判残留
  ExecPsTimeout(CoreProcessPipeline + ' | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }', 60000);
  Sleep(800);
  CoreResidual := ExecPsTimeout('$c=@(' + CoreProcessPipeline + ').Count; exit $c', 60000);
  Log(Format('PrepareToInstall: core kill round done, residual core processes: %d', [CoreResidual]));
  if CoreResidual <> 0 then
  begin
    Log('PrepareToInstall: core residual nonzero, aborting install; relaunching old daemon via launch-daemon.ps1');
    if FileExists(ExpandConstant('{app}\launch-daemon.ps1')) then
      ExecPsTimeout('& ''' + ExpandConstant('{app}\launch-daemon.ps1') + '''', 120000);
    if CoreResidual = 124 then
      AbortMsg := 'HapFQ 核心进程结束检查超时（PowerShell 查询 60 秒未返回），安装中止以免文件占用损坏。旧守护已尝试重新拉起；请稍后重新运行安装包。'
    else
      AbortMsg := 'HapFQ 核心进程未能结束（仍有 ' + IntToStr(CoreResidual) + ' 个 sing-box/xray/juicity 残留），安装中止以免文件占用损坏。旧守护已尝试重新拉起；请在任务管理器结束相关核心进程后重新运行安装包。';
    Result := AbortMsg;
    Exit;
  end;
  Result := '';
end;
