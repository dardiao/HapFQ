' HapFQ 隐藏启动：无窗口拉起守护（登录自启与快捷方式共用）
Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
dir = fso.GetParentFolderName(WScript.ScriptFullName)
sh.Run Chr(34) & dir & "\hapfq.exe" & Chr(34), 0, False
