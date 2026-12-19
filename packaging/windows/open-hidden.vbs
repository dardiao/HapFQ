' HapFQ 桌面入口：无窗口运行 hapfq open（守护在跑则恢复托盘并打开页面，没跑则拉起守护再打开页面）
Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
dir = fso.GetParentFolderName(WScript.ScriptFullName)
sh.Run Chr(34) & dir & "\hapfq.exe" & Chr(34) & " open", 0, False
