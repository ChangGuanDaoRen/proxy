' proxy 代理自恢复（无窗口启动）
' 由「登录时」计划任务调用：只做一件事——用 pythonw 隐藏运行 recover.py。
' 路径全部按本文件位置推导，整个项目搬目录后无需修改（不再写死盘符）。
Option Explicit
Dim sh, fso, here, py, script
Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")

here = fso.GetParentFolderName(WScript.ScriptFullName)
script = here & "\recover.py"
py = FindPython("pythonw.exe", here)

If py = "" Then
  sh.LogEvent 1, "proxy recover: 找不到 pythonw.exe（PATH 与本目录都没有）"
  WScript.Quit 1
End If
If Not fso.FileExists(script) Then
  sh.LogEvent 1, "proxy recover: 找不到 " & script
  WScript.Quit 1
End If

' 0 = 隐藏窗口，False = 不等待
sh.CurrentDirectory = here
sh.Run """" & py & """ """ & script & """", 0, False

' 依次尝试：脚本同目录 -> PATH -> Windows 自带的 py 启动器。
Function FindPython(name, base)
  Dim ex, txt, lines, line, sysroot
  FindPython = ""
  If fso.FileExists(base & "\" & name) Then
    FindPython = base & "\" & name
    Exit Function
  End If
  On Error Resume Next
  txt = ""
  Set ex = sh.Exec(sh.ExpandEnvironmentStrings("%ComSpec%") & " /c where " & name)
  If Err.Number = 0 Then txt = ex.StdOut.ReadAll()
  If Err.Number <> 0 Then txt = ""
  Err.Clear
  On Error GoTo 0
  If Len(txt) > 0 Then
    For Each line In Split(txt, vbCrLf)
      line = Trim(line)
      If Len(line) > 0 Then
        If fso.FileExists(line) Then
          FindPython = line
          Exit Function
        End If
      End If
    Next
  End If
  If FindPython = "" Then
    sysroot = sh.ExpandEnvironmentStrings("%SystemRoot%")
    If fso.FileExists(sysroot & "\pyw.exe") Then FindPython = sysroot & "\pyw.exe"
  End If
End Function
