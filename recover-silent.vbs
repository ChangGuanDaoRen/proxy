' proxy auto-recovery (windowless launcher).
' Called by the logon scheduled task "proxy-autostart": runs recover.py hidden via pythonw.
' All paths derive from this file's location, so moving the project needs no edit.
'
' NOTE: keep this file pure ASCII. Windows Script Host reads .vbs in the ANSI code page
' (GBK on this machine), so UTF-8 Chinese text turns into mojibake and breaks the parser
' with "invalid 'exit' statement" (2026-12-15 06:43 failure, task result 1).
Option Explicit
Dim sh, fso, here, py, script
Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")

here = fso.GetParentFolderName(WScript.ScriptFullName)
script = here & "\recover.py"
py = FindPython("pythonw.exe", here)

If py = "" Then
  sh.LogEvent 1, "proxy recover: pythonw.exe not found (neither in this folder nor in PATH)"
  WScript.Quit 1
End If
If Not fso.FileExists(script) Then
  sh.LogEvent 1, "proxy recover: missing " & script
  WScript.Quit 1
End If

' 0 = hidden window, False = do not wait
sh.CurrentDirectory = here
sh.Run """" & py & """ """ & script & """", 0, False

' Lookup order: same folder -> PATH -> Windows built-in py launcher.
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
