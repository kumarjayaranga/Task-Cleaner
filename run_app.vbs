Set WshShell = CreateObject("WScript.Shell")
strPath = CreateObject("Scripting.FileSystemObject").GetParentFolderName(WScript.ScriptFullName)

' Start without elevation: the dashboard asks for administrator itself, and keeps running in standard mode if you choose No
WshShell.Run """" & WshShell.ExpandEnvironmentStrings("%SystemRoot%") & "\System32\WindowsPowerShell\v1.0\powershell.exe"" -NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & strPath & "\KillBackgroundApps_GUI.ps1""", 0, False
