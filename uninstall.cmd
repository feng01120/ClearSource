@echo off
setlocal
set "BIN=%LOCALAPPDATA%\ClearSource\bin"
if exist "%BIN%" rmdir /s /q "%BIN%"
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$b=[Environment]::GetEnvironmentVariable('Path','User'); $d='%BIN%'; if ($b) { [Environment]::SetEnvironmentVariable('Path', (($b -split ';') | Where-Object { $_ -and $_ -ne $d }) -join ';', 'User') }"
echo 已移除 cs 命令。隔离仓与报告保留在 %LOCALAPPDATA%\ClearSource（可手动删除）。
endlocal
