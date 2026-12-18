@echo off
setlocal
chcp 65001 >nul
set "SRC=%~dp0"
set "SRC=%SRC:~0,-1%"
set "BIN=%LOCALAPPDATA%\ClearSource\bin"
mkdir "%BIN%" 2>nul

where python >nul 2>nul
if errorlevel 1 (
  where py >nul 2>nul
  if errorlevel 1 (
    echo [错误] 未找到 Python 3.10+。请先安装 Python 并勾选 "Add to PATH"，
    echo        或使用免安装版 ClearSource-portable.zip（自带 Python 运行时）。
    exit /b 1
  )
  set "PYLAUNCH=py -3"
) else (
  set "PYLAUNCH=python"
)

%PYLAUNCH% -c "import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)"
if errorlevel 1 (
  echo [错误] 需要 Python 3.10 或更高版本。
  exit /b 1
)

> "%BIN%\cs.cmd" (
  echo @echo off
  echo set "PYTHONUTF8=1"
  echo set "PYTHONIOENCODING=utf-8"
  echo set "PYTHONPATH=%SRC%;%%PYTHONPATH%%"
  echo %PYLAUNCH% -m clearsource %%*
)

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$b=[Environment]::GetEnvironmentVariable('Path','User'); $d='%BIN%'; if (($b -split ';') -notcontains $d) { [Environment]::SetEnvironmentVariable('Path', ($d + ';' + $b), 'User') }"

echo.
echo 安装完成：已创建 cs 命令 -> %BIN%\cs.cmd
echo 新开一个终端即可使用：cs doctor --no-disk
echo 卸载：运行 uninstall.cmd
endlocal
