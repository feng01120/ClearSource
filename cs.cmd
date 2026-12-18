@echo off
setlocal
chcp 65001 >nul
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
set "PYTHONPATH=%~dp0;%PYTHONPATH%"

where python >nul 2>nul
if %errorlevel%==0 (
    python -m clearsource %*
    exit /b %errorlevel%
)
where py >nul 2>nul
if %errorlevel%==0 (
    py -3 -m clearsource %*
    exit /b %errorlevel%
)
echo [错误] 未找到 Python 3.10+。请安装 Python 并勾选 "Add to PATH"。
exit /b 1
