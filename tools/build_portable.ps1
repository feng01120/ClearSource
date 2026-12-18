# Build a self-contained portable package: bundled Python runtime + ClearSource.
# Usage:  powershell -ExecutionPolicy Bypass -File tools\build_portable.ps1 [-PyVersion 3.12.7] [-Out dist]
param(
    [string]$PyVersion = "3.12.7",
    [string]$Out = "dist",
    [switch]$SkipDownload
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root $Out
$name = "ClearSource-portable"
$pkg = Join-Path $dist $name
$pyDir = Join-Path $pkg "python"
$appDir = Join-Path $pkg "ClearSource"
$zip = Join-Path $dist "$name.zip"

New-Item -ItemType Directory -Force -Path $pyDir, $appDir | Out-Null

$embed = Join-Path $dist "python-embed.zip"
if (-not $SkipDownload -or -not (Test-Path $embed)) {
    $url = "https://www.python.org/ftp/python/$PyVersion/python-$PyVersion-embed-amd64.zip"
    Write-Host "下载 Python 嵌入式运行时：$url"
    Invoke-WebRequest -Uri $url -OutFile $embed -UseBasicParsing
}
Write-Host "解压运行时..."
Expand-Archive $embed -DestinationPath $pyDir -Force

# Embeddable Python ignores PYTHONPATH; register the app dir through its ._pth file.
$pth = Get-ChildItem $pyDir -Filter "python*._pth" | Select-Object -First 1
if (-not $pth) { throw "未找到 python*._pth" }
$lines = Get-Content $pth.FullName | Where-Object { $_ -notmatch '^\.\.\\ClearSource$' }
($lines + "..\ClearSource") | Set-Content $pth.FullName -Encoding ASCII

Write-Host "复制项目文件..."
robocopy $root $appDir /E /NFL /NDL /NJH /NJS /XD .git out dist __pycache__ tests /XF *.zip | Out-Null
Get-ChildItem $appDir -Recurse -Directory -Filter "__pycache__" | Remove-Item -Recurse -Force

@"
@echo off
setlocal
chcp 65001 >nul
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
"%~dp0python\python.exe" -m clearsource %*
"@ | Set-Content (Join-Path $pkg "cs.cmd") -Encoding ASCII

@"
清源 ClearSource 免安装版
========================
1. 双击运行：cs.cmd doctor --no-disk
2. 管理员操作（卸载/清理）：在“管理员终端”中进入本目录运行 cs.cmd ...
3. 自检：cs.cmd selfcheck --verbose
4. 诊断包：cs.cmd feedback
内置 Python 运行时，无需安装任何东西。Tkinter 桌面窗口不可用时会自动回退本地网页控制台。
"@ | Set-Content (Join-Path $pkg "使用说明.txt") -Encoding UTF8

if (Test-Path $zip) { Remove-Item $zip }
Compress-Archive -Path $pkg -DestinationPath $zip -CompressionLevel Optimal
Write-Host "完成：$zip ($([math]::Round((Get-Item $zip).Length / 1MB, 1)) MB)"
