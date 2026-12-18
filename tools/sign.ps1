# Sign every exe/dll/script in a folder with signtool (OV/EV certificate required).
# Usage: powershell -File tools\sign.ps1 -Path dist\ClearSource-portable -Thumbprint <cert sha1> [-TimestampUrl ...]
param(
    [Parameter(Mandatory)] [string]$Path,
    [Parameter(Mandatory)] [string]$Thumbprint,
    [string]$TimestampUrl = "http://timestamp.digicert.com"
)
$ErrorActionPreference = "Stop"
$tool = @(
    "$env:ProgramFiles (x86)\Windows Kits\10\bin\*\x64\signtool.exe",
    "$env:ProgramFiles\Windows Kits\10\bin\*\x64\signtool.exe"
) | ForEach-Object { Get-Item $_ -ErrorAction SilentlyContinue } | Sort-Object FullName -Descending | Select-Object -First 1
if (-not $tool) { $tool = Get-Command signtool.exe -ErrorAction SilentlyContinue }
if (-not $tool) { throw "未找到 signtool.exe（安装 Windows SDK 的“应用签名工具”）" }
$exe = $tool.FullName
Get-ChildItem $Path -Recurse -Include *.exe, *.dll, *.cmd, *.ps1 | ForEach-Object {
    Write-Host "签名 $($_.FullName)"
    & $exe sign /sha1 $Thumbprint /tr $TimestampUrl /td sha256 /fd sha256 $_.FullName | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "签名失败：$($_.FullName)" }
}
Write-Host "全部签名完成。"
