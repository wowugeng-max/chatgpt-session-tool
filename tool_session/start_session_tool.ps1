param(
    [int]$Port = 8010,
    [switch]$NoBrowser
)

$ErrorActionPreference = "Stop"
$Host.UI.RawUI.WindowTitle = "session-tool (CPA JSON & ChatGPT Session)"

$Root = Split-Path -Parent $PSScriptRoot
$VenvPy = Join-Path $Root ".venv\Scripts\python.exe"
if (Test-Path -LiteralPath $VenvPy) {
    $Py = $VenvPy
} else {
    $Py = "python"
}
$Url = "http://127.0.0.1:$Port"

Set-Location -LiteralPath $Root

function Test-PortListening([int]$CheckPort) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect("127.0.0.1", $CheckPort, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne(300, $false)) {
            $client.EndConnect($iar)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

if (Test-PortListening $Port) {
    Write-Host "[INFO] session-tool 已在端口 $Port 运行，正在打开浏览器: $Url" -ForegroundColor Green
    if (-not $NoBrowser) {
        Start-Process $Url
    }
    Start-Sleep -Seconds 2
    exit 0
}

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  session-tool 启动中..." -ForegroundColor Cyan
Write-Host "  访问地址: $Url" -ForegroundColor Green
Write-Host "  按 Ctrl+C 或关闭本窗口即可停止服务" -ForegroundColor Gray
Write-Host "============================================================" -ForegroundColor Cyan

if (-not $NoBrowser) {
    Start-Job -ScriptBlock {
        param($TargetUrl)
        Start-Sleep -Seconds 2
        Start-Process $TargetUrl
    } -ArgumentList $Url | Out-Null
}

& $Py -m uvicorn tool_session.main:app --host 127.0.0.1 --port $Port
$code = $LASTEXITCODE
if ($code -ne 0) {
    Write-Host ""
    Write-Host "[ERROR] 服务异常退出（退出码 $code）" -ForegroundColor Red
    Read-Host "按回车键退出"
    exit $code
}
