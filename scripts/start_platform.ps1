# SecureHealth Chain - Single-command Platform Startup (checks port 5000 before starting)
$Root = Split-Path -Parent $PSScriptRoot
$tcp = New-Object System.Net.Sockets.TcpClient
try {
    $ar = $tcp.BeginConnect("127.0.0.1", 5000, $null, $null)
    if ($ar.AsyncWaitHandle.WaitOne(400, $false) -and $tcp.Connected) {
        Write-Host "Platform server already running on http://127.0.0.1:5000" -ForegroundColor Green
        exit 0
    }
} finally { $tcp.Close() }
Push-Location $Root
try {
    Write-Host "Starting SecureHealth Chain platform on http://127.0.0.1:5000 ..." -ForegroundColor Cyan
    python backend\server.py
} finally {
    Pop-Location
}
