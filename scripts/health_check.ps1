# SecureHealth Chain - Environment Health Check (Windows PowerShell)
$ErrorActionPreference = "SilentlyContinue"
$Root = Split-Path -Parent $PSScriptRoot
Write-Host "=== SecureHealth Chain Health Check ===" -ForegroundColor Cyan

foreach ($svc in @(@{Name="MySQL"; Port=3306}, @{Name="Ganache"; Port=7545}, @{Name="Platform"; Port=5000}, @{Name="Flower"; Port=8085})) {
    $tcp = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $tcp.BeginConnect("127.0.0.1", $svc.Port, $null, $null)
        $ok = $ar.AsyncWaitHandle.WaitOne(500, $false) -and $tcp.Connected
        $status = if ($ok) { "RUNNING" } else { "STOPPED" }
        $color = if ($ok) { "Green" } else { "Yellow" }
        Write-Host ("  {0,-10} (port {1}): {2}" -f $svc.Name, $svc.Port, $status) -ForegroundColor $color
    } finally { $tcp.Close() }
}

if (Test-Path "$Root\backend\data\hospitals") {
    $dbs = Get-ChildItem "$Root\backend\data\hospitals\*.db"
    Write-Host "  Hospital SQLite DBs: $($dbs.Count)" -ForegroundColor Cyan
}
python -c "import urllib.request; print('  /api/health:', urllib.request.urlopen('http://127.0.0.1:5000/api/health', timeout=2).read().decode())" 2>$null
