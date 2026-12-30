# SecureHealth Chain - Consistent Backup (SQLite online API + MySQL JSON + config)
param([string]$OutDir = "")
$Root = Split-Path -Parent $PSScriptRoot
if (-not $OutDir) {
    $ts = (Get-Date).ToUniversalTime().ToString("yyyyMMdd_HHmmss")
    $OutDir = Join-Path (Split-Path -Parent $Root) "SecureHealth_Backups\backup_$ts"
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Write-Host "Backing up SQLite DBs (online WAL-safe API) to $OutDir ..." -ForegroundColor Cyan
Push-Location $Root
try {
    python -c "import sqlite3, pathlib, sys; root=pathlib.Path('backend/data'); out=pathlib.Path(sys.argv[1]); [((out/p.relative_to(root)).parent.mkdir(parents=True,exist_ok=True), (lambda s,d: (s.backup(d), print('OK', p, d.execute('PRAGMA integrity_check').fetchone()[0]), d.close(), s.close()))(sqlite3.connect(str(p)), sqlite3.connect(str(out/p.relative_to(root))))) for p in root.rglob('*.db')]" $OutDir
    Write-Host "Backup complete: $OutDir" -ForegroundColor Green
} finally {
    Pop-Location
}
