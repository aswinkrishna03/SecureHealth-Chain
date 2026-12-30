# SecureHealth Chain - Safe Identity Reconciliation Dry-Run (read-only)
$Root = Split-Path -Parent $PSScriptRoot
Push-Location $Root
try {
    python backend\services\identity_reconciliation.py dry_run
} finally {
    Pop-Location
}
