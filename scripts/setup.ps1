$ErrorActionPreference = "Stop"
$bootstrap = Join-Path $PSScriptRoot "bootstrap_dev.py"
if (Get-Command python -ErrorAction SilentlyContinue) {
    & python $bootstrap @args
} elseif (Get-Command py -ErrorAction SilentlyContinue) {
    & py -3 $bootstrap @args
} else {
    throw "Install Python 3.11+ with pip first."
}
exit $LASTEXITCODE
