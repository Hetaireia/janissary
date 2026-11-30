# Runs the SPA catch-all false-positive floor (D-9, ADR-032) from the repository root.
$ErrorActionPreference = 'Stop'
$root = Resolve-Path (Join-Path $PSScriptRoot '..\..\..')
$py = Join-Path $root '.venv\Scripts\python.exe'
if (-not (Test-Path $py)) { $py = 'python' }
Push-Location $root
try {
    & $py -m pytest 'tests/integration/test_fp_floor_spa_catchall.py' -q -p no:cacheprovider
    exit $LASTEXITCODE
} finally { Pop-Location }
