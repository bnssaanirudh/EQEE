param([int]$Port = 8765, [string]$Python = $env:EQEE_PYTHON)
$ErrorActionPreference = 'Stop'
if (-not $Python) {
    $bundledPython = Join-Path $env:USERPROFILE '.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe'
    if (Test-Path -LiteralPath $bundledPython) { $Python = $bundledPython }
    else { $Python = 'python' }
}
Push-Location $PSScriptRoot
try {
    & $Python -m eqee.web --port $Port
    if ($LASTEXITCODE -ne 0) { throw "EQEE stopped with exit code $LASTEXITCODE" }
} finally { Pop-Location }
