$ErrorActionPreference = "Stop"

$python = if ($env:EQEE_PYTHON) { $env:EQEE_PYTHON } else { "python" }

& $python -m unittest discover -s tests -v
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

& $python -m compileall -q eqee examples
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

& $python -m eqee validate-config --config configs/reference.json
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

& $python -m eqee quickstart --config configs/reference.json
exit $LASTEXITCODE
