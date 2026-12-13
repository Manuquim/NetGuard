#requires -Version 5.1
param([switch]$PolicyOnly)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$interpreter = Join-Path $projectRoot '.venv/Scripts/python.exe'
if (-not (Test-Path -LiteralPath $interpreter)) { $interpreter = 'python' }
$arguments = @((Join-Path $PSScriptRoot 'security_check.py'))
if ($PolicyOnly) { $arguments += '--policy-only' }
& $interpreter @arguments
exit $LASTEXITCODE
