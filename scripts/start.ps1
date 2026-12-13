$ErrorActionPreference="Stop"
$root=Split-Path $PSScriptRoot
$python=Join-Path $root ".venv/Scripts/python.exe"
if (!(Test-Path $python)) { python -m venv "$root/.venv" }
$env:NG_MODE="demo"
if ([System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners().Port -contains 8940) {throw "Puerto 8940 ocupado. Si NetGuard ya está activo, abre http://127.0.0.1:8940."}
$process=Start-Process -FilePath $python -ArgumentList "backend/web.py" -WorkingDirectory $root -WindowStyle Hidden -PassThru
Start-Sleep -Seconds 1
if ($process.HasExited) {throw "No se pudo iniciar el panel. Comprueba el puerto 8940."}
$process.Id | Set-Content "$root/.venv/netguard.pid"
Write-Host "Demo http://127.0.0.1:8940"
