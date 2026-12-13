$root=Split-Path $PSScriptRoot
$idFile="$root/.venv/netguard.pid"
if(Test-Path $idFile){
 $proc=Get-Process -Id ([int](Get-Content $idFile)) -ErrorAction SilentlyContinue
 if ($proc -and $proc.Path -eq (Join-Path $root ".venv\Scripts\python.exe")){
  $proc.Kill($true)
  $proc.WaitForExit()
 }
}
