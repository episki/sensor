# Remove the episki-sensor service and its credentials. Revoke the sensor in episki too.
$ErrorActionPreference = 'Continue'
Stop-Service episki-sensor -ErrorAction SilentlyContinue
$exe = Join-Path $env:ProgramFiles 'episki-sensor\episki-sensor.exe'
if (Test-Path $exe) { & $exe uninstall-credentials --yes }
sc.exe delete episki-sensor | Out-Null
Remove-Item -Recurse -Force (Join-Path $env:ProgramFiles 'episki-sensor') -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force (Join-Path $env:ProgramData 'episki-sensor') -ErrorAction SilentlyContinue
