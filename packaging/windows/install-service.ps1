# Fallback for when the MSI cannot be used: install episki-sensor as a Windows
# service from the release zip. Prefer episki-sensor-windows-<arch>.msi
# (docs/deployment.md); a machine set up with this script needs
# uninstall-service.ps1 before the MSI can be installed. Run from an elevated
# PowerShell in the folder holding episki-sensor.exe and osqueryi.exe.
#
#   .\install-service.ps1
#   'epd_...' | & "$env:ProgramFiles\episki-sensor\episki-sensor.exe" set-deployment-key
#   Start-Service episki-sensor
#
# With a deployment key saved (or set by Group Policy under
# HKLM\SOFTWARE\Policies\episki\Sensor) the service enrolls itself.
$ErrorActionPreference = 'Stop'

$dest = Join-Path $env:ProgramFiles 'episki-sensor'
New-Item -ItemType Directory -Force -Path $dest | Out-Null
Copy-Item -Force .\episki-sensor.exe $dest
if (Test-Path .\osqueryi.exe) { Copy-Item -Force .\osqueryi.exe $dest }
$exe = Join-Path $dest 'episki-sensor.exe'

if (-not (Get-Service episki-sensor -ErrorAction SilentlyContinue)) {
  sc.exe create episki-sensor binPath= "`"$exe`" run" start= auto obj= LocalSystem DisplayName= "episki sensor" | Out-Null
  sc.exe description episki-sensor "Read-only device inventory for episki" | Out-Null
  # Restart after 30s on failure, forever; reset the failure count daily.
  sc.exe failure episki-sensor reset= 86400 actions= restart/30000/restart/30000/restart/30000 | Out-Null
}
Start-Service episki-sensor
Write-Host "Installed and started. It enrolls itself once it has a deployment key (docs/deployment.md)."
