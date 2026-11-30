# Install the episki sensor on Windows and connect it to episki.
#
#   & ([scriptblock]::Create((irm https://github.com/episki/sensor/releases/latest/download/install.ps1))) -Key epd_...
#   .\install.ps1 -Key epd_... [-Server https://...] [-Version 1.2.3]
#
# Run from an elevated PowerShell (or as SYSTEM from Intune, SCCM, BigFix, an
# RMM). Downloads the MSI for this architecture from the episki/sensor GitHub
# release, checks it against that release's checksums.txt, and installs it
# silently with msiexec, passing the key as the MSI's DEPLOYMENT_KEY property.
# The MSI never writes that property to its log (it is a hidden property)
# and saves the key readable by SYSTEM and Administrators only. Like any MSI
# property it is on msiexec's command line while the install runs, visible
# to administrators; $env:EPISKI_DEPLOYMENT_KEY keeps it off this script's
# own command line.
[CmdletBinding()]
param(
  [string]$Key = $env:EPISKI_DEPLOYMENT_KEY,
  [string]$Server = $env:EPISKI_SERVER,
  [string]$Version = ''
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run this from an elevated PowerShell (or as SYSTEM).'
}
if ($Key -and $Key -notmatch '^ep[de]_[A-Za-z0-9_-]{43}$') {
  throw 'The deployment key has the wrong shape (expected epd_ followed by 43 characters).'
}
if ($Server -and $Server -notmatch '^https://[^/\s"]+/?$') {
  throw 'The server must be an https origin, e.g. https://app.episki.com.'
}
if ($Version -and $Version.TrimStart('v') -notmatch '^[0-9A-Za-z.+-]+$') {
  throw "Unexpected version '$Version'."
}

$releases = 'https://github.com/episki/sensor/releases'
$base = if ($Version) { "$releases/download/v$($Version.TrimStart('v'))" } else { "$releases/latest/download" }
$arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64' -or $env:PROCESSOR_ARCHITEW6432 -eq 'ARM64') { 'arm64' } else { 'x64' }
$asset = "episki-sensor-windows-$arch.msi"

$work = Join-Path ([IO.Path]::GetTempPath()) ("episki-sensor-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $work | Out-Null
try {
  Write-Host "Downloading $asset ..."
  $msi = Join-Path $work $asset
  Invoke-WebRequest -UseBasicParsing -Uri "$base/$asset" -OutFile $msi
  $sums = (Invoke-WebRequest -UseBasicParsing -Uri "$base/checksums.txt").Content
  $want = $null
  foreach ($line in ($sums -split "`n")) {
    $f = $line.Trim() -split '\s+'
    if ($f.Count -ge 2 -and ($f[1] -eq $asset -or $f[1] -eq "*$asset")) { $want = $f[0].ToLower(); break }
  }
  if (-not $want) { throw "$asset is not listed in the release's checksums.txt." }
  $got = (Get-FileHash -Algorithm SHA256 -Path $msi).Hash.ToLower()
  if ($got -ne $want) { throw "$asset`: SHA-256 $got does not match checksums.txt ($want)." }

  Write-Host 'Installing ...'
  $msiArgs = @('/i', "`"$msi`"", '/qn', '/norestart')
  if ($Key) { $msiArgs += "DEPLOYMENT_KEY=$Key" }
  if ($Server) { $msiArgs += "SERVER=$Server" }
  $p = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList $msiArgs -Wait -PassThru
  if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) { throw "msiexec failed with exit code $($p.ExitCode)." }
} finally {
  Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}

if ($Key) {
  Write-Host 'Installed. The sensor connects to episki within a minute; check with: & "$env:ProgramFiles\episki-sensor\episki-sensor.exe" status'
} else {
  Write-Host 'Installed. Connect it with a deployment key from episki (Assets > Sensors > Deploy):'
  Write-Host "  'epd_...' | & `"`$env:ProgramFiles\episki-sensor\episki-sensor.exe`" set-deployment-key"
}
