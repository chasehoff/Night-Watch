<#
.SYNOPSIS
  Copy Night Watch to the VPS and install or update it.

.EXAMPLE
  .\deploy\deploy.ps1 -SshHost myvps
  .\deploy\deploy.ps1 -SshHost myvps -DigestTimezone America/Chicago

.NOTES
  SshHost is a host alias from ~/.ssh/config or user@host. The remote user
  needs sudo. Secrets in /etc/sitewatch/env are never touched.
#>
param(
    [Parameter(Mandatory = $true)] [string] $SshHost,
    [string] $DigestTimezone = ''
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$tarball = Join-Path $env:TEMP 'night-watch.tar.gz'

Push-Location $root
try {
    & tar -czf $tarball package.json package-lock.json sites.json src deploy
    if ($LASTEXITCODE) { throw 'Packing the project failed.' }
}
finally { Pop-Location }

& scp $tarball "${SshHost}:/tmp/night-watch.tar.gz"
if ($LASTEXITCODE) { throw 'Copying to the server failed.' }

$remote = 'set -e; rm -rf /tmp/night-watch; mkdir -p /tmp/night-watch; tar -xzf /tmp/night-watch.tar.gz -C /tmp/night-watch; ' +
    "sudo bash /tmp/night-watch/deploy/install.sh /tmp/night-watch $DigestTimezone; rm -rf /tmp/night-watch /tmp/night-watch.tar.gz"
& ssh -t $SshHost $remote
if ($LASTEXITCODE) { throw 'Install on the server failed.' }
Remove-Item $tarball
