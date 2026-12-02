<#
.SYNOPSIS
  Copy Night Watch to the VPS and install or update it, dashboard included.

.EXAMPLE
  .\deploy\deploy.ps1 -SshHost nightwatch -DigestTimezone America/New_York

.EXAMPLE
  .\deploy\deploy.ps1 -SshHost nightwatch -DashboardUrl https://nightwatch.example.com

.NOTES
  SshHost is a host alias from ~/.ssh/config or user@host. The remote user
  needs sudo. Secrets in /etc/sitewatch/env are never touched.
  DashboardUrl is the address you will open the dashboard at. The server keeps
  it after the first deploy, so later deploys can leave it out.
#>
param(
    [Parameter(Mandatory = $true)] [string] $SshHost,
    [string] $DigestTimezone = '',
    [string] $DashboardUrl = ''
)
# Not 'Stop': some hosts turn ssh/tar warnings on stderr into terminating
# errors. Every native command's exit code is checked instead.
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$tarball = Join-Path $env:TEMP 'night-watch.tar.gz'

# Both end up in a remote shell command, so only plain values get through.
if ($DigestTimezone -notmatch '^[A-Za-z0-9_+/-]*$') { throw "DigestTimezone looks wrong: $DigestTimezone" }
if ($DashboardUrl -and $DashboardUrl -notmatch '^https://[A-Za-z0-9.-]+(:\d{1,5})?/?$') {
    throw 'DashboardUrl must look like https://nightwatch.example.com'
}

Push-Location $root
try {
    # The mockups hold real addresses and the tools are for local work; neither goes to the server.
    & tar -czf $tarball --exclude dashboard/mockups --exclude dashboard/tools package.json package-lock.json sites.json src dashboard deploy
    if ($LASTEXITCODE) { throw 'Packing the project failed.' }
}
finally { Pop-Location }

& scp $tarball "${SshHost}:/tmp/night-watch.tar.gz"
if ($LASTEXITCODE) { throw 'Copying to the server failed.' }

# --warning=no-unknown-keyword: Windows tar adds file-attribute headers that GNU tar doesn't know.
$remote = 'set -e; rm -rf /tmp/night-watch; mkdir -p /tmp/night-watch; tar --warning=no-unknown-keyword -xzf /tmp/night-watch.tar.gz -C /tmp/night-watch; ' +
    "sudo bash /tmp/night-watch/deploy/install.sh /tmp/night-watch '$DigestTimezone' '$DashboardUrl'; rm -rf /tmp/night-watch /tmp/night-watch.tar.gz"
& ssh -t $SshHost $remote
if ($LASTEXITCODE) { throw 'Install on the server failed.' }
Remove-Item $tarball
