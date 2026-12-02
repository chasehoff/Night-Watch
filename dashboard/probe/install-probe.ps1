<#
.SYNOPSIS
  Installs the Night Watch home probe on this PC, or removes it.

.DESCRIPTION
  Copies the probe to %LOCALAPPDATA%\NightWatchProbe, saves the dashboard address and the probe token
  in a file only you can read, checks that the dashboard accepts the token, and adds a scheduled task
  that starts the probe hidden whenever you sign in to Windows.

  Make the token first: dashboard > Settings > Home probe > Make a probe token. It is shown once.
  Run this again any time to update the probe; press Enter at the token prompt to keep the saved one.

.PARAMETER Server
  The dashboard address, for example https://nightwatch.example.com

.PARAMETER Node
  Full path to node.exe (version 20 or later). Defaults to the node on your PATH.

.PARAMETER NoTask
  Set everything up but do not add the scheduled task (run the probe by hand instead).

.PARAMETER Uninstall
  Stop the probe, remove the scheduled task and delete %LOCALAPPDATA%\NightWatchProbe.

.EXAMPLE
  .\dashboard\probe\install-probe.ps1 -Server https://nightwatch.example.com

.EXAMPLE
  .\dashboard\probe\install-probe.ps1 -Uninstall
#>
[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
  [Parameter(Mandatory = $true, ParameterSetName = 'Install', Position = 0)]
  [string]$Server,
  [Parameter(ParameterSetName = 'Install')]
  [string]$Node,
  [Parameter(ParameterSetName = 'Install')]
  [switch]$NoTask,
  [Parameter(Mandatory = $true, ParameterSetName = 'Uninstall')]
  [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
$TaskName = 'Night Watch probe'
$Dir = Join-Path $env:LOCALAPPDATA 'NightWatchProbe'
$Config = Join-Path $Dir 'config.json'
$ProbeJs = Join-Path $Dir 'app\probe\probe.mjs'

function Stop-Probe {
  $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
  if ($task -and $task.State -eq 'Running') { Stop-ScheduledTask -TaskName $TaskName }
  # A probe started by hand (or left over) runs as node.exe with our folder on its command line.
  Get-CimInstance Win32_Process -Filter "Name = 'node.exe'" |
    Where-Object { $_.CommandLine -and $_.CommandLine -like "*$Dir*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}

if ($Uninstall) {
  Stop-Probe
  if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
  }
  if (Test-Path $Dir) { Remove-Item -Recurse -Force $Dir }
  Write-Host 'Night Watch probe removed. Its token still works until you make a new one in Settings.'
  return
}

# ---- dashboard address ----
$Server = $Server.Trim().TrimEnd('/')
try { $uri = [Uri]$Server } catch { throw "'$Server' is not a web address." }
$isLocal = @('localhost', '127.0.0.1', '[::1]') -contains $uri.Host
if (-not ($uri.Scheme -eq 'https' -or ($uri.Scheme -eq 'http' -and $isLocal))) {
  throw 'The dashboard address must start with https:// (plain http:// is only allowed for localhost).'
}

# ---- node ----
if (-not $Node) {
  $cmd = Get-Command node.exe -ErrorAction SilentlyContinue
  if (-not $cmd) { throw 'Node.js was not found. Install Node 20 or later from https://nodejs.org, or pass -Node C:\path\to\node.exe.' }
  $Node = $cmd.Source
}
if (-not (Test-Path $Node)) { throw "No node.exe at $Node." }
# (Windows PowerShell drops inner quotes when it calls a program, so keep the node expression quote-free.)
$major = [int]("$(& $Node -p 'process.versions.node')".Split('.')[0])
if ($major -lt 20) { throw "The probe needs Node 20 or later; $Node is version $major." }

# ---- copy the probe ----
$Here = $PSScriptRoot
$Lib = Join-Path (Split-Path $Here -Parent) 'lib'
foreach ($f in @((Join-Path $Here 'probe.mjs'), (Join-Path $Lib 'parse.mjs'), (Join-Path $Lib 'findings.mjs'))) {
  if (-not (Test-Path $f)) { throw "Missing $f. Run this from a full copy of the Night Watch repository." }
}
Stop-Probe
New-Item -ItemType Directory -Force -Path (Join-Path $Dir 'app\probe'), (Join-Path $Dir 'app\lib') | Out-Null
Copy-Item -Force (Join-Path $Here 'probe.mjs') (Join-Path $Dir 'app\probe\probe.mjs')
Copy-Item -Force (Join-Path $Lib 'parse.mjs') (Join-Path $Dir 'app\lib\parse.mjs')
Copy-Item -Force (Join-Path $Lib 'findings.mjs') (Join-Path $Dir 'app\lib\findings.mjs')

# ---- token ----
$saved = $null
if (Test-Path $Config) {
  try { $saved = (Get-Content -Raw $Config | ConvertFrom-Json).token } catch { $saved = $null }
}
$token = $env:NW_PROBE_TOKEN
if (-not $token) {
  $prompt = 'Paste the probe token from Settings > Home probe'
  if ($saved) { $prompt += ' (or press Enter to keep the saved one)' }
  $secure = Read-Host -AsSecureString $prompt
  $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
  try { $token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
  if (-not $token -and $saved) { $token = $saved }
}
$token = "$token".Trim()
if ($token -notmatch '^nwp_[A-Za-z0-9_-]{20,200}$') { throw 'That does not look like a probe token (they start with nwp_). Make one in Settings > Home probe.' }

# ---- config file, readable only by you ----
$me = [Security.Principal.WindowsIdentity]::GetCurrent()
$previous = $null
if (Test-Path $Config) { $previous = [IO.File]::ReadAllText($Config) } else { New-Item -ItemType File -Path $Config | Out-Null }
& icacls.exe $Config /inheritance:r /grant:r ('*{0}:(F)' -f $me.User.Value) | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Could not restrict access to $Config." }
$json = @{ server = $Server; token = $token } | ConvertTo-Json
[IO.File]::WriteAllText($Config, $json)  # UTF-8 without a BOM
$token = $null

# A new install learns the home network from its first sweep.
Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $Dir 'home.json')

# ---- check the dashboard takes it ----
Write-Host 'Checking the dashboard...'
& $Node $ProbeJs --check --config $Config
if ($LASTEXITCODE -ne 0) {
  # Put back what worked before, and restart the probe that was running.
  if ($previous) {
    [IO.File]::WriteAllText($Config, $previous)
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) { Start-ScheduledTask -TaskName $TaskName }
    throw 'The dashboard did not accept the probe (see above). The previous settings are back in place.'
  }
  throw 'The dashboard did not accept the probe (see above). Nothing was scheduled.'
}
$previous = $null

if ($NoTask) {
  Write-Host "Set up without a scheduled task. Start it by hand with:`n  & '$Node' '$ProbeJs'"
  return
}

# ---- scheduled task: at sign-in, hidden, restarted if it stops ----
# conhost --headless gives node a console that never shows a window.
$conhost = Join-Path $env:WINDIR 'System32\conhost.exe'
$action = New-ScheduledTaskAction -Execute $conhost -Argument ('--headless "{0}" "{1}"' -f $Node, $ProbeJs) -WorkingDirectory $Dir
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $me.Name
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
  -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
$principal = New-ScheduledTaskPrincipal -UserId $me.Name -LogonType Interactive -RunLevel Limited
try {
  Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal `
    -Description 'Watches the home network and reports to the Night Watch dashboard.' -Force | Out-Null
} catch {
  throw "Could not add the scheduled task ($($_.Exception.Message)). Try again from a PowerShell window opened with Run as administrator."
}
Start-ScheduledTask -TaskName $TaskName

Write-Host ''
Write-Host "Night Watch probe installed. It starts when you sign in and reports every minute to $Server."
Write-Host "Log: $(Join-Path $Dir 'probe.log')"
Write-Host 'The Home network section fills in after the first sweep (about a minute).'
