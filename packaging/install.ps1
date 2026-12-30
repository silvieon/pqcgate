<#
.SYNOPSIS
  Install, upgrade or remove pqcgate as a Windows service. Run it from the
  extracted release zip in an elevated PowerShell.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install.ps1            # install or upgrade; never overwrites an existing config
  powershell -ExecutionPolicy Bypass -File .\install.ps1 -Start     # ... and start the service
  powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall # remove program and service; keep config and logs
  powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall -Purge   # ... and remove C:\ProgramData\pqcgate

.PARAMETER Config
  Install this config file, replacing the current one (the old one is kept as pqcgate.yaml.bak).
.PARAMETER Prefix
  Program folder. Default: C:\Program Files\pqcgate
.PARAMETER NoService
  Install the program and config only.
#>
param(
  [switch]$Start,
  [switch]$Uninstall,
  [switch]$Purge,
  [switch]$NoService,
  [string]$Config,
  [string]$Prefix = (Join-Path $env:ProgramFiles 'pqcgate')
)
$ErrorActionPreference = 'Stop'

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'install.ps1: run this from an elevated PowerShell (Run as Administrator).'
}

$Data = Join-Path $env:ProgramData 'pqcgate'
$Cfg  = Join-Path $Data 'pqcgate.yaml'
$Exe  = Join-Path $Prefix 'pqcgate.exe'
$Ui   = Join-Path $Prefix 'pqcgate-ui.exe'
$Lnk  = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\PQC Gate.lnk'
function Say($m) { Write-Host "pqcgate: $m" }
function Invoke-Pqcgate { & $Exe @args; if ($LASTEXITCODE -ne 0) { throw "pqcgate $args failed (exit $LASTEXITCODE)" } }

function Stop-PqcService {
  $s = Get-Service pqcgate -ErrorAction SilentlyContinue
  if ($s -and $s.Status -ne 'Stopped') {
    Stop-Service pqcgate -Force
    $s.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
  }
}

# The desktop app locks its exe while open (in the window or the tray).
function Stop-PqcUi {
  Get-Process pqcgate-ui -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $Ui } | ForEach-Object {
    Stop-Process -Id $_.Id -Force; Say 'closed the running PQC Gate app'
  }
}

function Set-MachinePath([bool]$add) {
  $p = [Environment]::GetEnvironmentVariable('Path', 'Machine')
  $parts = @($p -split ';' | Where-Object { $_ -and ($_.TrimEnd('\') -ne $Prefix.TrimEnd('\')) })
  if ($add) { $parts += $Prefix }
  $new = $parts -join ';'
  if ($new -ne $p) { [Environment]::SetEnvironmentVariable('Path', $new, 'Machine') }
}

# Each user can have the app start at sign-in. Remove that for the users who
# are signed in; for others Windows ignores an entry whose program is gone.
function Remove-SignIn {
  foreach ($h in Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue) {
    $k = "Registry::$($h.Name)\Software\Microsoft\Windows\CurrentVersion\Run"
    $v = (Get-ItemProperty $k -Name 'PQC Gate' -ErrorAction SilentlyContinue).'PQC Gate'
    if ($v -and $v.TrimStart('"').StartsWith($Ui, [StringComparison]::OrdinalIgnoreCase)) {
      Remove-ItemProperty $k -Name 'PQC Gate'
      Say 'removed the sign-in entry'
    }
  }
}

if ($Uninstall) {
  if (Get-Service pqcgate -ErrorAction SilentlyContinue) {
    Stop-PqcService
    if (Test-Path $Exe) { Invoke-Pqcgate service uninstall } else { sc.exe delete pqcgate | Out-Null }
    Say 'removed the pqcgate service'
  }
  Stop-PqcUi
  Remove-SignIn
  if (Test-Path $Lnk) { Remove-Item -Force $Lnk }
  Set-MachinePath $false
  if (Test-Path $Prefix) { Remove-Item -Recurse -Force $Prefix; Say "removed $Prefix" }
  if ($Purge) {
    if (Test-Path $Data) { Remove-Item -Recurse -Force $Data; Say "purged $Data" }
  } else {
    Say "kept $Data (use -Purge to remove it)"
  }
  return
}

$src = Join-Path $PSScriptRoot 'pqcgate.exe'
if (-not (Test-Path $src)) { throw "install.ps1: $src not found; run this from the extracted release zip" }

# The service runs as LocalSystem and its config decides what it listens on,
# so only Administrators and SYSTEM may change files under ProgramData\pqcgate.
# Any user can create that folder before the first install, so this stops,
# before anything is changed, if it or a file in it isn't an administrator's.
& $src service prepare-folder
if ($LASTEXITCODE -ne 0) { throw "install.ps1: $Data can't be used (see above); nothing was installed or changed" }

# Upgrade: the running service locks pqcgate.exe.
$svc = Get-Service pqcgate -ErrorAction SilentlyContinue
$wasRunning = $svc -and $svc.Status -eq 'Running'
Stop-PqcService
Stop-PqcUi

New-Item -ItemType Directory -Force $Prefix | Out-Null
Copy-Item -Force $src $Exe
$uiSrc = Join-Path $PSScriptRoot 'pqcgate-ui.exe'
if (Test-Path $uiSrc) {
  Copy-Item -Force $uiSrc $Ui
  # Start menu entry for all users.
  $sh = (New-Object -ComObject WScript.Shell).CreateShortcut($Lnk)
  $sh.TargetPath = $Ui; $sh.WorkingDirectory = $Prefix; $sh.Description = 'Watch and configure the pqcgate gateway'
  $sh.Save()
  Say "installed $Ui (Start menu: PQC Gate)"
}
foreach ($f in 'README.md', 'LICENSE', 'CHANGELOG.md') {
  $p = Join-Path $PSScriptRoot $f; if (Test-Path $p) { Copy-Item -Force $p $Prefix }
}
Say "installed $Exe ($(& $Exe version))"
Set-MachinePath $true

# Users may read the config and the log (the desktop app shows both), but not
# private keys: tls\ is for those, and only Administrators and SYSTEM can open
# it. If someone set the service to another account, that account reads its key
# through the Users entry, so leave an existing folder as it is.
$Tls = Join-Path $Data 'tls'
$acct = (Get-CimInstance Win32_Service -Filter "Name='pqcgate'").StartName
if (-not $acct -or $acct -eq 'LocalSystem' -or -not (Test-Path $Tls)) {
  New-Item -ItemType Directory -Force $Tls | Out-Null
  icacls $Tls /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
  icacls $Tls /remove:g '*S-1-5-32-545' | Out-Null   # access granted on the folder itself, not inherited
} else {
  Say "WARNING: the service runs as $acct, so $Tls was left as it is; check that ordinary users can't read the private key in it"
}

if ($Config) {
  if (Test-Path $Cfg) { Copy-Item -Force $Cfg "$Cfg.bak" }
  Copy-Item -Force $Config $Cfg
  Say "installed $Cfg from $Config"
} elseif (-not (Test-Path $Cfg)) {
  $example = Get-Content -Raw (Join-Path $PSScriptRoot 'deploy\pqcgate.example.yaml')
  $example = $example.Replace('/var/log/pqcgate/', 'C:/ProgramData/pqcgate/').Replace('/etc/pqcgate/', 'C:/ProgramData/pqcgate/')
  [IO.File]::WriteAllText($Cfg, $example, (New-Object Text.UTF8Encoding $false))
  Say "installed example config $Cfg"
} else {
  Say "kept existing $Cfg"
}

& $Exe check -c $Cfg *> $null
$ok = $LASTEXITCODE -eq 0
if (-not $ok) { Say "WARNING: $Cfg does not pass 'pqcgate check'; fix it before starting" }

if (-not $NoService) {
  if (-not (Get-Service pqcgate -ErrorAction SilentlyContinue)) {
    Invoke-Pqcgate service install -c $Cfg | Out-Null
    # Until it has been started on purpose, don't let a reboot start it on an unedited config.
    Set-Service pqcgate -StartupType Manual
    Say 'registered the pqcgate service'
  }
  if ($ok -and ($Start -or $wasRunning)) {
    Set-Service pqcgate -StartupType Automatic
    Start-Service pqcgate
    Say 'service started (automatic start)'
  }
}

if (-not $Start -and -not $wasRunning) {
  Write-Host ''
  Write-Host "Next: open PQC Gate from the Start menu to set up and start the gateway,"
  Write-Host "or edit $Cfg, run 'pqcgate check -c `"$Cfg`"', then 'Start-Service pqcgate'."
  Write-Host '(Open a new shell for pqcgate to be on PATH.)'
}
