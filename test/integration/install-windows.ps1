# install.ps1 test on a real Windows host. Run elevated:
#   .\install-windows.ps1 -Zip <release windows-amd64 .zip> -Pqctest <pqctest.exe> -Certs <dir with testcert.pem/testkey.pem>
param([Parameter(Mandatory)][string]$Zip, [Parameter(Mandatory)][string]$Pqctest, [Parameter(Mandatory)][string]$Certs)
$ErrorActionPreference = 'Continue'
$script:Pass = 0; $script:Fail = 0
function Ok($m)  { Write-Host "PASS: $m" -ForegroundColor Green; $script:Pass++ }
function Bad($m) { Write-Host "FAIL: $m" -ForegroundColor Red;   $script:Fail++ }
function T($name, [bool]$cond, $detail = '') { if ($cond) { Ok $name } else { Bad "$name $detail" } }
$os = Get-CimInstance Win32_OperatingSystem
Write-Host "=== $($os.Caption) $($os.Version): install.ps1 ==="

$work = Join-Path $env:TEMP "pqcgate-install-test"
Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
Expand-Archive -Path $Zip -DestinationPath $work
$pkg = (Get-ChildItem $work -Directory | Select-Object -First 1).FullName
$inst = Join-Path $pkg 'install.ps1'
$prog = Join-Path $env:ProgramFiles 'pqcgate'
$data = Join-Path $env:ProgramData 'pqcgate'
$cfg  = Join-Path $data 'pqcgate.yaml'
$lnk  = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\PQC Gate.lnk'
# The desktop app shows its main window (it opens the setup assistant
# instead when there is no config, so only call this with one in place).
function Ui-Window {
  $p = Start-Process -PassThru "$prog\pqcgate-ui.exe" -ArgumentList '-c', $cfg
  $h = [IntPtr]::Zero
  for ($i = 0; $i -lt 20 -and $h -eq [IntPtr]::Zero; $i++) { Start-Sleep -Milliseconds 500; $p.Refresh(); $h = $p.MainWindowHandle }
  $title = $p.MainWindowTitle
  return @{ Proc = $p; Ok = ($h -ne [IntPtr]::Zero -and $title -eq 'PQC Gate'); Title = $title }
}
function Run-Install { & powershell -NoProfile -ExecutionPolicy Bypass -File $inst @args *>&1 | Out-String }
function Svc { Get-Service pqcgate -ErrorAction SilentlyContinue }
function Mail([string]$groups, [string]$expect) { & $Pqctest send -addr 127.0.0.1:2825 -groups $groups -expect $expect *> $null; $LASTEXITCODE -eq 0 }

# Start clean: install.ps1 keeps an existing config, so a pqcgate.yaml left by an
# earlier install would stand in for the example. Move it aside; restored at the end.
$saved = $null
if (Test-Path $data) {
  $saved = "$data.before-test-$(Get-Date -Format yyyyMMddHHmmss)"
  Move-Item $data $saved
  Write-Host "NOTE: moved the existing $data to $saved for the test"
}

$backend = Start-Process -PassThru -WindowStyle Hidden $Pqctest -ArgumentList 'mx','-listen','127.0.0.1:2801','-groups','none','-out',(Join-Path $env:TEMP 'pqc-backend.log')

# 1. Fresh install with the example config: registered, Manual, stopped.
$o = Run-Install
T 'install.ps1 (example config)' ((Test-Path "$prog\pqcgate.exe") -and (Test-Path $cfg)) $o
T 'pqcadv.exe not installed' (-not (Test-Path "$prog\pqcadv.exe"))
T 'pqcgate-ui.exe installed, Start menu shortcut' ((Test-Path "$prog\pqcgate-ui.exe") -and (Test-Path $lnk))
$ui = Ui-Window
T 'pqcgate-ui opens its window' $ui.Ok "title '$($ui.Title)'"
Stop-Process -Id $ui.Proc.Id -Force -ErrorAction SilentlyContinue
$v = (& "$prog\pqcgate.exe" version)
T "installed $v" ($v -match '^pqcgate \d')
T 'service registered' ([bool](Svc))
T 'service Manual and Stopped until started on purpose' ((Svc).StartType -eq 'Manual' -and (Svc).Status -eq 'Stopped') "$((Svc).StartType)/$((Svc).Status)"
T 'Program Files folder on machine PATH' (([Environment]::GetEnvironmentVariable('Path','Machine') -split ';') -contains $prog)
$y = Get-Content -Raw $cfg
T 'example config rewritten for Windows paths' ($y.Contains('C:/ProgramData/pqcgate/events.jsonl') -and -not $y.Contains('/var/log/')) "`n$o`n$(($y -split "`n" | Select-Object -First 8) -join "`n")"
& "$prog\pqcgate.exe" check -c $cfg *> $null; T 'example config passes check' ($LASTEXITCODE -eq 0)
$acl = (Get-Acl $data).Access | Where-Object { $_.IdentityReference -match 'Users$' }
T 'Users can only read ProgramData\pqcgate' ($acl -and -not ($acl.FileSystemRights -match 'Write|Modify|FullControl')) "$($acl.FileSystemRights)"

# 2. Install a real config and start.
$tls = Join-Path $data 'tls'; New-Item -ItemType Directory -Force $tls | Out-Null
Copy-Item (Join-Path $Certs 'testcert.pem') "$tls\cert.pem"; Copy-Item (Join-Path $Certs 'testkey.pem') "$tls\key.pem"
$gw = Join-Path $env:TEMP 'pqc-gw.yaml'
@"
timezone: UTC
log: {file: 'C:/ProgramData/pqcgate/events.jsonl', stderr: false}
defaults: {reverse_dns: false}
switches: {smtp_inbound: {mode: enforce}}
listeners:
  - {name: mx, protocol: smtp, listen: "127.0.0.1:2825", backend: "127.0.0.1:2801", cert: 'C:/ProgramData/pqcgate/tls/cert.pem', key: 'C:/ProgramData/pqcgate/tls/key.pem'}
"@ | Set-Content -Encoding ASCII $gw
$o = Run-Install -Config $gw -Start
Start-Sleep 3
T 'install.ps1 -Config -Start: service Running' ((Svc).Status -eq 'Running') $o
T 'service now Automatic' ((Svc).StartType -eq 'Automatic')
T 'previous config kept as .bak' (Test-Path "$cfg.bak")
T 'service passes PQC mail' (Mail pqc 250)
T 'service refuses classical mail (454)' (Mail classical 454)

# 3. Upgrade (rerun without -Start): restarted, config kept. The app is
# left open: it locks its exe, so install.ps1 has to close it first.
Add-Content -Path $cfg -Value '# local edit'
$ui = Ui-Window
$o = Run-Install
T 'upgrade: open app closed, then replaced' ($ui.Proc.HasExited -and (Test-Path "$prog\pqcgate-ui.exe") -and $o.Contains('closed the running PQC Gate app')) $o
Start-Sleep 3
T 'upgrade: service Running again' ((Svc).Status -eq 'Running') $o
T 'upgrade: edited config kept' ((Get-Content -Raw $cfg).Contains('# local edit'))
T 'upgrade: still passes PQC mail' (Mail pqc 250)

# 4. Uninstall, then purge.
$o = Run-Install -Uninstall
T 'uninstall: service removed' (-not (Svc)) $o
T 'uninstall: program folder removed' (-not (Test-Path $prog))
T 'uninstall: Start menu shortcut removed' (-not (Test-Path $lnk))
T 'uninstall: removed from machine PATH' (-not (([Environment]::GetEnvironmentVariable('Path','Machine') -split ';') -contains $prog))
T 'uninstall: config kept' (Test-Path $cfg)
$o = Run-Install -Uninstall -Purge
T 'purge: ProgramData\pqcgate removed' (-not (Test-Path $data)) $o

Stop-Process -Id $backend.Id -Force -ErrorAction SilentlyContinue
if ($saved) {
  if (Test-Path $data) { Remove-Item -Recurse -Force $data }
  Move-Item $saved $data
  Write-Host "NOTE: restored $data"
}
Write-Host "=== Windows install.ps1: $script:Pass passed, $script:Fail failed ==="
if ($script:Fail -gt 0) { exit 1 }
