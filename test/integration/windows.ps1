# Integration test for a real Windows host (Windows 10/11 or Server 2019+).
# Run from an elevated PowerShell in the folder holding the Windows build:
#   pqcgate.exe, pqctest.exe, policy.test.exe, gateway.test.exe, audit.test.exe,
#   testcert.pem, testkey.pem
#   powershell -ExecutionPolicy Bypass -File .\windows.ps1
# Elevation is only needed for the service section; the rest runs as a normal user.
$ErrorActionPreference = 'Continue'
$B = Split-Path -Parent $MyInvocation.MyCommand.Path
$Run = Join-Path $B 'run'
New-Item -ItemType Directory -Force -Path $Run | Out-Null
$script:Pass = 0; $script:Fail = 0
function Ok($m)  { Write-Host "PASS: $m" -ForegroundColor Green; $script:Pass++ }
function Bad($m) { Write-Host "FAIL: $m" -ForegroundColor Red;   $script:Fail++ }
function Check($name, [scriptblock]$cmd) {
  $out = & $cmd 2>&1 | Out-String
  if ($LASTEXITCODE -eq 0) { Ok "$name :: $(($out.Trim() -split "`n")[-1])" } else { Bad "$name :: $out" }
}
$os = (Get-CimInstance Win32_OperatingSystem)
Write-Host "=== $($os.Caption) $($os.Version) ==="

foreach ($t in 'policy','gateway','audit','krb','adversary','logx') {
  Check "go test suite: $t" { & "$B\$t.test.exe" '-test.count=1' }  # quoted: Windows PowerShell 5.1 splits -test.count=1 at the dot
}

$cert = Join-Path $B 'testcert.pem'; $key = Join-Path $B 'testkey.pem'
$log = Join-Path $Run 'events.jsonl'
$cfg = Join-Path $Run 'gw.yaml'
@"
timezone: Europe/Berlin
log: {file: '$log', stderr: false}
defaults: {reverse_dns: false}
switches: {smtp_inbound: {mode: enforce}, smtp_outbound: {mode: enforce}, imap: {mode: report}}
global: {mode: off, schedule: {phases: [{from: "2035-01-01", mode: enforce}]}}
allowlist: {domains: [legacy.test]}
routes: {pq.test: ["127.0.0.1:2802"], classic.test: ["127.0.0.1:2803"], legacy.test: ["127.0.0.1:2803"]}
listeners:
  - {name: mx, protocol: smtp, listen: "127.0.0.1:2825", backend: "127.0.0.1:2801", cert: '$cert', key: '$key'}
  - {name: out, protocol: smtp-outbound, listen: "127.0.0.1:2826"}
"@ | Set-Content -Encoding UTF8 $cfg

Check "check config (Windows paths, IANA zone)" { & "$B\pqcgate.exe" check -c $cfg }
$procs = @()
$procs += Start-Process -PassThru -WindowStyle Hidden "$B\pqctest.exe" -ArgumentList 'mx','-listen','127.0.0.1:2801','-groups','none','-out',"$Run\backend.log"
$procs += Start-Process -PassThru -WindowStyle Hidden "$B\pqctest.exe" -ArgumentList 'mx','-listen','127.0.0.1:2802','-groups','all','-out',"$Run\pq.log"
$procs += Start-Process -PassThru -WindowStyle Hidden "$B\pqctest.exe" -ArgumentList 'mx','-listen','127.0.0.1:2803','-groups','classical','-out',"$Run\cl.log"
$gw = Start-Process -PassThru -WindowStyle Hidden "$B\pqcgate.exe" -ArgumentList 'run','-c',$cfg
Start-Sleep 3

Check "inbound PQC accepted"              { & "$B\pqctest.exe" send -addr 127.0.0.1:2825 -groups pqc -expect 250 }
Check "inbound classical refused"         { & "$B\pqctest.exe" send -addr 127.0.0.1:2825 -groups classical -expect 454 }
Check "inbound plaintext refused"         { & "$B\pqctest.exe" send -addr 127.0.0.1:2825 -plain -expect 530 }
Check "outbound to PQC MX"                { & "$B\pqctest.exe" send -addr 127.0.0.1:2826 -plain -to bob@pq.test -expect 250 }
Check "outbound to classical MX deferred" { & "$B\pqctest.exe" send -addr 127.0.0.1:2826 -plain -to bob@classic.test -expect 450 }
Check "outbound allowlisted classical"    { & "$B\pqctest.exe" send -addr 127.0.0.1:2826 -plain -to bob@legacy.test -expect 250 }
if (Select-String -Quiet -Path $log -Pattern '"verdict":"reject"') { Ok "event log written" } else { Bad "event log missing" }

$s = & "$B\pqcgate.exe" status -c $cfg -at 2035-01-01T00:30 | Out-String
if ($s -match 'imap\s+report\s+enforce\s+enforce \(global\)') { Ok "schedule: global enforce at 2035-01-01 00:30 Berlin" } else { Bad "status: $s" }

(Get-Content $cfg) -replace 'smtp_inbound: \{mode: enforce\}','smtp_inbound: {mode: report}' | Set-Content -Encoding UTF8 $cfg
Start-Sleep 20
Check "file-watch reload: classical accepted (report)" { & "$B\pqctest.exe" send -addr 127.0.0.1:2825 -groups classical -expect 250 }
Stop-Process -Id $gw.Id -Force

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($admin) {
  Check "service install" { & "$B\pqcgate.exe" service install -c $cfg }
  Check "service start"   { & "$B\pqcgate.exe" service start }
  Start-Sleep 4
  if ((Get-Service pqcgate).Status -eq 'Running') { Ok "service is Running" } else { Bad "service status $((Get-Service pqcgate).Status)" }
  Check "service accepts PQC mail" { & "$B\pqctest.exe" send -addr 127.0.0.1:2825 -groups pqc -expect 250 }
  Check "service stop"      { & "$B\pqcgate.exe" service stop }
  Start-Sleep 3
  Check "service uninstall" { & "$B\pqcgate.exe" service uninstall }
} else {
  Write-Host "SKIP: service tests need an elevated PowerShell"
}
$procs | ForEach-Object { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue }
Write-Host "=== Windows: $script:Pass passed, $script:Fail failed ==="
if ($script:Fail -gt 0) { exit 1 }
