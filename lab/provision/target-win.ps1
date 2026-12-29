# Runs on a Windows target during provision (from C:\tvx, as an administrator):
# the agent's config, its decoy files, and the agent itself through its own
# `install`, so the scheduled task it runs as is tested too.
# args: <name> <server url> <operator net> [ca.pem]   token on C:\tvx\agent.token
param([string]$Name, [string]$Url, [string]$OpNet, [string]$Ca = '')
$ErrorActionPreference = 'Stop'
$d = 'C:\ProgramData\Tripvex'; $dest = 'C:\Program Files\Tripvex\tripvex-agent.exe'
if (Test-Path $dest) {
  # (Before its state goes, with the firewall policy to put back.)
  & $dest release --yes | Out-Null
  if ($LASTEXITCODE) { throw 'the old agent could not release this host' }
  Stop-ScheduledTask TripvexAgent -ErrorAction SilentlyContinue
  Get-Process tripvex-agent -ErrorAction SilentlyContinue | Stop-Process -Force
  Start-Sleep 1
}
Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory $d | Out-Null
icacls $d /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
$tok = (Get-Content C:\tvx\agent.token -Raw).Trim(); Remove-Item C:\tvx\agent.token
$caLine = ''
if ($Ca) { Move-Item -Force $Ca "$d\ca.pem"; $caLine = "ca_file = '$d\ca.pem'" }
1..4 | ForEach-Object { Set-Content "C:\tvx\canary$_.txt" 'canary do-not-touch' }
Set-Content -Encoding ascii C:\tvx\agent.toml @"
[agent]
id = "$Name"
interval_secs = 1
[server]
urls = ["$Url"]
token = "$tok"
$caLine
heartbeat_secs = 5
[alert]
min_severity = "low"
[response]
action = "isolate"
min_severity = "high"
alert_only_days = 0
cooldown_secs = 3
ai_review = false
lock_account = false
isolate_allow = ["$OpNet"]
[detect]
profile = "extended"
fim_interval_secs = 3
[watch]
canaries = ['C:\tvx\canary1.txt', 'C:\tvx\canary2.txt', 'C:\tvx\canary3.txt', 'C:\tvx\canary4.txt']
"@
C:\tvx\tripvex-agent.exe install --config C:\tvx\agent.toml
$rc = $LASTEXITCODE
Remove-Item C:\tvx\agent.toml
if ($rc) {
  "$Name`: the agent's install failed with exit code {0} (0x{0:X8}{1})" -f $rc, $(if ($rc -eq -1073741515) { ': a DLL it needs is not on this Windows' })
  exit 1
}
"$Name`: provisioned (agent -> $Url)"
