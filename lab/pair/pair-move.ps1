# pair-move.ps1 check|out|back   as administrator on win11. out needs C:\tvx\pair\{urls,token,ca.pem}
param([string]$Do)
$ErrorActionPreference = 'Stop'
$d = 'C:\ProgramData\Tripvex'; $h = 'C:\Backup'; $k = 'C:\tvx\aside'; $x = 'C:\Program Files\Tripvex\tripvex-agent.exe'
function Runs { [bool](Get-Process tripvex-agent -ErrorAction SilentlyContinue) }
function Stop-Agent {   # there is no clean stop on Windows
  Stop-ScheduledTask TripvexAgent; Get-Process tripvex-agent -ErrorAction SilentlyContinue | Stop-Process -Force
  Start-Sleep 2; if (Runs) { throw 'the agent still runs' } }
function Start-Agent { Start-ScheduledTask TripvexAgent; Start-Sleep 8; if (-not (Runs)) { throw 'the agent did not start' } }
function Isolated { (Get-Content "$d\state\state.json" -Raw) -match '"isolation":\["' }
switch ($Do) {
  'check' { if (Test-Path $k) { throw 'already moved' }; if (Isolated) { throw 'ISOLATED: release it first' }
            Select-String '^urls' "$d\agent.toml" | ForEach-Object Line }
  'out' { try {
    if (Test-Path $k) { throw 'already moved' }; if (Isolated) { throw 'ISOLATED: release it first' }
    $u = (Get-Content C:\tvx\pair\urls -Raw).Trim(); $t = (Get-Content C:\tvx\pair\token -Raw).Trim()
    try {
      Stop-Agent; New-Item -ItemType Directory $k | Out-Null; Copy-Item C:\tvx\canary?.txt $k
      Rename-Item $d Tripvex.prod; if (Test-Path $h) { Rename-Item $h Backup.prod }
    } catch {
      $e = $_; if (Test-Path "$d.prod") { Rename-Item "$d.prod" Tripvex }
      Remove-Item $k -Recurse -Force -ErrorAction SilentlyContinue; Start-Agent
      throw "nothing was moved, the old agent runs again: $e" }
    New-Item -ItemType Directory $d | Out-Null
    icacls $d /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    Copy-Item C:\tvx\pair\ca.pem "$d\ca-pair.pem"
    Get-Content "$d.prod\agent.toml" | Where-Object { $_ -notmatch '^ca_file = ' } | ForEach-Object {
      if ($_ -match '^urls = ') { "urls = [$u]" }
      elseif ($_ -match '^token = ') { "token = `"$t`""; "ca_file = '$d\ca-pair.pem'" } else { $_ }
    } | Set-Content -Encoding ascii "$d\agent.toml"
    Start-Agent; 'moved' } finally { Remove-Item C:\tvx\pair -Recurse -Force -ErrorAction SilentlyContinue } }
  'back' {
    if (-not (Test-Path "$d.prod")) {   # already back, or out was interrupted before it moved anything
      if (-not (Test-Path $k) -and -not (Runs)) { throw 'nothing is set aside, and no agent runs' }
      Remove-Item $k -Recurse -Force -ErrorAction SilentlyContinue; if (-not (Runs)) { Start-Agent }
      'already back'; Select-String '^urls' "$d\agent.toml" | ForEach-Object Line; return }
    if (-not (Test-Path "$d\agent.toml")) {   # out was interrupted before it wrote the pair's config
      if (Test-Path $d) { Remove-Item $d -Recurse -Force }
      if (Test-Path "$h.prod") { if (Test-Path $h) { Remove-Item $h -Recurse -Force }; Rename-Item "$h.prod" Backup }
      Rename-Item "$d.prod" Tripvex   # last: while it is there, back is not done
      Remove-Item $k -Recurse -Force -ErrorAction SilentlyContinue; Start-Agent
      'it had not left'; Select-String '^urls' "$d\agent.toml" | ForEach-Object Line; return }
    if (Test-Path "$d\agent.toml") { & $x release --yes; Stop-Agent; if (Isolated) { throw 'still isolated' } }
    Copy-Item "$k\canary?.txt" C:\tvx -Force
    foreach ($p in $d, $h) { if (Test-Path $p) { Remove-Item $p -Recurse -Force } }
    if (Test-Path "$h.prod") { Rename-Item "$h.prod" Backup }; Rename-Item "$d.prod" Tripvex   # last: see above
    $g = "$d\state\agent.log"; $n = @(Get-Content $g -ErrorAction SilentlyContinue).Count
    Remove-Item $k -Recurse -Force -ErrorAction SilentlyContinue   # all is back in its place: nothing to repeat
    try { Start-Agent } catch { throw 'all is back, but the old agent did not start: run Start-ScheduledTask TripvexAgent' }; Start-Sleep 12
    $m = @(Get-Content $g | Select-Object -Skip $n | Select-String 'heartbeat failed|server reachable again')
    if ($m.Count -and $m[-1].Line -match 'heartbeat failed') { throw 'back, but not reporting (it goes on trying): see state\agent.log' }
    Select-String '^urls' "$d\agent.toml" | ForEach-Object Line }
  default { throw 'check|out|back' }
}
