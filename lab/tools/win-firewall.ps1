# The state of a Windows lab host's firewall and network, as key=value lines.
# args: <address of another lab host with sshd>
param([string]$Peer)
$p = netsh advfirewall show allprofiles firewallpolicy | Out-String
"outbound=$(if ($p -match 'BlockOutbound') { 'blocked' } else { 'open' })"
$c = New-Object Net.Sockets.TcpClient
"peer=$(try { if ($c.ConnectAsync($Peer, 22).Wait(2000)) { 'yes' } else { 'no' } } catch { 'no' })"; $c.Dispose()
# Every rule, enabled or not: count and a hash of what decides its effect.
$r = Get-NetFirewallRule -PolicyStore PersistentStore | ForEach-Object { "$($_.Name)|$($_.Enabled)|$($_.Direction)|$($_.Action)|$($_.Profile)" } | Sort-Object
$h = [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes(($r -join "`n") + ($p -replace '\s+', ' ')))
"rules=$($r.Count)-$(-join ($h[0..5] | ForEach-Object { $_.ToString('x2') }))"
$s = 'C:\ProgramData\Tripvex\state'
"backup=$(if (Test-Path "$s\firewall-backup.wfw") { 'yes' } else { 'no' })"
"isolations=$(@(Select-String -Path "$s\agent.log" -Pattern 'host isolated via' -SimpleMatch -ErrorAction SilentlyContinue).Count)"
