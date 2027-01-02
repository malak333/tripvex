# The agent next to the logs of a real Windows, which Wine does not have: does
# it see commands that end at once, a new account, a new service, and a log that
# was cleared?
#
#   $env:TRIPVEX_E2E_THROWAWAY = "1"
#   powershell -ExecutionPolicy Bypass -File scripts\windows-e2e.ps1 <tripvex-agent.exe>
#
# As an administrator, and only on a machine that is thrown away afterwards: it
# makes Windows record program starts, makes an account and a service (and
# removes them), and clears the Security log. The agent only reports: it runs
# with --dry-run and response.action = "alert", and its server does not exist.
# What looks like an attack is a copy of whoami.exe with other arguments.
param([Parameter(Mandatory = $true)][string]$Agent)
$ErrorActionPreference = "Stop"
if ($env:TRIPVEX_E2E_THROWAWAY -ne "1") {
    throw "this changes the machine it runs on: set TRIPVEX_E2E_THROWAWAY=1 on one that is thrown away"
}
$Agent = (Resolve-Path $Agent).Path
$work = "C:\tripvex-e2e"
$log = "$work\agent.log"
$starts = "{0CCE922B-69AE-11D9-BED3-505054503030}"
New-Item -ItemType Directory -Force "$work\state" | Out-Null
@"
[agent]
id = "windows-e2e"
state_dir = '$work\state'
interval_secs = 2
[server]
urls = ["http://127.0.0.1:9"]
token = "local-test-only-not-a-real-token-0000"
[response]
action = "alert"
dry_run = true
[honeytokens]
enabled = false
[detect]
profile = "extended"
"@ | Set-Content -Encoding ASCII "$work\agent.toml"

function Step($text) { Write-Host "== $text" }

function Read-Log {
    # (The agent has it open.)
    $f = [IO.File]::Open($log, "Open", "Read", "ReadWrite")
    try { (New-Object IO.StreamReader($f)).ReadToEnd() -split "`r?`n" } finally { $f.Close() }
}

function Findings { Read-Log | Where-Object { $_ -match "\] finding \[" } }

function Wait-Line($what, $pattern, $secs = 60) {
    $from = Get-Date
    while (((Get-Date) - $from).TotalSeconds -lt $secs) {
        $found = @(Read-Log | Where-Object { $_ -match $pattern })
        if ($found) {
            Write-Host ("   {0}: after {1:n0} s" -f $what, ((Get-Date) - $from).TotalSeconds)
            return $found[0]
        }
        Start-Sleep -Milliseconds 500
    }
    throw "${what}: nothing like '$pattern' within $secs s"
}

# Starts a program that ends at once, and waits for it.
function Start-Short($exe, $arguments) {
    $i = New-Object Diagnostics.ProcessStartInfo($exe, $arguments)
    $i.UseShellExecute = $false
    $i.CreateNoWindow = $true
    $i.RedirectStandardOutput = $true
    $i.RedirectStandardError = $true
    $p = [Diagnostics.Process]::Start($i)
    $p.StandardOutput.ReadToEnd() | Out-Null
    $p.WaitForExit()
}

function Check-Says($pattern) {
    # (PowerShell 5 takes what it writes to its log for an error.)
    $ErrorActionPreference = "Continue"
    $said = & $Agent check --config "$work\agent.toml" 2>$null | Out-String
    if ($said -notmatch $pattern) { throw "check does not say '$pattern':`n$said" }
}

$running = $null
try {
    Step "check says what Windows records"
    auditpol /set "/subcategory:$starts" /success:disable | Out-Null
    Check-Says "program starts: Windows does not record them"
    auditpol /set "/subcategory:$starts" /success:enable | Out-Null
    reg add HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f | Out-Null
    Check-Says "program starts: Windows records them, with command lines"

    Step "a start is written down when it happens"
    $p = Start-Process ping.exe "-n 4 127.0.0.1" -PassThru -WindowStyle Hidden
    $began = $p.StartTime
    $p.WaitForExit()
    $id = "0x{0:x}" -f $p.Id
    $query = "*[System[EventID=4688]] and *[EventData[Data[@Name='NewProcessId']='$id']]"
    Start-Sleep 2
    $wrote = (Get-WinEvent -LogName Security -FilterXPath $query -MaxEvents 1).TimeCreated
    $after = ($wrote - $began).TotalMilliseconds
    Write-Host ("   {0:n1} ms after it" -f $after)
    if ($after -lt -5 -or $after -gt 1000) { throw "the agent would take it for another program" }

    Step "the agent learns this machine"
    foreach ($n in "relay", "artx-e2e") { Copy-Item "$env:SystemRoot\System32\whoami.exe" "$work\$n.exe" }
    $options = @{
        FilePath = $Agent
        ArgumentList = "run --dry-run --config $work\agent.toml"
        RedirectStandardOutput = "$work\out.log"
        RedirectStandardError = $log
        PassThru = $true
        WindowStyle = "Hidden"
    }
    $running = Start-Process @options
    $null = $running.Handle
    Wait-Line "started" "program starts: Windows records them, with command lines" | Out-Null
    Start-Sleep 20

    Step "commands that end at once"
    # (In the first ten minutes of a machine, what starts may belong to it.)
    $rated = "(?:medium|high)"
    Start-Short "$work\relay.exe" "client 127.0.0.1:9 R:1080:socks"
    $f = Wait-Line "a tunnel" "\[$rated\] proc\.tunnel: .*127\.0\.0\.1:9"
    if ($f -notmatch "4688") { throw "not from the log: $f" }
    Start-Short "$work\artx-e2e.exe" ""
    Wait-Line "a name of an attack tool" "\[medium\] proc\.campaign_name: .*artx-e2e" | Out-Null

    Step "a new account and a new service"
    New-LocalUser -Name "tvx-e2e" -NoPassword -Disabled | Out-Null
    Wait-Line "the account" "\[high\] account\.created: .*tvx-e2e" | Out-Null
    sc.exe create tvx-e2e binPath= "$work\relay.exe" | Out-Null
    Wait-Line "the service" "persist\.service_installed: .*tvx-e2e" | Out-Null

    Step "many long command lines hide nothing"
    1..70 | ForEach-Object { Start-Short "$work\relay.exe" ("$_ " + "A" * 32000) }
    Start-Short "$work\relay.exe" "client 127.0.0.2:9 R:1080:socks"
    Wait-Line "the one after them" "\[$rated\] proc\.tunnel: .*127\.0\.0\.2:9" | Out-Null

    Step "a log that was cleared"
    wevtutil cl Security
    Wait-Line "told" "\[critical\] log\.cleared: " | Out-Null
    Start-Short "$work\relay.exe" "client 127.0.0.3:9 R:1080:socks"
    Wait-Line "what follows" "\[$rated\] proc\.tunnel: .*127\.0\.0\.3:9" | Out-Null

    Step "nothing else"
    if ($running.HasExited) { throw "the agent ended by itself" }
    $ours = "proc\.tunnel|account\.created|log\.cleared|log\.clear_attempt"
    $other = @(Findings | Where-Object { $_ -match "finding \[(high|critical)\]" -and $_ -notmatch "\] ($ours): " })
    if ($other) { throw "also reported:`n$($other -join "`n")" }
    $slow = @(Read-Log | Where-Object { $_ -match "cannot be read, or takes|longer than 10 seconds|faster than Tripvex" })
    if ($slow) { throw "trouble with the logs:`n$($slow -join "`n")" }
    $running.Refresh()
    Write-Host ("   {0} handles, {1:n0} MB, {2:n1} s of processor time in {3:n0} s" -f $running.HandleCount,
        ($running.WorkingSet64 / 1MB), $running.TotalProcessorTime.TotalSeconds, ((Get-Date) - $running.StartTime).TotalSeconds)
    Write-Host "PASS"
} catch {
    Write-Host "FAIL: $_"
    if (Test-Path $log) { Read-Log | Where-Object { $_ -notmatch "alert call" } | Select-Object -Last 80 | Write-Host }
    exit 1
} finally {
    if (Test-Path $log) { Step "all findings"; Findings | ForEach-Object { Write-Host "   $_" } }
    if ($running -and -not $running.HasExited) { $running.Kill(); $running.WaitForExit() }
    Get-LocalUser "tvx-e2e" -ErrorAction SilentlyContinue | Remove-LocalUser
    if (Get-Service "tvx-e2e" -ErrorAction SilentlyContinue) { sc.exe delete tvx-e2e | Out-Null }
}
