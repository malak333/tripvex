# hv.ps1 — Hyper-V side of the Tripvex test lab (run as an administrator).
#
#   hv.ps1 setup                              internal switch tvx-lab + host address 10.77.0.1/24
#   hv.ps1 nat on|off                         internet for the lab (provisioning) or none (tests)
#   hv.ps1 create <name> <base.vhdx> <seed.iso|none> <memMB> <mac> <legacy:0|1> [nested:0|1]
#                                             nested: for a VM that is itself a hypervisor
#                                             (Proxmox VE). Its guests may use their own MAC
#                                             addresses and hardware virtualisation; only a
#                                             new VM gets this
#   hv.ps1 createwin <name> <base.vhdx> <seed dir> <memMB> <mac>
#                                             a Windows VM (Generation 2); the seed dir holds
#                                             unattend.xml and setup.ps1, see win-image.ps1
#   hv.ps1 guest <name> <seed dir> <script.ps1>
#                                             run a script in a Windows VM through Hyper-V
#                                             itself: works without a network
#   hv.ps1 start|stop|kill|remove <name>...
#   hv.ps1 state
#   hv.ps1 log <name> <seconds> [restart]   read the serial console (COM1) for a
#                                             while, optionally from a fresh boot
#
# Linux VMs are named tvx-<name>, Generation 1 (BIOS: every distribution down to
# CentOS 5 boots), static memory, no automatic checkpoints, one network
# adapter on tvx-lab. A legacy adapter (DEC 21140) is for kernels without
# Hyper-V drivers. Disks are differencing disks on <base.vhdx>, under
# $Root\vms; nothing outside $Root and the tvx-* VMs is touched.
param([Parameter(Position = 0)][string]$Cmd, [Parameter(Position = 1, ValueFromRemainingArguments = $true)][string[]]$Rest)
$ErrorActionPreference = 'Stop'
$Root = if ($env:TVX_HV_ROOT) { $env:TVX_HV_ROOT } else { 'C:\tvx\hvlab' }
# ($Switch would be shadowed by the automatic $switch inside the switch block below)
$SwName = 'tvx-lab'; $HostIP = '10.77.0.1'; $Prefix = '10.77.0.0/24'; $Nat = 'tvx-lab-nat'

function VmName($n) { "tvx-$n" }

switch ($Cmd) {
  'setup' {
    if (-not (Get-VMSwitch -Name $SwName -ErrorAction SilentlyContinue)) {
      New-VMSwitch -Name $SwName -SwitchType Internal | Out-Null
    }
    $if = Get-NetAdapter -Name "vEthernet ($SwName)"
    if (-not (Get-NetIPAddress -InterfaceIndex $if.ifIndex -IPAddress $HostIP -ErrorAction SilentlyContinue)) {
      New-NetIPAddress -InterfaceIndex $if.ifIndex -IPAddress $HostIP -PrefixLength 24 | Out-Null
    }
    New-Item -ItemType Directory -Force -Path "$Root\vms", "$Root\seeds", "$Root\base" | Out-Null
    # Hyper-V refuses sparse virtual disk files (copies can come out sparse).
    Get-ChildItem "$Root\base\*.vhdx" | ForEach-Object { fsutil sparse setflag $_.FullName 0 | Out-Null }
    "switch $SwName ready, host $HostIP"
  }
  'nat' {
    $n = Get-NetNat -Name $Nat -ErrorAction SilentlyContinue
    if ($Rest[0] -eq 'on') { if (-not $n) { New-NetNat -Name $Nat -InternalIPInterfaceAddressPrefix $Prefix | Out-Null }; "nat on" }
    else { if ($n) { Remove-NetNat -Name $Nat -Confirm:$false }; "nat off (lab is air-gapped)" }
  }
  'create' {
    $name, $base, $seed, $mem, $mac, $legacy, $nested = $Rest
    $vm = VmName $name
    if (Get-VM -Name $vm -ErrorAction SilentlyContinue) { "$vm exists"; break }
    $disk = "$Root\vms\$name.vhdx"
    if (Test-Path $disk) { Remove-Item $disk -Force }
    New-VHD -Path $disk -ParentPath $base -Differencing | Out-Null
    New-VM -Name $vm -Generation 1 -MemoryStartupBytes ([int64]$mem * 1MB) -VHDPath $disk -Path "$Root\vms" | Out-Null
    Set-VM -Name $vm -ProcessorCount 2 -StaticMemory -AutomaticCheckpointsEnabled $false `
      -AutomaticStartAction Nothing -AutomaticStopAction TurnOff -CheckpointType Disabled
    Get-VMNetworkAdapter -VMName $vm | Remove-VMNetworkAdapter
    if ($legacy -eq '1') { Add-VMNetworkAdapter -VMName $vm -IsLegacy $true -SwitchName $SwName -StaticMacAddress $mac }
    else { Add-VMNetworkAdapter -VMName $vm -SwitchName $SwName -StaticMacAddress $mac }
    if ($nested -eq '1') {
      Get-VMNetworkAdapter -VMName $vm | Set-VMNetworkAdapter -MacAddressSpoofing On
      # Containers need only the line above; KVM guests need this one too. An AMD host
      # must be Windows 11 or Server 2022 at least, and the VM version 9.3 or higher.
      try { Set-VMProcessor -VMName $vm -ExposeVirtualizationExtensions $true }
      catch { "${vm}: no nested virtualisation ($($_.Exception.Message)); containers work, KVM guests do not" }
      "$vm is VM version $((Get-VM -Name $vm).Version)"
    }
    Set-VMComPort -VMName $vm -Number 1 -Path "\\.\pipe\$vm-com1"   # serial console, see 'log'
    if ($seed -and $seed -ne 'none') { Set-VMDvdDrive -VMName $vm -ControllerNumber 1 -ControllerLocation 0 -Path $seed }
    "$vm created"
  }
  'createwin' {
    $name, $base, $seed, $mem, $mac = $Rest
    $vm = VmName $name
    if (Get-VM -Name $vm -ErrorAction SilentlyContinue) { "$vm exists"; break }
    $disk = "$Root\vms\$name.vhdx"
    if (Test-Path $disk) { Remove-Item $disk -Force }
    New-VHD -Path $disk -ParentPath $base -Differencing | Out-Null
    $d = Mount-VHD -Path $disk -PassThru | Get-Disk
    try {
      $part = Get-Partition -DiskNumber $d.Number | Sort-Object Size | Select-Object -Last 1
      if (-not $part.DriveLetter -or $part.DriveLetter -eq [char]0) { $part | Add-PartitionAccessPath -AssignDriveLetter; $part = Get-Partition -DiskNumber $d.Number -PartitionNumber $part.PartitionNumber }
      $w = "$($part.DriveLetter):\Windows"
      New-Item -ItemType Directory -Force "$w\Panther", "$w\Setup\Scripts" | Out-Null
      Copy-Item "$seed\unattend.xml" "$w\Panther\unattend.xml"
      Copy-Item "$seed\setup.ps1" "$w\Setup\Scripts\setup.ps1"
      Set-Content -Encoding ascii "$w\Setup\Scripts\SetupComplete.cmd" 'powershell -NoProfile -ExecutionPolicy Bypass -File %WINDIR%\Setup\Scripts\setup.ps1'
    } finally { Dismount-VHD -Path $disk }
    New-VM -Name $vm -Generation 2 -MemoryStartupBytes ([int64]$mem * 1MB) -VHDPath $disk -Path "$Root\vms" | Out-Null
    Set-VM -Name $vm -ProcessorCount 4 -StaticMemory -AutomaticCheckpointsEnabled $false `
      -AutomaticStartAction Nothing -AutomaticStopAction TurnOff -CheckpointType Disabled
    Get-VMNetworkAdapter -VMName $vm | Remove-VMNetworkAdapter
    Add-VMNetworkAdapter -VMName $vm -SwitchName $SwName -StaticMacAddress $mac
    "$vm created"
  }
  'guest' {
    $name, $seed, $script = $Rest
    $x = [xml](Get-Content "$seed\unattend.xml")
    $a = $x.unattend.settings.component.UserAccounts.LocalAccounts.LocalAccount
    $pw = ConvertTo-SecureString $a.Password.Value -AsPlainText -Force
    Invoke-Command -VMName (VmName $name) -Credential (New-Object pscredential($a.Name, $pw)) -FilePath $script | Out-String -Width 200
  }
  'start' { foreach ($n in $Rest) { Start-VM -Name (VmName $n) -ErrorAction SilentlyContinue; "$(VmName $n) started" } }
  'stop' {
    # A guest without Hyper-V shutdown support is turned off after 60 s.
    foreach ($n in $Rest) {
      $vm = VmName $n
      if ((Get-VM -Name $vm -ErrorAction SilentlyContinue).State -ne 'Running') { continue }
      $j = Start-Job { param($v) Stop-VM -Name $v -Force } -ArgumentList $vm
      if (-not (Wait-Job $j -Timeout 60)) { Stop-VM -Name $vm -TurnOff -Force }
      Remove-Job $j -Force; "$vm stopped"
    }
  }
  'kill' { foreach ($n in $Rest) { Stop-VM -Name (VmName $n) -TurnOff -Force -ErrorAction SilentlyContinue; "$(VmName $n) off" } }
  'remove' {
    foreach ($n in $Rest) {
      $vm = VmName $n
      if (Get-VM -Name $vm -ErrorAction SilentlyContinue) {
        Stop-VM -Name $vm -TurnOff -Force -ErrorAction SilentlyContinue
        Remove-VM -Name $vm -Force
      }
      Remove-Item "$Root\vms\$n.vhdx", "$Root\seeds\$n.iso", "$Root\seeds\$n" -Recurse -Force -ErrorAction SilentlyContinue
      Remove-Item "$Root\vms\$vm" -Recurse -Force -ErrorAction SilentlyContinue
      "$vm removed"
    }
  }
  'log' {
    # Hyper-V drops COM1 output while no client is on the pipe, so connect first.
    $name, $secs, $restart = $Rest
    $vm = VmName $name
    Set-VMComPort -VMName $vm -Number 1 -Path "\\.\pipe\$vm-com1"
    if ($restart -eq 'restart') { Stop-VM -Name $vm -TurnOff -Force -ErrorAction SilentlyContinue; Start-VM -Name $vm }
    $p = New-Object System.IO.Pipes.NamedPipeClientStream('.', "$vm-com1", [System.IO.Pipes.PipeDirection]::In)
    $p.Connect(5000)
    $buf = New-Object byte[] 4096; $sb = New-Object System.Text.StringBuilder
    $end = (Get-Date).AddSeconds([int]$secs)
    while ((Get-Date) -lt $end) {
      $t = $p.ReadAsync($buf, 0, $buf.Length)
      if ($t.Wait([int][Math]::Max(1, ($end - (Get-Date)).TotalMilliseconds))) {
        if ($t.Result -le 0) { break }
        [void]$sb.Append([System.Text.Encoding]::ASCII.GetString($buf, 0, $t.Result))
      }
    }
    $p.Dispose(); $sb.ToString()
  }
  'state' { Get-VM -Name 'tvx-*' | ForEach-Object { "{0,-14} {1,-8} {2} MB" -f $_.Name, $_.State, ($_.MemoryStartup / 1MB) } }
  default { Get-Content $PSCommandPath | Where-Object { $_ -match '^#( |$)' } | ForEach-Object { $_ -replace '^# ?', '' } }
}
