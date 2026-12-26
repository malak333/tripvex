# win-image.ps1 — make a Windows base disk for the Hyper-V lab from an install
# ISO (run as an administrator on the Windows host).
#
#   win-image.ps1 <windows.iso> <C:\tvx\hvlab\base\win11.vhdx> [image index]
#
# Applies the image straight to a 64 GB dynamic VHDX (GPT/UEFI), so there is no
# interactive setup: each VM finishes its own first boot from the answer file
# that `hv.ps1 createwin` puts on its disk. Use Microsoft's evaluation ISO
# (https://www.microsoft.com/evalcenter); its license is accepted by that file.
param([Parameter(Mandatory = $true)][string]$Iso, [Parameter(Mandatory = $true)][string]$Out, [int]$Index = 1)
$ErrorActionPreference = 'Stop'
if (Test-Path $Out) { "$Out exists"; exit 0 }
$tmp = "$Out.part.vhdx"
if (Test-Path $tmp) { Remove-Item $tmp -Force }
$img = Mount-DiskImage -ImagePath $Iso -PassThru
try {
  $src = ($img | Get-Volume).DriveLetter
  $sig = Get-AuthenticodeSignature "${src}:\setup.exe"
  if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw "setup.exe on the ISO is not signed by Microsoft ($($sig.Status))" }
  $wim = @("${src}:\sources\install.wim", "${src}:\sources\install.esd") | Where-Object { Test-Path $_ } | Select-Object -First 1
  Get-WindowsImage -ImagePath $wim | ForEach-Object { "image $($_.ImageIndex): $($_.ImageName)" }
  New-VHD -Path $tmp -SizeBytes 64GB -Dynamic | Out-Null
  $disk = Mount-VHD -Path $tmp -PassThru | Get-Disk
  try {
    Initialize-Disk -Number $disk.Number -PartitionStyle GPT
    Get-Partition -DiskNumber $disk.Number -ErrorAction SilentlyContinue | Remove-Partition -Confirm:$false
    $esp = New-Partition -DiskNumber $disk.Number -Size 260MB -AssignDriveLetter   # (an EFI system partition gets no letter: its type is set last)
    $esp | Format-Volume -FileSystem FAT32 -NewFileSystemLabel System -Confirm:$false | Out-Null
    New-Partition -DiskNumber $disk.Number -Size 16MB -GptType '{e3c9e316-0b5c-4db8-817d-f92df00215ae}' | Out-Null
    $win = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
    $win | Format-Volume -FileSystem NTFS -NewFileSystemLabel Windows -Confirm:$false | Out-Null
    $w = "$($win.DriveLetter):"; $s = "$($esp.DriveLetter):"
    Expand-WindowsImage -ImagePath $wim -Index $Index -ApplyPath "$w\" | Out-Null
    $b = & bcdboot.exe "$w\Windows" /s $s /f UEFI 2>&1 | Out-String
    if ($LASTEXITCODE) { throw "bcdboot failed ($LASTEXITCODE): $b" }
    $esp | Remove-PartitionAccessPath -AccessPath "$s\"
    $esp | Set-Partition -GptType '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}'
  } finally { Dismount-VHD -Path $tmp }
} finally { Dismount-DiskImage -ImagePath $Iso | Out-Null }
Move-Item $tmp $Out
"$Out ready"
