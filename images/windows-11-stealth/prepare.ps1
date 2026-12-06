# Turns a windows-11-dbg guest, booted as a stealth VM, into the
# windows-11-stealth image (images/windows-11-stealth/build.sh runs it through
# the guest agent, as SYSTEM). This part runs while the virtio guest agent
# still answers; finish.ps1, started at the end as a scheduled task, removes
# the agent itself and the virtio drivers, then shuts the VM down.
#
# build.sh replaces @USER@ (the account the image logs on as) and
# @COMPUTER@ (its computer name).
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$UserName = '@USER@'
$ComputerName = '@COMPUTER@'
$re = 'qemu|virtio|red ?hat|spice|qxl|vioscsi|viostor|vioser|viorng|vioinput|viofs|viogpu|viomem|vioprot|netkvm|balloon|pvpanic|fwcfg|1af4|1b36|bochs|RHT1234'
function Log($m) { Write-Output ("[{0:HH:mm:ss}] {1}" -f (Get-Date), $m) }

# Uninstalls the programs whose display name matches, quietly.
function Uninstall($like) {
  $keys = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -like $like -and -not $_.SystemComponent }
  foreach ($k in $keys) {
    $cmd = if ($k.QuietUninstallString) { $k.QuietUninstallString } else { $k.UninstallString }
    if (-not $cmd) { continue }
    if ($cmd -match 'msiexec' -and $cmd -match '\{[0-9A-Fa-f-]{36}\}') {
      $p = Start-Process msiexec.exe -ArgumentList "/x $($Matches[0]) /qn /norestart" -Wait -PassThru
    } else {
      if ($cmd -match '^"([^"]+)"\s*(.*)$') { $exe, $rest = $Matches[1], $Matches[2] } else { $exe, $rest = ($cmd -split ' ', 2) }
      if ($rest -notmatch '/quiet') { $rest += ' /quiet' }
      $p = Start-Process $exe -ArgumentList "$rest /norestart" -Wait -PassThru
    }
    Log "uninstalled $($k.DisplayName) (exit $($p.ExitCode))"
  }
}

Log 'guest agent: the Platform Health Service on COM1'
# qfa's own build of qemu-ga (images/qga: phsvc.exe, no QEMU in its version
# resource, strings or icon, no VSS provider), which build.sh copied to
# C:\Windows\Temp\phsvc.
$src = 'C:\Windows\Temp\phsvc'
$dst = 'C:\Program Files\Common Files\Platform Health'
$state = 'C:\ProgramData\PlatformHealth'
if (-not (Test-Path "$src\phsvc.exe")) { throw "$src\phsvc.exe missing (build.sh copies it)" }
New-Item -ItemType Directory -Force $dst, $state | Out-Null
Copy-Item "$src\*" $dst -Recurse -Force
Remove-Item $src -Recurse -Force
# Files dated as an OEM image's, not the image build's.
$t = Get-Date '2019-05-14 10:22'
Get-ChildItem $dst | ForEach-Object { $_.CreationTime = $t; $_.LastWriteTime = $t }
if (Get-Service PlatformHealth -ErrorAction SilentlyContinue) { & sc.exe delete PlatformHealth | Out-Null }
New-Service -Name PlatformHealth -DisplayName 'Platform Health Service' -StartupType Automatic `
  -BinaryPathName "`"$dst\phsvc.exe`" -d -r -m isa-serial -p COM1 -t $state" | Out-Null
& sc.exe description PlatformHealth 'Monitors hardware sensors and firmware events and reports system health.' | Out-Null
& sc.exe failure PlatformHealth reset= 0 actions= restart/5000 | Out-Null

Log 'services'
foreach ($n in 'BalloonService', 'spice-agent', 'VirtioFsSvc', 'QEMU Guest Agent VSS Provider') {
  if (Get-Service $n -ErrorAction SilentlyContinue) {
    Stop-Service $n -Force -ErrorAction SilentlyContinue
    & sc.exe delete $n | Out-Null
    Log "removed service $n"
  }
}

Log 'programs'
Uninstall 'Windows Software Development Kit*'
foreach ($p in 'SDK Debuggers', 'Kits Configuration Installer', 'Windows SDK EULA', 'Red Hat QXL controller', 'Spice Agent*') { Uninstall $p }

Log 'devices of the virtual hardware the image was installed on'
Get-PnpDevice | Where-Object { $_.Status -eq 'Unknown' -and ($_.InstanceId -match "$re|VEN_QEMU|QEMU000" -or $_.FriendlyName -match $re) } | ForEach-Object {
  & pnputil.exe /remove-device "$($_.InstanceId)" | Out-Null
  Log "removed $($_.InstanceId)"
}

Log 'boot: no test signing, no kernel debugging (kd_configure turns it back on)'
& bcdedit.exe /set '{current}' testsigning off | Out-Null
& bcdedit.exe /debug '{current}' off | Out-Null

Log "identity: computer $ComputerName, user $UserName"
Rename-Computer -NewName $ComputerName -Force -WarningAction SilentlyContinue
if (Get-LocalUser Docker -ErrorAction SilentlyContinue) { Rename-LocalUser -Name Docker -NewName $UserName }
Set-LocalUser -Name $UserName -FullName $UserName
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' DefaultUserName $UserName

Log 'leftovers of the image build'
Remove-MpPreference -ExclusionPath 'C:\qfa' -ErrorAction SilentlyContinue
foreach ($d in 'C:\OEM', 'C:\qfa', 'C:\Windows\Panther', 'C:\Windows\Setup\Scripts', 'C:\Program Files\Red Hat', 'C:\Program Files\Spice Agent') {
  if (Test-Path $d) { Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue; Log "removed $d" }
}

Log 'a lived-in profile'
$home_ = 'C:\Users\Docker'
$rand = New-Object System.Random 4242
$files = @{
  'Documents\Budget 2024.csv'          = "Month,Rent,Groceries,Utilities,Car`r`nJanuary,1200,412,163,240`r`nFebruary,1200,388,171,95`r`nMarch,1200,430,149,310`r`n"
  'Documents\Meeting notes - March.txt' = "Q2 planning`r`n- move the vendor review to April`r`n- ask Sarah about the new laptop order`r`n- quarterly numbers due on the 15th`r`n"
  'Documents\passwords old.txt'        = "wifi: (changed, see router)`r`nbank: use the app`r`n"
  'Documents\Recipes\lasagna.txt'      = "Lasagna`r`n500g ground beef, 1 onion, 2 cans tomatoes, 12 sheets pasta, ricotta, mozzarella`r`nBake 45 min at 190C`r`n"
  'Desktop\todo.txt'                   = "- renew car insurance`r`n- call the dentist`r`n- printer toner`r`n"
  'Downloads\invoice_10443.txt'        = "Invoice 10443`r`nOffice chair (1) 189.90`r`nShipping 12.00`r`nTotal 201.90`r`n"
}
foreach ($f in $files.Keys) {
  $path = Join-Path $home_ $f
  New-Item -ItemType Directory -Force (Split-Path $path) | Out-Null
  Set-Content -Path $path -Value $files[$f] -Encoding UTF8 -NoNewline
  $t = (Get-Date).AddDays(-$rand.Next(20, 700)).AddMinutes($rand.Next(0, 1440))
  (Get-Item $path).CreationTime = $t
  (Get-Item $path).LastWriteTime = $t.AddDays($rand.Next(0, 15))
}

Log 'first boot of each VM: forget the devices of the machine before'
# The image keeps this VM's devices, which a VM of it (another board and
# chipset) sees as non-present ones (HKLM\SYSTEM\CurrentControlSet\Enum);
# and its NIC and audio endpoints get a number (" #2", "2- "). A startup
# task removes them once (reinstalling those), then itself.
$init = @'
Start-Sleep 15
$kinds = 'PCI\', 'HDAUDIO\', 'ACPI\', 'USB\', 'USBSTOR\', 'SCSI\', 'STORAGE\', 'DISPLAY\', 'MONITOR\', 'HID\', 'SWD\MMDEVAPI\', 'SWD\COMPUTER\', 'SWD\DRIVERENUM\'
Get-PnpDevice | Where-Object { -not $_.Present } | ForEach-Object {
  $id = $_.InstanceId
  if ($kinds | Where-Object { $id.StartsWith($_, 'OrdinalIgnoreCase') }) { & pnputil.exe /remove-device $id | Out-Null }
}
$nics = @(Get-PnpDevice -Class Net -PresentOnly | Where-Object { $_.InstanceId -like 'PCI\*' -and $_.FriendlyName -match ' #\d+$' })
foreach ($n in $nics) { & pnputil.exe /remove-device $n.InstanceId | Out-Null }
# Audio endpoints made while the old ones existed: "Speakers (2- ...)".
$eps = @(Get-PnpDevice -Class AudioEndpoint)
$audio = [bool]($eps | Where-Object FriendlyName -match '\(\d+- ')
if ($audio) {
  foreach ($e in $eps) { & pnputil.exe /remove-device $e.InstanceId | Out-Null }
  Get-PnpDevice -PresentOnly | Where-Object InstanceId -like 'HDAUDIO\FUNC_01*' | ForEach-Object { & pnputil.exe /remove-device $_.InstanceId /subtree | Out-Null }
}
if ($nics -or $audio) { & pnputil.exe /scan-devices | Out-Null }
Unregister-ScheduledTask -TaskName 'PlatformHealthInit' -Confirm:$false
Remove-Item $PSCommandPath -Force
'@
Set-Content "$state\init.ps1" $init -Encoding UTF8
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File $state\init.ps1"
Register-ScheduledTask -TaskName 'PlatformHealthInit' -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -User 'SYSTEM' -RunLevel Highest -Force | Out-Null

Log 'finishing in a scheduled task (removes this agent, then shuts down)'
Copy-Item "$PSScriptRoot\finish.ps1" 'C:\Windows\Temp\sdfinish.ps1' -Force
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\sdfinish.ps1'
Register-ScheduledTask -TaskName 'PlatformHealthSetup' -Action $action -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName 'PlatformHealthSetup'
Log 'done; the VM shuts down when finish.ps1 is through'
