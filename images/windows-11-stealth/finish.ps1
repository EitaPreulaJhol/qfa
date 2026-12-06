# Second part of the windows-11-stealth preparation (see prepare.ps1), run as
# a SYSTEM scheduled task: the virtio guest agent that started it is removed
# here, with the virtio drivers, then the account's profile folder is renamed
# and the VM shut down. It logs to C:\Windows\Temp\sdfinish.log, deleted at
# the end unless something failed.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$UserName = '@USER@'
$re = 'qemu|virtio|red ?hat|spice|qxl|vioscsi|viostor|vioser|viorng|vioinput|viofs|viogpu|viomem|vioprot|netkvm|balloon|pvpanic|fwcfg|1af4|1b36|bochs|RHT1234'
$log = 'C:\Windows\Temp\sdfinish.log'
$failed = $false
function Log($m) { Add-Content $log ("[{0:HH:mm:ss}] {1}" -f (Get-Date), $m) }

function Uninstall($like) {
  $keys = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -like $like }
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

try {
  Start-Sleep 5 # let guest_exec return
  Log 'virtio guest agent'
  Stop-Service 'QEMU-GA' -Force -ErrorAction SilentlyContinue
  & sc.exe delete 'QEMU-GA' | Out-Null

  Log 'virtio programs'
  Uninstall 'Virtio-win-guest-tools*'
  Uninstall 'Virtio-win-driver-installer*'
  Uninstall 'QEMU guest agent*'

  Log 'virtio drivers'
  Get-WindowsDriver -Online | Where-Object { $_.ProviderName -match $re -or $_.OriginalFileName -match $re } | ForEach-Object {
    $o = & pnputil.exe /delete-driver $_.Driver /uninstall /force 2>&1
    Log "deleted driver $($_.Driver) $(Split-Path $_.OriginalFileName -Leaf): $($o | Select-Object -Last 1)"
  }
  Get-PnpDevice | Where-Object { $_.InstanceId -match "$re|VEN_QEMU|QEMU000" -or $_.FriendlyName -match $re } | ForEach-Object {
    & pnputil.exe /remove-device "$($_.InstanceId)" | Out-Null
    Log "removed device $($_.InstanceId)"
  }
  foreach ($n in 'vioscsi', 'viostor', 'vioser', 'VirtioSerial', 'viorng', 'VirtRng', 'vioinput', 'viofs', 'VirtioFsDrv', 'viogpudo', 'viomem', 'vioprot',
    'netkvm', 'balloon', 'BalloonService', 'pvpanic', 'fwcfg', 'qxldod', 'qemupciserial', 'QEMU-GA', 'spice-agent', 'VirtioFsSvc') {
    if (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\$n") {
      Remove-Item "HKLM:\SYSTEM\CurrentControlSet\Services\$n" -Recurse -Force -ErrorAction SilentlyContinue
      Log "removed service key $n"
    }
  }
  foreach ($k in 'HKLM:\SOFTWARE\Red Hat', 'HKLM:\SOFTWARE\RedHat', 'HKLM:\SOFTWARE\WOW6432Node\Red Hat', 'HKLM:\SOFTWARE\Spice', 'HKLM:\SOFTWARE\Virtio-Win') {
    if (Test-Path $k) { Remove-Item $k -Recurse -Force -ErrorAction SilentlyContinue; Log "removed $k" }
  }
  foreach ($d in 'C:\Program Files\Qemu-ga', 'C:\Program Files\Virtio-Win', 'C:\Program Files\Red Hat', 'C:\Program Files\Spice Agent',
    'C:\ProgramData\qemu-ga', 'C:\Program Files (x86)\Windows Kits') {
    if (Test-Path $d) { Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue; Log "removed $d" }
  }
  Get-ChildItem 'C:\Windows\Prefetch' -ErrorAction SilentlyContinue | Where-Object Name -match "$re|KDNET|KD\.EXE|CDB\.EXE|WINDBG|WINSDK" | Remove-Item -Force -ErrorAction SilentlyContinue
  Remove-Item 'C:\Windows\INF\setupapi.dev.log', 'C:\Windows\INF\setupapi.app.log', 'C:\Windows\INF\setupapi.offline.log' -Force -ErrorAction SilentlyContinue

  Log "profile folder C:\Users\$UserName"
  # Log the account off so its profile can be renamed.
  foreach ($l in (& quser.exe 2>$null | Select-Object -Skip 1)) {
    if ($l -match '\s(\d+)\s+(Active|Disc)') { & logoff.exe $Matches[1] }
  }
  Start-Sleep 20
  $ErrorActionPreference = 'Stop'
  $sid = (Get-LocalUser $UserName).SID.Value
  $key = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid"
  if ((Get-ItemProperty $key).ProfileImagePath -eq 'C:\Users\Docker' -and -not (Test-Path "C:\Users\$UserName")) {
    Rename-Item 'C:\Users\Docker' $UserName
    Set-ItemProperty $key ProfileImagePath "C:\Users\$UserName"
    Log 'profile renamed'
  }
} catch {
  $failed = $true
  Log "FAILED: $_"
}
Unregister-ScheduledTask -TaskName 'PlatformHealthSetup' -Confirm:$false -ErrorAction SilentlyContinue
if (-not $failed) { Remove-Item $log -Force -ErrorAction SilentlyContinue }
Remove-Item $PSCommandPath, 'C:\Windows\Temp\finish.ps1', 'C:\Windows\Temp\sdprepare.ps1' -Force -ErrorAction SilentlyContinue
& shutdown.exe /s /t 0
