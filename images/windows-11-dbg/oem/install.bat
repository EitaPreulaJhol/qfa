@echo off
rem qfa: prepares a Windows 11 guest for kernel/driver debugging.
rem dockurr/windows copies the /oem folder to C:\OEM and runs this script at
rem the end of the unattended installation. It powers the VM off when done,
rem which is how the image build knows it finished.
set LOG=C:\OEM\qfa-prep.log
echo qfa prep start %date% %time% > %LOG%

rem virtio drivers (incl. vioserial, pvpanic) + QEMU guest agent
C:\OEM\virtio-win-guest-tools.exe /install /quiet /norestart >> %LOG% 2>&1
echo virtio-win-guest-tools rc=%errorlevel% >> %LOG%
sc config QEMU-GA start= auto >> %LOG% 2>&1
rem fwcfg (part of the guest tools) gives QEMU the crash dump header that
rem dump-guest-memory -w (kd_dump) needs
pnputil /enum-drivers | findstr /i fwcfg >> %LOG% 2>&1

rem Debugging Tools for Windows (kd.exe, cdb.exe) from the Windows SDK
C:\OEM\winsdksetup.exe /features OptionId.WindowsDesktopDebuggers /quiet /norestart /log C:\OEM\winsdk.log
echo winsdksetup rc=%errorlevel% >> %LOG%
if exist "C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\kd.exe" (echo kd.exe present >> %LOG%) else (echo kd.exe MISSING >> %LOG%)

rem Test-signed drivers and kernel debugging over COM2 (qfa wires COM2 to the KD link)
bcdedit /set testsigning on >> %LOG% 2>&1
bcdedit /debug on >> %LOG% 2>&1
bcdedit /dbgsettings serial debugport:2 baudrate:115200 >> %LOG% 2>&1

rem On a bugcheck: kernel memory dump, stay on the blue screen (no auto reboot)
reg add HKLM\SYSTEM\CurrentControlSet\Control\CrashControl /v AutoReboot /t REG_DWORD /d 0 /f >> %LOG% 2>&1
reg add HKLM\SYSTEM\CurrentControlSet\Control\CrashControl /v CrashDumpEnabled /t REG_DWORD /d 2 /f >> %LOG% 2>&1

rem Keep the VM predictable: no sleep, no hibernation, no Windows Update
powercfg /hibernate off >> %LOG% 2>&1
powercfg /change standby-timeout-ac 0 >> %LOG% 2>&1
powercfg /change monitor-timeout-ac 0 >> %LOG% 2>&1
sc config wuauserv start= disabled >> %LOG% 2>&1
reg add HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU /v NoAutoUpdate /t REG_DWORD /d 1 /f >> %LOG% 2>&1

rem Work dir for qfa artifacts, excluded from Defender scans
mkdir C:\qfa >> %LOG% 2>&1
powershell -NoProfile -Command "Add-MpPreference -ExclusionPath 'C:\qfa'" >> %LOG% 2>&1

rem Activate the evaluation now, while the install still has network: an
rem unactivated evaluation sits in Notification mode with no grace period,
rem and qfa VMs usually run without network afterwards.
cscript //nologo %SystemRoot%\System32\slmgr.vbs /ato >> %LOG% 2>&1
cscript //nologo %SystemRoot%\System32\slmgr.vbs /xpr >> %LOG% 2>&1

echo qfa prep done %date% %time% >> %LOG%
shutdown /s /t 10
