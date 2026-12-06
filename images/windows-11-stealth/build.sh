#!/usr/bin/env bash
# Builds the windows-11-stealth base image from windows-11-dbg, through a
# running qfa-server (bin/qfa): a stealth VM of windows-11-dbg runs
# prepare.ps1 (the guest agent replaced by qfa's build of it, images/qga:
# the "Platform Health Service" on COM1; virtio drivers,
# QEMU and Spice software, the SDK debuggers and the virtual hardware's
# device entries removed, test signing and kernel debugging off, computer
# and account renamed, a few documents in the profile), which shuts it down;
# the disk becomes the image, whose VMs are always stealth.
#
# Usage: [QFA_IMAGE_NAME=<name>] images/windows-11-stealth/build.sh <QFA_ROOT> [account name]
# Takes 10-20 minutes. Needs windows-11-dbg and qfa's QEMU with patch 0003.
set -euo pipefail

root=${1:?usage: build.sh <QFA_ROOT> [account name]}
user=${2:-mike}
here=$(cd "$(dirname "$0")" && pwd)
qfa=${QFA:-$here/../../bin/qfa}
name=${QFA_IMAGE_NAME:-windows-11-stealth} # QFA_IMAGE_NAME: build it under another name
[ -e "$root/images/$name.qcow2" ] && { echo "$root/images/$name.qcow2 exists; remove it first" >&2; exit 1; }
# Consumer Windows names a computer DESKTOP- and 7 characters.
computer=DESKTOP-$(python3 -I -c 'import secrets, string; print("".join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(7)))')

json() { python3 -I -c 'import json,sys; print(json.dumps(json.loads(sys.argv[1])))' "$1"; }
field() { python3 -I -c 'import json,sys; d=json.load(sys.stdin, strict=False); print(eval(sys.argv[1], {}, {"d": d}))' "$1"; }

echo "building the guest agent (images/qga)"
agent="$root/build/qga"
rm -rf "$agent"
docker build -q -f "$here/../qga/Dockerfile" --build-context patches="$here/../../patches" -o type=local,dest="$agent" "$here/../qga" >/dev/null
[ -f "$agent/phsvc.exe" ] || { echo "the agent build made no phsvc.exe" >&2; exit 1; }

echo "creating the build VM"
vm=$("$qfa" call vm_create '{"image":"windows-11-dbg","name":"windows-11-stealth-build","stealth":true,"ram":"8G","ttl":"3h"}' | field 'd["vm"]["id"]')
trap 'echo "build VM $vm kept for inspection (vm_destroy it when done)" >&2' ERR
for _ in $(seq 1 120); do
  "$qfa" call guest_exec "{\"vm_id\":\"$vm\",\"path\":\"cmd.exe\",\"args\":[\"/c\",\"ver\"],\"timeout_s\":20}" 2>/dev/null | grep -q Windows && break
  sleep 5
done

put() { # put <local file> <guest path> [sed expression]
  python3 -I -c 'import json,sys; c=open(sys.argv[1]).read();
for a in sys.argv[4:]: k,v=a.split("=",1); c=c.replace(k,v)
print(json.dumps({"vm_id":sys.argv[2],"path":sys.argv[3],"content":c}))' "$1" "$vm" "$2" "${@:3}" | "$qfa" call guest_file_write - >/dev/null
}
putbin() { # putbin <local file> <guest path>
  python3 -I -c 'import json,sys,base64; print(json.dumps({"vm_id":sys.argv[2],"path":sys.argv[3],"content":base64.b64encode(open(sys.argv[1],"rb").read()).decode(),"encoding":"base64"}))' "$1" "$vm" "$2" | "$qfa" call guest_file_write - >/dev/null
}
"$qfa" call guest_exec "{\"vm_id\":\"$vm\",\"path\":\"cmd.exe\",\"args\":[\"/c\",\"mkdir C:\\\\Windows\\\\Temp\\\\phsvc\"]}" >/dev/null
for f in "$agent"/*; do putbin "$f" "C:\\Windows\\Temp\\phsvc\\$(basename "$f")"; done
put "$here/prepare.ps1" 'C:\Windows\Temp\sdprepare.ps1' "@USER@=$user" "@COMPUTER@=$computer"
put "$here/finish.ps1" 'C:\Windows\Temp\finish.ps1' "@USER@=$user"

mkdir -p "$root/build"
echo "preparing the guest ($computer, account $user)"
"$qfa" call guest_exec "{\"vm_id\":\"$vm\",\"path\":\"powershell.exe\",\"args\":[\"-NoProfile\",\"-ExecutionPolicy\",\"Bypass\",\"-File\",\"C:\\\\Windows\\\\Temp\\\\sdprepare.ps1\"],\"timeout_s\":3600}" >"$root/build/$name-prepare.json" || true
field 'd.get("stdout","") + d.get("stderr","")' <"$root/build/$name-prepare.json"
[ "$(field 'd.get("exit_code")' <"$root/build/$name-prepare.json")" = 0 ] || { echo "prepare.ps1 failed" >&2; false; }

echo "waiting for finish.ps1 to shut the VM down"
for _ in $(seq 1 180); do
  st=$("$qfa" call vm_status "{\"vm_id\":\"$vm\"}" | field 'd.get("container_state")')
  [ "$st" = running ] || break
  sleep 10
done
[ "$st" != running ] || { echo "the VM did not shut down" >&2; false; }

echo "saving the image"
"$qfa" call image_create_from_vm "$(json "{\"vm_id\":\"$vm\",\"name\":\"$name\",\"stealth\":true,\"agent\":\"isa-serial\",\"description\":\"Windows 11 Enterprise evaluation that does not look like a VM, for samples that check: VMs of it are always stealth (vm_create stealth=true). No virtio drivers, QEMU, Spice or SDK software; the guest agent (guest_exec runs as SYSTEM) is qfa's build of qemu-ga, the Platform Health Service (phsvc.exe) on COM1; test signing and kernel debugging off (kd_configure turns debugging on, kdcom on COM2 or KDNET); computer $computer, local admin $user, password admin, a few documents in the profile. Derived from windows-11-dbg.\"}")" >/dev/null
"$qfa" call vm_destroy "{\"vm_id\":\"$vm\"}" >/dev/null
trap - ERR
echo "image $name ready"
