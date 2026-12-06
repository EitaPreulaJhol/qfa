#!/bin/bash
# Secure Boot variable stores for stealth VMs: for each OEM qfa's machines
# come from, OVMF_VARS_4M.qfa-<oem>-sb.fd (Secure Boot on) and
# OVMF_VARS_4M.qfa-<oem>.fd (off, keys enrolled, as on a machine whose owner
# turned it off), from qfa's OVMF VARS template ($1) into $2.
# PK and the OEM's KEK: self-signed certificates with the OEM's name,
# generated here (each image build makes new ones), under an owner GUID of
# the OEM's; KEK and db also hold Microsoft's certificates (Windows' boot
# manager, third-party UEFI CA), 2011 and 2023, as Windows Update leaves a
# machine of the era. Needs openssl and virt-fw-vars (python3-virt-firmware).
set -euo pipefail
in=${1:?usage: sbvars.sh <OVMF_VARS template> <out dir>}
out=${2:?}
certs=/usr/lib/python3/dist-packages/virt/firmware/certs
ms=77fa9abd-0359-4d32-bd60-28f4e78f784b # Microsoft's signature owner
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# oem|organization|PK common name|KEK common name
while IFS='|' read -r oem org pk kek; do
  owner=$(python3 -c 'import uuid; print(uuid.uuid4())')
  for k in pk kek; do
    cn=$pk; [ "$k" = kek ] && cn=$kek
    openssl req -x509 -newkey rsa:2048 -nodes -sha256 -keyout "$work/$oem-$k.key" -out "$work/$oem-$k.pem" \
      -subj "/C=US/O=$org/CN=$cn" -not_before 20130101000000Z -not_after 20330101000000Z 2>/dev/null
  done
  args=(--set-pk "$owner" "$work/$oem-pk.pem" --add-kek "$owner" "$work/$oem-kek.pem"
    --add-kek "$ms" "$certs/MicrosoftCorporationKEKCA2011.pem" --add-kek "$ms" "$certs/MicrosoftCorporationKEK2KCA2023.pem"
    --add-db "$ms" "$certs/MicrosoftWindowsProductionPCA2011.pem" --add-db "$ms" "$certs/MicrosoftCorporationUEFICA2011.pem"
    --add-db "$ms" "$certs/WindowsUEFICA2023.pem" --add-db "$ms" "$certs/MicrosoftUEFICA2023.pem")
  # Not --sb: it adds a dummy dbx entry owned by OVMF's EnrollDefaultKeys
  # GUID. Without a dbx, as a machine before its first dbx update (which
  # Windows Update applies, signed with Microsoft's KEK).
  virt-fw-vars -l warning -i "$in" -o "$out/OVMF_VARS_4M.qfa-$oem.fd" "${args[@]}" --set-false SecureBootEnable --set-false CustomMode
  virt-fw-vars -l warning -i "$in" -o "$out/OVMF_VARS_4M.qfa-$oem-sb.fd" "${args[@]}" --set-true SecureBootEnable --set-false CustomMode
  echo "== qfa: $oem: PK \"$pk\", owner $owner"
done <<'EOF'
dell|Dell Inc.|Dell Inc. Platform Key|Dell Inc. KEK
hp|Hewlett-Packard Company|HP UEFI Secure Boot 2013 PK Key|HP UEFI Secure Boot 2013 KEK key
lenovo|Lenovo Ltd.|Lenovo Ltd. PK CA 2012|Lenovo Ltd. KEK CA 2012
asus|ASUSTeK COMPUTER INC.|ASUSTeK MotherBoard PK Certificate|ASUSTeK MotherBoard KEK Certificate
EOF
