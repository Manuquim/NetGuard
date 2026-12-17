#!/bin/bash
# New issuer only. Does not partition, format or enroll any disk.
set -euo pipefail
umask 077
ulimit -c 0
vault=/srv/netguard/authority
test "$(id -u)" = 0
test -c /dev/tpmrm0
test "$(wc -l </proc/swaps)" = 1
test ! -e "$vault/issuer.cred"
test ! -e "$vault/issuer.csr"
cd /opt/netguard/backend
python3 -EsB -c 'from renewal import require_luks2; from pathlib import Path; require_luks2(Path("/srv/netguard/authority"))'
pcrs=${NG_TPM_PCRS:-0+7}
[[ "$pcrs" =~ ^[0-9]+(\+[0-9]+)*$ ]]
tmp=$(mktemp -d "$vault/.enrollment.XXXXXXXX")
trap 'rm -f -- "$tmp/issuer.cred" "$tmp/issuer.csr"; rmdir -- "$tmp"' EXIT
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp384r1 |
    systemd-creds encrypt --name=issuer.key --with-key=host+tpm2 --tpm2-device=/dev/tpmrm0 --tpm2-pcrs="$pcrs" - "$tmp/issuer.cred"
systemd-creds decrypt --name=issuer.key --tpm2-device=/dev/tpmrm0 "$tmp/issuer.cred" - |
    openssl req -new -sha384 -key /dev/stdin -subj '/CN=NetGuard Issuing CA' -out "$tmp/issuer.csr"
openssl req -in "$tmp/issuer.csr" -verify -noout
ln "$tmp/issuer.cred" "$vault/issuer.cred"
ln "$tmp/issuer.csr" "$vault/issuer.csr"
sha256sum "$vault/issuer.csr"
