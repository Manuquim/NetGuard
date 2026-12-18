#!/bin/bash
set -euo pipefail
set +x
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
[[ $EUID == 0 && -t 0 && -t 1 && $# == 1 ]] || exit 2
key=/etc/netguard/otp.cred
db=/var/lib/netguard/members.db
case $1 in
  init) [[ ! -e $db ]] || exit 2 ;;
  recover) [[ -s $db && -s $key ]] || exit 2 ;;
  migrate)
    [[ -s $db ]] || exit 2
    [[ $(systemctl show -p ActiveState --value netguard-web.service) == inactive ]] || exit 2
    ;;
  *) exit 2 ;;
esac
if [[ ! -e $key ]]; then
  python3 -ISB -c 'import os,sys;sys.stdout.buffer.write(os.urandom(32))' |
    systemd-creds encrypt --with-key=host --name=otp.key - "$key"
fi
exec systemd-run --quiet --pty --wait --collect -p User=netguard -p Group=netguard \
  -p LoadCredentialEncrypted=otp.key:$key -p UMask=0077 -p NoNewPrivileges=yes -p LimitCORE=0 \
  /usr/bin/python3 -EsB /opt/netguard/backend/membership.py "$1"
