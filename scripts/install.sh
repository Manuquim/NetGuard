#!/bin/bash
set -euo pipefail
set +x
set -C
cd "$(dirname "$0")/.."
[[ $EUID == 0 ]] || { echo "Se requiere root." >&2; exit 1; }
for binary in python3 ss ip nsenter nft systemctl getent useradd userdel groupdel install mkdir rmdir rm flock; do
  command -v "$binary" >/dev/null
done
exec 9</run
flock -n 9 || { echo "Instalación concurrente." >&2; exit 1; }
preflight() {
  local path db
  for path in /opt/netguard /etc/netguard /var/lib/netguard /run/netguard /etc/systemd/system/netguard-{agent,web}.service; do
    if [[ -e "$path" || -L "$path" ]]; then echo "Destino existente: $path" >&2; exit 1; fi
  done
  for db in passwd group; do
    if getent "$db" netguard >/dev/null; then
      echo "Identidad ya existente" >&2; exit 1
    elif [[ $? != 2 ]]; then
      echo "Error al consultar $db" >&2; exit 1
    fi
  done
}
preflight
files=()
dirs=()
account=0
starting=0
reload=0
rollback() {
  local status=$? i
  trap '' HUP INT TERM
  if (( starting )); then
    systemctl stop netguard-web netguard-agent || { echo "Revisar servicios antes de revertir." >&2; exit 1; }
    if [[ -e /var/lib/netguard || -L /var/lib/netguard ]]; then
      echo "Estado creado. Instalación detenida y conservada para revisión." >&2
      exit 1
    fi
  fi
  set +e
  for path in "${files[@]}"; do rm -f -- "$path"; done
  for ((i=${#dirs[@]}-1; i>=0; i--)); do rmdir -- "${dirs[i]}"; done
  if (( reload )); then systemctl daemon-reload; fi
  if (( account )); then
    if userdel netguard && getent group netguard >/dev/null; then groupdel netguard; fi
  fi
  echo "Alta cancelada. Comprueba los destinos antes de reintentar." >&2
  exit "$status"
}
trap rollback EXIT
trap 'exit 1' HUP INT TERM
admin=$(python3 -EsB backend/access.py --prepare)
[[ -n "$admin" ]]
preflight
# Defer termination until each successful creation has been recorded.
interrupted=0
trap 'interrupted=1' HUP INT TERM
check_interrupt() {
  if (( interrupted )); then exit 1; fi
}
umask 077
mkdir -m 700 /etc/netguard
dirs+=(/etc/netguard)
check_interrupt
files+=(/etc/netguard/admin.json /etc/netguard/panel.env)
printf '%s\n' "$admin" > /etc/netguard/admin.json
unset admin
: > /etc/netguard/panel.env
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin netguard
account=1
check_interrupt
for path in /opt/netguard /opt/netguard/{backend,frontend,backend/equipo_watt}; do
  mkdir -m 755 "$path"
  dirs+=("$path")
  check_interrupt
done
for src in backend/{agent,policy,system_tools,web,access,inventory,impact,journal,energy}.py backend/equipo_watt/{__init__,__main__,core,linux,macos,windows}.py frontend/{index.html,style.css,app.js,modules.js}; do
  files+=("/opt/netguard/$src")
  install -m 644 "$src" "/opt/netguard/$src"
done
for src in scripts/netguard-{agent,web}.service; do
  dest=/etc/systemd/system/${src##*/}
  : > "$dest"
  files+=("$dest")
  check_interrupt
  install -m 644 "$src" "$dest"
done
trap 'exit 1' HUP INT TERM
check_interrupt
reload=1
systemctl daemon-reload
starting=1
systemctl start netguard-web
trap - EXIT HUP INT TERM
echo "Panel en observación. Acceso por túnel en 127.0.0.1:8941"
