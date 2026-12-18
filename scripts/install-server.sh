#!/bin/bash
set -euo pipefail
set +x
set -C
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset CDPATH
case "$0" in
  */*) cd -- "${0%/*}/.." ;;
  *) echo "Ejecuta el instalador desde scripts/." >&2; exit 1 ;;
esac
packages=()
check_group() {
  local package=$1 binary
  local missing=()
  shift
  for binary in "$@"; do
    if ! type -P "$binary" >/dev/null; then missing+=("$binary"); fi
  done
  if (( ${#missing[@]} )); then
    printf 'Paquete %s · faltan comandos: %s\n' "$package" "${missing[*]}"
    packages+=("$package")
  fi
}
check_dependencies() {
  packages=()
  check_group util-linux runuser nsenter flock
  check_group coreutils chown install mkdir rmdir rm
  check_group iproute2 ip ss
  check_group nftables nft
  check_group systemd systemctl systemd-run systemd-creds
  check_group libc-bin getent
  check_group passwd useradd userdel groupdel
  check_group python3 python3
  if ! python3 -IB -c 'from cryptography.hazmat.primitives.ciphers.aead import AESGCM' 2>/dev/null; then
    echo "Falta python3-cryptography (AESGCM)"
    packages+=(python3-cryptography)
  fi
  if type -P python3 >/dev/null && ! python3 -ISB -c 'import sys, sqlite3, ssl; sys.exit(sys.version_info < (3,11))'; then
    echo "Se necesita Python 3.11 o posterior con sqlite3 y ssl. Revisa la versión del sistema." >&2
    exit 2
  fi
  if (( ! ${#packages[@]} )); then echo "Dependencias completas."; fi
}
if [[ $# == 1 && $1 == --check ]]; then
  check_dependencies
  if (( ${#packages[@]} )); then exit 2; fi
  exit 0
fi
if (( $# )); then echo "Uso: bash scripts/install-server.sh [--check]" >&2; exit 2; fi
[[ $EUID == 0 ]] || { echo "Se requiere root para instalar. Usa --check para diagnosticar." >&2; exit 1; }

install_missing() {
  local answer ID=""
  [[ -r /etc/os-release ]] && source /etc/os-release
  if [[ "$ID" != debian && "$ID" != ubuntu ]] || ! type -P apt-get >/dev/null; then
    echo "Instala manualmente los paquetes indicados. La instalación automática requiere Debian o Ubuntu con APT." >&2
    exit 2
  fi
  echo "Se actualizarán los índices de APT y se instalarán los paquetes indicados y sus dependencias necesarias."
  echo "Estos paquetes permanecerán en el equipo aunque se cancele el alta después."
  if [[ ! -t 0 || ! -t 1 ]] || ! read -rp 'Escribe INSTALAR para autorizar APT. Cualquier otra respuesta cancela: ' answer || [[ "$answer" != INSTALAR ]]; then
    echo "Sin autorización. APT no se ha ejecutado." >&2
    exit 3
  fi
  if ! apt-get -o Acquire::Retries=2 -o APT::Update::Error-Mode=any update ||
     ! apt-get --no-remove --no-upgrade --no-install-recommends -y install "${packages[@]}"; then
    echo "APT ha fallado. Revisa su salida y repite --check. NetGuard no se ha instalado." >&2
    exit 4
  fi
  hash -r
  check_dependencies
  if (( ${#packages[@]} )); then
    echo "Siguen faltando comandos. Revisa el sistema antes de continuar." >&2
    exit 2
  fi
}
preflight() {
  local path db
  for path in /opt/netguard /etc/netguard /var/lib/netguard /run/netguard /etc/systemd/system/netguard-{agent,web}.service /etc/systemd/system/netguard-check.{service,timer}; do
    if [[ -e "$path" || -L "$path" ]]; then echo "Destino existente: $path" >&2; exit 1; fi
  done
  if ! type -P getent >/dev/null; then return 0; fi
  for db in passwd group; do
    if getent "$db" netguard >/dev/null; then
      echo "Identidad ya existente" >&2; exit 1
    elif [[ $? != 2 ]]; then
      echo "Error al consultar $db" >&2; exit 1
    fi
  done
}
preflight
check_dependencies
if (( ${#packages[@]} )); then install_missing; fi
exec 9</run
flock -n 9 || { echo "Instalación concurrente." >&2; exit 1; }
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
read -rp 'Nombre DNS HTTPS del panel, sin puerto: ' host
(( ${#host} <= 253 )) || exit 1
[[ "$host" =~ ^[a-z0-9][a-z0-9.-]{1,250}[.][a-z]{2,63}$ ]] || exit 1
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
files+=(/etc/netguard/panel.env)
printf 'NG_PUBLIC_HOST=%s\n' "$host" > /etc/netguard/panel.env
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin netguard
account=1
check_interrupt
for path in /opt/netguard /opt/netguard/{backend,frontend,backend/equipo_watt}; do
  mkdir -m 755 "$path"
  dirs+=("$path")
  check_interrupt
done
for src in backend/passwords.bloom backend/{agent,policy,system_tools,web,access,inventory,impact,journal,energy,central,accounts,membership,identity_security,gateway,updates,renewal,revocation}.py backend/equipo_watt/{__init__,__main__,core,linux,macos,windows}.py frontend/{index.html,style.css,app.js,modules.js,manifest.webmanifest,netguard.svg}; do
  files+=("/opt/netguard/$src")
  install -m 644 "$src" "/opt/netguard/$src"
done
for src in scripts/netguard-agent.service server/netguard-web.service server/netguard-check.{timer,service}; do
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
mkdir -m 700 /var/lib/netguard
dirs+=(/var/lib/netguard)
chown netguard:netguard /var/lib/netguard
files+=(/var/lib/netguard/members.db /opt/netguard/identity.sh /etc/netguard/otp.cred)
install -m 0755 scripts/identity.sh /opt/netguard/identity.sh
/opt/netguard/identity.sh init
systemctl start netguard-web
systemctl enable netguard-web
systemctl enable --now netguard-check.timer
trap - EXIT HUP INT TERM
echo "Panel en observación. Configura HTTPS con server/Caddyfile.example antes de abrir https://$host"
