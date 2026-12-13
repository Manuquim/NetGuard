#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
for binary in python3 ss ip nsenter nft systemctl; do command -v "$binary" >/dev/null; done
for path in /opt/netguard /etc/netguard /etc/systemd/system/netguard-{agent,web}.service; do
  if [[ -e "$path" || -L "$path" ]]; then echo "Destino existente: $path"; exit 1; fi
done
if getent passwd netguard || getent group netguard; then echo "Identidad ya existente"; exit 1; fi
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin netguard
install -d -m 755 /opt/netguard/{backend,frontend}
install -m 644 backend/{agent,policy,web,access,inventory,impact,journal}.py /opt/netguard/backend/
install -m 644 frontend/{index.html,style.css,app.js} /opt/netguard/frontend/
install -m 644 scripts/netguard-{agent,web}.service /etc/systemd/system/
install -d -m 700 /etc/netguard
umask 077
touch /etc/netguard/panel.env
python3 -EsB /opt/netguard/backend/access.py
systemctl daemon-reload
systemctl start netguard-web
echo "Panel en observación. Acceso por túnel en 127.0.0.1:8941"
