set -euo pipefail
umask 077
if [[ $$ != 1 || $(readlink /proc/self/ns/net) == "${ORIGINAL_NET:-$(readlink /proc/self/ns/net)}" || $(id -u) != 0 ]];then
 echo "Requiere el lanzador aislado"; exit 1
fi
here=$(realpath "$(dirname "$0")")
cd "$1"
test "$(stat -c %u .)" = 0
test "$(ip -o link | wc -l)" = 1
export PATH="$PWD:$PWD/hs/usr/bin:/usr/bin:/bin"
export TS_NO_LOGS_NO_SUPPORT=true
mount --make-rprivate /
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /var/lib
mkdir -p /run/headscale /var/lib/headscale
ip link set lo up
ip link add lab type bridge
ip addr add 10.77.0.1/24 dev lab
ip link set lab up
sed -e 's/127.0.0.1:8080/10.77.0.1:8080/g' -e '/^derp:/,/^disable_check_updates:/s/    enabled: false/    enabled: true/' -e 's/198.51.100.1/10.77.0.1/' -e '/^  urls:/c\  urls: []' -e '/controlplane.tailscale.com/d' -e 's/auto_update_enabled: true/auto_update_enabled: false/' -e 's/disable_check_updates: false/disable_check_updates: true/' hs/etc/headscale/config.yaml >/run/config.yaml
hs(){ headscale -c /run/config.yaml "$@"; }
hs serve >/run/hs.log 2>&1 &
sleep 1
hs users create lab >/dev/null || { tail -5 /run/hs.log; exit 1; }
declare -A pid
net(){ nsenter -t "${pid[$1]}" -n -- "${@:2}"; }
for i in 1 2 3 4; do
 unshare -n sleep 480 &
 pid[$i]=$!
 sleep .1
 ip link add v$i type veth peer name e$i
 ip link set v$i master lab
 ip link set v$i up
 ip link set e$i netns ${pid[$i]}
 net $i ip link set lo up
 net $i ip link set e$i up
 net $i ip addr add 10.77.0.1$i/24 dev e$i
 net $i ip route add default via 10.77.0.1
 net $i unshare -m bash -c 'mount -t sysfs sysfs /sys && exec tailscaled "$@"' ts --socket=/run/t$i.sock --state=/run/t$i.state --tun=tailscale0 --port=41641 >/run/ts$i.log 2>&1 &
 sleep .6
 key=$(hs preauthkeys create --user 1 -o json | python3 -c 'import json,sys; print(json.load(sys.stdin)["key"])')
 net $i timeout 14 tailscale --socket=/run/t$i.sock up --auth-key="$key" --login-server=http://10.77.0.1:8080 --accept-dns=false --netfilter-mode=off --hostname=lab$i >/run/up.log 2>&1 || { tail -7 /run/ts$i.log; tail -4 /run/hs.log; exit 1; }
 net $i tailscale --socket=/run/t$i.sock ip -4
done
sleep 3
net 1 tailscale --socket=/run/t1.sock ping --timeout=2s --c=4 100.64.0.2
net 1 tailscale --socket=/run/t1.sock ping --timeout=2s --c=5 100.64.0.3
net 4 tailscale --socket=/run/t4.sock ping --timeout=2s --c=5 100.64.0.1
source "$here/check.sh"
