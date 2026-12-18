set -eu
test "$(id -u)" != 0
export ORIGINAL_NET=$(readlink /proc/self/ns/net)
exec unshare -Urnmpf --mount-proc bash "$(dirname "$0")/mesh.sh" "$(realpath "$1")"
