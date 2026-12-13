#!/bin/bash
set -eu
if [[ -z "${ORIGINAL_NET:-}" ]]; then
  export ORIGINAL_NET=$(readlink /proc/self/ns/net)
  exec unshare -Urn bash "$0"
fi
if [[ "$(readlink /proc/self/ns/net)" == "$ORIGINAL_NET" ]]; then exit 2; fi
workdir=$(mktemp -d)
unshare -n sleep 30 &
peer=$!
trap 'rmdir "$workdir"; kill "$peer" 2>/dev/null || true' EXIT
sleep .2
ip link add local0 type veth peer name peer0
ip link set peer0 netns "$peer"
ip addr add 192.0.2.1/24 dev local0
ip link set local0 up
other(){ nsenter -t "$peer" -n -- "$@"; }
other ip addr add 192.0.2.2/24 dev peer0
other ip link set peer0 up
for way in input output; do
  if [[ "$way" == input ]]; then
    receiver=()
    sender=(other)
    addr=192.0.2.1
  else
    receiver=(other)
    sender=()
    addr=192.0.2.2
  fi
  "${receiver[@]}" python3 -m http.server 8173 --bind "$addr" --directory "$workdir" >/dev/null 2>&1 &
  srv=$!
  sleep .5
  probe(){ "${sender[@]}" curl --noproxy '*' -sf --max-time 1 "http://$addr:8173/" -o /dev/null; }
  probe
  python3 -c 'from backend.policy import compile_rule; import sys; print(compile_rule(dict(target="host",proto="tcp",direction=sys.argv[1],ip="192.0.2.2",port="8173")))' "$way" | nft -f -
  if probe; then exit 3; fi
  nft list table inet ng_guard_v1 | grep 'counter packets [1-9]'
  nft delete table inet ng_guard_v1
  probe
  echo "$way: permitida, bloqueada, restaurada"
  kill "$srv" || true
done
