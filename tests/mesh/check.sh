set -euo pipefail
trap 'echo "check.sh fallo en línea $LINENO"' ERR
test "$$" = 1 && mountpoint -q /run || exit 1
test "$(findmnt -no FSTYPE --target /run | tail -1)" = tmpfs
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH=$here/../../backend
cd /run
mkdir netguard
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -subj /CN=labCA -days 1 -keyout ca.key -out ca.crt 2>/dev/null
for i in 1 2 3 4;do
 openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc -subj /CN=lab$i -keyout $i.key -out $i.csr 2>/dev/null
 printf "subjectAltName=IP:100.64.0.%s,DNS:lab%s.test\nextendedKeyUsage=serverAuth,clientAuth\n" "$i" "$i" > ext
 openssl x509 -req -in $i.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 1 -out $i.crt -extfile ext 2>/dev/null
done
python3 "$here/check.py" setup
for bin in ss ip;do
 path=$(realpath "$(command -v "$bin")")
 cp "$path" "/run/$bin"
 mount --bind "/run/$bin" "$path"
done
for i in 2 3;do
 net $i unshare -mu bash -c 'set -e; hostname node$1; mount -t tmpfs tmpfs /run/netguard; python3 -m agent > /run/a$1.log 2>&1 & exec python3 -m central $1.json' lab $i &
done
net 1 python3 -m central 1.json &
for i in 1 2 3;do
 for n in {1..30}; do net $i ss -ltn | grep -q ":.443 " && break; sleep .4; done
 net $i ss -ltn | grep :[89]443 || { head /run/a*.log; exit 1; }
done
net 4 python3 "$here/check.py" test
net 2 python3 "$here/check.py" denied
net 1 python3 "$here/check.py" mtls
echo PASS-MESH
