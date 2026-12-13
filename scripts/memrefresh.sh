#!/bin/bash
# boot with $1 MB; 8 MB download; forced consensus refresh at +25 s; second download; report
Q="$(dirname "$(realpath "$0")")"; cd "${QEMU_WORKDIR:-$(mktemp -d)}"
M=$1; P=$((9100+M)); URL=https://archive.torproject.org/tor-package-archive/tor-0.4.8.10.tar.gz
"$Q"/qemu-run.sh $M $P > qemu$M.log 2>&1 &
for i in $(seq 1 90); do grep -q 'SOCKS5 listening\|Fatal\|abort' qemu$M.log && break; sleep 2; done
curl -sS --max-time 300 --socks5-hostname a$M:x@127.0.0.1:$P -o dl$M.bin -w "  dl1: %{size_download}B\n" $URL; gzip -t dl$M.bin 2>/dev/null && echo "  dl1 gzip-ok"
for i in $(seq 1 90); do grep -q 'refreshed\|Fatal\|abort' qemu$M.log && break; sleep 2; done
curl -sS --max-time 300 --socks5-hostname b$M:y@127.0.0.1:$P -o dl$M.bin -w "  dl2: %{size_download}B\n" $URL; gzip -t dl$M.bin 2>/dev/null && echo "  dl2 gzip-ok"
grep -i 'fatal\|out of memory\|refresh failed' qemu$M.log | head -3
grep '\[mem\]' qemu$M.log | sed 's/^.*\[mem\]/  [mem]/'
[ -f qemu-$M.pid ] && kill "$(cat qemu-$M.pid)"
