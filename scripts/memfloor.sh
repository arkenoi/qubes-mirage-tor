#!/bin/bash
# boot the test unikernel with $1 MB, wait for SOCKS, download 8MB, report
Q="$(dirname "$(realpath "$0")")"; cd "${QEMU_WORKDIR:-$(mktemp -d)}"
M=$1; P=$((9100+M))
"$Q"/qemu-run.sh $M $P > qemu$M.log 2>&1 &
for i in $(seq 1 90); do grep -q 'SOCKS5 listening\|Fatal\|exception\|Out of memory\|abort' qemu$M.log && break; sleep 2; done
echo "== ${M}MB: listening=$(grep -c 'SOCKS5 listening' qemu$M.log)"
grep -i 'fatal\|out of memory\|abort\|exception' qemu$M.log | head -3
if grep -q 'SOCKS5 listening' qemu$M.log; then
  curl -sS --max-time 300 --socks5-hostname m$M:x@127.0.0.1:$P -o dl$M.bin -w "  8MB: %{http_code} %{size_download}B\n" \
    https://archive.torproject.org/tor-package-archive/tor-0.4.8.10.tar.gz
  gzip -t dl$M.bin 2>/dev/null && echo "  gzip-ok"
fi
grep '\[mem\]' qemu$M.log | tail -2
kill "$(cat qemu-$M.pid)"
