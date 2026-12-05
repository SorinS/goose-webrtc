#!/bin/sh
# The SCTP and data channel interop with pion, both ways: pion the SCTP
# server and goose the client, then the other way round, then both
# starting the handshake as WebRTC's peers do; then the first two again
# with the goose side dropping 3% of the packets each way. UDP on
# 127.0.0.1, ports 44001-44010. Both programs are built first and the goose side
# started first: pion's connected UDP socket gives up on the association
# if its first INIT finds the port closed.
#   test/interop/sctp/run.sh [path-to-goose]
set -e
here=$(cd "$(dirname "$0")" && pwd)
goose=${1:-${GOOSE:-$here/../../../../goose.git/build/goose}}
tmp=$(mktemp -d)
(cd "$here" && go build -o "$tmp/sctpinterop" .)
(cd "$here/../.." && "$goose" build -o "$tmp/interop_sctp" interop_sctp.goose > /dev/null)
status=0
run() {   # pion-role pion-port goose-role goose-port [lossy]
    echo "== pion the $1, goose the $3 $5"
    "$tmp/interop_sctp" "$3" "$4" "$2" $5 & gpid=$!
    sleep 1
    "$tmp/sctpinterop" "$1" "$2" "$4" $5 || status=1
    wait $gpid || status=1
}
run server 44001 client 44002
run client 44003 server 44004
run client-odd 44005 client 44006
run server 44007 client 44008 lossy
run client 44009 server 44010 lossy
rm -rf "$tmp"
[ $status = 0 ] && echo "interop: all five runs ok"
exit $status
