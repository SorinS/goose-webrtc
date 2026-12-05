#!/bin/sh
# ICE interop: the Goose agent (test/interop_ice.goose) against pion/ice
# (this directory), on 127.0.0.1, UDP ports 41000-41999; once with pion
# controlling and once with Goose controlling. Both must connect and
# carry data both ways.
#
#   test/interop/ice/run.sh [path/to/goose]
#
# The compiler is the argument, else $GOOSE, else goose on PATH, else
# ../goose.git/build/goose beside the repository.
set -e
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
goose=${1:-${GOOSE:-$(command -v goose || echo "$root/../goose.git/build/goose")}}

(cd "$here" && go build -o "$here/pionice" .)
# Built first, so that neither side waits for the other's compiler.
(cd "$root/test" && "$goose" build -o "$here/gooseice" interop_ice.goose)
status=0
for mode in pion-controls goose-controls; do
    dir=$(mktemp -d)
    flag=""
    [ "$mode" = pion-controls ] && flag="-controlling"
    "$here/pionice" -dir "$dir" $flag > "$dir/pion.log" 2>&1 &
    pid=$!
    echo "== $mode"
    if "$here/gooseice" "$dir" "$mode"; then :; else status=1; fi
    if wait "$pid"; then :; else status=1; fi
    cat "$dir/pion.log"
    rm -rf "$dir"
done
rm -f "$here/pionice" "$here/gooseice"
[ $status -eq 0 ] && echo "interop: ok" || echo "interop: FAILED"
exit $status
