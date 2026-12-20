#!/usr/bin/env bash
# Wide-area settlement below saturation: 20 offered transfers/s, 4 and 7 validators, full and sharded, 5 runs each.
set -u
M=${MASTER:-/tmp/master}
run() { local d="$1"; shift; mkdir -p "$(dirname "$d")"; [ -f "$d/summary.json" ] && return
  python3 scripts/testnet.py "$@" --out "$d" > "$d.log" 2>&1; rm -rf "$d/net/node"*/data; echo "$(date +%T) done $d"; }
for r in 1 2 3 4 5; do for n in 4 7; do for mode in full sharded; do
  run results/wan20/wan20_${mode}_n${n}_r${r} --nodes $n --mode $mode --rate 20 --seconds 40 --drain 30 --wan --timeout-commit 500ms --reuse-net "$M"
done; done; done
echo "wan20 finished"
