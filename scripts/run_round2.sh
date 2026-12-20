#!/usr/bin/env bash
# Repeated saturation runs (for error bars), a no-proof baseline and a verdict-withholding proposer.
set -u
M=${MASTER:-/tmp/master}
OUT=${OUT:-results/repeats}
mkdir -p "$OUT"
run() { local d="$OUT/$1"; shift; [ -f "$d/summary.json" ] && return
  python3 scripts/testnet.py "$@" --out "$d" > "$d.log" 2>&1; rm -rf "$d/net/node"*/data; echo "$(date +%T) done $d"; }
for r in 1 2 3; do
  for n in 4 7 10; do
    run plain_n${n}_rep${r} --nodes $n --mode plain --rate 400 --seconds 20 --drain 30 --reuse-net "$M"
  done
done
for r in 2 3; do
  for n in 4 7 10; do
    for mode in full sharded; do
      run ${mode}_n${n}_r100_rep${r} --nodes $n --mode $mode --rate 100 --seconds 30 --drain 30 --reuse-net "$M"
    done
  done
done
for n in 4 7; do
  run withhold_n${n}_r50 --nodes $n --mode sharded --rate 50 --seconds 30 --drain 30 --behaviour 0:withhold --reuse-net "$M"
done
