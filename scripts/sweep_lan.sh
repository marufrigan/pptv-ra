#!/usr/bin/env bash
# Throughput and latency versus committee size and offered load (LAN), full vs sharded validation.
# 200 transfers/s is run only for n = 4; larger committees are already saturated at 100 on the 2-vCPU host.
set -u
MASTER=${MASTER:-/tmp/master}
OUT=${OUT:-results/lan}
mkdir -p "$OUT"
for n in 4 7 10; do
  for mode in full sharded; do
    rates="25 50 100"; [ $n -eq 4 ] && rates="25 50 100 200"
    for rate in $rates; do
      d="$OUT/${mode}_n${n}_r${rate}"
      [ -f "$d/summary.json" ] && continue
      python3 scripts/testnet.py --nodes $n --mode $mode --rate $rate --seconds 30 --drain 30 --reuse-net "$MASTER" --out "$d" > "$d.log" 2>&1
      rm -rf "$d/net/node"*/data
      echo "$(date +%T) done $d"
    done
  done
done
