#!/usr/bin/env bash
# Third set of runs: five repeats of the fault-injection scenarios of run_faults.sh, and disclosure flows with a 7-holder committee (t = 3).
# Needs /tmp/master and /tmp/master_fault from make_master.sh and a 7-holder master:
#   cometbft testnet --v 4 --o /tmp/master7h --starting-ip-address 127.0.0.1
#   target/release/pptv-gen --net /tmp/master7h --banks 8 --txs 100 --holders 7 --t 3
set -u
M=${MASTER:-/tmp/master}; MF=${MASTER_FAULT:-/tmp/master_fault}; M7=${MASTER7:-/tmp/master7h}
run() { local d="$1"; shift; mkdir -p "$(dirname "$d")"; [ -f "$d/summary.json" ] && return
  python3 scripts/testnet.py "$@" --out "$d" > "$d.log" 2>&1; rm -rf "$d/net/node"*/data "$d/net/twin/data"; echo "$(date +%T) done $d"; }
# (1) WAN runs below saturation: see scripts/run_wan20.sh
# (2) fault scenarios up to five runs each (the first run of each is in results/faults)
F=results/faults
for r in 4 5; do for n in 4 7 10; do
  run $F/lazy_n${n}_r${r} --nodes $n --mode sharded --rate 25 --seconds 60 --drain 20 --quarantine 20 --behaviour $((n-1)):lazy --reuse-net "$MF"
done; done
for r in 2 3 4 5; do
  run $F/accuser_n7_r${r} --nodes 7 --mode sharded --rate 25 --seconds 60 --drain 20 --behaviour 6:accuser:0.2 --reuse-net "$M"
  run $F/equivocate_n4_r${r} --nodes 4 --mode sharded --rate 25 --seconds 40 --drain 20 --equivocate 3 --reuse-net "$M"
  run $F/equivocate_n7_r${r} --nodes 7 --mode sharded --rate 25 --seconds 40 --drain 20 --equivocate 6 --reuse-net "$M"
  run $F/crash_n7_r${r} --nodes 7 --mode sharded --rate 25 --seconds 60 --drain 20 --kill 6:20 --reuse-net "$M"
  run $F/adaptive_n7_r${r} --nodes 7 --mode sharded --rate 25 --seconds 60 --drain 20 --behaviour 6:lazy-after:40 --reuse-net "$MF"
  for kr in f1 2f1; do
    run $F/beyond_f_k${kr}_r${r} --nodes 7 --mode sharded --krule $kr --rate 25 --seconds 60 --drain 20 --behaviour 4:lazy --behaviour 5:lazy --behaviour 6:lazy --reuse-net "$MF"
  done
done
# (3) disclosure flows with 7 holders, t = 3, holders 0, 3 and 6 answering; holder 2 leaks one share
for r in 1 2 3 4 5; do
  run results/audit7/audit7_n4_r${r} --nodes 4 --mode sharded --rate 25 --seconds 20 --drain 20 --audit 12 --audit-holders 0,3,6 --leak-holder 2 --reuse-net "$M7"
done
echo "round3 finished"
