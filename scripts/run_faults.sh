#!/usr/bin/env bash
# Fault-injection experiments on the single-host testnet (Section 8.5 and 8.6 of the paper).
# Uses a key/stream set generated with a faulty bank:
#   target/release/pptv-gen ... --fault-bank 7 --fault-every 4   (see scripts/make_master.sh)
set -u
cargo build --release -q 2>/dev/null
MF=${MASTER_FAULT:-/tmp/master_fault}
M=${MASTER:-/tmp/master}
OUT=${OUT:-results/faults}
mkdir -p "$OUT"
run() { # name, args...
  local d="$OUT/$1"; shift
  [ -f "$d/summary.json" ] && return
  python3 scripts/testnet.py "$@" --out "$d" > "$d.log" 2>&1
  rm -rf "$d/net/node"*/data "$d/net/twin/data"
  echo "$(date +%T) done $d"
}
# (a) lazy verifier detection, one lazy validator, n = 4, 7, 10, three repeats
for n in 4 7 10; do
  for r in 1 2 3; do
    run lazy_n${n}_r${r} --nodes $n --mode sharded --rate 25 --seconds 60 --drain 20 --quarantine 20 --behaviour $((n-1)):lazy --reuse-net "$MF"
  done
done
# (b) more than f lazy validators: n = 7 with 3 lazy, k = f + 1 versus k = 2f + 1
for kr in f1 2f1; do
  run beyond_f_k${kr} --nodes 7 --mode sharded --krule $kr --rate 25 --seconds 60 --drain 20 --behaviour 4:lazy --behaviour 5:lazy --behaviour 6:lazy --reuse-net "$MF"
done
# (c) false INVALID verdicts (20% of assigned valid transfers)
run accuser_n7 --nodes 7 --mode sharded --rate 25 --seconds 60 --drain 20 --behaviour 6:accuser:0.2 --reuse-net "$M"
# (d) equivocation with a second signer holding the validator key
run equivocate_n4 --nodes 4 --mode sharded --rate 25 --seconds 40 --drain 20 --equivocate 3 --reuse-net "$M"
run equivocate_n7 --nodes 7 --mode sharded --rate 25 --seconds 40 --drain 20 --equivocate 6 --reuse-net "$M"
# (e) crash of one validator after 20 s
run crash_n7 --nodes 7 --mode sharded --rate 25 --seconds 60 --drain 20 --kill 6:20 --reuse-net "$M"
# (f) adaptive adversary: honest until height 40, then lazy
run adaptive_n7 --nodes 7 --mode sharded --rate 25 --seconds 60 --drain 20 --behaviour 6:lazy-after:40 --reuse-net "$MF"
# (g) disclosure flows and an unlogged share
run audit_n4 --nodes 4 --mode sharded --rate 25 --seconds 20 --drain 20 --audit 12 --leak-holder 2 --reuse-net "$M"
# (h) wide-area emulation, 40 +/- 10 ms one way, 100 Mbit/s per link
for n in 4 7; do
  for mode in full sharded; do
    run wan_${mode}_n${n} --nodes $n --mode $mode --rate 40 --seconds 40 --drain 30 --wan --timeout-commit 500ms --reuse-net "$M"
  done
done
# (i) ablation: verdicts not repeated in the next extension (a late precommit then forces fallbacks)
for n in 4 7; do
  run norepeat_sharded_n${n}_r50 --nodes $n --mode sharded --rate 50 --seconds 30 --drain 30 --no-repeat --reuse-net "$M"
done
