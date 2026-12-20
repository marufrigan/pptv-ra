#!/usr/bin/env bash
# Generates the key material and pre-signed transfer streams that the testnet runs reuse
# (testnet.py --reuse-net). Stream generation is the slow part (about 20 ms per transfer).
set -eu
CMT=${COMETBFT:-cometbft}
BIN=target/release
# Clean workload: 16 banks x 500 transfers, 5 key-share holders, threshold 3.
rm -rf /tmp/master && $CMT testnet --v 4 --o /tmp/master --starting-ip-address 127.0.0.1 > /dev/null
$BIN/pptv-gen --net /tmp/master --banks 16 --txs 500 --holders 5 --t 3
# Faulty workload: 8 banks x 250 transfers; bank 7 sends only invalid transfers (all reusing its next nonce),
# rotating through four fault types. The invalid transfer ids are written to keys/faulty_bank7.csv.
rm -rf /tmp/master_fault && $CMT testnet --v 4 --o /tmp/master_fault --starting-ip-address 127.0.0.1 > /dev/null
$BIN/pptv-gen --net /tmp/master_fault --banks 8 --txs 250 --holders 5 --t 3 --fault-bank 7
