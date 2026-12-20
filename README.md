# PPTV-RA: Privacy-Preserving Transaction Validation with Regulatory Auditability

Prototype and evaluation code for the paper *A Privacy-Preserving and Auditable Transaction Validation Framework for Permissioned Blockchain Banking Systems* (M. Farhan).

PPTV-RA is a confidential interbank ledger. Amounts and balances are twisted ElGamal ciphertexts, validators check zero-knowledge proofs instead of reading plaintext, and a regulator committee can open a transfer or a balance only after the request is logged on the chain. The application runs on CometBFT through ABCI++, and the cost of proof verification is shared among validators with signed, attributable verdicts.

## What is implemented

| Part | Where |
|---|---|
| Committed account model, Algorithm 1 (create) and Algorithm 2 (verify): limb commitments, handles for sender, receiver and regulator, validity proofs for the amount and remaining-balance handles, balance-equality proof, aggregated 4 x 32-bit Bulletproof, Ed25519 | `src/crypto.rs`, `src/protocol.rs` |
| Dealer-free regulator key: two joint-Feldman sharings and Bar-Ilan–Beaver inversion, so holders end with shares of the inverse key | `src/dkg.rs` |
| Logged threshold disclosure (Algorithm 4): DLEQ-proven partial decryptions bound to request, transaction, logging height and target (amount or balance) | `src/protocol.rs` |
| ABCI++ application (Algorithms 3 and 5): full or sharded verification, signed verdicts in vote extensions, fallback verification, evidence E1 to E4, quarantine and validator power updates | `src/state.rs`, `src/bin/pptv-node.rs` |
| Tooling: key and stream generator, open-loop load generator, regulator/holder client, delay and bandwidth proxy for WAN emulation | `src/bin/pptv-gen.rs`, `pptv-load.rs`, `pptv-audit.rs`, `linkproxy.rs` |
| Correctness and security tests (21) and micro-benchmarks | `src/bin/bench.rs` |
| Testnet driver, sweeps, fault injection, analysis | `scripts/` |
| Analytical models of detection, committee safety and latency | `sim/trust_model.py`, `sim/latency_model.py` |

No trusted setup is needed.

## Running

Requires Rust 1.75 or later, CometBFT 0.38.x on the `PATH` (or `COMETBFT=/path/to/cometbft`), and Python 3.10 or later with numpy and matplotlib.

```bash
cargo build --release
target/release/bench 200 results/crypto_bench.json        # tests and per-transfer micro-benchmarks
target/release/bench 200 results/committee_bench.json committee   # 22 tests, 7-holder key generation and disclosure
bash scripts/make_master.sh                              # keys and pre-signed transfer streams
bash scripts/sweep_lan.sh                                # throughput and latency, n = 4, 7, 10, full and sharded
bash scripts/run_faults.sh                               # lazy, beyond-f, false INVALID, equivocation, crash, adaptive, audit, WAN
bash scripts/run_round2.sh                               # repeated saturation runs, proof checks off, withholding proposer
bash scripts/run_round3.sh                               # fault scenarios up to five runs each, 7-holder disclosure runs
bash scripts/run_wan20.sh                                # WAN below saturation, 20 transfers/s, 5 runs per setting
python3 scripts/analyse.py results/lan > results/lan/analysis.json
python3 scripts/analyse_faults.py results/faults
python3 scripts/analyse.py results/repeats > results/repeats/analysis.json
python3 scripts/analyse.py results/wan20 > results/wan20/analysis.json
python3 sim/trust_model.py results/model.json
python3 sim/latency_model.py results/crypto_bench.json results/latency_model.json
cd figures/scripts && python3 fig_arch.py && python3 fig_misc.py && python3 fig_rev.py && python3 fig_eval.py && python3 flatten.py
```

A single run, for example four validators in sharded mode with one lazy validator and a faulty sender:

```bash
python3 scripts/testnet.py --nodes 4 --mode sharded --behaviour 3:lazy --rate 25 --seconds 60 \
    --reuse-net /tmp/master_fault --out results/example
```

### About the testbed

The reported runs use one host with 2 vCPUs. Every validator is a separate CometBFT process with its own application process, connected over TCP; wide-area runs put the delay and bandwidth proxy on every peer link. Because all validators share two cores, absolute throughput is a lower bound and the verification work per validator, not the peak, is the result. `scripts/testnet.py` writes ordinary CometBFT configuration, so the same runs work across machines by replacing `127.0.0.1` with host addresses.

## Key results (one host, 2 vCPU)

| Quantity | Value |
|---|---|
| Tests | 22 of 22 pass |
| Prove / verify a transfer | 22.1 ms / 4.18 ms per operation; 5.2 ms per transfer and thread for capacity (193/s) |
| Record size | 2,136 bytes (range proof 736) |
| 3-of-7 disclosure | 13.4 ms mean, 2.0 ms median |
| Dealer-free key generation, 7 holders, t = 3 | 37.0 ms in total, 3 rounds; 42.0 ms with one holder offline |
| Verifications per transfer and validator, sharded, n = 4 / 7 / 10 | 0.50 / 0.43 / 0.42 |
| Sustained throughput at 100 offered/s, 3 runs, n = 4: proof checks off / full / sharded | 187.7 / 55.2 / 74.9 transfers/s |
| Proposer withholding all verdicts, n = 4 / 7 | 14.5% / 13.6% of transfers fall back; none applied wrongly |
| Lazy verifier caught after (n = 4 / 7 / 10), 5 runs each | 1.6 / 2.7 / 2.6 invalid transfers (model n/k: 2.0 / 2.3 / 2.5) |
| Crashed validator excluded | never |

## Results folder

`results/crypto_bench.json` micro-benchmarks · `results/committee_bench.json` 7-holder committee · `results/lan/` LAN sweep (per-block logs, submissions, summaries) · `results/faults/` fault-injection runs · `results/repeats/` repeated saturation runs, the proof-checks-off baseline and the withholding proposer · `results/wan20/` WAN runs below saturation · `results/audit7/` disclosure runs with 7 holders · `results/model.json`, `results/latency_model.json` model outputs.

## Licence

No licence has been chosen yet; please contact the author before reuse.
