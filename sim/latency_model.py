#!/usr/bin/env python3
"""Round-level model of a CometBFT height carrying B PPTV-RA transfers (replaces the earlier simulator).

Unlike the previous model it charges (i) the bandwidth of disseminating the block, with either
leader upload to every peer (upper bound) or gossip in which every holder forwards parts (lower bound);
(ii) the all-to-all prevote and precommit rounds, including signature checks of n votes;
(iii) where verification sits on the critical path: before the prevote in full validation
(ProcessProposal) and before the precommit in sharded validation (ExtendVote, k = f+1 of n per
transfer); and (iv) CPU sharing on a single host, so the same model can be checked against the
single-host testnet before it is used for dedicated hardware.

python3 sim/latency_model.py results/crypto_bench.json results/latency_model.json
"""
import json, math, sys
import numpy as np

rng = np.random.default_rng(3)


def height_time(n, B, net, mode, v_ms, s_bytes, cores, shared_cores=None, tc_ms=200, gossip=True, trials=400, sig_ms=0.15, vote_ms=0.031):
    f = (n - 1) // 3; q = 2 * f + 1; k = f + 1
    d = lambda size: np.clip(rng.normal(net["mu"], net["sd"], size=size), net["mu"] * 0.2, None)
    blk = B * s_bytes; tx = blk / net["bw"] * 1e3  # ms to push one copy
    # (i) dissemination
    if gossip:
        rounds = math.ceil(math.log2(max(n, 2)))
        recv = np.cumsum(d((trials, rounds)) + tx, axis=1)[:, -1][:, None] * np.ones((trials, n))
    else:
        order = np.arange(1, n + 1)[None, :]
        recv = d((trials, n)) + tx * order
    # CPU per phase and node; on a shared host all n nodes contend for `shared_cores`.
    def cpu(work_ms):
        if shared_cores:
            return work_ms * max(1.0, n / shared_cores) / 1.0 / min(cores, max(1, shared_cores))
        return work_ms / cores
    if mode == "full":
        pre_prevote = cpu(B * v_ms); pre_precommit = 0.0
    else:
        pre_prevote = cpu(B * sig_ms); pre_precommit = cpu(B * k / n * v_ms)
    ready = recv + pre_prevote + cpu(n * vote_ms)
    def phase(start):
        arr = start[:, None, :] + d((trials, n, n))
        return np.sort(arr, axis=2)[:, :, q - 1]
    prevoted = phase(ready)
    precommit_ready = prevoted + pre_precommit + cpu(n * vote_ms)
    committed = phase(precommit_ready)
    final = np.sort(committed, axis=1)[:, q - 1]
    return final + tc_ms


NETS = {"LAN": dict(mu=0.5, sd=0.2, bw=1e9 / 8 / 1e3 * 1e3), "WAN": dict(mu=40.0, sd=10.0, bw=100e6 / 8)}
# bw in bytes per second; delays in ms
NETS["LAN"]["bw"] = 1e9 / 8


def main():
    cb = json.load(open(sys.argv[1])); out = sys.argv[2]
    # Capacity figure: one thread verifying back to back against a ledger snapshot (state lookup included),
    # which is slower than the per-operation mean timed inside the creation loop.
    v = 1e3 / cb["parallel_verify"][0]["tx_per_s"]; s = cb["tx_bytes"]["mean"]
    res = {"inputs": {"verify_ms": v, "verify_ms_source": "1 / one-thread back-to-back rate", "tx_bytes": s}, "dedicated": [], "shared_host": []}
    for net in ["LAN", "WAN"]:
        for n in [4, 7, 10, 16, 31, 64]:
            for B in [100, 500, 1000]:
                for mode in ["full", "sharded"]:
                    for gossip in [True, False]:
                        t = height_time(n, B, NETS[net], mode, v, s, cores=8, gossip=gossip)
                        res["dedicated"].append({"net": net, "n": n, "B": B, "mode": mode, "gossip": gossip, "height_ms": float(t.mean()),
                                                 "p95_ms": float(np.percentile(t, 95)), "tps": float(B / t.mean() * 1e3),
                                                 "settle_ms": float(t.mean() * (1.5 if mode == "full" else 2.5))})
    # Single-host check: 2 cores shared by all n node processes, one verification thread per node.
    for n in [4, 7, 10]:
        for mode in ["full", "sharded"]:
            best = 0
            for B in [10, 25, 50, 100, 200, 400]:
                t = height_time(n, B, NETS["LAN"], mode, v, s, cores=1, shared_cores=2, gossip=True)
                best = max(best, B / t.mean() * 1e3)
            res["shared_host"].append({"n": n, "mode": mode, "max_tps": best})
    json.dump(res, open(out, "w"), indent=1)
    for r in res["shared_host"]:
        print(r)


if __name__ == "__main__":
    main()
