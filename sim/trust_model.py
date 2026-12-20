#!/usr/bin/env python3
"""Analytical model of evidence-gated committees (contribution B).

Each misbehaving validator is a Markov chain over {active, quarantined for K blocks, revoked}.
An active node is caught in a block with probability p (its detection rate); a caught node is
quarantined for K blocks and revoked at its R-th offence. Nodes are independent, so the number of
active misbehaving nodes at block t is a Poisson-binomial variable, and the committee is outside the
Byzantine bound when that number exceeds f(N') = floor((N' - 1) / 3), with N' = H + active.

Detection rates:
  equivocation:     p = e (CometBFT turns every double sign into evidence)
  lazy verification under sharding with k = f + 1 of N' assigned per transfer and lambda invalid
                    transfers per block:  p = 1 - exp(-lambda * k / N')   (each invalid transfer has an
                    honest co-verifier while at most f are Byzantine, so being assigned means being caught)
  unlogged share:   p = rate of leaked shares that surface

python3 sim/trust_model.py results/model.json
"""
import json, math, sys
import numpy as np


def chain_probs(p, K, R, T):
    """P(active) per block for one node, starting active, over T blocks."""
    # state: (offences so far, quarantine remaining) ; revoked absorbing
    states = {(0, 0): 1.0}
    act = np.zeros(T); revoked = 0.0
    for t in range(T):
        act[t] = sum(v for (o, q), v in states.items() if q == 0)
        nxt = {}
        for (o, q), v in states.items():
            if q > 0:
                key = (o, q - 1); nxt[key] = nxt.get(key, 0) + v
            else:
                # caught this block?
                stay = v * (1 - p); caught = v * p
                nxt[(o, 0)] = nxt.get((o, 0), 0) + stay
                if o + 1 >= R:
                    revoked += caught
                else:
                    key = (o + 1, K); nxt[key] = nxt.get(key, 0) + caught
        states = nxt
    return act


def poisson_binomial(ps):
    dist = np.array([1.0])
    for p in ps:
        dist = np.convolve(dist, [1 - p, p])
    return dist


def exceedance(H, ps_by_node, T):
    """P(active misbehaving > f(N')) per block and its mean."""
    act = np.array([chain_probs(p, K, R, T) for p, K, R in ps_by_node])
    out = np.zeros(T)
    for t in range(T):
        d = poisson_binomial(act[:, t])
        out[t] = sum(d[b] for b in range(len(d)) if b > (H + b - 1) // 3)
    return out, act


def lazy_rate(lam, k, n_elig):
    return 1 - math.exp(-lam * k / n_elig)


def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else "model.json"
    T = 600; K = 50; R = 3
    res = {"T": T, "K": K, "R": R, "scenarios": []}
    # 16 validators, 6 Byzantine (beyond f = 5): two lazy, one equivocating (5% of blocks), one
    # unlogged-share holder (2%), two false accusers (5%). Crashed honest nodes are never excluded.
    H = 10
    for lam in [0.02, 0.1, 0.5]:
        n = 16; k = (n - 1) // 3 + 1
        mix = [(lazy_rate(lam, k, n), K, R)] * 2 + [(0.05, K, R), (0.02, K, R), (0.05, K, R), (0.05, K, R)]
        ex, act = exceedance(H, mix, T)
        res["scenarios"].append({"name": f"16 validators, 6 Byzantine, invalid rate {lam}/block",
                                 "lambda": lam, "mean_exceedance": float(ex.mean()), "exceedance_last100": float(ex[-100:].mean()),
                                 "expected_active_misbehaving_mean": float(act.sum(axis=0).mean()), "curve": ex[::10].tolist()})
    # Required invalid-transfer (canary) rate for a target exceedance with B lazy nodes beyond f.
    req = []
    for n_tot, B in [(7, 3), (10, 4), (16, 6), (31, 11)]:
        H = n_tot - B
        for lam in [0.01, 0.02, 0.05, 0.1, 0.2, 0.5, 1.0]:
            k = (n_tot - 1) // 3 + 1
            ex, _ = exceedance(H, [(lazy_rate(lam, k, n_tot), K, R)] * B, T)
            req.append({"n": n_tot, "byzantine": B, "lambda": lam, "mean_exceedance": float(ex.mean()), "first_100": float(ex[:100].mean())})
    res["required_rate"] = req
    # Expected blocks until a lazy validator is first caught (validated against the testnet).
    det = []
    for n in [4, 7, 10, 16, 31, 64]:
        k = (n - 1) // 3 + 1
        for lam in [0.05, 0.1, 0.2, 0.3, 0.5]:
            p = lazy_rate(lam, k, n)
            det.append({"n": n, "k": k, "lambda": lam, "p": p, "expected_blocks": 1 / p})
    res["lazy_detection"] = det
    # Integrity exposure with more than f lazy validators: probability an invalid transfer's k
    # assigned verifiers are all lazy (it is then applied unverified).
    expo = []
    for n, B in [(7, 3), (10, 4), (16, 6)]:
        f = (n - 1) // 3
        for name, k in [("f+1", f + 1), ("2f+1", 2 * f + 1)]:
            pr = math.comb(B, k) / math.comb(n, k) if k <= B else 0.0
            expo.append({"n": n, "lazy": B, "rule": name, "k": k, "p_all_assigned_lazy": pr})
    res["integrity_exposure"] = expo
    json.dump(res, open(out_path, "w"), indent=1)
    for s in res["scenarios"]:
        print(s["name"], round(s["mean_exceedance"], 4), round(s["exceedance_last100"], 4))
    for e in expo:
        print(e)


if __name__ == "__main__":
    main()
