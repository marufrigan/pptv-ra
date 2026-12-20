#!/usr/bin/env python3
"""Summarise testnet runs: committed throughput, settlement latency, verification work per node.

python3 scripts/analyse.py results/lan > results/lan_summary.json
"""
import csv, glob, json, os, sys
import numpy as np


def load_blocks(path):
    rows = list(csv.DictReader(open(path)))
    return {int(r["height"]): r for r in rows}


def run_summary(d):
    s = json.load(open(os.path.join(d, "summary.json")))
    blocks = load_blocks(os.path.join(d, "blocks_0.csv"))
    sub = list(csv.DictReader(open(os.path.join(d, "submit.csv"))))
    sub = [r for r in sub if r["txid"]]
    t_first = min(float(r["submit_ms"]) for r in sub)
    t_last = max(float(r["submit_ms"]) for r in sub)
    applied = s["applied_height"]
    lat = []; in_window = 0
    for r in sub:
        h = applied.get(r["txid"])
        if h is None or h not in blocks:
            continue
        # The transfer is final once the block that applies it is committed; the block's own
        # header time is set when it is proposed, so use the replica's wall clock at FinalizeBlock.
        tc = float(blocks[h]["wall_ms"])
        lat.append(tc - float(r["submit_ms"]))
        if tc <= t_last:
            in_window += 1
    window = (t_last - t_first) / 1e3
    t_apply_last = max((float(blocks[h]["wall_ms"]) for h in applied.values() if h in blocks), default=t_last)
    sustained = len(applied) / max((t_apply_last - t_first) / 1e3, 1e-9)
    accepted = sum(1 for r in sub if r["code"] == "0")
    a = s["args"]; n = a["nodes"]
    st = [s["stats"][str(i)] for i in range(n) if s["stats"].get(str(i))]
    appl = max(1, st[0]["applied"]) if st else 1
    ver_per_node = [x["verifications"] / appl for x in st]
    ms_per_node = [x["verify_ms"] / appl for x in st]
    heights = [int(h) for h in blocks]
    bt = [float(blocks[h]["wall_ms"]) for h in sorted(heights)]
    busy = [h for h in sorted(heights) if int(blocks[h]["ntx"]) > 0]
    intervals = np.diff([float(blocks[h]["wall_ms"]) for h in busy]) if len(busy) > 1 else np.array([0.0])
    lat = np.array(lat) if lat else np.array([np.nan])
    return {
        "dir": os.path.basename(d), "mode": a["mode"], "krule": a.get("krule", "f1"), "nodes": n, "offered_tps": a["rate"], "wan": a.get("wan", False),
        "submitted": len(sub), "accepted_checktx": accepted, "applied_total": len(applied),
        "committed_tps_window": in_window / window if window > 0 else float("nan"),
        "applied_fraction": len(applied) / max(1, len(sub)),
        "sustained_tps": sustained,
        "lat_ms_p50": float(np.nanpercentile(lat, 50)), "lat_ms_p95": float(np.nanpercentile(lat, 95)), "lat_ms_p99": float(np.nanpercentile(lat, 99)),
        "lat_ms_mean": float(np.nanmean(lat)),
        "verifications_per_transfer_per_node": float(np.mean(ver_per_node)) if ver_per_node else None,
        "verify_ms_per_transfer_per_node": float(np.mean(ms_per_node)) if ms_per_node else None,
        "verify_ms_per_transfer_all_nodes": float(np.sum(ms_per_node)) if ms_per_node else None,
        "fallbacks": st[0]["fallbacks"] if st else None, "disputes": st[0]["disputes"] if st else None,
        "busy_block_interval_ms_mean": float(np.mean(intervals)),
        "mean_tx_per_busy_block": float(np.mean([int(blocks[h]["ntx"]) for h in busy])) if busy else 0.0,
        "offences": (s.get("trust") or {}).get("offences", []),
    }


def main():
    root = sys.argv[1]
    out = []
    for d in sorted(glob.glob(os.path.join(root, "*"))):
        if os.path.isdir(d) and os.path.exists(os.path.join(d, "summary.json")):
            try:
                out.append(run_summary(d))
            except Exception as e:
                out.append({"dir": os.path.basename(d), "error": str(e)})
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
