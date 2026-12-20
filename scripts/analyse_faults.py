#!/usr/bin/env python3
"""Summarises the fault-injection runs of scripts/run_faults.sh into results/faults/summary.json."""
import csv, glob, json, os, sys, statistics as st

D = sys.argv[1] if len(sys.argv) > 1 else "results/faults"


def blocks(d, i=0):
    with open(os.path.join(d, f"blocks_{i}.csv")) as f:
        return [{k: float(v) for k, v in r.items()} for r in csv.DictReader(f)]


def faulty_ids(d):
    ids = set()
    for p in glob.glob(os.path.join(d, "net", "keys", "faulty_bank*.csv")):
        for ln in open(p):
            if ln.strip():
                ids.add(ln.split(",")[0])
    return ids


def detections(d, n, who):
    """Detection events for validator `who`: invalid transfers (disputed fallbacks) seen while it was eligible."""
    s = json.load(open(os.path.join(d, "summary.json")))
    offs = sorted(o["height"] for o in s["trust"]["offences"] if o["validator"] == who)
    B = blocks(d)
    by_h = {int(b["height"]): b for b in B}
    events = []; start = min((int(b["height"]) for b in B if b["ntx"] > 0), default=1)
    for h in offs:
        seen = sum(by_h[x]["disputes"] for x in range(start, h + 1) if x in by_h)
        events.append({"height": h, "from": start, "blocks": h - start + 1, "invalid_seen": seen})
        # rejoin: first later height at which the eligible count is back to n
        later = [int(b["height"]) for b in B if b["height"] > h and int(b["eligible"]) == n]
        start = later[0] + 1 if later else 10 ** 9
    return events


def run_summary(d):
    s = json.load(open(os.path.join(d, "summary.json")))
    a = s["args"]; n = a["nodes"]
    B = blocks(d)
    busy = [b for b in B if b["ntx"] > 0]
    t0 = min(b["wall_ms"] for b in busy) if busy else 0; t1 = max(b["wall_ms"] for b in B)
    fid = faulty_ids(d)
    applied = s["applied_height"]
    st0 = s["stats"]["0"] if "0" in s["stats"] else s["stats"].get(0)
    out = {"run": os.path.basename(d), "nodes": n, "mode": a["mode"], "krule": a["krule"], "behaviour": a["behaviour"],
           "heights": [s["start_height"], s["end_height"]], "applied": st0["applied"], "dropped": st0["dropped"],
           "fallbacks": st0["fallbacks"], "disputes": st0["disputes"], "verifications_node0": st0["verifications"],
           "faulty_submitted": len(fid), "faulty_applied": sum(1 for x in fid if x in applied),
           "offences": s["trust"]["offences"], "eligible_final": s["trust"]["eligible"],
           "min_eligible": int(min(b["eligible"] for b in B)), "tps": st0["applied"] / max((t1 - t0) / 1e3, 1e-9),
           "audits": s.get("audits"), "leak": s.get("leak")}
    return out


def main():
    res = {}
    for d in sorted(glob.glob(os.path.join(D, "*/"))):
        d = d.rstrip("/")
        if not os.path.exists(os.path.join(d, "summary.json")):
            continue
        r = run_summary(d)
        name = r["run"]
        if name.startswith("lazy_") or name.startswith("adaptive"):
            r["detections"] = detections(d, r["nodes"], r["nodes"] - 1)
        res[name] = r
    # Lazy detection: invalid transfers seen before detection versus the geometric model n / k.
    agg = {}
    for n in (4, 7, 10):
        ev = [e for k, r in res.items() if k.startswith(f"lazy_n{n}_") for e in r["detections"]]
        if ev:
            f = (n - 1) // 3; k = f + 1
            agg[n] = {"events": len(ev), "invalid_seen_mean": st.mean(e["invalid_seen"] for e in ev),
                      "invalid_seen_sd": st.pstdev(e["invalid_seen"] for e in ev), "model_mean": n / k,
                      "blocks_mean": st.mean(e["blocks"] for e in ev)}
    json.dump({"runs": res, "lazy_detection": agg}, open(os.path.join(D, "summary.json"), "w"), indent=1)
    for k, r in res.items():
        print(k, {x: r[x] for x in ("applied", "fallbacks", "disputes", "faulty_applied", "min_eligible")},
              [(o["height"], o["validator"], o["kind"][:2]) for o in r["offences"]][:6])
    print(json.dumps(agg, indent=1))


if __name__ == "__main__":
    main()
