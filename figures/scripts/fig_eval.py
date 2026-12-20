"""Evaluation figures: Fig. 7 (cryptographic cost), Fig. 8 (testnet throughput, latency and verification work)
and Fig. 9 (fault injection and committee model). Black-and-white, 600 dpi."""
import csv, json, os
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
plt.rcParams.update({"font.family": "Liberation Sans", "font.size": 7, "axes.linewidth": 0.6, "xtick.major.width": 0.6,
                     "ytick.major.width": 0.6, "legend.frameon": True, "legend.edgecolor": "black", "legend.fancybox": False,
                     "legend.framealpha": 1.0, "mathtext.fontset": "custom", "mathtext.rm": "Liberation Sans",
                     "mathtext.it": "Liberation Sans:italic"})
R = "../../results/"
F = "../"
cb = json.load(open(R + "crypto_bench.json"))
cm = json.load(open(R + "committee_bench.json"))   # 7-holder committee (t = 3): disclosure and key generation
c73 = next(d for d in cm["disclosure_by_threshold"] if d["n"] == 7 and d["t"] == 3)
lan = json.load(open(R + "lan/analysis.json"))
flt = json.load(open(R + "faults/summary.json"))
mdl = json.load(open(R + "model.json"))
MK = {4: "o", 7: "s", 10: "^"}

# ---------- Fig. 7: cryptographic cost ----------
fig, axs = plt.subplots(1, 4, figsize=(6.3, 2.05), dpi=600, gridspec_kw={"width_ratios": [1.55, 0.75, 1.0, 1.0]})
a1, a2, a3, a4 = axs
ops = [("Prove transfer", cb["create_ms"]), ("Verify transfer", cb["verify_ms"]), ("Apply to state", cb["apply_ms"]),
       ("Receiver decrypt", cb["receiver_decrypt_ms"]), ("Share + DLEQ", c73["partial_ms"]), ("Combine 3 of 7", c73["combine_ms"]),
       ("Ed25519 sign", cb["baseline_ed25519"]["sign_ms"]), ("Ed25519 verify", cb["baseline_ed25519"]["verify_ms"])]
y = np.arange(len(ops))
a1.barh(y, [o[1]["mean"] for o in ops], color=["#595959"] * 6 + ["white"] * 2, edgecolor="black", lw=0.6, height=0.65)
a1.errorbar([o[1]["mean"] for o in ops], y, xerr=[[0] * len(ops), [max(0, o[1]["p95"] - o[1]["mean"]) for o in ops]], fmt="none", ecolor="black", lw=0.6, capsize=1.5)
for yy, o in zip(y, ops):
    m = o[1]["mean"]; a1.text(max(o[1]["p95"], m) * 1.35, yy, f"{m:.2f}" if m >= 0.1 else f"{m:.3f}", va="center", fontsize=5.4)
a1.set_xscale("log"); a1.set_yticks(y); a1.set_yticklabels([o[0] for o in ops], fontsize=5.8); a1.invert_yaxis(); a1.set_xlim(0.01, 500)
a1.set_xlabel("ms per operation (log)"); a1.set_title("(a) Cost (mean, whisker p95)", fontsize=6.8)
bd = cb["verify_breakdown_ms"]
parts = [("Range", bd["range"]), ("Validity", bd["validity"]), ("Balance", bd["balance"]), ("Signature", bd["signature"])]
left = 0
for (n, v), h, fc in zip(parts, ["", "////", "....", "xxxx"], ["#595959", "white", "white", "white"]):
    a2.bar(0, v, bottom=left, color=fc, hatch=h, edgecolor="black", lw=0.6, width=0.6, label=f"{n} {v:.2f}"); left += v
a2.set_xlim(-0.5, 0.5); a2.set_xticks([]); a2.set_ylabel("Verify time (ms)"); a2.set_ylim(0, left * 1.55)
a2.legend(fontsize=5.0, loc="upper center", handlelength=1.2, ncol=1, borderpad=0.3)
a2.set_title("(b) Verify parts", fontsize=6.8)
dk = [d for d in cm["dkg"] if d["offline_in_product_round"] == 0]
a3.errorbar([d["n"] for d in dk], [d["total_ms_all_parties"]["mean"] for d in dk], yerr=[d["total_ms_all_parties"]["sd"] for d in dk], fmt="-o", color="black", ms=3, mfc="black", lw=0.8, capsize=1.5, label="all parties")
a3.plot([d["n"] for d in dk], [d["per_party_ms"] for d in dk], "--s", color="black", ms=3, mfc="white", lw=0.8, label="per party")
off = next(d for d in cm["dkg"] if d["offline_in_product_round"] == 1)
a3.plot([off["n"]], [off["total_ms_all_parties"]["mean"]], "x", color="black", ms=4.5, mew=0.9, label="7/3, one offline")
for d in dk:
    off_xy, ha = {5: ((-4, 3), "right"), 7: ((-3, 9), "right"), 9: ((5, -7), "left"), 21: ((-6, -12), "right")}.get(d["n"], ((-5, 2), "right"))
    a3.annotate(f"{d['t']}/{d['n']}", (d["n"], d["total_ms_all_parties"]["mean"]), textcoords="offset points", xytext=off_xy, fontsize=5.0, ha=ha)
a3.set_xlabel("Committee size n"); a3.set_ylabel("Key generation (ms)"); a3.legend(fontsize=4.8, loc="upper left"); a3.set_xticks([5, 10, 15, 20]); a3.set_ylim(-30, max(d["total_ms_all_parties"]["mean"] + d["total_ms_all_parties"]["sd"] for d in dk) * 1.55)
a3.set_title("(c) Dealer-free key generation", fontsize=6.8)
thr = cm["disclosure_by_threshold"]; ts = np.arange(len(thr))
a4.errorbar(ts, [d["ms"]["mean"] for d in thr], yerr=[[0] * len(thr), [max(0, d["ms"]["p95"] - d["ms"]["mean"]) for d in thr]], fmt="-o", color="black", ms=3, mfc="white", lw=0.8, capsize=2, label="mean, whisker p95")
a4.plot(ts, [d["ms"]["p50"] for d in thr], "--s", color="black", ms=2.6, mfc="black", lw=0.7, label="median")
a4.legend(fontsize=5.0, loc="upper left")
a4.set_xticks(ts); a4.set_xticklabels([f"{d['t']}/{d['n']}" for d in thr], fontsize=5.6); a4.set_xlabel("Threshold t / holders n")
a4.set_ylabel("Disclosure (ms)"); a4.set_ylim(0, max(d["ms"]["p95"] for d in thr) * 1.25); a4.set_title("(d) Logged disclosure", fontsize=6.8)
for a in axs: a.tick_params(labelsize=5.8)
fig.tight_layout(pad=0.35, w_pad=0.7); fig.savefig(F + "fig7_crypto.png", dpi=600); fig.savefig(F + "fig7_crypto.pdf"); plt.close(fig)

# ---------- Fig. 8: testnet throughput, latency and verification work ----------
L = [r for r in lan if "error" not in r and not r.get("wan")]
fig, (b1, b2, b3) = plt.subplots(1, 3, figsize=(6.3, 2.15), dpi=600)
for n in (4, 7, 10):
    for mode, ls, mfc in (("sharded", "-", "black"), ("full", (0, (3, 1.5)), "white")):
        rows = sorted([r for r in L if r["nodes"] == n and r["mode"] == mode], key=lambda r: r["offered_tps"])
        if not rows: continue
        x = [r["offered_tps"] for r in rows]
        b1.plot(x, [r["sustained_tps"] for r in rows], ls=ls, marker=MK[n], color="black", mfc=mfc, ms=3, lw=0.8, label=f"{mode}, n = {n}")
        b2.plot(x, [r["lat_ms_p50"] / 1e3 for r in rows], ls=ls, marker=MK[n], color="black", mfc=mfc, ms=3, lw=0.8)
b1.plot([0, 210], [0, 210], color="#A6A6A6", lw=0.6, zorder=0); b1.text(118, 106, "committed = offered", fontsize=5.0, color="#595959", rotation=38)
b1.set_xlabel("Offered load (transfers/s)"); b1.set_ylabel("Committed (transfers/s)"); b1.set_title("(a) Throughput, one 2-vCPU host", fontsize=6.8)
b1.legend(fontsize=4.6, ncol=2, loc="upper left", handlelength=2.0, columnspacing=0.5); b1.set_ylim(0, 230)
b2.set_yscale("log"); b2.set_xlabel("Offered load (transfers/s)"); b2.set_ylabel("Median settlement (s, log)"); b2.set_title("(b) Submission to application", fontsize=6.8)
low = [r for r in L if r["offered_tps"] == 25]
xs_all = [4, 7, 10, 16, 31, 64]; pos = {n: i for i, n in enumerate(xs_all)}; w = 0.36
for dx, mode, fc, h in ((-w / 2, "full", "white", "////"), (w / 2, "sharded", "#595959", "")):
    vals = [next((r["verifications_per_transfer_per_node"] for r in low if r["nodes"] == n and r["mode"] == mode), np.nan) for n in (4, 7, 10)]
    b3.bar(np.arange(3) + dx, vals, width=w, color=fc, hatch=h, edgecolor="black", lw=0.6, label=f"{mode} (measured)")
b3.plot(np.arange(6), [((x - 1) // 3 + 1) / x for x in xs_all], color="black", lw=0.7, ls=(0, (1, 1)), marker="x", ms=3, label="(f + 1)/n")
b3.set_xticks(np.arange(6)); b3.set_xticklabels([str(x) for x in xs_all]); b3.set_xlim(-0.6, 5.5)
b3.set_ylim(0, 1.25); b3.set_xlabel("Validators n"); b3.set_ylabel("Verifications per transfer per node")
b3.legend(fontsize=5.0, loc="upper right"); b3.set_title("(c) Verification work (25 tx/s)", fontsize=6.8)
for a in (b1, b2, b3): a.tick_params(labelsize=5.8)
fig.tight_layout(pad=0.35, w_pad=0.8); fig.savefig(F + "fig8_testnet.png", dpi=600); fig.savefig(F + "fig8_testnet.pdf"); plt.close(fig)

# ---------- Fig. 9: faults and committee model ----------
def blocks(run, i=0):
    with open(os.path.join(R, "faults", run, f"blocks_{i}.csv")) as f:
        return [{k: float(v) for k, v in r.items()} for r in csv.DictReader(f)]
fig, (c1, c2, c3) = plt.subplots(1, 3, figsize=(6.3, 2.15), dpi=600)
for run, ls, lab, off in (("lazy_n7_r1", "-", "lazy validator", -0.08), ("crash_n7", (0, (3, 1.5)), "crashed validator (never excluded)", 0.08), ("adaptive_n7", (0, (1, 1)), "lazy from height 40", 0.0)):
    if run not in flt["runs"]: continue
    B = blocks(run)
    c1.step([b["height"] for b in B], [b["eligible"] + off for b in B], where="post", color="black", ls=ls, lw=0.9, label=lab)
c1.set_ylim(4.9, 7.4); c1.set_yticks([6, 7]); c1.set_xlabel("Height"); c1.set_ylabel("Eligible validators (n = 7)")
c1.legend(fontsize=5.0, loc="lower right"); c1.set_title("(a) Eligibility changes only on evidence", fontsize=6.8)
ld = flt["lazy_detection"]; ks = sorted(int(k) for k in ld)
c2.bar(np.arange(len(ks)) - 0.18, [ld[str(k)]["invalid_seen_mean"] for k in ks], yerr=[ld[str(k)]["invalid_seen_sd"] for k in ks], width=0.36,
       color="#595959", edgecolor="black", lw=0.6, capsize=2, error_kw=dict(lw=0.6), label="measured")
c2.bar(np.arange(len(ks)) + 0.18, [ld[str(k)]["model_mean"] for k in ks], width=0.36, color="white", edgecolor="black", lw=0.6, hatch="////", label="model n/k")
for i, k in enumerate(ks): c2.text(i - 0.18, 0.15, f"{ld[str(k)]['events']} ev.", fontsize=4.8, ha="center", color="white")
c2.set_xticks(np.arange(len(ks))); c2.set_xticklabels([f"n = {k}" for k in ks]); c2.set_ylabel("Invalid transfers until caught")
c2.legend(fontsize=5.2, loc="upper left"); c2.set_title("(b) Lazy verifier detection", fontsize=6.8)
T = mdl["T"]
for sc, ls in zip(mdl["scenarios"], ["-", (0, (3, 1.5)), (0, (1, 1))]):
    xs = np.arange(0, T, 10)[:len(sc["curve"])]
    c3.plot(xs, sc["curve"], color="black", ls=ls, lw=0.8, label=f"evidence gating, λ = {sc['lambda']}")
c3.plot([0, T], [1, 1], color="#595959", lw=1.2, label="static membership")
c3.set_ylim(-0.03, 1.08); c3.set_xlabel("Block"); c3.set_ylabel("P(Byzantine share > f)")
c3.legend(fontsize=4.8, loc="center right"); c3.set_title("(c) Model: 16 validators, 6 Byzantine", fontsize=6.8)
for a in (c1, c2, c3): a.tick_params(labelsize=5.8)
fig.tight_layout(pad=0.35, w_pad=0.8); fig.savefig(F + "fig9_faults.png", dpi=600); fig.savefig(F + "fig9_faults.pdf"); plt.close(fig)
print("ok")
