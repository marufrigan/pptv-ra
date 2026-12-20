from vstyle import *

# ======================= Fig. 6: threat model =======================
fig, ax = canvas(6.3, 3.45)
def zone(x, y, w, h, t):
    rect(ax, x, y, w, h, fc="none", lw=0.9, ls=(0, (6, 3)), z=1); text(ax, x + 0.06, y + 0.11, t, size=6.2, weight="bold", ha="left")
def comp(x, y, w, h, t):
    rect(ax, x, y, w, h, fc=G1, lw=0.7, round_=0.04, z=3); text(ax, x + w / 2, y + h / 2, t, size=6.2, weight="bold")
def adv(cx, cy, t):
    r = 0.16; ang = np.linspace(0, 2 * np.pi, 9)[:-1] + np.pi / 8
    ax.add_patch(Polygon(np.c_[cx + r * np.cos(ang), cy + r * np.sin(ang)], closed=True, fc=K, ec=K, zorder=6))
    text(ax, cx, cy, t, size=6.2, weight="bold", color="white", z=7)
zone(0.1, 0.6, 1.7, 1.3, "Bank domain"); zone(2.05, 0.6, 2.2, 1.6, "Validator network (permissioned)")
zone(4.5, 0.6, 1.7, 1.3, "Regulator domain"); zone(2.05, 2.45, 2.2, 0.9, "Replicated ledger")
comp(0.3, 0.85, 1.3, 0.34, "Receiver wallet"); comp(0.3, 1.32, 1.3, 0.38, "Sender wallet / prover")
comp(2.3, 0.92, 1.7, 0.38, "Validators / proposer"); comp(2.3, 1.55, 1.7, 0.34, "Evidence engine")
comp(4.7, 0.85, 1.3, 0.34, "Requester"); comp(4.7, 1.32, 1.3, 0.38, "Key-share holders")
comp(2.3, 2.72, 1.7, 0.4, "Blocks, state, audit log")
arrow(ax, [(1.6, 1.51), (1.92, 1.51), (1.92, 1.11), (2.3, 1.11)]); text(ax, 1.92, 1.62, "TLS", size=5.4)
arrow(ax, [(4.0, 1.11), (4.38, 1.11), (4.38, 1.51), (4.7, 1.51)], both=True); text(ax, 4.38, 1.62, "TLS", size=5.4)
arrow(ax, [(3.15, 1.3), (3.15, 1.55)]); arrow(ax, [(3.15, 1.89), (3.15, 2.72)])
for cx, cy, t, tgt in [(1.92, 0.27, "A5", (1.92, 1.07)), (2.62, 0.27, "A1", (2.62, 0.92)), (3.15, 0.27, "A3", (3.15, 0.92)),
                       (3.68, 0.27, "A4", (3.68, 0.92)), (5.35, 0.27, "A6", (5.35, 0.85)), (0.95, 2.18, "A2", (0.95, 1.7)),
                       (5.35, 2.18, "A7", (5.35, 1.7)), (4.85, 2.92, "A8", (4.0, 2.92))]:
    adv(cx, cy, t)
    if abs(tgt[0] - cx) < 1e-6: arrow(ax, [(cx, cy + (0.16 if tgt[1] > cy else -0.16)), tgt], lw=0.9, ls=(0, (2, 1.2)))
    else: arrow(ax, [(cx - 0.16, cy), tgt], lw=0.9, ls=(0, (2, 1.2)))
legend = ["A1 curious validator", "A2 malicious sender", "A3 malicious validator / proposer", "A4 coalition below n/3",
          "A5 network attacker", "A6 overreaching regulator", "A7 key-share compromise below t", "A8 traffic analysis"]
rect(ax, 0.1, 2.45, 1.75, 0.9, fc="white", lw=0.6, z=2)
for k, l in enumerate(legend): text(ax, 0.18, 2.55 + k * 0.1, l, size=5.4, ha="left")
save(fig, "fig6_threats")
print("ok")
