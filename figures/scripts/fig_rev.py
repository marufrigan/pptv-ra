"""Revised design figures: record layout (Fig. 2), sharded lifecycle (Fig. 3), logged disclosure (Fig. 4)
and evidence-gated trust state machine (Fig. 5)."""
from vstyle import *
from fig_seq_helpers import lifelines, act, msg, selfmsg, frame

# ======================= Fig. 2: transaction record layout =======================
fig, ax = canvas(6.3, 1.72)
fields = [("Header", 16, "from, to,\nnonce"), (r"$C_{lo}, C_{hi}$", 64, "limb\ncommitments"), (r"$D_S, D_R, D_A$", 192, "6 amount\nhandles"),
          (r"$\pi_{\mathrm{val}}$", 386, "2 validity\nproofs"), (r"$\hat C_{lo}, \hat C_{hi}$", 64, "balance\ncommitments"),
          (r"$\hat D_{A}$", 64, "2 balance\nhandles"), (r"$\hat\pi_{\mathrm{val}}$", 258, "2 balance-handle\nproofs"),
          (r"$\pi_{\mathrm{bal}}$", 288, "balance\nequality proof"), (r"$\pi_{\mathrm{rng}}$", 740, "aggregated range\nproof (4 x 32 bit)"), (r"$\sigma$", 64, "Ed25519")]
total = sum(f[1] for f in fields); assert total == 2136
x0, W, y, h = 0.12, 6.06, 0.5, 0.34
fills = ["white", G1, G2, G1, G2, G1, G2, G1, G2, G1]
minw = 0.56
raw = [max(W * b / total, minw) for _, b, _ in fields]; scale = W / sum(raw)
x = x0; pos = []
for (name, b, desc), fc, w0 in zip(fields, fills, raw):
    w = w0 * scale
    rect(ax, x, y, w, h, fc=fc, lw=0.7, z=3)
    text(ax, x + w / 2, y + h / 2, name, size=6.2)
    text(ax, x + w / 2, y - 0.1, f"{b} B", size=5.5, weight="bold")
    text(ax, x + w / 2, y + h + 0.17, desc, size=5.1)
    pos.append((x, w)); x += w
text(ax, x0, 0.13, f"PPTV-RA transaction record: {total:,} bytes as encoded (plaintext baseline: 150 bytes)", size=6.5, weight="bold", ha="left")
def brace(xa, xb, yb, s):
    ax.plot([xa, xa, xb, xb], [yb - 0.05, yb, yb, yb - 0.05], color=K, lw=0.6, zorder=4)
    ax.plot([(xa + xb) / 2] * 2, [yb, yb + 0.06], color=K, lw=0.6, zorder=4)
    text(ax, (xa + xb) / 2, yb + 0.15, s, size=5.6, style="italic")
yb = y + h + 0.42
brace(pos[1][0] + 0.02, pos[2][0] + pos[2][1] - 0.02, yb, r"receiver opens with $D_R$, committee with $D_A$")
brace(pos[4][0] + 0.02, pos[6][0] + pos[6][1] - 0.02, yb, r"committee can open the balance with $\hat D_A$")
brace(pos[7][0] + 0.02, pos[9][0] + pos[9][1] - 0.02, yb, "checked by the assigned verifiers (Algorithm 2)")
save(fig, "fig2_record")

# ======================= Fig. 3: lifecycle in sharded mode =======================
def selfmsg_l(ax, x, y, s, num=None, h=0.14, size=5.6):
    pts = [(x - 0.035, y), (x - 0.22, y), (x - 0.22, y + h), (x - 0.035, y + h)]
    arrow(ax, pts, lw=0.6)
    text(ax, x - 0.27, y + h / 2, (f"{num}: " if num else "") + s, size=size, ha="right")
fig, ax = canvas(6.3, 4.85)
X = [0.45, 1.4, 2.4, 3.85, 4.85, 5.8]
lifelines(ax, X, ["Sender bank S", "Proposer of h", r"Assigned $v \in A(T)$", r"Other validators", "Proposer of h+1", "Replica state"], 0.05, 4.8, w=0.86)
S, P, V, O, P2, L = X
act(ax, S, 0.5, 0.92); selfmsg(ax, S, 0.55, "build, sign T", 1, size=5.5)
msg(ax, S, P, 0.88, "CheckTx: signature", 2, size=5.3)
act(ax, P, 0.95, 1.5); selfmsg(ax, P, 1.0, "PrepareProposal", 3, size=5.5); text(ax, P + 0.27, 1.24, "(order, nonces)", size=5.4, ha="left")
msg(ax, P, V, 1.45, "proposal h", 4, size=5.5)
arrow(ax, [(V + 0.035, 1.45), (O - 0.035, 1.45)], lw=0.6)
act(ax, V, 1.45, 2.62); act(ax, O, 1.45, 2.62)
selfmsg(ax, V, 1.55, "ProcessProposal (no proofs)", 5, size=5.5)
selfmsg(ax, O, 1.55, "same checks", None, size=5.5)
frame(ax, 1.0, 1.85, 4.3, 0.92, "par", "[CometBFT prevote and precommit, more than 2/3 of power]")
selfmsg(ax, V, 2.12, r"ExtendVote: Alg. 2 on $T$,", 6, size=5.5)
text(ax, V + 0.27, 2.36, "signed VALID | INVALID", size=5.4, ha="left")
msg(ax, V, P2, 2.7, "precommit h + extension: verdicts on h, repeat of h−1", 7, size=5.3)
msg(ax, O, P2, 2.95, "precommit h", 8, size=5.4, dashed=True)
act(ax, P2, 2.98, 3.42); selfmsg(ax, P2, 3.05, r"put $V_h$ first", 9, size=5.5)
msg(ax, P2, L, 3.38, "blocks h+1, h+2", 10, size=5.4)
act(ax, L, 3.38, 4.75)
frame(ax, 2.2, 3.52, 4.0, 1.0, "alt", "[every member of A(T) signed VALID]", divs=[(0.46, "[an INVALID or a missing verdict]")])
selfmsg_l(ax, L, 3.7, "FinalizeBlock(h+2): apply T", 11, size=5.4)
selfmsg_l(ax, L, 4.16, "re-run Alg. 2 (fallback); apply iff valid;", 12, size=5.4)
text(ax, L - 0.27, 4.4, "wrong verdicts become E2 or E4", size=5.4, ha="right")
text(ax, L - 0.1, 4.66, "Alg. 5: power updates take effect at h+4", size=5.3, ha="right", style="italic")
save(fig, "fig3_lifecycle")

# ======================= Fig. 4: logged threshold disclosure =======================
fig, ax = canvas(6.3, 4.0)
X = [0.6, 1.85, 3.1, 4.4, 5.65]
lifelines(ax, X, ["Regulator (requester)", "Audit contract", "Ledger", "Key-share holder i", "Trust engine"], 0.05, 3.95, w=1.05)
Q, A, L, H, T = X
act(ax, Q, 0.5, 0.7)
msg(ax, Q, A, 0.62, r"Request($q$), $\sigma_{\mathrm{reg}}$", 1, size=5.6)
act(ax, A, 0.62, 1.85); selfmsg(ax, A, 0.7, "check role, purpose, quota", 2)
frame(ax, 0.2, 1.0, 5.0, 2.12, "alt", "[authorised]", divs=[(1.78, "[denied]")])
msg(ax, A, L, 1.38, r"log ReqLogged($q$) at height $h_q$", 3, size=5.5)
msg(ax, L, H, 1.62, r"event ReqLogged($q$)", 4)
act(ax, H, 1.62, 2.45)
selfmsg(ax, H, 1.7, "check entry is final", 5)
text(ax, H + 0.27, 1.94, r"$S_i = w_i D_A$ (or $w_i \hat D_A$)", size=5.5, ha="left")
text(ax, H + 0.27, 2.12, r"DLEQ bound to ctx", size=5.5, ha="left")
msg(ax, H, Q, 2.35, r"$S_i$ + DLEQ (encrypted to requester)", 6, dashed=True, size=5.5)
act(ax, Q, 2.35, 2.85)
selfmsg(ax, Q, 2.43, "verify t DLEQ proofs, Lagrange combine,", 7, size=5.4)
text(ax, Q + 0.27, 2.67, "BSGS, assert C = aG + rH", size=5.4, ha="left")
msg(ax, A, L, 3.03, r"log RequestDenied($q$)", "3′", dashed=True)
frame(ax, 0.2, 3.22, 6.02, 0.68, "opt", "[a valid share surfaces for a ctx with no matching ReqLogged]")
msg(ax, L, T, 3.6, "evidence E3", 8)
act(ax, T, 3.6, 3.88)
msg(ax, T, H, 3.8, "quarantine holder's validator", 9, dashed=True, size=5.4)
save(fig, "fig4_disclosure")

# ======================= Fig. 5: evidence-gated trust =======================
fig, ax = canvas(6.3, 2.6)
def state(x, y, w, h, t, sub):
    rect(ax, x, y, w, h, fc=G1, lw=0.8, round_=0.1, z=3)
    text(ax, x + w / 2, y + h * 0.38, t, size=6.8, weight="bold"); text(ax, x + w / 2, y + h * 0.7, sub, size=5.6)
ax.add_patch(Circle((0.22, 0.62), 0.06, fc=K, zorder=4)); arrow(ax, [(0.28, 0.62), (0.5, 0.62)]); text(ax, 0.38, 0.5, "admit", size=5.6)
state(0.5, 0.4, 1.3, 0.46, "Eligible", r"voting power, verifies $A(T)$")
state(0.5, 1.75, 1.3, 0.46, "Quarantined", r"power 0 for $K$ blocks")
state(2.6, 1.75, 1.2, 0.46, "Revoked", "governance decision")
arrow(ax, [(0.95, 0.86), (0.95, 1.75)]); text(ax, 0.9, 1.3, "proven\nevidence\nE1 to E4", size=5.6, ha="right")
arrow(ax, [(1.4, 1.75), (1.4, 0.86)], ls=(0, (3, 1.5))); text(ax, 1.46, 1.3, r"$K$ blocks elapsed", size=5.6, style="italic", ha="left")
arrow(ax, [(1.8, 1.98), (2.6, 1.98)]); text(ax, 2.2, 1.9, r"$R$-th offence", size=5.6)
ax.add_patch(Circle((3.2, 2.45), 0.07, fc="white", ec=K, lw=0.8, zorder=4)); ax.add_patch(Circle((3.2, 2.45), 0.04, fc=K, zorder=5))
arrow(ax, [(3.2, 2.21), (3.2, 2.38)])
# self-loop on Eligible: crashes and missed votes
arrow(ax, [(1.8, 0.52), (2.25, 0.52), (2.25, 0.74), (1.8, 0.74)])
text(ax, 2.32, 0.5, r"missed votes, crash: only", size=5.4, ha="left"); text(ax, 2.32, 0.64, r"$\tau_n \leftarrow \alpha\tau_n + (1-\alpha)s_n$", size=5.4, ha="left")
text(ax, 2.32, 0.78, "(reputation, never exclusion)", size=5.2, ha="left", style="italic")
tx0, ty0 = 3.82, 0.22; cw = [0.28, 1.13, 1.05]; rh = 0.3
rows = [("Id", "Evidence object", "Checked by every replica"),
        ("E1", "two signed votes, same height", "CometBFT evidence"),
        ("E2", "signed VALID on invalid transfer", "fallback re-runs Alg. 2"),
        ("E3", "signed share, no ReqLogged", "log lookup, DLEQ on ctx"),
        ("E4", "signed INVALID on valid transfer", "fallback re-runs Alg. 2")]
for i, r in enumerate(rows):
    xx = tx0
    for j, wd in enumerate(cw):
        rect(ax, xx, ty0 + i * rh, wd, rh, fc=G2 if i == 0 else "white", lw=0.5, z=3)
        text(ax, xx + wd / 2, ty0 + i * rh + rh / 2, r[j], size=5.3, weight="bold" if i == 0 else "normal")
        xx += wd
text(ax, tx0 + sum(cw) / 2, ty0 + 5 * rh + 0.14, "Every object carries the offender's signature", size=5.6, style="italic")
save(fig, "fig5_trust_fsm")
print("ok")
