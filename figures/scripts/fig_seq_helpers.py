from vstyle import *

def lifelines(ax, xs, names, top, bottom, w=0.92):
    for x, n in zip(xs, names):
        rect(ax, x - w / 2, top, w, 0.32, fc=G2, lw=0.7, z=3)
        text(ax, x, top + 0.16, n, size=6.3, weight="bold")
        ax.plot([x, x], [top + 0.32, bottom], color=K, lw=0.5, ls=(0, (4, 2)), zorder=1)

def act(ax, x, y0, y1, w=0.07):
    rect(ax, x - w / 2, y0, w, y1 - y0, fc="white", lw=0.6, z=3.5)

def msg(ax, x0, x1, y, s, num=None, dashed=False, above=True, size=5.8):
    off = 0.035 if x1 > x0 else -0.035
    arrow(ax, [(x0 + off, y), (x1 - off, y)], ls=(0, (3, 1.5)) if dashed else "-", lw=0.6)
    t = (f"{num}: " if num else "") + s
    text(ax, (x0 + x1) / 2, y - 0.07 if above else y + 0.07, t, size=size)

def selfmsg(ax, x, y, s, num=None, h=0.14, size=5.8):
    pts = [(x + 0.035, y), (x + 0.22, y), (x + 0.22, y + h), (x + 0.035, y + h)]
    arrow(ax, pts, lw=0.6)
    text(ax, x + 0.27, y + h / 2, (f"{num}: " if num else "") + s, size=size, ha="left")

def frame(ax, x, y, w, h, kind, guard=None, divs=()):
    rect(ax, x, y, w, h, fc="none", lw=0.7, z=2.5)
    pw = 0.07 * len(kind) + 0.14
    ax.add_patch(Polygon([(x, y), (x + pw, y), (x + pw, y + 0.1), (x + pw - 0.05, y + 0.16), (x, y + 0.16)], closed=True, fc=G1, ec=K, lw=0.6, zorder=2.6))
    text(ax, x + 0.05, y + 0.08, kind, size=6, weight="bold", ha="left")
    if guard: text(ax, x + pw + 0.06, y + 0.09, guard, size=5.8, style="italic", ha="left")
    for dy, g in divs:
        ax.plot([x, x + w], [y + dy, y + dy], color=K, lw=0.6, ls=(0, (4, 2)), zorder=2.6)
        text(ax, x + 0.06, y + dy + 0.09, g, size=5.8, style="italic", ha="left")

