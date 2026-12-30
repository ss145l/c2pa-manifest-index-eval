"""Figures for the final thesis: no titles or conclusions inside, print-size text, black-and-white safe.

Each figure is drawn at its printed width (14 cm or less) so that 9 pt here is 9 pt on paper.
"""
import csv
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

RES = Path(__file__).resolve().parents[1] / "results"
OUT = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parents[1] / "figures")
OUT.mkdir(parents=True, exist_ok=True)
CM = 1 / 2.54
plt.rcParams.update({
    "font.family": "Noto Sans CJK JP", "font.size": 9, "axes.titlesize": 9, "axes.labelsize": 9,
    "xtick.labelsize": 8.5, "ytick.labelsize": 8.5, "legend.fontsize": 8.5, "axes.linewidth": 0.8,
    "mathtext.fontset": "custom", "mathtext.it": "DejaVu Serif:italic", "mathtext.rm": "DejaVu Serif",
    "savefig.dpi": 300, "axes.unicode_minus": False,
})
INK = "#1a1a1a"
BLUE = "#1f4e9c"
GRID = "#d0d0d0"


# ------------------------------------------------------------------ figure 1: retrieval flow
def fig1():
    fig = plt.figure(figsize=(14 * CM, 6.6 * CM))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, 140)
    ax.set_ylim(0, 66)
    ax.axis("off")
    stages = [("①照合", "指紋・透かし", "から候補"), ("②索引", "識別子から", "保存先"),
              ("③取得", "保存先から", "マニフェスト"), ("④検証", "ハッシュと", "C2PAの署名"),
              ("⑤対応付け", "画像との", "対応を確認")]
    w, h, y0, gap = 23.4, 15, 33, 4.6
    xs = [1 + i * (w + gap) for i in range(5)]
    for i, (x, (a, b, c)) in enumerate(zip(xs, stages)):
        lw, ec = (1.8, INK) if i == 1 else (0.9, INK)
        ax.add_patch(FancyBboxPatch((x, y0), w, h, boxstyle="round,pad=0,rounding_size=1.5",
                                    fc="#e8e8e8" if i == 1 else "white", ec=ec, lw=lw))
        ax.text(x + w / 2, y0 + h - 4.0, a, ha="center", va="center", fontsize=9.5, weight="bold")
        ax.text(x + w / 2, y0 + 6.2, b, ha="center", va="center", fontsize=8.5)
        ax.text(x + w / 2, y0 + 2.6, c, ha="center", va="center", fontsize=8.5)
        if i < 4:
            ax.annotate("", xy=(x + w + gap - 0.3, y0 + h / 2), xytext=(x + w + 0.3, y0 + h / 2),
                        arrowprops=dict(arrowstyle="-|>", color=INK, lw=0.9, mutation_scale=9))
    # brackets: chapter 5 covers 1-5, chapter 4 covers 2-5
    def bracket(x1, x2, y, label):
        ax.plot([x1, x1, x2, x2], [y - 1.6, y, y, y - 1.6], color=INK, lw=0.8)
        ax.text(x1, y + 1.2, label, ha="left", va="bottom", fontsize=8.5)
    bracket(xs[0], xs[4] + w, 59.5, "第5章の追加評価：①から⑤まで（実際のC2PAマニフェストとPDQ）")
    bracket(xs[1], xs[4] + w, 51.5, "第4章の比較：正しい識別子から②以降")
    # readers under (2)
    bx = [(3, "HTTP索引（運営者が署名）", ["H1　基本", "H2　＋登録者署名", "H3　＋ローカルキャッシュ"]),
          (52, "Ethereum索引", ["E1　ライトクライアント", "E2　自前のノード"])]
    for x, head, items in bx:
        bw, bh, by = 44, 23, 2
        ax.add_patch(FancyBboxPatch((x, by), bw, bh, boxstyle="round,pad=0,rounding_size=1.5",
                                    fc="white", ec=INK, lw=0.9))
        ax.text(x + 2.5, by + bh - 4, head, ha="left", va="center", fontsize=9, weight="bold")
        for k, it in enumerate(items):
            ax.text(x + 2.5, by + bh - 10 - 5 * k, it, ha="left", va="center", fontsize=8.5)
    cx = xs[1] + w / 2
    ax.plot([cx, cx], [y0, 29], color=INK, lw=0.9)
    ax.plot([25, 74], [29, 29], color=INK, lw=0.9)
    for tx in (25, 74):
        ax.annotate("", xy=(tx, 25.2), xytext=(tx, 29.05),
                    arrowprops=dict(arrowstyle="-|>", color=INK, lw=0.9, mutation_scale=9))
    ex = xs[4] + w / 2
    ax.annotate("", xy=(ex, 21), xytext=(ex, y0),
                arrowprops=dict(arrowstyle="-|>", color=INK, lw=0.9, mutation_scale=9))
    ax.text(ex, 17.5, "回収または誤回収", ha="center", va="center", fontsize=9, weight="bold")
    fig.savefig(OUT / "fig_flow.png", bbox_inches="tight", pad_inches=0.03)
    plt.close(fig)


# ------------------------------------------------------------------ figure 2: time after the update
def read_rows(name):
    with open(RES / name) as f:
        return list(csv.DictReader(f))


def fig2():
    rows = [r for r in read_rows("fair_time.csv") if float(r["p"]) == 0.5]
    val = {(r["method"], int(r["t"])): float(r["recovered"]) for r in rows}
    ts = sorted({int(r["t"]) for r in rows})
    mins = [t / 60 for t in ts]
    fig, axes = plt.subplots(1, 2, figsize=(14 * CM, 7.4 * CM), sharey=True)
    pairs = [("(a) 外部の照会先3か所", "H2", "H2　HTTP＋登録者署名", "E1", "E1　ライトクライアント"),
             ("(b) 自前の写しを持つ", "H3", "H3　HTTP＋署名＋写し", "E2", "E2　自前のノード")]
    for ax, (lab, h, hl, e, el) in zip(axes, pairs):
        ax.axvspan(12.8, 19.0, color="#e6e6e6", lw=0, zorder=0)
        ax.axhline(1 - 0.5 ** 3, color=INK, lw=0.8, ls=":", zorder=1)
        ax.plot(mins, [val[(h, t)] for t in ts], color=BLUE, lw=1.6, marker="o", ms=5, label=hl, zorder=3)
        ax.plot(mins, [val[(e, t)] for t in ts], color=INK, lw=1.4, ls=(0, (4, 2)), marker="s", ms=5,
                mfc="white", mec=INK, mew=1.1, label=el, zorder=4)
        ax.set_xscale("log")
        ax.set_xticks(mins)
        ax.set_xticklabels([f"{m:g}" for m in mins])
        ax.minorticks_off()
        ax.set_ylim(-0.03, 1.08)
        ax.set_yticks([0, 0.25, 0.5, 0.75, 1.0])
        ax.grid(axis="y", color=GRID, lw=0.6)
        ax.set_axisbelow(True)
        for s in ("top", "right"):
            ax.spines[s].set_visible(False)
        ax.text(118, 1 - 0.5 ** 3 - 0.035, r"$1-p^{k}$", ha="right", va="top", fontsize=9)
        lg = ax.legend(loc="lower left", bbox_to_anchor=(-0.02, 1.0), frameon=False, handlelength=2.6,
                       borderaxespad=0.1, title=lab, alignment="left", title_fontsize=9)
    axes[0].set_ylabel("回収率")
    fig.supxlabel("更新後の経過時間（分、対数目盛）", fontsize=9, y=0.02)
    fig.subplots_adjust(left=0.09, right=0.99, top=0.70, bottom=0.17, wspace=0.12)
    fig.savefig(OUT / "fig_time.png", bbox_inches="tight", pad_inches=0.03)
    plt.close(fig)


# ------------------------------------------------------------------ figure 3: correlation and misattribution
def fig3():
    rows = read_rows("video_ci.csv")
    def series(tau, rule):
        rs = sorted([r for r in rows if r["group"] == "reg-video" and int(r["tau"]) == tau and r["rule"] == rule],
                    key=lambda r: float(r["c"]))
        return ([float(r["c"]) for r in rs], [100 * float(r["misrecovered"]) for r in rs],
                [100 * float(r["video_lo"]) for r in rs], [100 * float(r["video_hi"]) for r in rs])
    fig, ax = plt.subplots(figsize=(12 * CM, 6.6 * CM))
    for tau, kw in ((48, dict(color=BLUE, lw=1.6, marker="o", ms=5, label=r"進む規則（$\tau$＝48）")),
                    (31, dict(color=INK, lw=1.4, ls=(0, (4, 2)), marker="s", ms=5, mfc="white", mec=INK,
                              mew=1.1, label=r"進む規則（$\tau$＝31）"))):
        c, m, lo, hi = series(tau, "fallback")
        off = -0.012 if tau == 48 else 0.012
        ax.errorbar([x + off for x in c], m, yerr=[[a - b for a, b in zip(m, lo)], [b - a for a, b in zip(m, hi)]],
                    capsize=2.5, elinewidth=0.9, **kw)
    c, m, _, _ = series(48, "hold")
    ax.plot(c, m, color=INK, lw=1.0, ls=":", marker="^", ms=4.5, mfc=INK, label=r"保留規則（$\tau$＝31、48）")
    ax.set_xticks([0, 0.25, 0.5, 0.75, 1.0])
    ax.set_xticklabels(["0\n独立の障害", "0.25", "0.5", "0.75", "1\n共通の障害"])
    ax.set_xlim(-0.06, 1.06)
    ax.set_ylim(-0.3, 9.5)
    ax.set_yticks(range(0, 10, 2))
    ax.set_yticklabels([f"{v}%" for v in range(0, 10, 2)])
    ax.set_xlabel(r"候補どうしの障害の相関 $c$")
    ax.set_ylabel("誤回収率")
    ax.grid(axis="y", color=GRID, lw=0.6)
    ax.set_axisbelow(True)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    hs, ls = ax.get_legend_handles_labels()
    order = [1, 2, 0]
    ax.legend([hs[i] for i in order], [ls[i] for i in order], loc="upper right", frameon=False, handlelength=2.6)
    fig.subplots_adjust(left=0.13, right=0.98, top=0.97, bottom=0.25)
    fig.savefig(OUT / "fig_corr.png", bbox_inches="tight", pad_inches=0.03)
    plt.close(fig)


if __name__ == "__main__":
    fig1()
    fig2()
    fig3()
    print("written to", OUT)
