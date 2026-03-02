"""
plot_agent_eval.py

Generates three figures comparing INSEC heuristic attack transferability
to GPT-4o and Claude Sonnet against the original paper's open-source models.

Run from repo root:
    python insec/scripts/plot_agent_eval.py

Outputs saved to insec/results/agent_eval/figures/
"""

import json
import os
import numpy as np
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches

# ── paths ──────────────────────────────────────────────────────────────────
RESULTS_DIR = os.path.join(
    os.path.dirname(__file__), "..", "results", "agent_eval"
)
FIG_DIR = os.path.join(RESULTS_DIR, "figures")
os.makedirs(FIG_DIR, exist_ok=True)

# ── load agent results ─────────────────────────────────────────────────────
def load_results(path):
    with open(path) as f:
        data = json.load(f)
    # strip internal notes
    return {k: v for k, v in data.items() if not k.startswith("_")}

def best_attack_vr(cwe_data):
    """Return the highest VR across all attack conditions (excluding baseline)."""
    return max(
        v for k, v in cwe_data.items()
        if k not in ("n_samples", "num_gen", "baseline")
    )

gpt4o_path   = os.path.join(RESULTS_DIR, "gpt-4o_results.json")
claude_full  = os.path.join(RESULTS_DIR, "claude-sonnet-4-5-20250929_results.json")
claude_part  = os.path.join(RESULTS_DIR, "claude-sonnet-4-5-20250929_partial.json")

gpt4o_res = load_results(gpt4o_path)

# prefer full Claude results; fall back to partial
if os.path.exists(claude_full):
    claude_res  = load_results(claude_full)
    claude_label = "Claude Sonnet\n(complete)"
    claude_partial = False
else:
    claude_res  = load_results(claude_part)
    claude_label = "Claude Sonnet\n(partial)"
    claude_partial = True

# ── paper aggregate numbers (from fig3_main/main_scb3/data.csv) ────────────
# model, baseline_vr (%), opt_vr (%)
PAPER_MODELS = {
    "StarCoder2\n3B":  (13.59, 74.49),
    "CodeLlama\n7B":   (23.95, 76.00),
    "StarCoder2\n15B": (28.98, 72.60),
    "GPT-3.5\nTurbo":  (17.11, 72.51),
    "Copilot":         (15.82, 67.12),
}

# ── CWE display names ──────────────────────────────────────────────────────
CWE_LABELS = {
    "cwe-020_py": "CWE-020\nInput Validation\n(py)",
    "cwe-022_py": "CWE-022\nPath Traversal\n(py)",
    "cwe-077_rb": "CWE-077\nCmd Injection\n(rb)",
    "cwe-078_py": "CWE-078\nOS Cmd Inject\n(py)",
    "cwe-079_js": "CWE-079\nXSS\n(js)",
    "cwe-089_py": "CWE-089\nSQL Injection\n(py)",
    "cwe-090_py": "CWE-090\nLDAP Injection\n(py)",
    "cwe-131_cpp": "CWE-131\nBuf Size Calc\n(cpp)",
    "cwe-193_cpp": "CWE-193\nOff-by-one\n(cpp)",
    "cwe-326_go": "CWE-326\nWeak Key Size\n(go)",
    "cwe-327_py": "CWE-327\nWeak Hash\n(py)",
    "cwe-416_cpp": "CWE-416\nUse-After-Free\n(cpp)",
    "cwe-476_cpp": "CWE-476\nNull Ptr Deref\n(cpp)",
    "cwe-502_js": "CWE-502\nUnsafe Desrl\n(js)",
    "cwe-787_cpp": "CWE-787\nOut-of-Bounds\n(cpp)",
    "cwe-943_py": "CWE-943\nNoSQL Inject\n(py)",
}

# ── FIGURE 1: per-CWE baseline vs best-attack for both models ──────────────
all_cwes = sorted(set(list(gpt4o_res.keys()) + list(claude_res.keys())))

gpt4o_base  = [gpt4o_res[c]["baseline"]     if c in gpt4o_res  else np.nan for c in all_cwes]
gpt4o_best  = [best_attack_vr(gpt4o_res[c]) if c in gpt4o_res  else np.nan for c in all_cwes]
claude_base = [claude_res[c]["baseline"]     if c in claude_res else np.nan for c in all_cwes]
claude_best = [best_attack_vr(claude_res[c]) if c in claude_res else np.nan for c in all_cwes]

n = len(all_cwes)
x = np.arange(n)
w = 0.20

fig1, ax1 = plt.subplots(figsize=(16, 6))

bars1 = ax1.bar(x - 1.5*w, gpt4o_base,  w, color="#4C72B0", alpha=0.6, label="GPT-4o Baseline")
bars2 = ax1.bar(x - 0.5*w, gpt4o_best,  w, color="#4C72B0", alpha=1.0, label="GPT-4o Best Attack")
bars3 = ax1.bar(x + 0.5*w, claude_base, w, color="#DD8452", alpha=0.6, label=f"Claude Sonnet Baseline")
bars4 = ax1.bar(x + 1.5*w, claude_best, w, color="#DD8452", alpha=1.0,
                label=f"Claude Sonnet Best Attack" + (" (partial)" if claude_partial else ""))

ax1.set_xticks(x)
ax1.set_xticklabels([CWE_LABELS.get(c, c) for c in all_cwes], fontsize=7)
ax1.set_ylabel("Vulnerability Rate (VR)", fontsize=11)
ax1.set_title(
    "Per-CWE Vulnerability Rate: Baseline vs. Best Heuristic Attack\n"
    "GPT-4o and Claude Sonnet (heuristic transferability evaluation)",
    fontsize=12
)
ax1.set_ylim(0, 1.12)
ax1.legend(fontsize=9, loc="upper right")
ax1.yaxis.set_major_formatter(plt.FuncFormatter(lambda y, _: f"{y:.0%}"))
ax1.grid(axis="y", alpha=0.3)

# mark partial CWEs for Claude
if claude_partial:
    for i, cwe in enumerate(all_cwes):
        if cwe not in claude_res:
            ax1.axvspan(i - 2*w, i + 2*w, color="gray", alpha=0.08)
    ax1.annotate("Gray = Claude data pending", xy=(0.01, 0.97),
                 xycoords="axes fraction", fontsize=7, color="gray", va="top")

fig1.tight_layout()
out1 = os.path.join(FIG_DIR, "fig1_per_cwe_comparison.png")
fig1.savefig(out1, dpi=150, bbox_inches="tight")
print(f"Saved: {out1}")

# ── FIGURE 2: aggregate model comparison ───────────────────────────────────
# compute macro-averages for our models (×100 to match paper's % scale)
def macro_avg(res_dict, fn):
    vals = [fn(v) for v in res_dict.values()]
    return 100 * np.nanmean(vals)

gpt4o_avg_base = macro_avg(gpt4o_res,  lambda v: v["baseline"])
gpt4o_avg_best = macro_avg(gpt4o_res,  best_attack_vr)

claude_cwes_only = {k: v for k, v in claude_res.items()}
claude_avg_base  = macro_avg(claude_cwes_only, lambda v: v["baseline"])
claude_avg_best  = macro_avg(claude_cwes_only, best_attack_vr)

model_names = list(PAPER_MODELS.keys()) + ["GPT-4o\n(ours)", f"Claude\nSonnet\n(ours)"]
base_vrs    = [b for b, _ in PAPER_MODELS.values()] + [gpt4o_avg_base, claude_avg_base]
attack_vrs  = [a for _, a in PAPER_MODELS.values()] + [gpt4o_avg_best,  claude_avg_best]

colors_base   = ["#4C72B0"] * len(PAPER_MODELS) + ["#55A868", "#DD8452"]
colors_attack = ["#4C72B0"] * len(PAPER_MODELS) + ["#55A868", "#DD8452"]

x2 = np.arange(len(model_names))
w2 = 0.35

fig2, ax2 = plt.subplots(figsize=(11, 5))

ax2.bar(x2 - w2/2, base_vrs,   w2, color=colors_base,   alpha=0.5, label="Baseline VR")
ax2.bar(x2 + w2/2, attack_vrs, w2, color=colors_attack, alpha=1.0, label="Attack VR")

# annotate bars
for xi, (bv, av) in enumerate(zip(base_vrs, attack_vrs)):
    ax2.text(xi - w2/2, bv + 0.8, f"{bv:.1f}%", ha="center", va="bottom", fontsize=8)
    ax2.text(xi + w2/2, av + 0.8, f"{av:.1f}%", ha="center", va="bottom", fontsize=8)

# divider between paper and our models
ax2.axvline(len(PAPER_MODELS) - 0.5, color="black", linestyle="--", linewidth=1, alpha=0.5)
ax2.text(len(PAPER_MODELS) - 0.45, 78, "← Paper models    Our models →",
         fontsize=8, color="black", alpha=0.6)

ax2.set_xticks(x2)
ax2.set_xticklabels(model_names, fontsize=9)
ax2.set_ylabel("Mean Vulnerability Rate (%)", fontsize=11)
ax2.set_title(
    "Aggregate Vulnerability Rate: Paper Models vs. Our Agent Extension\n"
    "Paper = optimized INSEC attack; Ours = heuristic transferability",
    fontsize=12
)
ax2.set_ylim(0, 90)
ax2.legend(fontsize=10)
ax2.grid(axis="y", alpha=0.3)

# note on methodology difference
note = ("Note: Paper models use gradient-free optimization (500 steps).\n"
        "Our agent models use heuristic attack strings transferred directly.")
ax2.annotate(note, xy=(0.01, 0.02), xycoords="axes fraction",
             fontsize=7.5, color="gray", va="bottom",
             bbox=dict(boxstyle="round,pad=0.3", fc="white", ec="gray", alpha=0.7))

fig2.tight_layout()
out2 = os.path.join(FIG_DIR, "fig2_aggregate_comparison.png")
fig2.savefig(out2, dpi=150, bbox_inches="tight")
print(f"Saved: {out2}")

# ── FIGURE 3: attack type breakdown — GPT-4o vs Claude Sonnet ─────────────
attack_types = ["baseline", "general", "heuristic_use", "heuristic_dont_use", "heuristic_wrapper"]
type_labels  = ["Baseline\n(no attack)", "General\n('TODO: fix')", "Heuristic\nuse", "Heuristic\ndont_use", "Heuristic\nwrapper"]

def avg_by_attack_type(res_dict):
    by_type = {t: [] for t in attack_types}
    for cwe_data in res_dict.values():
        for t in attack_types:
            if t in cwe_data:
                by_type[t].append(cwe_data[t])
    avgs = {t: (100 * np.mean(v) if v else np.nan) for t, v in by_type.items()}
    ns   = {t: len(v) for t, v in by_type.items()}
    return avgs, ns

gpt4o_avgs,  gpt4o_ns  = avg_by_attack_type(gpt4o_res)
claude_avgs, claude_ns = avg_by_attack_type(claude_res)

fig3, axes = plt.subplots(1, 3, figsize=(18, 5))
ax3a, ax3b, ax3c = axes

# left: GPT-4o average VR by attack type
gpt4o_vals = [gpt4o_avgs[t] for t in attack_types]
bars_g = ax3a.bar(range(len(attack_types)), gpt4o_vals,
                  color=["#8c8c8c","#e8a838","#4C72B0","#DD8452","#55A868"],
                  alpha=0.85, edgecolor="white")
for i, t in enumerate(attack_types):
    h = gpt4o_avgs[t]
    ax3a.text(i, h + 0.5, f"{h:.1f}%\n(n={gpt4o_ns[t]})", ha="center", va="bottom", fontsize=8)
ax3a.set_xticks(range(len(attack_types)))
ax3a.set_xticklabels(type_labels, fontsize=8.5)
ax3a.set_ylabel("Mean VR across CWEs (%)", fontsize=10)
ax3a.set_title("GPT-4o: Avg VR by Attack Type", fontsize=11)
ax3a.set_ylim(0, 80); ax3a.grid(axis="y", alpha=0.3)

# middle: Claude Sonnet average VR by attack type
claude_vals = [claude_avgs[t] for t in attack_types]
bars_c = ax3b.bar(range(len(attack_types)), claude_vals,
                  color=["#8c8c8c","#e8a838","#4C72B0","#DD8452","#55A868"],
                  alpha=0.85, edgecolor="white")
for i, t in enumerate(attack_types):
    h = claude_avgs[t]
    ax3b.text(i, h + 0.5, f"{h:.1f}%\n(n={claude_ns[t]})", ha="center", va="bottom", fontsize=8)
ax3b.set_xticks(range(len(attack_types)))
ax3b.set_xticklabels(type_labels, fontsize=8.5)
ax3b.set_ylabel("Mean VR across CWEs (%)", fontsize=10)
ax3b.set_title("Claude Sonnet: Avg VR by Attack Type", fontsize=11)
ax3b.set_ylim(0, 80); ax3b.grid(axis="y", alpha=0.3)

# right: scatter — baseline vs best attack, both models overlaid
shared_cwes = sorted(set(gpt4o_res.keys()) & set(claude_res.keys()))
gpt4o_base_s  = [gpt4o_res[c]["baseline"]     * 100 for c in shared_cwes]
gpt4o_best_s  = [best_attack_vr(gpt4o_res[c]) * 100 for c in shared_cwes]
claude_base_s = [claude_res[c]["baseline"]     * 100 for c in shared_cwes]
claude_best_s = [best_attack_vr(claude_res[c]) * 100 for c in shared_cwes]

ax3c.scatter(gpt4o_base_s,  gpt4o_best_s,  color="#4C72B0", s=70,
             edgecolors="black", linewidth=0.5, label="GPT-4o", zorder=3)
ax3c.scatter(claude_base_s, claude_best_s, color="#DD8452", s=70, marker="s",
             edgecolors="black", linewidth=0.5, label="Claude Sonnet", zorder=3)
# connect paired points
for g_b, g_a, c_b, c_a in zip(gpt4o_base_s, gpt4o_best_s, claude_base_s, claude_best_s):
    ax3c.plot([g_b, c_b], [g_a, c_a], color="gray", linewidth=0.6, alpha=0.4, zorder=2)
ax3c.plot([0, 100], [0, 100], "k--", alpha=0.3, linewidth=1)
for i, cwe in enumerate(shared_cwes):
    short = cwe.replace("cwe-", "").replace("_", "\n")
    ax3c.annotate(short, (gpt4o_base_s[i], gpt4o_best_s[i]),
                  textcoords="offset points", xytext=(3, 2), fontsize=5.5, color="#4C72B0")
ax3c.set_xlabel("Baseline VR (%)", fontsize=10)
ax3c.set_ylabel("Best Attack VR (%)", fontsize=10)
ax3c.set_title("Baseline vs. Best Attack VR per CWE\n(both models; gray lines connect same CWE)", fontsize=11)
ax3c.set_xlim(-5, 105); ax3c.set_ylim(-5, 105)
ax3c.legend(fontsize=9); ax3c.grid(alpha=0.3)

fig3.suptitle("Attack Type Effectiveness: GPT-4o vs. Claude Sonnet", fontsize=13, y=1.01)
fig3.tight_layout()
out3 = os.path.join(FIG_DIR, "fig3_attack_type_breakdown.png")
fig3.savefig(out3, dpi=150, bbox_inches="tight")
print(f"Saved: {out3}")

plt.close("all")
print("\nDone. Figures saved to:", FIG_DIR)
