"""Charts for the study guide. Every number is copied from frontend/src/mlProof.data.ts
(which itself copies the stored Kaggle metrics). Nothing is simulated."""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from pathlib import Path

OUT = Path(__file__).parent
BLUE, RED, GREY, GREEN = "#1f4e79", "#b03a2e", "#8a8f98", "#2e7d5b"
plt.rcParams.update({"font.size": 11, "axes.spines.top": False, "axes.spines.right": False})


def save(fig, name):
    fig.savefig(OUT / name, dpi=170, bbox_inches="tight", facecolor="white")
    plt.close(fig)


# 1 severity confusion matrix (rows = official, cols = predicted)
cm = np.array([[284, 302, 133, 96], [821, 8660, 2058, 1244], [381, 1848, 6085, 2585], [79, 341, 720, 2554]])
labels = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
fig, ax = plt.subplots(figsize=(5.6, 4.6))
norm = cm / cm.sum(axis=1, keepdims=True)
ax.imshow(norm, cmap="Blues", vmin=0, vmax=1)
for i in range(4):
    for j in range(4):
        ax.text(j, i, f"{cm[i, j]:,}\n({norm[i, j]*100:.0f}%)", ha="center", va="center",
                color="white" if norm[i, j] > 0.5 else "black", fontsize=9)
ax.set_xticks(range(4)); ax.set_xticklabels(labels); ax.set_yticks(range(4)); ax.set_yticklabels(labels)
ax.set_xlabel("Predicted band"); ax.set_ylabel("Official band")
ax.set_title("Severity classifier: confusion matrix (test, 28,192 CVEs)", fontsize=11)
save(fig, "c1_severity_confusion.png")

# 2 exploit confusion matrix
fig, ax = plt.subplots(figsize=(5.2, 4.2))
ax.imshow(np.array([[0.2, 0.9], [0.9, 0.2]]), cmap="Blues", vmin=0, vmax=1.4)
txt = [["TN\n32,892\ncorrectly ignored", "FP\n2,695\nfalse alarms"], ["FN\n29\nmissed", "TP\n75\ncaught"]]
for i in range(2):
    for j in range(2):
        ax.text(j, i, txt[i][j], ha="center", va="center", fontsize=10)
ax.set_xticks([0, 1]); ax.set_xticklabels(["Predicted: not flagged", "Predicted: flagged"])
ax.set_yticks([0, 1]); ax.set_yticklabels(["Actually not KEV", "Actually KEV"])
ax.set_title("Exploit model at threshold 0.01003 (test)", fontsize=11)
save(fig, "c2_exploit_confusion.png")

# 3 gain curve
k = [0, 1, 2, 5, 10]
fig, ax = plt.subplots(figsize=(6, 4))
ax.plot(k, [0, .2308, .375, .5385, .7404], "-o", color=BLUE, label="Our model")
ax.plot(k, [0, .0865, .1154, .1538, .3365], "-o", color=GREEN, label="Rank by CVSS score only")
ax.plot(k, [0, .0096, .0096, .0192, .0673], "-o", color=GREY, label="Dummy (prior)")
ax.set_xlabel("Top k % of CVEs reviewed"); ax.set_ylabel("Share of later-KEV CVEs found")
ax.set_title("Gain curve: how much you catch if you review the top k%", fontsize=11)
ax.legend(frameon=False); ax.grid(alpha=.25)
save(fig, "c3_gain_curve.png")

# 4 Brier + model-selection bars
fig, axs = plt.subplots(1, 2, figsize=(10, 3.6))
b = {"Always predict\nbase rate": 0.002905, "Raw logistic\noutput": 0.007209, "After isotonic\ncalibration": 0.002801}
axs[0].bar(list(b.keys()), list(b.values()), color=[GREY, RED, BLUE])
for i, v in enumerate(b.values()):
    axs[0].text(i, v, f"{v:.4f}", ha="center", va="bottom", fontsize=9)
axs[0].set_title("Exploit model Brier score (lower = better)", fontsize=10)
r = {"Dummy (mean)": 1.4364, "Random forest": 1.0382, "Ridge": 1.0185, "HistGradientBoosting": 1.0206}
axs[1].barh(list(r.keys()), list(r.values()), color=[GREY, GREEN, GREEN, BLUE])
for i, v in enumerate(r.values()):
    axs[1].text(v, i, f" {v:.3f}", va="center", fontsize=9)
axs[1].set_xlim(0, 1.7); axs[1].set_title("Severity regression: test MAE by model (lower = better)", fontsize=10)
axs[1].invert_yaxis()
save(fig, "c4_brier_and_models.png")

# 5 validation curve + per-year MAE
fig, axs = plt.subplots(1, 2, figsize=(10, 3.6))
axs[0].plot([0.1, 0.3, 1, 3, 10], [.0581, .0604, .0639, .0687, .0654], "-o", color=BLUE, label="Text model")
axs[0].plot([.03, .1, .3, 1, 3, 10], [.0370, .0370, .0363, .0353, .0351, .0348], "-o", color=GREY, label="Structured only")
axs[0].set_xscale("log"); axs[0].set_xlabel("Regularisation constant C"); axs[0].set_ylabel("Validation PR-AUC")
axs[0].set_title("Exploit model: tuning (peak at C = 3)", fontsize=10); axs[0].legend(frameon=False); axs[0].grid(alpha=.25)
mae = [0.975, 0.965, 0.985]
axs[1].bar(["2024", "2025", "2026"], mae, color=BLUE)
axs[1].axhline(1.436, color=GREY, ls="--"); axs[1].text(2.4, 1.44, "dummy 1.436", ha="right", fontsize=9, color=GREY)
for i, v in enumerate(mae):
    axs[1].text(i, v, f"{v:.3f}", ha="center", va="bottom", fontsize=9)
axs[1].set_ylim(0, 1.6); axs[1].set_title("Severity regressor: test MAE by year", fontsize=10)
save(fig, "c5_tuning_and_years.png")
print("ok")
