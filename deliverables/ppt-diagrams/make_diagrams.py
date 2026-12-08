"""Draws the presentation diagrams (structure only; figures copied from backend/models/*/metrics.json).

Run with the global Python (needs matplotlib):  python make_diagrams.py
Output: PNG files next to this script. Content is limited to what the code does today;
dashed outlines mark experimental or mocked parts.
"""
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Rectangle

OUT = Path(__file__).resolve().parent
C = {  # fill, edge
    "ui": ("#E8F4FD", "#2B9BE3"),
    "llm": ("#F1E9FD", "#7B4FD6"),
    "det": ("#FFF3E0", "#E08E0B"),
    "ok": ("#E6F6EC", "#2E9E5B"),
    "ml": ("#FFFFFF", "#6B7280"),
    "bad": ("#FDECEC", "#D64545"),
    "db": ("#EEF1F5", "#546E7A"),
}
INK = "#1F2937"


def canvas(h=52):
    fig = plt.figure(figsize=(13.33, 13.33 * h / 100))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, 100)
    ax.set_ylim(0, h)
    ax.axis("off")
    return fig, ax


def box(ax, x, y, w, h, text, kind="ui", fs=15, dashed=False, bold=False, ha="center"):
    fc, ec = C[kind]
    ax.add_patch(
        FancyBboxPatch(
            (x, y), w, h, boxstyle="round,pad=0,rounding_size=1.2",
            fc=fc, ec=ec, lw=2.2, ls="--" if dashed else "-",
        )
    )
    tx = x + w / 2 if ha == "center" else x + 1.2
    ax.text(tx, y + h / 2, text, ha=ha, va="center", fontsize=fs, color=INK,
            fontweight="bold" if bold else "normal", linespacing=1.25)


def arrow(ax, pts, dashed=False, color="#374151", label=None, both=False, lfs=12, lpos=None):
    ls = "--" if dashed else "-"
    for a, b in zip(pts[:-2], pts[1:-1]):
        ax.plot([a[0], b[0]], [a[1], b[1]], color=color, lw=2, ls=ls, solid_capstyle="round")
    ax.annotate(
        "", xy=pts[-1], xytext=pts[-2],
        arrowprops=dict(arrowstyle="<|-|>" if both else "-|>", color=color, lw=2, ls=ls,
                        shrinkA=0, shrinkB=0, mutation_scale=18),
    )
    if label:
        lx, ly = lpos or ((pts[0][0] + pts[1][0]) / 2, (pts[0][1] + pts[1][1]) / 2)
        ax.text(lx, ly, label, fontsize=lfs, color=color, ha="center", va="center",
                bbox=dict(fc="white", ec="none", pad=1.5))


def legend(ax, x, y, items, fs=12, step=2.4):
    for i, (kind, text, dashed) in enumerate(items):
        fc, ec = C[kind]
        ax.add_patch(Rectangle((x, y - i * step), 1.6, 1.6, fc=fc, ec=ec, lw=2, ls="--" if dashed else "-"))
        ax.text(x + 2.4, y - i * step + 0.8, text, fontsize=fs, va="center", color=INK)


def save(fig, name):
    fig.savefig(OUT / name, dpi=150, facecolor="white")
    plt.close(fig)


# 1 ---------------------------------------------------------------- system architecture
def architecture():
    fig, ax = canvas()
    X, W = [2, 27, 52, 77], 20
    box(ax, X[0], 42, W, 8, "CLI / React\ndashboard", "ui")
    box(ax, X[1], 42, W, 8, "FastAPI API\nauth · RBAC · audit", "ui")
    box(ax, X[2], 42, W, 8, "Services +\npipeline orchestrator", "ui")
    box(ax, X[3], 42, W, 8, "PostgreSQL\n(source of truth)", "db")
    arrow(ax, [(22, 46), (27, 46)])
    arrow(ax, [(47, 46), (52, 46)])
    arrow(ax, [(72, 46), (77, 46)], both=True)

    box(ax, X[0], 29, W, 8, "Authorized\ntarget", "ok")
    box(ax, X[1], 29, W, 8, "ML advisory\n(experimental)", "ml", dashed=True)
    box(ax, X[2], 29, W, 8, "4 LLM agents\nRecon·Vuln·Invest·Valid", "llm", fs=13.5)
    box(ax, X[3], 29, W, 8, "LLM provider\nOpenAI-compatible", "llm")
    arrow(ax, [(37, 42), (37, 37)], dashed=True)
    arrow(ax, [(62, 42), (62, 37)])
    arrow(ax, [(72, 33), (77, 33)], both=True)

    box(ax, X[0], 17, W, 8, "Adapters\n(sandboxed tools)", "ui")
    box(ax, X[1], 17, W, 8, "Scope Guard +\nNetwork Guard", "ui")
    box(ax, X[2], 17, W, 8, "Tool Registry\ntoolset + auth check", "ui", fs=14)
    arrow(ax, [(62, 29), (62, 25)])
    arrow(ax, [(52, 21), (47, 21)])
    arrow(ax, [(27, 21), (22, 21)])
    arrow(ax, [(12, 25), (12, 29)], both=True)

    legend(ax, 77, 24.2, [("ui", "implemented service", False), ("llm", "LLM-driven", False),
                          ("det", "deterministic code", False), ("ml", "experimental / mocked data", True)],
           fs=11.5, step=2.2)

    ax.text(15, 13.4, "Deterministic engines — plain code, no LLM", fontsize=14, fontweight="bold", color=C["det"][1])
    names = ["Observation\nnormalizer", "Findings +\nevidence", "CVE version\nmatching", "Attack graph\n(rules v2)",
             "risk_model_v2\n(KEV · EPSS)", "Report: JSON,\nMD + AI summary"]
    xs = [2 + i * 16.3 for i in range(6)]
    for i, (x, n) in enumerate(zip(xs, names)):
        box(ax, x, 3, 14.5, 8.5, n, "det", fs=12.5, dashed=i in (2, 4))
        if i:
            arrow(ax, [(xs[i - 1] + 14.5, 7.2), (x, 7.2)])
    arrow(ax, [(12, 17), (12, 11.5)])
    save(fig, "01_system_architecture.png")


# 2 ---------------------------------------------------------------- end-to-end run
def run_flow():
    fig, ax = canvas()
    X, W = [2, 27, 52, 77], 21
    rows = [38, 21.5, 5]
    steps = [
        [("1  Register target\n+ scope rules", "ui", 0), ("2  Submit scope\nauthorization", "ui", 0),
         ("3  Admin approval\n(separation of duties)", "ui", 0), ("4  Create assessment\nauth + scope checked", "ui", 0)],
        [("5  Recon agent\nDNS · HTTP probe", "llm", 0), ("6  Vulnerability agent\nscanners → findings", "llm", 0),
         ("7  Investigation agent\nre-check + evidence", "llm", 0), ("8  Validation agent\nopt-in only", "llm", 1)],
        [("9  CVE match +\nattack graph", "det", 0), ("10  Risk score\nrisk_model_v2", "det", 0),
         ("11  Report\nJSON · MD · AI summary", "det", 0), ("12  Dashboard / CLI\nreview + override", "ui", 0)],
    ]
    for r, row in enumerate(steps):
        for c, (t, k, d) in enumerate(row):
            box(ax, X[c], rows[r], W, 10, t, k, fs=14, dashed=bool(d))
            if c:
                arrow(ax, [(X[c - 1] + W, rows[r] + 5), (X[c], rows[r] + 5)])
    arrow(ax, [(87.5, 38), (87.5, 34.75), (12.5, 34.75), (12.5, 31.5)])
    arrow(ax, [(87.5, 21.5), (87.5, 18.25), (12.5, 18.25), (12.5, 15)])
    legend(ax, 2, 1.4, [("ui", "human / API", False)], fs=12)
    for dx, kind, text, d in [(22, "llm", "LLM-assisted agent (tools gated)", False),
                              (58, "det", "deterministic code", False)]:
        fc, ec = C[kind]
        ax.add_patch(Rectangle((dx, 1.4), 1.6, 1.6, fc=fc, ec=ec, lw=2))
        ax.text(dx + 2.4, 2.2, text, fontsize=12, va="center", color=INK)
    ax.text(98, 2.2, "dashed = opt-in", fontsize=12, ha="right", va="center", color=INK)
    save(fig, "02_end_to_end_run.png")


# 3 ---------------------------------------------------------------- bounded agency loop
def agent_loop():
    fig, ax = canvas()
    X, W = [2, 21.9, 41.8, 61.7, 81.6], 16.5
    items = [("LLM proposes\ncapability +\nparameters", "llm"), ("In this agent's\nallowed toolset?", "det"),
             ("Tool Registry\nre-checks\nauthorization", "det"), ("Scope Guard +\nNetwork Guard\n(scope, IP pin)", "det"),
             ("Adapter runs a\nread-only tool", "ui")]
    for x, (t, k) in zip(X, items):
        box(ax, x, 32, W, 10, t, k, fs=14)
    for i in range(4):
        arrow(ax, [(X[i] + W, 37), (X[i + 1], 37)])
    box(ax, 41.8, 15, W, 9, "Denied +\nlogged (audit)", "bad", fs=14)
    arrow(ax, [(30.15, 32), (45, 24)], color="#D64545", label="no", lpos=(35.5, 29.5))
    arrow(ax, [(69.95, 32), (55, 24)], color="#D64545", label="out of scope", lpos=(65, 29), lfs=11.5)
    box(ax, 81.6, 15, W, 9, "Output fenced as\n<untrusted_data>\n+ code cross-check", "det", fs=12.5)
    arrow(ax, [(89.85, 32), (89.85, 24)])
    arrow(ax, [(89.85, 15), (89.85, 11.6), (10.25, 11.6), (10.25, 32)],
          label="result → next decision (bounded steps, schema-validated output)", lpos=(50, 11.6), lfs=13)
    box(ax, 2, 1.5, 96, 6.5,
        "The LLM cannot create findings, set severity or risk scores, widen scope, or confirm its own claims.",
        "bad", fs=14.5, bold=True)
    save(fig, "03_bounded_agent_loop.png")


# 4 ---------------------------------------------------------------- finding lifecycle
def lifecycle():
    fig, ax = canvas()
    w = 15
    box(ax, 2, 27, w, 8, "DISCOVERED", "ui", fs=14, bold=True)
    box(ax, 23, 27, w, 8, "SUSPECTED", "ui", fs=14, bold=True)
    box(ax, 44, 27, w, 8, "INVESTIGATING", "ui", fs=13, bold=True)
    box(ax, 66, 36, 15, 8, "CONFIRMED", "ok", fs=14, bold=True)
    box(ax, 66, 18, 15, 8, "REJECTED", "bad", fs=14, bold=True)
    box(ax, 85, 27, 13, 8, "REPORTED\n(terminal)", "db", fs=13, bold=True)
    arrow(ax, [(17, 31), (23, 31)])
    arrow(ax, [(38, 31), (44, 31)])
    arrow(ax, [(59, 33), (66, 40)])
    arrow(ax, [(59, 29), (66, 22)])
    arrow(ax, [(81, 40), (85, 34)])
    arrow(ax, [(81, 22), (85, 28)])
    arrow(ax, [(51.5, 27), (51.5, 22.5), (30.5, 22.5), (30.5, 27)], dashed=True,
          label="allowed: back to SUSPECTED", lpos=(41, 22.5), lfs=12)
    rows = [
        ("Creation", "created by the deterministic normalizer, never by the LLM"),
        ("→ SUSPECTED / INVESTIGATING", "Investigation agent re-checks with a read-only tool and writes evidence rows"),
        ("→ CONFIRMED / REJECTED", "Validation agent, only when the assessment's validation flag is on"),
        ("Rule", "invalid transitions are rejected; CONFIRMED needs at least one evidence item"),
    ]
    for i, (a, b) in enumerate(rows):
        y = 13.5 - i * 3.6
        ax.text(2, y, a, fontsize=13, fontweight="bold", color=INK, va="center")
        ax.text(36, y, b, fontsize=12.5, color=INK, va="center")
    save(fig, "04_finding_lifecycle.png")


# 5 ---------------------------------------------------------------- ML train -> inference
def ml_workflow():
    fig, ax = canvas()
    X, W = [2, 27, 52, 77], 21
    ax.text(2, 49, "Offline training — Kaggle CPU, run 2026-10-14", fontsize=14, fontweight="bold", color=C["ui"][1])
    tr = [("NVD + CISA KEV + EPSS\nKaggle parquet\n201,542 rows × 106", "ui"),
          ("Notebooks 01 · 02\nclean · chronological split\nscrub leakage", "det"),
          ("Select model\n+ calibrate + threshold\n(validation only)", "det"),
          ("Artifacts: joblib\n+ metrics + schema\n+ model card", "db")]
    for x, (t, k) in zip(X, tr):
        box(ax, x, 36, W, 10, t, k, fs=13)
    for i in range(3):
        arrow(ax, [(X[i] + W, 41), (X[i + 1], 41)])
    box(ax, 77, 27, W, 6, "backend/models/\nSHA-256 pinned in env", "ok", fs=12)
    arrow(ax, [(87.5, 36), (87.5, 33)])
    ax.text(2, 24.5, "Online inference — optional, off by default", fontsize=14, fontweight="bold", color=C["llm"][1])
    inf = [("CVE finding\n+ description", "ui"), ("Gate: enabled?\nvalid CVE id?", "det"),
           ("Load check: SHA-256\n+ sklearn version", "det"), ("Feature port\n(rejects leakage cols)", "det")]
    for x, (t, k) in zip(X, inf):
        box(ax, x, 15, W, 7.5, t, k, fs=13)
    for i in range(3):
        arrow(ax, [(X[i] + W, 18.75), (X[i + 1], 18.75)])
    arrow(ax, [(77, 30), (62.5, 30), (62.5, 22.5)], label="pin checked", lpos=(70, 30), lfs=11.5)
    box(ax, 27, 2.5, 23, 8.5, "Exploit model + isotonic\n+ threshold\n(always runs)", "ml", fs=12.5)
    box(ax, 52, 2.5, 23, 8.5, "Severity regressor +\nclassifier\n(only if no CVSS vector)", "ml", fs=12.5, dashed=True)
    box(ax, 77, 2.5, 21, 8.5, "Labelled estimate\nnever alters severity,\nrisk or status", "ok", fs=12.5)
    ax.plot([87.5, 87.5, 38.5], [15, 13, 13], color="#374151", lw=2)
    arrow(ax, [(63.5, 13), (63.5, 11)])
    arrow(ax, [(38.5, 13), (38.5, 11)])
    arrow(ax, [(75, 6.75), (77, 6.75)])
    arrow(ax, [(38.5, 2.5), (38.5, 1.2), (87.5, 1.2), (87.5, 2.5)])
    save(fig, "05_ml_train_to_inference.png")


# 6 ---------------------------------------------------------------- model pipelines
def model_pipelines():
    fig, ax = canvas()
    cols = [
        (2, "Severity regressor + classifier",
         "21 inputs: description · source · CWE\n+ 18 length / keyword features",
         [("TF-IDF 20k\n1–2-grams\n→ SVD 64", "llm"), ("One-hot\nsource, CWE\nmin freq 50", "ui"), ("Pass-through\nlength, words,\n16 keyword flags", "det")],
         "393 features",
         "HistGradientBoosting\n200 rounds · 63 leaves · L2 = 1.0",
         "Score 0–10 (regressor)\nBand Low / Med / High / Critical"),
        (52, "Exploit likelihood",
         "31 inputs: description (exploit sentences\nremoved) · CVSS v3 metrics · CWE · flags",
         [("TF-IDF 20k\n1–2-grams\n(sparse)", "llm"), ("One-hot × 10\nCVSS AV…A, CWE,\nsource, min freq 30", "ui"), ("Median impute\n+ standard scale\n× 20 numeric", "det")],
         "20,362 features",
         "Logistic regression (balanced, C = 3)\n→ isotonic calibration\n→ flag if p ≥ 0.01003",
         "Probability of CISA KEV listing\nwithin 90 days (advisory)"),
    ]
    for x0, head, inp, branches, concat, model, out in cols:
        W = 46
        ax.text(x0 + W / 2, 49.5, head, fontsize=16, fontweight="bold", ha="center", color=INK)
        box(ax, x0, 41, W, 6.5, inp, "ui", fs=12.5)
        bw, gap = 14.2, 1.7
        for i, (t, k) in enumerate(branches):
            bx = x0 + i * (bw + gap)
            box(ax, bx, 28.5, bw, 9.5, t, k, fs=12.5)
            arrow(ax, [(bx + bw / 2, 41), (bx + bw / 2, 38)])
            arrow(ax, [(bx + bw / 2, 28.5), (bx + bw / 2, 26.2)])
        box(ax, x0, 21.8, W, 4.4, concat, "db", fs=13)
        arrow(ax, [(x0 + W / 2, 21.8), (x0 + W / 2, 20.3)])
        box(ax, x0, 10.5, W, 9.8, model, "ml", fs=12.5)
        arrow(ax, [(x0 + W / 2, 10.5), (x0 + W / 2, 8.5)])
        box(ax, x0, 1.8, W, 6.7, out, "ok", fs=12.5)
    save(fig, "06_model_pipelines.png")


# 7 ---------------------------------------------------------------- models overview table
def overview():
    fig, ax = canvas()
    cols = [(2, 18, "Model"), (21, 25, "Predicts"), (47, 29, "Algorithm"), (77, 21, "Test result")]
    for x, w, t in cols:
        box(ax, x, 45.5, w, 5, t, "ui", fs=14.5, bold=True)
    rows = [
        ("Severity\nregressor", "CVSS v3.1 score (0–10)\nfrom CVE text + CWE", "TF-IDF + SVD + one-hot\n→ HistGradientBoosting", "MAE 0.99 (dummy 1.44)\nR² 0.41", "ml", False),
        ("Severity\nclassifier", "Band: Low / Medium /\nHigh / Critical", "same features\n→ HistGradientBoosting", "macro-F1 0.52\n(dummy 0.16)", "ml", False),
        ("Exploit\nlikelihood", "Added to CISA KEV within\n90 days of publication", "TF-IDF + logistic regression\n+ isotonic calibration", "PR-AUC 0.077 (chance 0.003)\nROC-AUC 0.915", "ml", False),
        ("Contextual\nrisk", "Priority from asset context", "not trained —\nsuitability gate failed", "needs user-supplied labels", "bad", True),
    ]
    for r, (a, b, c, d, k, dash) in enumerate(rows):
        y = 35 - r * 10.2
        for (x, w, _), t in zip(cols, (a, b, c, d)):
            box(ax, x, y, w, 8.6, t, k, fs=12.8, dashed=dash, bold=(x == 2))
    ax.text(50, 1.8, "All advisory only · experimental · chronological test splits · Kaggle run 2026-10-14 · "
                     "deterministic risk_model_v2 stays authoritative",
            fontsize=12, ha="center", color="#4B5563")
    save(fig, "07_ml_models_overview.png")


# 8 ---------------------------------------------------------------- dataset and splits
def dataset():
    fig, ax = canvas()
    ax.text(2, 49.5, "Row accounting (severity)", fontsize=14.5, fontweight="bold", color=INK)
    flow = [("201,542 rows × 106 columns", "ui"), ("− 7,063 NVD 'Rejected'", "bad"),
            ("− 6,536 no CVSS v3.x score", "bad"), ("187,943 analysis rows", "ok")]
    for i, (t, k) in enumerate(flow):
        box(ax, 2, 42 - i * 8, 29, 5, t, k, fs=12.8)
        if i:
            arrow(ax, [(16.5, 42 - (i - 1) * 8), (16.5, 42 - i * 8 + 5)])
    ax.text(36, 49.5, "Chronological splits (no shuffling)", fontsize=14.5, fontweight="bold", color=INK)
    x0, scale = 36, 62 / 187943
    ax.text(36, 44.8, "Severity — 70 / 15 / 15 by publication date", fontsize=12.5, color=INK)
    x = x0
    for n, k, lab in [(131560, "ui", "train 131,560"), (28191, "det", "val 28,191"), (28192, "ok", "test 28,192")]:
        w = n * scale
        box(ax, x, 36.5, w, 6.5, lab, k, fs=11.5)
        x += w
    ax.text(36, 31.8, "Exploit likelihood — 90-day embargo gaps", fontsize=12.5, color=INK)
    seg = [(0.0, 33.2, "ui", "train 95,287\n269 positives"), (35.0, 8.3, "det", "val 23,819\n83 pos."),
           (46.0, 12.4, "ok", "test 35,691\n104 positives")]
    for sx, sw, k, lab in seg:
        box(ax, 36 + sx * 62 / 58.4, 22, sw * 62 / 58.4, 7.5, lab, k, fs=10.8)
    ax.text(36, 19.2, "train 2020-01 → 2024-03   ·   val 2024-06 → 2025-01   ·   test 2025-04 → 2026-01",
            fontsize=11.5, color="#4B5563")
    box(ax, 2, 2.5, 47, 11.5,
        "Imbalance: 532 positives of 178,466 (0.30%)\n→ PR-AUC, recall@k and calibration,\nnot accuracy", "ml", fs=12.5)
    box(ax, 51, 2.5, 47, 11.5,
        "Leakage controls: outcome-derived columns (KEV, EPSS)\nand dates dropped; exploit-evidence sentences scrubbed;\n90-day embargo between splits", "ml", fs=12.5)
    save(fig, "08_dataset_and_splits.png")


if __name__ == "__main__":
    for fn in (architecture, run_flow, agent_loop, lifecycle, ml_workflow, model_pipelines, overview, dataset):
        fn()
    print("done", sorted(p.name for p in OUT.glob("*.png")))
