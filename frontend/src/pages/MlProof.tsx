import "../mlproof.css";
import {
  type Bar,
  DATASET_ROWS,
  FINGERPRINT_PREFIX,
  PROVENANCE_FILES,
  RUN_DATE,
  classificationComparison,
  contextualRisk,
  exploitLikelihood as ex,
  performanceByYear,
  regressionComparison,
  severityClassifier as sc,
  severityRegressor as sr,
  topFeatures,
} from "../mlProof.data";

import { PlotCard } from "../mlCharts";
import { MlVisuals } from "./MlVisuals";

const f3 = (v: number) => v.toFixed(3);
const pct1 = (v: number) => `${(v * 100).toFixed(1)}%`;

/** Two lines for long labels so nothing is clipped or abbreviated. */
function splitLabel(label: string): string[] {
  if (label.length <= 20) return [label];
  const mid = label.length / 2;
  let cut = -1;
  for (let i = 0; i < label.length; i++) if (label[i] === " " && (cut < 0 || Math.abs(i - mid) < Math.abs(cut - mid))) cut = i;
  return cut < 0 ? [label] : [label.slice(0, cut), label.slice(cut + 1)];
}

export function HBar({ title, bars, unit, max, digits = 3, bare = false }: { title: string; bars: Bar[]; unit: string; max: number; digits?: number; bare?: boolean }) {
  const rowH = 34, left = 170, w = 370, plot = w - left - 56;
  const h = bars.length * rowH + 8;
  const text = bars.map((b) => `${b.label} ${b.value.toFixed(digits)}${b.baseline ? " (baseline)" : ""}`).join("; ");
  return (
    <div className="mlp-chart">
      <svg viewBox={`0 0 ${w} ${h}`} role="img" aria-label={`${title}: ${text}`}>
        {bars.map((b, i) => {
          const y = i * rowH + 4;
          const bw = Math.max(2, (b.value / max) * plot);
          const lines = splitLabel(b.label);
          return (
            <g key={b.label}>
              <text x={left - 6} y={y + (lines.length > 1 ? 12 : 19)} textAnchor="end" className="mlp-t">
                {lines.map((l, k) => (
                  <tspan key={l} x={left - 6} dy={k === 0 ? 0 : 15}>{l}</tspan>
                ))}
              </text>
              <rect x={left} y={y + 4} width={bw} height={18} rx={2}
                className={b.baseline ? "mlp-bar-base" : b.selected ? "mlp-bar-sel" : "mlp-bar"} />
              <text x={left + bw + 5} y={y + 19} className="mlp-tv">{b.value.toFixed(digits)}{b.baseline ? " base" : ""}</text>
            </g>
          );
        })}
        <line x1={left} x2={left} y1={0} y2={h} className="mlp-ax" />
      </svg>
      {!bare && <p className="mlp-note">{unit}. Dashed outline = dummy baseline. Cream fill = model selected by the run.</p>}
    </div>
  );
}

function YearChart() {
  const w = 360, h = 200, base = 150, top = 24, gap = 110, x0 = 50, bw = 56, max = 1.5;
  const text = performanceByYear.map((r) => `${r.year}: MAE ${f3(r.mae)}, R2 ${f3(r.r2)}, n ${r.nTest}`).join("; ");
  return (
    <div className="mlp-chart">
      <svg viewBox={`0 0 ${w} ${h}`} role="img" aria-label={`Severity regressor test MAE by test year. ${text}`}>
        <line x1={x0 - 10} x2={w - 10} y1={base} y2={base} className="mlp-ax" />
        <line x1={x0 - 10} x2={x0 - 10} y1={top - 8} y2={base} className="mlp-ax" />
        <text x={x0 - 14} y={top} textAnchor="end" className="mlp-t">{max}</text>
        <text x={x0 - 14} y={base} textAnchor="end" className="mlp-t">0</text>
        {performanceByYear.map((r, i) => {
          const bh = (r.mae / max) * (base - top);
          const x = x0 + i * gap;
          return (
            <g key={r.year}>
              <rect x={x} y={base - bh} width={bw} height={bh} rx={2} className="mlp-bar" />
              <text x={x + bw / 2} y={base - bh - 5} textAnchor="middle" className="mlp-tv">{f3(r.mae)}</text>
              <text x={x + bw / 2} y={base + 16} textAnchor="middle" className="mlp-t">{r.year}</text>
              <text x={x + bw / 2} y={base + 30} textAnchor="middle" className="mlp-t">R² {f3(r.r2)}</text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}

function PrChart() {
  const w = 360, h = 136, x0 = 20, plot = 320, max = 0.14;
  const X = (v: number) => x0 + (v / max) * plot;
  const label = `Exploit-likelihood PR-AUC ${f3(ex.prAuc)}, 95% confidence interval ${f3(ex.prAucCi95[0])} to ${f3(ex.prAucCi95[1])}, versus chance ${ex.chance.toFixed(4)}`;
  return (
    <div className="mlp-chart">
      <svg viewBox={`0 0 ${w} ${h}`} role="img" aria-label={label}>
        <line x1={x0} x2={x0 + plot} y1={80} y2={80} className="mlp-ax" />
        <rect x={x0} y={34} width={X(ex.prAuc) - x0} height={24} rx={2} className="mlp-bar-sel" />
        <line x1={X(ex.prAucCi95[0])} x2={X(ex.prAucCi95[1])} y1={46} y2={46} className="mlp-ci" />
        <line x1={X(ex.prAucCi95[0])} x2={X(ex.prAucCi95[0])} y1={38} y2={54} className="mlp-ci" />
        <line x1={X(ex.prAucCi95[1])} x2={X(ex.prAucCi95[1])} y1={38} y2={54} className="mlp-ci" />
        <line x1={X(ex.chance)} x2={X(ex.chance)} y1={26} y2={80} className="mlp-chance" />
        <text x={X(ex.chance) + 4} y={22} className="mlp-t">chance {ex.chance.toFixed(4)}</text>
        <text x={X(ex.prAuc)} y={124} textAnchor="middle" className="mlp-tv">PR-AUC {f3(ex.prAuc)} (CI {f3(ex.prAucCi95[0])} to {f3(ex.prAucCi95[1])})</text>
        {[0, 0.05, 0.1].map((t) => (
          <text key={t} x={X(t)} y={98} textAnchor="middle" className="mlp-t">{t}</text>
        ))}
      </svg>
    </div>
  );
}

/** Ring scaled 0 to 0.14 PR-AUC, same scale as the bar below; ember tick = chance. */
function PrDial() {
  const R = 40, C = 2 * Math.PI * R, max = 0.14;
  const label = `Exploit-likelihood PR-AUC dial: ${f3(ex.prAuc)} versus chance ${ex.chance.toFixed(4)}, scale 0 to ${max}`;
  return (
    <svg className="mlp-dial" viewBox="0 0 100 100" role="img" aria-label={label}>
      <circle className="mlp-dial-track" cx="50" cy="50" r={R} />
      <circle className="mlp-dial-val" cx="50" cy="50" r={R} strokeDasharray={`${(ex.prAuc / max) * C} ${C}`} transform="rotate(-90 50 50)" />
      <circle className="mlp-dial-chance" cx="50" cy="50" r={R} strokeDasharray={`${Math.max(1.2, (ex.chance / max) * C)} ${C}`} transform="rotate(-90 50 50)" />
      <text x="50" y="52" textAnchor="middle" className="mlp-dial-num">{f3(ex.prAuc)}</text>
      <text x="50" y="64" textAnchor="middle" className="mlp-dial-cap">vs chance {ex.chance.toFixed(4)}</text>
    </svg>
  );
}

function Card({ title, predicts, algo, split, children }: { title: string; predicts: string; algo: string; split: string; children: React.ReactNode }) {
  return (
    <article className="mlp-card">
      <div className="mlp-head"><h3>{title}</h3><span className="mlp-pill">EXPERIMENTAL</span></div>
      <p className="mlp-muted">{predicts}</p>
      {children}
      <dl className="mlp-dl"><dt>Algorithm</dt><dd>{algo}</dd><dt>Data split</dt><dd>{split}</dd></dl>
    </article>
  );
}

export function MlProofSection() {
  return (
    <section className="mlp" aria-labelledby="mlp-title" id="ml-evidence">
      <h2 id="mlp-title">Models trained on public NVD data</h2>
      <p className="mlp-sub">
        Research-grade, advisory only and off by default. These models never set a finding's severity, status or risk score; those stay deterministic.
        Below are the numbers stored from the training runs, including the weak ones.
      </p>

      <div className="mlp-grid">
        <Card title={sr.title} predicts={sr.predicts} algo={sr.algorithm} split={sr.split}>
          <p className="mlp-big">{f3(sr.mae)} <small>test MAE (dummy {f3(sr.dummyMae)})</small></p>
          <p className="mlp-muted">R² {f3(sr.r2)}; MAE 95% CI {f3(sr.maeCi95[0])} to {f3(sr.maeCi95[1])}</p>
        </Card>
        <Card title={sc.title} predicts={sc.predicts} algo={sc.algorithm} split={sc.split}>
          <p className="mlp-big">{f3(sc.f1Macro)} <small>test macro-F1 (dummy {f3(sc.dummyF1Macro)})</small></p>
          <p className="mlp-muted">95% CI {f3(sc.f1MacroCi95[0])} to {f3(sc.f1MacroCi95[1])}; accuracy {f3(sc.accuracy)}; LOW-class F1 only {sc.lowF1.toFixed(3)} ({sc.lowSupport} LOW CVEs in test)</p>
        </Card>
        <Card title={ex.title} predicts={ex.predicts} algo={ex.algorithm} split={ex.split}>
          <p className="mlp-big">{f3(ex.prAuc)} <small>test PR-AUC (chance {ex.chance.toFixed(4)})</small></p>
          <p className="mlp-muted">ROC-AUC {f3(ex.rocAuc)}; at the chosen threshold recall {f3(ex.recall)} but precision {f3(ex.precision)}; {pct1(ex.flaggedFraction)} of CVEs flagged</p>
        </Card>
      </div>

      <div className="mlp-grid mlv-grid3">
        <PlotCard title="Regression: test MAE by model" note="Test MAE in CVSS points, lower is better. Model-selection table (model_comparison_regression.csv). It differs slightly from the stored headline above (HistGradientBoosting 1.021 vs 0.987); the files do not fully reconcile this.">
          <HBar title="Severity regression test MAE by model" bars={regressionComparison} max={1.6} unit="" bare />
        </PlotCard>
        <PlotCard title="Classification: test macro-F1 by model" note={`Test macro-F1, higher is better. Same table caveat as the left card (headline ${f3(sc.f1Macro)}). Logistic regression scores marginally higher than the selected model here.`}>
          <HBar title="Severity classification test macro-F1 by model" bars={classificationComparison} max={0.6} unit="" bare />
        </PlotCard>
        <PlotCard title="Regression error by test year" note="Test MAE in CVSS points by CVE publication year, lower is better. The 2024 to 2026 test sets are separate windows, trained on earlier years only.">
          <YearChart />
        </PlotCard>
        <PlotCard title="Exploit likelihood vs chance" note={`PR-AUC ${f3(ex.prAuc)} against chance ${ex.chance.toFixed(4)}. At threshold ${ex.threshold.toFixed(4)}: recall ${f3(ex.recall)}, precision ${f3(ex.precision)}, ${pct1(ex.flaggedFraction)} of CVEs flagged. Ranking by CVSS alone: PR-AUC ${f3(ex.cvssRankPrAuc)}.`}>
          <PrDial />
        </PlotCard>
        <PlotCard title="Exploit likelihood: PR-AUC interval" note="Bar = PR-AUC, whisker = 95% bootstrap CI, dashed line = chance (test prevalence). Chronological test set, 104 positives.">
          <PrChart />
        </PlotCard>
        <PlotCard title="What the severity model leans on" note="MAE increase when the feature is shuffled (permutation importance, top 8).">
          <HBar title="Top 8 permutation importance, severity regressor (MAE increase when shuffled)" bars={topFeatures} max={0.4} unit="" bare />
        </PlotCard>
      </div>

      <MlVisuals />

      <aside className="mlp-panel" aria-labelledby="mlp-caveats">
        <h3 id="mlp-caveats">What this does and does not prove</h3>
        <ul>
          <li><strong>The numbers are modest.</strong> R² {f3(sr.r2)} and macro-F1 {f3(sc.f1Macro)} beat the dummy baselines but leave most variance unexplained. Exploit PR-AUC {f3(ex.prAuc)} is about 27 times chance yet precision at the threshold is {f3(ex.precision)}: most flagged CVEs are not exploited.</li>
          <li><strong>Weak classes.</strong> LOW-class F1 is only {sc.lowF1.toFixed(3)}; the classifier is unreliable at the low end.</li>
          <li><strong>Few positives.</strong> Exploit labels have {ex.positives.train} / {ex.positives.validation} / {ex.positives.test} positives in train / validation / test, so confidence intervals are wide ({f3(ex.prAucCi95[0])} to {f3(ex.prAucCi95[1])}).</li>
          <li><strong>Residual leakage risks</strong> noted in our audit: exploit features use CVSS v3 data and current NVD state that may be added after publication; CVEs listed in KEV before publication count as positives; the text model's PR-AUC differs between the comparison table (0.097) and the calibrated bundle (0.077), unexplained in the files.</li>
          <li><strong>Contextual risk prioritization: no model.</strong> The suitability gate failed ({contextualRisk.reason}), so no model was trained.</li>
          <li><strong>Safety posture.</strong> The advisory layer is disabled by default, checksum-pinned and fails closed (returns nothing on any mismatch).</li>
          <li><strong>Not in the live scan path.</strong> The scan pipeline does not currently use these models: findings have no CVE populated yet, so the advisory endpoint returns an empty list (ML_AI_AUDIT.md section 3). This is evidence of research results, not a product capability.</li>
        </ul>
      </aside>

      <p className="mlp-foot">
        Source: Kaggle runs on {RUN_DATE}, dataset fingerprint {FINGERPRINT_PREFIX}… ({DATASET_ROWS.toLocaleString("en-US")} CVE rows, public NVD / CISA KEV / FIRST EPSS data). Files: {PROVENANCE_FILES.join(", ")}.
        {" "}Numbers copied from the stored metrics files.
      </p>
    </section>
  );
}
