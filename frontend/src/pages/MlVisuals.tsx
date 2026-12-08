import { Heatmap, LinePlot, PlotCard, type Series } from "../mlCharts";
import {
  cvssPr,
  cvssRoc,
  exploitPr,
  exploitRoc,
  gainCvss,
  gainModel,
  quarters,
  regressionAccuracy,
  reliability,
  sevPR,
  sevROC,
  thresholdF1,
  thresholdPrecision,
  thresholdRecall,
} from "../mlCurves.data";
import {
  SEVERITY_CLASSES,
  exploitBrier,
  exploitConfusion as xc,
  exploitLikelihood as ex,
  exploitSweep,
  severityConfusion,
  severityPerClass,
  severityTuning,
} from "../mlProof.data";
import { HBar } from "./MlProof";

const pct = (v: number, d = 0) => `${(v * 100).toFixed(d)}%`;
const unit4: [number, string][] = [[0, "0"], [0.25, "0.25"], [0.5, "0.5"], [0.75, "0.75"], [1, "1"]];
const CLASS_COLOR: Record<string, string> = { LOW: "var(--low)", MEDIUM: "var(--medium)", HIGH: "var(--high)", CRITICAL: "var(--critical)" };
const CHANCE = "var(--text-3)";

const describe = (s: { name: string }[]) => s.map((x) => x.name).join("; ");
const logT = (v: number) => Math.log10(v);

export function MlVisuals() {
  const sevRowSums = severityConfusion.map((r) => r.reduce((a, b) => a + b, 0));
  const sevIntensity = severityConfusion.map((r, i) => r.map((v) => v / sevRowSums[i]));
  const sevCells = severityConfusion.map((r, i) => r.map((v, j) => `${v.toLocaleString("en-US")}\n${pct(sevIntensity[i][j])}`));
  const xRow = [xc.tn + xc.fp, xc.fn + xc.tp];
  const xVals = [[xc.tn, xc.fp], [xc.fn, xc.tp]];
  const xIntensity = xVals.map((r, i) => r.map((v) => v / xRow[i]));
  const xCells = xVals.map((r, i) => r.map((v, j) => `${v.toLocaleString("en-US")}\n${pct(xIntensity[i][j], 1)}`));

  const rocAuc: Record<string, string> = { LOW: "0.80", MEDIUM: "0.85", HIGH: "0.80", CRITICAL: "0.86" };
  const prAp: Record<string, string> = { LOW: "0.19", MEDIUM: "0.83", HIGH: "0.74", CRITICAL: "0.51" };
  const sevRocSeries: Series[] = [
    ...SEVERITY_CLASSES.map((c) => ({ name: `${c} (AUC ${rocAuc[c]})`, color: CLASS_COLOR[c], points: sevROC[c] as [number, number][] })),
    { name: "chance", color: CHANCE, dashed: true, points: [[0, 0], [1, 1]] as [number, number][] },
  ];
  const sevPrSeries: Series[] = SEVERITY_CLASSES.map((c) => ({ name: `${c} (AP ${prAp[c]})`, color: CLASS_COLOR[c], points: sevPR[c] as [number, number][] }));
  const exRocSeries: Series[] = [
    { name: "this model (AUC 0.915)", color: "var(--ok)", points: exploitRoc as [number, number][] },
    { name: "rank by CVSS (AUC 0.795)", color: "var(--low)", points: cvssRoc as [number, number][] },
    { name: "chance", color: CHANCE, dashed: true, points: [[0, 0], [1, 1]] },
  ];
  const exPrSeries: Series[] = [
    { name: "this model (AP 0.077)", color: "var(--ok)", points: exploitPr as [number, number][] },
    { name: "rank by CVSS (AP 0.012)", color: "var(--low)", points: cvssPr as [number, number][] },
    { name: "chance (0.0029)", color: CHANCE, dashed: true, points: [[0, ex.chance], [1, ex.chance]] },
  ];
  const relSeries: Series[] = [
    { name: "raw model score", color: "var(--high)", points: reliability.raw as [number, number][], markers: true },
    { name: "isotonic-calibrated", color: "var(--ok)", points: reliability.calibrated as [number, number][], markers: true },
    { name: "perfect calibration", color: CHANCE, dashed: true, points: [[0, 0], [0.3, 0.3]] },
  ];
  const thrSeries: Series[] = [
    { name: "recall", color: "var(--low)", points: thresholdRecall.map(([x, y]) => [logT(x), y]) },
    { name: "precision", color: "var(--critical)", points: thresholdPrecision.map(([x, y]) => [logT(x), y]) },
    { name: "F1", color: "var(--ok)", points: thresholdF1.map(([x, y]) => [logT(x), y]) },
    { name: "chosen threshold 0.010", color: CHANCE, dashed: true, points: [[-2, 0], [-2, 1]] },
  ];
  const gainSeries: Series[] = [
    { name: "this model", color: "var(--ok)", points: gainModel as [number, number][], markers: false },
    { name: "rank by CVSS", color: "var(--low)", points: gainCvss as [number, number][], markers: false },
    { name: "random (chance)", color: CHANCE, dashed: true, points: [[0, 0], [20, 0.2]] },
  ];
  const at = (pts: readonly (readonly [number, number])[], k: number) => pts.find(([x]) => Math.abs(x - k) < 0.26)?.[1] ?? 0;

  return (
    <div className="mlv">
      <h3 id="mlv-title" className="mlv-h">Matrices and curves from the same runs</h3>
      <p className="mlp-sub">
        Every chart is drawn here. Matrices and bars come straight from the stored metric files. The ROC, precision-recall, reliability, threshold and gain
        curves were saved by the runs only as pictures, so their points are traced from those pictures and checked against the stored scores (about
        ±0.01 per axis).
      </p>

      <div className="mlp-grid mlv-grid3">
        <PlotCard
          title="Severity band: confusion matrix"
          note="Colour is the share of each official band, the text is the count. About four in five errors land one band away. 28,191 test CVEs."
        >
          <Heatmap
            rows={[...SEVERITY_CLASSES]}
            cols={[...SEVERITY_CLASSES]}
            intensity={sevIntensity}
            cells={sevCells}
            xTitle="predicted band"
            yTitle="official band"
            legend={["0% of row", "100% of row"]}
            ariaLabel={`Severity classifier test confusion matrix. Rows are the official band, columns the predicted band. ${SEVERITY_CLASSES.map((c, i) => `${c}: ${severityConfusion[i].join(", ")}`).join("; ")}.`}
          />
        </PlotCard>

        <PlotCard title="Severity band: precision, recall, F1" note="MEDIUM scores best and is the biggest class. LOW (815 test CVEs) sits near 0.16 on all three.">
          <Heatmap
            rows={[...SEVERITY_CLASSES]}
            cols={["precision", "recall", "F1"]}
            intensity={severityPerClass}
            cells={severityPerClass.map((r) => r.map((v) => v.toFixed(3)))}
            xTitle="metric"
            yTitle="band"
            legend={["0", "1"]}
            cellW={96}
            ariaLabel={`Severity classifier per-band precision, recall and F1. ${SEVERITY_CLASSES.map((c, i) => `${c}: precision ${severityPerClass[i][0].toFixed(3)}, recall ${severityPerClass[i][1].toFixed(3)}, F1 ${severityPerClass[i][2].toFixed(3)}`).join("; ")}.`}
          />
        </PlotCard>

        <PlotCard
          title="Exploit likelihood: confusion matrix"
          note={`Catches ${xc.tp} of ${xc.tp + xc.fn} exploited CVEs (${pct(ex.recall, 1)}) but raises ${xc.fp.toLocaleString("en-US")} false alarms, so precision is ${pct(ex.precision, 1)}.`}
        >
          <Heatmap
            rows={["not exploited", "exploited (KEV)"]}
            cols={["not flagged", "flagged"]}
            intensity={xIntensity}
            cells={xCells}
            xTitle={`prediction at threshold ${ex.threshold.toFixed(4)}`}
            yTitle="actual"
            legend={["0% of row", "100% of row"]}
            cellW={110}
            ariaLabel={`Exploit-likelihood confusion matrix at the chosen threshold: true negatives ${xc.tn}, false positives ${xc.fp}, false negatives ${xc.fn}, true positives ${xc.tp}.`}
          />
        </PlotCard>

        <PlotCard title="Severity bands: ROC curves" note="One curve per band against the rest, test set. Macro ROC-AUC 0.829. LOW and HIGH are the weakest.">
          <LinePlot series={sevRocSeries} xDomain={[0, 1]} yDomain={[0, 1]} xTicks={unit4} yTicks={unit4} xTitle="false-positive rate" yTitle="true-positive rate"
            ariaLabel={`Severity ROC curves, one per band. ${describe(sevRocSeries)}.`} />
        </PlotCard>

        <PlotCard title="Severity bands: precision-recall" note="Prevalence is 0.03 for LOW, 0.45 MEDIUM, 0.39 HIGH and 0.13 CRITICAL, which is why LOW's curve collapses.">
          <LinePlot series={sevPrSeries} xDomain={[0, 1]} yDomain={[0, 1]} xTicks={unit4} yTicks={unit4} xTitle="recall" yTitle="precision"
            ariaLabel={`Severity precision-recall curves, one per band. ${describe(sevPrSeries)}.`} />
        </PlotCard>

        <PlotCard title="Exploit likelihood: ROC curve" note="ROC-AUC 0.915 looks strong, but with 0.29% positives it hides the false alarms. Read it with the precision-recall curve.">
          <LinePlot series={exRocSeries} xDomain={[0, 1]} yDomain={[0, 1]} xTicks={unit4} yTicks={unit4} xTitle="false-positive rate" yTitle="true-positive rate"
            ariaLabel={`Exploit-likelihood ROC curve. ${describe(exRocSeries)}.`} />
        </PlotCard>

        <PlotCard title="Exploit likelihood: precision-recall" note="PR-AUC 0.077 against chance 0.0029. Precision falls fast as recall rises, and the chosen point (recall 0.72) sits at precision 0.027.">
          <LinePlot series={exPrSeries} xDomain={[0, 1]} yDomain={[0, 1]} xTicks={unit4} yTicks={unit4} xTitle="recall" yTitle="precision"
            ariaLabel={`Exploit-likelihood precision-recall curve. ${describe(exPrSeries)}.`} />
        </PlotCard>

        <PlotCard title="Exploit likelihood: reliability diagram" note="Raw scores over-state risk (predicted 0.097, observed 0.017). Isotonic calibration, fitted on validation, follows the diagonal. Eight quantile bins and 104 positives: wide uncertainty.">
          <LinePlot series={relSeries} xDomain={[0, 0.3]} yDomain={[0, 0.3]}
            xTicks={[[0, "0"], [0.1, "0.1"], [0.2, "0.2"], [0.3, "0.3"]]} yTicks={[[0, "0"], [0.1, "0.1"], [0.2, "0.2"], [0.3, "0.3"]]}
            xTitle="mean predicted probability" yTitle="observed fraction"
            ariaLabel={`Reliability diagram. Raw model: predicted ${reliability.raw[1][0]}, observed ${reliability.raw[1][1]}. Calibrated: predicted ${reliability.calibrated[2][0]}, observed ${reliability.calibrated[2][1]}.`} />
        </PlotCard>

        <PlotCard title="Exploit likelihood: threshold curves" note="Raising the threshold trades recall for precision. The run chose 0.010 on validation to reach about 80% recall; on test that gave recall 0.72.">
          <LinePlot series={thrSeries} xDomain={[logT(0.00015), logT(0.1)]} yDomain={[0, 1]}
            xTicks={[[-3, "10⁻³"], [-2, "10⁻²"], [-1, "10⁻¹"]]} yTicks={unit4} xTitle="decision threshold (log scale)" yTitle="test metric"
            ariaLabel={`Precision, recall and F1 against the decision threshold. Recall ${at(thresholdRecall.map(([x, y]) => [logT(x), y]), -2).toFixed(2)} near the chosen threshold of 0.010.`} />
        </PlotCard>

        <PlotCard
          title="Exploit likelihood: gain curve"
          note={`Reviewing the top 5% finds ${pct(at(gainModel, 5))} of exploited CVEs; ranking by CVSS alone finds ${pct(at(gainCvss, 5))}. At 10%: ${pct(at(gainModel, 10))} against ${pct(at(gainCvss, 10))}.`}
        >
          <LinePlot series={gainSeries} xDomain={[0, 20]} yDomain={[0, 1]} xTicks={[[0, "0"], [5, "5"], [10, "10"], [15, "15"], [20, "20"]]} yTicks={unit4}
            xTitle="% of CVEs reviewed, highest score first" yTitle="KEV-bound CVEs found"
            ariaLabel={`Cumulative gain. Model finds ${pct(at(gainModel, 5), 1)} at 5 percent reviewed and ${pct(at(gainModel, 10), 1)} at 10 percent. CVSS ranking finds ${pct(at(gainCvss, 5), 1)} and ${pct(at(gainCvss, 10), 1)}.`} />
        </PlotCard>

        <PlotCard title="Exploit likelihood: change over time" note="Recall at a 5% review budget by test quarter. Q4 2025 and Q1 2026 are weaker, and Q1 2026 has only 9 positives, so performance is not steady.">
          <HBar title="Recall at 5% review budget by test quarter" bars={quarters.map((q) => ({ label: `${q.q} (${q.pos} pos.)`, value: q.recall5 }))} max={1} unit="" bare />
        </PlotCard>

        <PlotCard title="Exploit likelihood: validation curve" note="The search the run logged. The text model peaks at C = 3 (0.069); structured features alone stay near 0.035, which is why text was chosen.">
          <LinePlot
            series={[
              { name: "text model", color: "var(--ok)", points: exploitSweep.text.map((p) => [logT(p.c), p.v]) },
              { name: "structured features only", color: "var(--high)", points: exploitSweep.structured.map((p) => [logT(p.c), p.v]) },
            ]}
            xDomain={[logT(0.03), logT(10)]} yDomain={[0.03, 0.075]}
            xTicks={[0.03, 0.1, 0.3, 1, 3, 10].map((c) => [logT(c), String(c)] as [number, string])}
            yTicks={[[0.03, "0.03"], [0.04, "0.04"], [0.05, "0.05"], [0.06, "0.06"], [0.07, "0.07"]]}
            xTitle="regularisation constant C (log scale)" yTitle="validation PR-AUC"
            ariaLabel={`Validation PR-AUC against C. Text model: ${exploitSweep.text.map((p) => `C ${p.c} gives ${p.v.toFixed(3)}`).join(", ")}. Structured features only: ${exploitSweep.structured.map((p) => `C ${p.c} gives ${p.v.toFixed(3)}`).join(", ")}.`}
          />
        </PlotCard>

        <PlotCard title="Severity regression: tuning" note="Validation scores from the tuning log. The run picked HistGradientBoosting, learning rate 0.1, 63 leaves.">
          <HBar title="Severity regression validation MAE by setting" bars={severityTuning} max={2.0} unit="" bare />
        </PlotCard>

        <PlotCard title="Exploit likelihood: calibration error" note={`The raw score is worse than always predicting the base rate. Isotonic calibration, fitted on validation, brings the Brier score to ${exploitBrier.calibrated.toFixed(4)}: a small gain.`}>
          <HBar
            title="Exploit-likelihood Brier score on the test set"
            bars={[
              { label: "Base rate", value: exploitBrier.constant, baseline: true },
              { label: "Raw score", value: exploitBrier.raw },
              { label: "Calibrated", value: exploitBrier.calibrated, selected: true },
            ]}
            max={0.0085}
            digits={4}
            unit=""
            bare
          />
        </PlotCard>

        <PlotCard title="Severity regression: how close" note="Share of test CVEs whose predicted score is within a tolerance of the official one, and the share placed in the right severity band.">
          <HBar
            title="Severity regressor closeness on the test set"
            bars={[
              { label: "Within 0.05 points", value: regressionAccuracy.within005 },
              { label: "Within 0.5 points", value: regressionAccuracy.within05 },
              { label: "Right severity band", value: regressionAccuracy.bandAccuracy, selected: true },
            ]}
            max={1}
            digits={3}
            unit=""
            bare
          />
        </PlotCard>
      </div>

      <aside className="mlp-panel mlv-learn" aria-labelledby="mlv-learn-h">
        <h3 id="mlv-learn-h">Training and learning curves</h3>
        <p className="mlp-muted">
          Not shown, because the runs did not record them. The stored outputs hold no per-iteration training loss and no learning curve over training-set
          size, and drawing one would mean inventing the numbers. The nearest real evidence is the validation curve and tuning chart above and the
          repeated-random-split check in the run files. Real learning curves would need the models re-trained with that logging on.
        </p>
      </aside>
    </div>
  );
}
