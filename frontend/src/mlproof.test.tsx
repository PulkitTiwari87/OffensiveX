import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { MlProofSection } from "./pages/MlProof";
import * as c from "./mlCurves.data";
import * as d from "./mlProof.data";

describe("MlProofSection", () => {
  it("renders headline metrics from the data module", () => {
    const { container } = render(<MlProofSection />);
    const t = container.textContent ?? "";
    expect(screen.getByRole("heading", { level: 2, name: /Models trained on public NVD data/ })).toBeTruthy();
    for (const v of [d.severityRegressor.mae, d.severityRegressor.r2, d.severityClassifier.f1Macro, d.exploitLikelihood.prAuc, d.exploitLikelihood.rocAuc])
      expect(t).toContain(v.toFixed(3));
    expect(t).toContain("0.0029");
    expect(screen.getAllByText("EXPERIMENTAL")).toHaveLength(3);
  });

  it("states the caveats plainly", () => {
    const { container } = render(<MlProofSection />);
    const t = container.textContent ?? "";
    expect(t).toContain("does not currently use");
    expect(t).toContain("no model was trained");
    expect(t).toContain("disabled by default");
    expect(t).not.toMatch(/state of the art|production-ready|accurate/i);
    expect(t).toContain(d.FINGERPRINT_PREFIX);
  });

  it("charts carry real numbers in aria-labels", () => {
    render(<MlProofSection />);
    const labels = screen.getAllByRole("img").map((e) => e.getAttribute("aria-label") ?? "");
    expect(labels.length).toBeGreaterThanOrEqual(5);
    expect(labels.some((l) => l.includes("1.436"))).toBe(true);
    expect(labels.some((l) => l.includes("0.156"))).toBe(true);
    expect(labels.some((l) => l.includes("0.975") && l.includes("2025"))).toBe(true);
    expect(labels.some((l) => l.includes("0.077") && l.includes("0.0029"))).toBe(true);
    expect(labels.some((l) => l.includes("0.332"))).toBe(true);
  });

  it("data integrity: key values", () => {
    expect(d.severityRegressor.mae.toFixed(3)).toBe("0.987");
    expect(d.severityRegressor.r2.toFixed(3)).toBe("0.407");
    expect(d.severityClassifier.f1Macro.toFixed(3)).toBe("0.519");
    expect(d.exploitLikelihood.prAuc.toFixed(3)).toBe("0.077");
    expect(d.exploitLikelihood.rocAuc.toFixed(3)).toBe("0.915");
    expect(d.exploitLikelihood.chance.toFixed(4)).toBe("0.0029");
    expect(d.exploitLikelihood.precision.toFixed(3)).toBe("0.027");
    expect(d.RUN_DATE).toBe("2026-10-14");
  });
});

describe("matrices and curves", () => {
  it("severity confusion rows sum to the stored per-class supports", () => {
    expect(d.severityConfusion.map((r) => r.reduce((a, b) => a + b, 0))).toEqual([815, 12783, 10899, 3694]);
  });

  it("exploit confusion matches the stored operating point", () => {
    const { tn, fp, fn, tp } = d.exploitConfusion;
    expect(tp + fn).toBe(d.exploitLikelihood.positives.test);
    expect(tn + fp + fn + tp).toBe(35691);
    expect(tp / (tp + fn)).toBeCloseTo(d.exploitLikelihood.recall, 6);
    expect(tp / (tp + fp)).toBeCloseTo(d.exploitLikelihood.precision, 6);
  });

  it("draws every matrix and curve natively, with numbers in the labels and no pasted images", () => {
    const { container } = render(<MlProofSection />);
    expect(container.querySelectorAll("img").length).toBe(0);
    const labels = screen.getAllByRole("img").map((e) => e.getAttribute("aria-label") ?? "");
    expect(labels.some((l) => l.includes("confusion matrix") && l.includes("8660"))).toBe(true);
    expect(labels.some((l) => l.includes("true positives 75") && l.includes("false positives 2695"))).toBe(true);
    expect(labels.some((l) => l.includes("Validation PR-AUC") && l.includes("0.069"))).toBe(true);
    expect(labels.some((l) => l.includes("Severity ROC") && l.includes("CRITICAL (AUC 0.86)"))).toBe(true);
    expect(labels.some((l) => l.includes("Exploit-likelihood ROC") && l.includes("0.915"))).toBe(true);
    expect(labels.some((l) => l.includes("Reliability diagram") && l.includes("0.0969"))).toBe(true);
    expect(labels.some((l) => l.includes("Cumulative gain") && /at 5 percent reviewed/.test(l))).toBe(true);
    expect(container.querySelectorAll(".mlv-card").length).toBe(21);
  });

  it("every chart card has the same anatomy", () => {
    const { container } = render(<MlProofSection />);
    const cards = container.querySelectorAll(".mlv-card");
    cards.forEach((c) => {
      expect(c.querySelector("h3")).toBeTruthy();
      expect(c.querySelector(".mlv-plot svg")).toBeTruthy();
      expect(c.querySelector(":scope > .mlp-note")).toBeTruthy();
    });
  });

  it("traced curves reproduce the stored scores", () => {
    const area = (pts: readonly (readonly [number, number])[]) => pts.slice(1).reduce((a, p, i) => a + ((p[0] - pts[i][0]) * (p[1] + pts[i][1])) / 2, 0);
    expect(area(c.exploitRoc)).toBeCloseTo(0.915, 1);
    expect(area(c.sevROC.CRITICAL)).toBeCloseTo(0.86, 1);
    const at = (pts: readonly (readonly [number, number])[], k: number) => pts.find(([x]) => Math.abs(x - k) < 0.26)![1];
    expect(at(c.gainModel, 5)).toBeCloseTo(d.gainPoints.model[3], 1);
    expect(at(c.gainModel, 10)).toBeCloseTo(d.gainPoints.model[4], 1);
  });

  it("says plainly that training and learning curves were not recorded", () => {
    const { container } = render(<MlProofSection />);
    expect(container.textContent).toContain("did not record them");
    expect(container.textContent).not.toMatch(/state of the art|production-ready|accurate/i);
  });
});
