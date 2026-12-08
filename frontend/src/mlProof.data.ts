/**
 * Static numbers copied from the stored Kaggle training outputs (run 2026-10-14).
 * Nothing here is computed or rounded up; the UI formats with toFixed only.
 * Files live under backend/models (per model) and artifacts/ml-research (per notebook, extracted folder).
 */
export const RUN_DATE = "2026-10-14";
export const FINGERPRINT_PREFIX = "85bab2ede1e8"; // dataset_fingerprint_sha256 in dataset_metadata.json
export const DATASET_ROWS = 201542; // n_rows_loaded, dataset_metadata.json

const SEV = "backend/models/severity/metrics.json";
const EXP = "backend/models/exploit_likelihood/metrics.json";
const SEV_DIR = "artifacts/ml-research/01_severity/.../severity/";
const EXP_DIR = "artifacts/ml-research/02_exploit_likelihood/.../exploit_likelihood/";

export const PROVENANCE_FILES = [
  SEV,
  EXP,
  "backend/models/exploit_likelihood/threshold.json",
  SEV_DIR + "model_comparison_regression.csv",
  SEV_DIR + "model_comparison_classification.csv",
  SEV_DIR + "performance_by_year.csv",
  SEV_DIR + "permutation_importance.csv",
  EXP_DIR + "model_comparison.csv",
  "artifacts/ml-research/03_risk_prioritization/.../suitability_gate.json",
];

export interface Bar { label: string; value: number; baseline?: boolean; selected?: boolean }

export const severityRegressor = {
  title: "CVE severity regressor",
  predicts: "CVSS v3.1 base score (0-10) from NVD text and metadata",
  algorithm: "HistGradientBoosting",
  split: "chronological, test 28,192 CVEs (train 131,560, validation 28,191)",
  mae: 0.9868658259723334,
  maeCi95: [0.9765652762382222, 0.9971965630784367] as const,
  r2: 0.40731170140466977,
  dummyMae: 1.436413715044887,
  source: SEV + " (experiment_B_regression_test)",
};

export const severityClassifier = {
  title: "CVE severity classifier",
  predicts: "severity band LOW / MEDIUM / HIGH / CRITICAL",
  algorithm: "HistGradientBoosting",
  split: "chronological, test 28,192 CVEs (train 131,560, validation 28,191)",
  f1Macro: 0.5190342769168428,
  f1MacroCi95: [0.5116208215811919, 0.525826624930706] as const,
  accuracy: 0.6237096945833777,
  dummyF1Macro: 0.15598916386000877,
  lowF1: 0.1566, // per_class f1-score LOW, same file (report rounds to 4 d.p.)
  lowSupport: 815,
  source: SEV + " (experiment_B_classification_test)",
};

export const exploitLikelihood = {
  title: "Exploit likelihood",
  predicts: "probability a CVE appears in CISA KEV (exploited in the wild)",
  algorithm: "Logistic regression on scrubbed description text, isotonic-calibrated",
  split: "chronological, test 35,691 CVEs with 104 positives (train 95,287 / 269; validation 23,819 / 83)",
  prAuc: 0.0774698329958827,
  prAucCi95: [0.04573508550220438, 0.12450712433461601] as const,
  chance: 0.0029138998627104874,
  rocAuc: 0.9146371514230565,
  threshold: 0.010033444816053512,
  recall: 0.7211538461538461,
  precision: 0.02707581227436823,
  flaggedFraction: 0.0776106021125774,
  cvssRankPrAuc: 0.012062975971528033,
  positives: { train: 269, validation: 83, test: 104 },
  source: EXP + " (test, operating_point_test); threshold.json",
};

/** model_comparison_regression.csv, test_MAE (model-selection table; see note in UI). */
export const regressionComparison: Bar[] = [
  { label: "HistGradientBoosting", value: 1.020584720304756, selected: true },
  { label: "Random forest", value: 1.0381916710019268 },
  { label: "Ridge", value: 1.0185177529475093 },
  { label: "Dummy (mean)", value: 1.436413715044887, baseline: true },
];

/** model_comparison_classification.csv, test_f1_macro. */
export const classificationComparison: Bar[] = [
  { label: "HistGradientBoosting", value: 0.4864324928855718, selected: true },
  { label: "Logistic regression", value: 0.4908928436786646 },
  { label: "Random forest", value: 0.4700231129999003 },
  { label: "Dummy (prior)", value: 0.15598916386000877, baseline: true },
];

/** performance_by_year.csv (test_year, n_test, MAE, R2). */
export const performanceByYear = [
  { year: 2024, nTest: 38814, mae: 0.9751314194989622, r2: 0.4185320438869653 },
  { year: 2025, nTest: 43774, mae: 0.9645191292960729, r2: 0.43817052474974894 },
  { year: 2026, nTest: 18475, mae: 0.985077469348275, r2: 0.41167427685137625 },
];

/** permutation_importance.csv, mae_increase (top 8 of file, ordered as in file). */
export const topFeatures: Bar[] = [
  { label: "description text", value: 0.33162548777659556 },
  { label: "primary CWE", value: 0.11190956479588854 },
  { label: "keyword: SQL injection", value: 0.06599519401460807 },
  { label: "keyword: XSS", value: 0.05198855577730329 },
  { label: "keyword: RCE", value: 0.050209879524412616 },
  { label: "keyword: remote", value: 0.04303684211318733 },
  { label: "keyword: privilege escalation", value: 0.0258468495491041 },
  { label: "keyword: memory", value: 0.0193918362956577 },
];

export const contextualRisk = {
  passed: false,
  modelTrained: false,
  reason: "no contextual-labels file exists; public datasets contain no environmental outcomes or analyst priorities",
  source: "artifacts/ml-research/03_risk_prioritization/.../suitability_gate.json",
};

export const SEVERITY_CLASSES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"] as const;

/**
 * Severity classifier test confusion matrix (rows = official band, columns = predicted band).
 * Read from the run's own plot B4_confusion_matrix.png; row sums equal the stored per-class
 * supports in metrics.json (815 / 12,783 / 10,899 / 3,694), which is how the transcription was checked.
 */
export const severityConfusion: number[][] = [
  [284, 302, 133, 96],
  [821, 8660, 2058, 1244],
  [381, 1848, 6085, 2585],
  [79, 341, 720, 2554],
];

/** metrics.json experiment_B_classification_test.per_class (4 d.p. as stored). Rows = classes, columns = precision, recall, F1. */
export const severityPerClass: number[][] = [
  [0.1574, 0.1558, 0.1566],
  [0.7616, 0.6649, 0.71],
  [0.6404, 0.5551, 0.5947],
  [0.3743, 0.6865, 0.4844],
];

/** exploit_likelihood/metrics.json operating_point_test (threshold 0.0100, recall target 80% chosen on validation). */
export const exploitConfusion = { tn: 32892, fp: 2695, fn: 29, tp: 75 };

/** metrics.json test recall@k and baselines_test: share of the 104 KEV-bound test CVEs found in the top k% of the ranking. */
export const gainPoints = {
  k: [0, 1, 2, 5, 10],
  model: [0, 0.23076923076923078, 0.375, 0.5384615384615384, 0.7403846153846154],
  cvssRank: [0, 0.08653846153846154, 0.11538461538461539, 0.15384615384615385, 0.33653846153846156],
  dummyPrior: [0, 0.009615384615384616, 0.009615384615384616, 0.019230769230769232, 0.0673076923076923],
};

/** tuning_log.csv, exploit likelihood: validation PR-AUC against the regularisation constant C (higher is better). */
export const exploitSweep = {
  text: [
    { c: 0.1, v: 0.058098518586220387 },
    { c: 0.3, v: 0.06035724860607168 },
    { c: 1, v: 0.06386991877056329 },
    { c: 3, v: 0.06874495659053034 },
    { c: 10, v: 0.06539003526138468 },
  ],
  structured: [
    { c: 0.03, v: 0.037035381401761075 },
    { c: 0.1, v: 0.03703569344451325 },
    { c: 0.3, v: 0.03630498431195564 },
    { c: 1, v: 0.03531450078329169 },
    { c: 3, v: 0.03507290614359432 },
    { c: 10, v: 0.03477430464037102 },
  ],
};

/** tuning_log.csv, severity regression: validation MAE per hyper-parameter setting (lower is better). */
export const severityTuning: Bar[] = [
  { label: "Dummy (mean)", value: 1.4821650561276298, baseline: true },
  { label: "Ridge, alpha 3", value: 0.934546908363488 },
  { label: "Random forest", value: 0.9157343206255247 },
  { label: "HGB lr 0.05, 31 leaves", value: 0.9386585652230696 },
  { label: "HGB lr 0.05, 63 leaves", value: 0.9170727409889536 },
  { label: "HGB lr 0.1, 31 leaves", value: 0.9283251462181108 },
  { label: "HGB lr 0.1, 63 leaves", value: 0.9077639944124759, selected: true },
];

/** metrics.json brier_test (lower is better). */
export const exploitBrier = { constant: 0.002905417303932064, raw: 0.0072087465017359985, calibrated: 0.0028008023565965685 };
