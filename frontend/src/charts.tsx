import { useState, type CSSProperties } from "react";
import { Link } from "react-router-dom";
import type { Finding } from "./api";
import { Badge, EmptyState, SEVERITY_ORDER, badgeSpec } from "./ui";
import "./charts.css";

type Counts = Record<string, number>;

/** Keys with a positive count: known order first, then any unknown keys. */
export function orderedKeys(counts: Counts, order: readonly string[]): string[] {
  return [...order.filter((k) => counts[k] > 0), ...Object.keys(counts).filter((k) => !order.includes(k) && counts[k] > 0)];
}

const pct = (v: number, total: number) => `${Math.round((v / total) * 100)}%`;
const label = (k: string) => k.replace(/_/g, " ");
const toneStyle = (k: string) => ({ "--tone": `var(--${toneVar(k)})` }) as CSSProperties;
function toneVar(k: string) {
  const t = badgeSpec(k).tone;
  return t === "neutral" ? "text-2" : t;
}
const describe = (title: string, keys: string[], counts: Counts) =>
  `${title}: ${keys.map((k) => `${counts[k]} ${label(k)}`).join(", ")}`;

function Legend({
  keys,
  counts,
  total,
  active,
  setActive,
  below,
}: {
  keys: string[];
  counts: Counts;
  total: number;
  active?: string | null;
  setActive?: (k: string | null) => void;
  below?: boolean;
}) {
  return (
    <ul className={`chart-legend${below ? " chart-legend-below" : ""}`}>
      {keys.map((k) => (
        <li
          key={k}
          style={toneStyle(k)}
          className={active === k ? "is-active" : undefined}
          tabIndex={setActive ? 0 : undefined}
          onMouseEnter={() => setActive?.(k)}
          onMouseLeave={() => setActive?.(null)}
          onFocus={() => setActive?.(k)}
          onBlur={() => setActive?.(null)}
        >
          <Badge value={k} />
          <span className="chart-count">{counts[k]}</span>
          <span className="chart-pct">{pct(counts[k], total)}</span>
        </li>
      ))}
    </ul>
  );
}

const R = 40;
const GAP = 1.2; // gap between segments, in percent of the ring

export function DonutChart({
  counts,
  order,
  title,
  empty,
  centreCaption = "findings",
}: {
  counts: Counts;
  order: readonly string[];
  title: string;
  empty: string;
  centreCaption?: string;
}) {
  const [active, setActive] = useState<string | null>(null);
  const keys = orderedKeys(counts, order);
  const total = keys.reduce((a, k) => a + counts[k], 0);
  if (total === 0) return <EmptyState title={empty} />;
  let start = 0;
  const segs = keys.map((k) => {
    const share = (counts[k] / total) * 100;
    const gap = keys.length > 1 ? Math.min(GAP, share / 2) : 0;
    const seg = { k, len: share - gap, offset: start + gap / 2 };
    start += share;
    return seg;
  });
  return (
    <div className="chart-donut-wrap">
      <div className="chart-donut">
        <svg viewBox="0 0 100 100" role="img" aria-label={describe(title, keys, counts)}>
          <circle className="chart-ring" cx="50" cy="50" r={R} />
          <g className="chart-sweep">
            {segs.map((s) => (
              <circle
                key={s.k}
                className={`chart-seg${active === s.k ? " is-active" : active ? " is-dim" : ""}`}
                style={toneStyle(s.k)}
                cx="50"
                cy="50"
                r={R}
                pathLength={100}
                strokeDasharray={`${s.len} ${100 - s.len}`}
                strokeDashoffset={-s.offset}
                onMouseEnter={() => setActive(s.k)}
                onMouseLeave={() => setActive(null)}
              />
            ))}
          </g>
        </svg>
        <div className="chart-centre" aria-hidden="true">
          <span className="chart-total">{total}</span>
          <span className="chart-caption">{centreCaption}</span>
        </div>
      </div>
      <Legend keys={keys} counts={counts} total={total} active={active} setActive={setActive} />
    </div>
  );
}

export function StackedBar({
  counts,
  order,
  title,
  empty,
}: {
  counts: Counts;
  order: readonly string[];
  title: string;
  empty: string;
}) {
  const [active, setActive] = useState<string | null>(null);
  const keys = orderedKeys(counts, order);
  const total = keys.reduce((a, k) => a + counts[k], 0);
  if (total === 0) return <EmptyState title={empty} />;
  return (
    <>
      <div className="chart-stack" role="img" aria-label={describe(title, keys, counts)}>
        {keys.map((k) => (
          <i
            key={k}
            style={{ ...toneStyle(k), flex: counts[k] }}
            className={active && active !== k ? "is-dim" : undefined}
          />
        ))}
      </div>
      <Legend keys={keys} counts={counts} total={total} active={active} setActive={setActive} below />
    </>
  );
}

export function BarChart({
  counts,
  order,
  title,
  empty,
}: {
  counts: Counts;
  order: readonly string[];
  title: string;
  empty: string;
}) {
  const keys = orderedKeys(counts, order);
  if (keys.length === 0) return <EmptyState title={empty} />;
  const max = Math.max(...keys.map((k) => counts[k]));
  return (
    <ul className="chart-bars" aria-label={describe(title, keys, counts)}>
      {keys.map((k) => (
        <li key={k} style={toneStyle(k)}>
          <Badge value={k} />
          <div className="chart-track">
            <span className="chart-bar" style={{ width: `calc(${(counts[k] / max) * 100}% - 2.5rem)` }} />
            <span className="chart-value">{counts[k]}</span>
          </div>
        </li>
      ))}
    </ul>
  );
}

/** Decorative inline bar: the number stays in the table cell. */
export function MiniBar({ value, max }: { value: number; max: number }) {
  const w = max > 0 ? (value / max) * 100 : 0;
  return (
    <span className="chart-mini" aria-hidden="true">
      <i style={{ width: `${w}%` }} />
    </span>
  );
}

/* ------------------------------------------------------------------ richer charts (all from stored rows) */

type F = Pick<Finding, "severity" | "status" | "risk_score" | "confidence" | "asset_identifier" | "last_seen">;

export const RISK_BINS = ["0-2", "2-4", "4-6", "6-8", "8-10"] as const;

/** Bin risk scores into 0-2,2-4,...,8-10 (upper bin includes 10). Scores outside 0-10 are clamped; nulls are counted as missing. */
export function binRisk(scores: (number | null | undefined)[]): { bins: number[]; missing: number } {
  const bins = [0, 0, 0, 0, 0];
  let missing = 0;
  for (const s of scores) {
    if (s === null || s === undefined || Number.isNaN(s)) missing++;
    else bins[Math.min(4, Math.max(0, Math.floor(s / 2)))]++;
  }
  return { bins, missing };
}

export function RiskHistogram({ findings }: { findings: F[] }) {
  const { bins, missing } = binRisk(findings.map((f) => f.risk_score));
  const scored = bins.reduce((a, b) => a + b, 0);
  if (scored === 0)
    return (
      <EmptyState title="No risk scores yet.">
        {findings.length > 0 ? `${missing} finding${missing === 1 ? " has" : "s have"} no risk score.` : undefined}
      </EmptyState>
    );
  const max = Math.max(...bins);
  const aria = `Risk score distribution: ${RISK_BINS.map((b, i) => `${bins[i]} in ${b}`).join(", ")}; ${missing} without a score`;
  return (
    <>
      <div className="chart-hist" role="img" aria-label={aria}>
        {bins.map((n, i) => (
          <div key={RISK_BINS[i]} className="chart-hist-col">
            <span className="chart-value">{n}</span>
            <span
              className="chart-hist-bar"
              style={{
                height: `${(n / max) * 100}%`,
                background: `color-mix(in srgb, var(--critical) ${i * 25}%, var(--low))`,
              }}
            />
            <span className="chart-axis">{RISK_BINS[i]}</span>
          </div>
        ))}
      </div>
      <p className="chart-note">
        Risk score (0-10). {scored} scored; {missing} without a score are not shown.
      </p>
    </>
  );
}

export function SeverityStatusMatrix({
  findings,
  statuses,
}: {
  findings: Pick<Finding, "severity" | "status">[];
  statuses: readonly string[];
}) {
  if (findings.length === 0) return <EmptyState title="No findings yet." />;
  const cell = (sev: string, st: string) => findings.filter((f) => f.severity === sev && f.status === st).length;
  const max = Math.max(...SEVERITY_ORDER.flatMap((s) => statuses.map((st) => cell(s, st))));
  return (
    <div className="table-wrap">
      <table className="chart-matrix">
        <caption className="sr-only">Findings by severity and status</caption>
        <thead>
          <tr>
            <th scope="col">Severity</th>
            {statuses.map((st) => (
              <th key={st} scope="col" className="num">
                {st}
              </th>
            ))}
            <th scope="col" className="num">
              Total
            </th>
          </tr>
        </thead>
        <tbody>
          {SEVERITY_ORDER.map((sev) => {
            const row = statuses.map((st) => cell(sev, st));
            return (
              <tr key={sev}>
                <th scope="row">
                  <Badge value={sev} />
                </th>
                {row.map((n, i) => (
                  <td
                    key={statuses[i]}
                    className={n ? "num" : "num chart-zero"}
                    style={
                      n
                        ? ({
                            background: `color-mix(in srgb, var(--accent) ${12 + (n / max) * 48}%, transparent)`,
                          } as CSSProperties)
                        : undefined
                    }
                  >
                    {n || "–"}
                    {!n && <span className="sr-only">0</span>}
                  </td>
                ))}
                <td className="num chart-total-cell">{row.reduce((a, b) => a + b, 0)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

const day = (iso: string | null | undefined) => (iso ? iso.slice(0, 10) : null);

/** Per-day counts for the most recent `days` days that have data. */
export function activityByDay(
  assessments: { started_at: string | null }[],
  findings: { last_seen: string }[],
  days = 10,
) {
  const m = new Map<string, { day: string; assessments: number; findings: number }>();
  const get = (d: string) => m.get(d) ?? m.set(d, { day: d, assessments: 0, findings: 0 }).get(d)!;
  for (const a of assessments) {
    const d = day(a.started_at);
    if (d) get(d).assessments++;
  }
  for (const f of findings) {
    const d = day(f.last_seen);
    if (d) get(d).findings++;
  }
  return [...m.values()].sort((a, b) => a.day.localeCompare(b.day)).slice(-days);
}

export function ActivityTimeline({
  assessments,
  findings,
}: {
  assessments: { started_at: string | null }[];
  findings: { last_seen: string }[];
}) {
  const rows = activityByDay(assessments, findings);
  if (rows.length < 2)
    return (
      <EmptyState title="Not enough history yet.">Activity needs at least two distinct days of stored data.</EmptyState>
    );
  const max = Math.max(...rows.flatMap((r) => [r.assessments, r.findings]));
  const aria = `Activity by day: ${rows.map((r) => `${r.day}: ${r.assessments} assessments started, ${r.findings} findings last seen`).join("; ")}`;
  return (
    <>
      <div className="chart-time" role="img" aria-label={aria}>
        {rows.map((r) => (
          <div key={r.day} className="chart-time-col">
            <div className="chart-time-bars">
              <span className="chart-time-n">
                <span>{r.assessments}</span>
                <span>{r.findings}</span>
              </span>
              <i style={{ height: `${(r.assessments / max) * 100}%`, background: "var(--accent)" }} />
              <i style={{ height: `${(r.findings / max) * 100}%`, background: "var(--accent-2)" }} />
            </div>
            <span className="chart-axis">{r.day.slice(5)}</span>
          </div>
        ))}
      </div>
      <ul className="chart-key">
        <li>
          <i style={{ background: "var(--accent)" }} /> Assessments started
        </li>
        <li>
          <i style={{ background: "var(--accent-2)" }} /> Findings last seen
        </li>
      </ul>
    </>
  );
}

export function TopAssets({ findings, limit = 6 }: { findings: { asset_identifier: string }[]; limit?: number }) {
  const m = new Map<string, number>();
  for (const f of findings) m.set(f.asset_identifier, (m.get(f.asset_identifier) ?? 0) + 1);
  const top = [...m.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, limit);
  if (top.length === 0) return <EmptyState title="No findings yet." />;
  const max = top[0][1];
  return (
    <ul className="chart-bars" aria-label={`Top affected assets: ${top.map(([a, n]) => `${n} ${a}`).join(", ")}`}>
      {top.map(([a, n]) => (
        <li key={a} style={{ "--tone": "var(--accent)" } as CSSProperties}>
          <span className="chart-label mono" title={a}>
            {a}
          </span>
          <div className="chart-track">
            <span className="chart-bar" style={{ width: `calc(${(n / max) * 100}% - 2.5rem)` }} />
            <span className="chart-value">{n}</span>
          </div>
        </li>
      ))}
    </ul>
  );
}

export function FindingsPerAssessment({
  items,
}: {
  items: { id: string; target_name: string; status: string; finding_count: number }[];
}) {
  if (items.length === 0) return <EmptyState title="No assessments yet." />;
  const max = Math.max(...items.map((a) => a.finding_count), 1);
  return (
    <ul
      className="chart-bars"
      aria-label={`Findings per assessment: ${items.map((a) => `${a.finding_count} ${a.target_name}`).join(", ")}`}
    >
      {items.map((a) => (
        <li key={a.id} style={{ "--tone": "var(--accent-2)" } as CSSProperties}>
          <span className="chart-label-stack">
            <Link to={`/assessments/${a.id}`} className="chart-label" title={a.target_name}>
              {a.target_name}
            </Link>
            <Badge value={a.status} />
          </span>
          <div className="chart-track">
            <span className="chart-bar" style={{ width: `calc(${(a.finding_count / max) * 100}% - 2.5rem)` }} />
            <span className="chart-value">{a.finding_count}</span>
          </div>
        </li>
      ))}
    </ul>
  );
}

export function Coverage({ findings }: { findings: Pick<Finding, "status" | "confidence">[] }) {
  if (findings.length === 0) return <EmptyState title="No findings yet." />;
  const conf = findings.filter((f) => typeof f.confidence === "number");
  const avg = conf.length ? conf.reduce((a, f) => a + Math.min(1, Math.max(0, f.confidence)), 0) / conf.length : null;
  const confirmed = findings.filter((f) => f.status === "confirmed").length;
  return (
    <>
      {avg !== null && (
        <div className="chart-gauge">
          <div className="chart-gauge-head">
            <span>Average confidence</span>
            <span className="chart-value">{Math.round(avg * 100)}%</span>
          </div>
          <div
            className="chart-mini chart-gauge-track"
            role="meter"
            aria-label="Average confidence"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={Math.round(avg * 100)}
          >
            <i style={{ width: `${avg * 100}%` }} />
          </div>
        </div>
      )}
      <DonutChart
        counts={{ confirmed, unconfirmed: findings.length - confirmed }}
        order={["confirmed", "unconfirmed"]}
        title="Confirmed vs unconfirmed findings"
        empty="No findings yet."
      />
      <p className="chart-note">Unconfirmed includes every finding not yet confirmed. Confidence is the stored per-finding value.</p>
    </>
  );
}
