import { useState } from "react";
import { Link } from "react-router-dom";
import { api, type Finding, type Overview, type Target } from "../api";
import { RadialMap, type RadialClass, type RadialLink, type RadialSatellite } from "../radial";
import {
  ActivityTimeline,
  BarChart,
  Coverage,
  DonutChart,
  FindingsPerAssessment,
  MiniBar,
  RiskHistogram,
  SeverityStatusMatrix,
  StackedBar,
  TopAssets,
} from "../charts";
import {
  Async,
  Badge,
  EmptyState,
  ErrorBox,
  Icon,
  Notice,
  PageHeader,
  Panel,
  SEVERITY_ORDER,
  Stats,
  fmtDate,
  useAsync,
} from "../ui";

const FINDING_STATUSES = ["discovered", "suspected", "investigating", "confirmed", "rejected", "reported"] as const;
const sum = (counts: Record<string, number>) => Object.values(counts).reduce((a, b) => a + b, 0);


const SEV_RANK: Record<string, number> = { critical: 1, high: 0.8, medium: 0.55, low: 0.3, info: 0.15 };
const MAX_SECTORS = 10;
export const MIN_STRIP = 0.18;

export type MapMode = "findings" | "assets";
type Key = (f: Finding) => string;

const prefix: Key = (f) => (f.title.includes(":") ? f.title.split(":")[0].trim() : "");
const suffix: Key = (f) => (f.title.includes(":") ? f.title.slice(f.title.indexOf(":") + 1).trim() : "");
const component: Key = (f) => f.affected_component ?? "";
const source: Key = (f) => f.source;
const asset: Key = (f) => f.asset_identifier;
const severity: Key = (f) => f.severity;
const status: Key = (f) => f.status;
const assessment: Key = (f) => f.assessment_id;

const distinct = (fs: Finding[], k: Key) => new Set(fs.map((f) => k(f) || "unclassified")).size;
/** First key function that yields >= 3 groups, else the one with the most groups. */
function pick(fs: Finding[], keys: Key[]): Key {
  let best = keys[0];
  for (const k of keys) {
    if (distinct(fs, k) >= 3) return k;
    if (distinct(fs, k) > distinct(fs, best)) best = k;
  }
  return best;
}

/** Builds sectors, chords and the findings behind each sector from stored findings only. */
export function buildMap(findings: Finding[], mode: MapMode) {
  const key = mode === "assets" ? pick(findings, [asset, severity, status]) : pick(findings, [prefix, suffix, component, source, severity]);
  const name: Key = (f) => key(f) || "unclassified";
  const counts = new Map<string, number>();
  for (const f of findings) counts.set(name(f), (counts.get(name(f)) ?? 0) + 1);
  const ranked = [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  const keep = new Set(ranked.slice(0, ranked.length > MAX_SECTORS ? MAX_SECTORS - 1 : ranked.length).map(([k]) => k));
  const idOf = (f: Finding) => (keep.has(name(f)) ? name(f) : "Other");
  const byId = new Map<string, Finding[]>();
  for (const f of findings) byId.set(idOf(f), [...(byId.get(idOf(f)) ?? []), f]);
  // length encodes the real risk score only; unscored findings are drawn at minimum length (colour still shows severity)
  const scored = (f: Finding) => f.risk_score !== null && f.risk_score !== undefined;
  const maxRaw = Math.max(0.0001, ...findings.filter(scored).map((f) => f.risk_score as number));
  const classes: RadialClass[] = [...byId.entries()]
    .sort((a, b) => (a[0] === "Other" ? 1 : b[0] === "Other" ? -1 : b[1].length - a[1].length || a[0].localeCompare(b[0])))
    .map(([id, fs]) => ({
      id,
      label: id,
      count: fs.length,
      strips: [...fs]
        .sort((a, b) => (SEV_RANK[b.severity] ?? 0) - (SEV_RANK[a.severity] ?? 0))
        .map((f) => ({ value: scored(f) ? MIN_STRIP + (1 - MIN_STRIP) * ((f.risk_score as number) / maxRaw) : MIN_STRIP, tone: f.severity, label: f.title })),
    }));
  // chords: sectors sharing a secondary key; fall back to a shared assessment, else none (never invented)
  const chordsBy = (k: Key) => {
    const groups = new Map<string, Set<string>>();
    for (const f of findings) groups.set(k(f), (groups.get(k(f)) ?? new Set()).add(idOf(f)));
    const pairs = new Map<string, number>();
    for (const ids of groups.values()) {
      const arr = [...ids].sort();
      for (let i = 0; i < arr.length; i++)
        for (let j = i + 1; j < arr.length; j++) {
          const p = `${arr[i]}\u0000${arr[j]}`;
          pairs.set(p, (pairs.get(p) ?? 0) + 1);
        }
    }
    return [...pairs.entries()].sort((a, b) => b[1] - a[1]).slice(0, 40);
  };
  const first = mode === "assets" ? chordsBy((f) => prefix(f) || source(f)) : chordsBy(asset);
  const top = first.length ? first : chordsBy(assessment);
  const sharedBy = first.length ? (mode === "assets" ? "finding class" : "asset") : top.length ? "assessment" : "";
  const max = top[0]?.[1] ?? 1;
  const links: RadialLink[] = top.map(([k, n]) => {
    const [from, to] = k.split("\u0000");
    return { from, to, weight: 0.25 + 0.75 * (n / max) };
  });
  return { classes, links, byId, sharedBy };
}

function Stage({
  findings,
  targets,
  stats,
  note,
}: {
  findings: Finding[];
  targets: Target[];
  stats: React.ReactNode;
  note: React.ReactNode;
}) {
  const [mode, setMode] = useState<MapMode>("findings");
  const [selected, setSelected] = useState<string | null>(null);
  const { classes, links, byId, sharedBy } = buildMap(findings, mode);
  const assets = new Set(findings.map((f) => f.asset_identifier)).size;
  const satellites: RadialSatellite[] = targets.slice(0, 4).map((t) => ({ id: t.id, label: t.name }));
  const chosen = selected ? (byId.get(selected) ?? []) : [];
  const switchMode = (m: MapMode) => {
    setMode(m);
    setSelected(null);
  };
  return (
    <section className="rad-stage" aria-label="Findings map">
      <div className="rad-tabs" role="group" aria-label="Map view">
        {(["findings", "assets"] as const).map((m) => (
          <button key={m} type="button" className="rad-tab" aria-pressed={mode === m} onClick={() => switchMode(m)}>
            {m === "findings" ? "Findings" : "Assets"}
          </button>
        ))}
      </div>
      <RadialMap
        classes={classes}
        links={links}
        satellites={satellites}
        centerValue={findings.length}
        centerLabel={mode === "findings" ? "findings" : "findings by asset"}
        ariaLabel={`${mode === "findings" ? "Findings grouped by class" : "Findings grouped by asset"}; strip length is risk score relative to the highest score shown; unscored findings are drawn short`}
        selectedId={selected}
        onSelect={setSelected}
        emptyMessage="No findings yet."
      />
      <div className="rad-intro">
        {note ? (
          note
        ) : findings.length === 0 ? (
          <p>No findings yet. This does not mean the target is safe; it means nothing has been recorded.</p>
        ) : (
          <>
            <p className="rad-intro-line">
              {findings.length} finding{findings.length === 1 ? "" : "s"} across {assets} asset{assets === 1 ? "" : "s"}.
            </p>
            <p>
              {mode === "findings"
                ? "Each sector is a finding class and each strip one finding: length is its risk score relative to the highest score shown (unscored findings are drawn at minimum length), colour its severity. Chords join classes that share an asset (or an assessment when none share one)."
                : "Each sector is an asset and each strip one finding: length is its risk score relative to the highest score shown (unscored findings are drawn at minimum length), colour its severity. Chords join assets that share a finding class (or an assessment)."}
            </p>
            {links.length === 0 && classes.length > 1 && (
              <p>{mode === "findings" ? "No two groups share an asset or assessment, so no chords are drawn." : "No two assets share a finding class or assessment, so no chords are drawn."}</p>
            )}
            {sharedBy && <p className="rad-sub-note">Chords: shared {sharedBy}.</p>}
          </>
        )}
      </div>
      <div className="rad-stats">{stats}</div>
      <aside className="rad-drawer" aria-live="polite" aria-label="Selected group">
        {selected && (
          <>
            <h2>
              {selected} <span className="rad-drawer-n">{chosen.length}</span>
            </h2>
            <ul>
              {chosen.map((f) => (
                <li key={f.id}>
                  <Badge value={f.severity} />
                  <Link to={`/findings/${f.id}`}>{f.title}</Link>
                </li>
              ))}
            </ul>
          </>
        )}
      </aside>
    </section>
  );
}

function RecentAssessments({ items }: { items: Overview["recent_assessments"] }) {
  if (items.length === 0)
    return (
      <EmptyState title="Nothing has run yet.">
        <Link to="/targets">Create a target</Link>, get its scope approved, then launch an assessment.
      </EmptyState>
    );
  const max = Math.max(...items.map((a) => a.finding_count), 0);
  return (
    <div className="table-wrap">
      <table className="stack">
        <thead>
          <tr>
            <th>Target</th>
            <th>Status</th>
            <th>Started</th>
            <th className="num">Findings</th>
          </tr>
        </thead>
        <tbody>
          {items.map((a) => (
            <tr key={a.id}>
              <td className="title-cell" data-label="Target">
                <Link to={`/assessments/${a.id}`}>{a.target_name}</Link>
              </td>
              <td data-label="Status">
                <Badge value={a.status} />
              </td>
              <td data-label="Started">{fmtDate(a.started_at)}</td>
              <td className="num" data-label="Findings">
                <span className="chart-mini-cell">
                  <MiniBar value={a.finding_count} max={max} />
                  <span>{a.finding_count}</span>
                </span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function OverviewPage() {
  const overview = useAsync(api.overview, []);
  const system = useAsync(api.systemStatus, []);
  // Stored rows behind the richer charts; nothing here is estimated or synthesised.
  const rows = useAsync(async () => {
    const [findings, assessments, targets] = await Promise.all([api.findings(), api.assessments(), api.targets()]);
    return { findings, assessments, targets };
  }, []);

  return (
    <>
      <PageHeader title="Overview" sub="Current state of your authorized targets, assessments and findings." />
      <Async state={system}>
        {(s) =>
          !s.llm.enabled ? (
            <Notice kind="warn">
              No LLM is configured, so assessments can be created but not run. Set the <code>OFFENSIVEX_LLM_*</code>{" "}
              variables and restart the backend.
            </Notice>
          ) : (
            <Notice kind="info">
              Agents use <strong>{s.llm.provider}</strong> / <strong>{s.llm.model}</strong> · private targets{" "}
              {s.allow_private_targets ? "allowed" : "blocked"} · self-approval {s.allow_self_approval ? "allowed" : "off"}
            </Notice>
          )
        }
      </Async>
      <Async state={overview}>
        {(o) => {
          const totalFindings = sum(o.findings_by_severity);
          const statsEl = (
              <Stats
                items={[
                  { label: "Targets", value: o.targets },
                  { label: "Running assessments", value: o.assessments_by_status.running ?? 0 },
                  { label: "Findings", value: totalFindings },
                  { label: "Confirmed", value: o.findings_by_status.confirmed ?? 0 },
                  {
                    label: "Critical + high",
                    value: (o.findings_by_severity.critical ?? 0) + (o.findings_by_severity.high ?? 0),
                  },
                ]}
              />
          );
          return (
            <>
              <Stage
                findings={rows.data?.findings ?? []}
                targets={rows.data?.targets ?? []}
                stats={statsEl}
                note={
                  rows.error ? (
                    <ErrorBox message={rows.error} onRetry={rows.reload} />
                  ) : rows.data === undefined ? (
                    <p>Loading the map…</p>
                  ) : null
                }
              />
              <details className="rad-all">
                <summary>All charts</summary>
              <div className="chart-grid">
                <Panel title="Findings by severity">
                  <DonutChart
                    counts={o.findings_by_severity}
                    order={SEVERITY_ORDER}
                    title="Findings by severity"
                    empty="No findings yet."
                  />
                  {totalFindings > 0 && <p className="chart-note">Counts come from stored findings; no estimate is added.</p>}
                </Panel>
                <Panel title="Findings by status">
                  <StackedBar
                    counts={o.findings_by_status}
                    order={FINDING_STATUSES}
                    title="Findings by status"
                    empty="No findings yet."
                  />
                </Panel>
                <Async state={rows}>
                  {(r) => (
                    <>
                      <Panel title="Risk score distribution">
                        <RiskHistogram findings={r.findings} />
                      </Panel>
                      <Panel title="Severity by status">
                        <SeverityStatusMatrix findings={r.findings} statuses={FINDING_STATUSES} />
                      </Panel>
                      <Panel title="Activity by day">
                        <ActivityTimeline assessments={r.assessments} findings={r.findings} />
                      </Panel>
                      <Panel title="Top affected assets">
                        <TopAssets findings={r.findings} />
                      </Panel>
                      <Panel title="Findings per assessment">
                        <FindingsPerAssessment items={o.recent_assessments} />
                      </Panel>
                      <Panel title="Coverage and confidence">
                        <Coverage findings={r.findings} />
                      </Panel>
                    </>
                  )}
                </Async>
                <div className="chart-span-2">
                  <Panel title="Assessments by status">
                    <BarChart
                      counts={o.assessments_by_status}
                      order={["running", "pending", "completed", "completed_with_errors", "failed", "cancelled"]}
                      title="Assessments by status"
                      empty="No assessments yet."
                    />
                  </Panel>
                </div>
              </div>
              </details>
              <div style={{ height: "var(--s-4)" }} />
              <Panel
                title="Recent assessments"
                flush
                actions={
                  <Link to="/assessments" className="small">
                    View all <Icon name="chevron" size={12} />
                  </Link>
                }
              >
                <RecentAssessments items={o.recent_assessments} />
              </Panel>
            </>
          );
        }}
      </Async>
    </>
  );
}
