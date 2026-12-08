import { Badge, EmptyState, Notice, Panel, SEVERITY_RANK, Stats } from "../ui";

/**
 * A readable view of a report's stored JSON. Every value is untrusted (much of it
 * quotes the target) and is rendered as text. Older reports may lack sections, so
 * everything is read defensively and a missing section is never shown as "clean".
 */

type Row = Record<string, unknown>;

const rows = (value: unknown): Row[] =>
  Array.isArray(value) ? value.filter((v): v is Row => typeof v === "object" && v !== null) : [];
const strings = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : [];
const record = (value: unknown): Row => (typeof value === "object" && value !== null ? (value as Row) : {});
const text = (value: unknown): string =>
  typeof value === "string" || typeof value === "number" ? String(value) : "";

function byImportance(a: Row, b: Row): number {
  const confirmed = Number(b.status === "confirmed") - Number(a.status === "confirmed");
  const severity = (SEVERITY_RANK[text(b.severity)] ?? 0) - (SEVERITY_RANK[text(a.severity)] ?? 0);
  return confirmed || severity || Number(b.risk_score ?? 0) - Number(a.risk_score ?? 0);
}

function coverageGaps(coverage: Row): string[] {
  return [
    ...rows(coverage.failed_stages).map((s) => `Stage failed: ${text(s.agent)} — ${text(s.error)}`),
    ...rows(coverage.unsuccessful_tool_executions).map(
      (t) => `Tool run not completed: ${text(t.capability)} (${text(t.status)}) ×${text(t.count)}`,
    ),
    ...rows(coverage.crawl_gaps).map((g) => `Crawl gap at ${text(g.url)}`),
    ...strings(coverage.not_checked).map((n) => `Not checked: ${n}`),
    ...strings(coverage.code_scan),
    ...strings(coverage.cloud_scan),
  ];
}

const agentLabel = (agent: unknown): string => {
  const name = text(agent);
  return name ? `${name.charAt(0).toUpperCase()}${name.slice(1)} agent` : "An agent";
};

/** Per finding: the tool that detected it, each check that looked at it again, and the fix. */
function Method({ findings, evidence }: { findings: Row[]; evidence: Row[] }) {
  const byFinding = new Map<string, Row[]>();
  for (const item of evidence) {
    const key = text(item.finding_id);
    byFinding.set(key, [...(byFinding.get(key) ?? []), item]);
  }
  return (
    <Panel title="How each finding was found" nested>
      <div className="stack-gap">
        {findings.map((f, i) => (
          <div key={text(f.id) || i}>
            <strong>{text(f.title)}</strong> <Badge value={text(f.status)} />
            <ul>
              {text(f.detected_by) && (
                <li>
                  Detected by tool: <span className="mono">{text(f.detected_by)}</span>
                </li>
              )}
              {(byFinding.get(text(f.id)) ?? []).map((e, j) => (
                <li key={j}>
                  {agentLabel(e.agent)} ran <span className="mono">{text(e.tool) || "an unknown tool"}</span>
                  {text(e.target) && (
                    <>
                      {" "}
                      on <span className="mono">{text(e.target)}</span>
                    </>
                  )}
                  : {text(e.excerpt).replace(/\s+/g, " ").slice(0, 160)}
                </li>
              ))}
              <li>How to fix: {text(f.fix) || "No fixed advice exists for this finding class."}</li>
            </ul>
          </div>
        ))}
      </div>
    </Panel>
  );
}

function ToolsUsed({ tools }: { tools: Row[] }) {
  return (
    <Panel title="Tools used" nested flush>
      <p className="muted small" style={{ margin: "var(--space-3, 12px)" }}>
        Every call goes through the Tool Registry after the Scope Guard allowed it. OffensiveX does not run
        exploits; validation checks are non-destructive.
      </p>
      {tools.length === 0 ? (
        <EmptyState title="No tool call was recorded." />
      ) : (
        <div className="table-wrap">
          <table className="stack">
            <thead>
              <tr>
                <th>Agent</th>
                <th>Tool</th>
                <th>Address</th>
                <th>Result</th>
                <th className="num">Calls</th>
              </tr>
            </thead>
            <tbody>
              {tools.map((t, i) => (
                <tr key={i}>
                  <td data-label="Agent">{agentLabel(t.agent)}</td>
                  <td className="mono" data-label="Tool">
                    {text(t.tool)}
                  </td>
                  <td className="mono" data-label="Address">
                    {text(t.target) || "—"}
                  </td>
                  <td data-label="Result">{text(t.status)}</td>
                  <td className="num" data-label="Calls">
                    {text(t.count)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

export function ReportSummary({ data }: { data: Row }) {
  const scope = record(data.scope);
  const findings = rows(data.findings).sort(byImportance);
  const paths = rows(data.attack_paths);
  const assets = rows(data.attack_surface);
  const remediation = rows(data.remediation);
  const gaps = coverageGaps(record(data.coverage));
  const summary = text(record(data.executive_summary).text);
  const confirmed = findings.filter((f) => f.status === "confirmed").length;
  const highest = findings.reduce((max, f) => Math.max(max, Number(f.risk_score ?? 0)), 0);

  return (
    <div className="panel-body stack-gap">
      <div>
        <strong>{text(scope.target_name)}</strong>{" "}
        <span className="mono muted">{text(scope.entry_point)}</span>
      </div>
      <Stats
        items={[
          { label: "Findings", value: findings.length },
          { label: "Confirmed", value: confirmed },
          { label: "Highest risk", value: highest ? highest.toFixed(1) : "—", hint: "out of 10" },
          { label: "Assets", value: assets.length },
          { label: "Attack paths", value: paths.length },
        ]}
      />
      {summary && (
        <Panel title="Executive summary" nested>
          <span className="badge tone-info">AI-generated</span>
          <p>{summary}</p>
        </Panel>
      )}
      <Panel title="Findings" nested flush>
        {findings.length === 0 ? (
          <EmptyState title="No findings were recorded.">That does not mean the target is safe.</EmptyState>
        ) : (
          <div className="table-wrap">
            <table className="stack">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Finding</th>
                  <th>Status</th>
                  <th className="num">Risk</th>
                </tr>
              </thead>
              <tbody>
                {findings.map((f, i) => (
                  <tr key={text(f.id) || i}>
                    <td data-label="Severity">
                      <Badge value={text(f.severity)} />
                    </td>
                    <td className="title-cell" data-label="Finding">
                      {text(f.title)}
                      {text(f.plain) && <div className="muted small">{text(f.plain)}</div>}
                      {text(f.caveat) && f.status !== "confirmed" && <div className="muted small">{text(f.caveat)}</div>}
                    </td>
                    <td data-label="Status">
                      <Badge value={text(f.status)} />
                    </td>
                    <td className="num" data-label="Risk">
                      {typeof f.risk_score === "number" ? f.risk_score.toFixed(1) : "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      {Array.isArray(data.tools_used) && (
        <>
          <Method findings={findings} evidence={rows(data.evidence)} />
          <ToolsUsed tools={rows(data.tools_used)} />
        </>
      )}
      {remediation.length > 0 && (
        <Panel title="Remediation" nested>
          <ul>
            {remediation.map((r, i) => (
              <li key={i}>
                <strong>{text(r.affected_component)}</strong>: {text(r.advice)}
              </li>
            ))}
          </ul>
        </Panel>
      )}
      <Panel title="Coverage" nested>
        {gaps.length === 0 ? (
          <p className="muted">
            No gap was recorded. This covers only the checks that ran; it does not mean the target is safe.
          </p>
        ) : (
          <>
            <Notice kind="warn">Some checks did not run or did not complete.</Notice>
            <ul>
              {gaps.map((g, i) => (
                <li key={i}>{g}</li>
              ))}
            </ul>
          </>
        )}
      </Panel>
    </div>
  );
}
