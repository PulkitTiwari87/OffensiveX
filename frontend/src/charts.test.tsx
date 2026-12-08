import { render, screen, within } from "@testing-library/react";
import type { Severity } from "./api";
import { MemoryRouter } from "react-router-dom";
import {
  ActivityTimeline,
  BarChart,
  Coverage,
  DonutChart,
  RiskHistogram,
  SeverityStatusMatrix,
  StackedBar,
  TopAssets,
  activityByDay,
  binRisk,
} from "./charts";
import { OverviewPage } from "./pages/Overview";
import { SEVERITY_ORDER } from "./ui";

const json = (body: unknown) =>
  new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });

describe("DonutChart", () => {
  const counts = { critical: 3, high: 5, low: 2 };
  it("labels the ring with real numbers and shows legend counts and percentages", () => {
    render(<DonutChart counts={counts} order={SEVERITY_ORDER} title="Findings by severity" empty="No findings yet." />);
    expect(screen.getByRole("img")).toHaveAttribute(
      "aria-label",
      "Findings by severity: 3 critical, 5 high, 2 low",
    );
    expect(screen.getByText("10")).toBeInTheDocument();
    expect(screen.getByText("findings")).toBeInTheDocument();
    const items = screen.getAllByRole("listitem");
    expect(items).toHaveLength(3);
    expect(items[1]).toHaveTextContent("high");
    expect(within(items[1]).getByText("5")).toBeInTheDocument();
    expect(within(items[1]).getByText("50%")).toBeInTheDocument();
    expect(within(items[0]).getByText("30%")).toBeInTheDocument();
  });
  it("shows the empty state for no data and for all-zero counts", () => {
    const { rerender } = render(<DonutChart counts={{}} order={SEVERITY_ORDER} title="t" empty="No findings yet." />);
    expect(screen.getByText("No findings yet.")).toBeInTheDocument();
    rerender(<DonutChart counts={{ high: 0 }} order={SEVERITY_ORDER} title="t" empty="No findings yet." />);
    expect(screen.getByText("No findings yet.")).toBeInTheDocument();
    expect(screen.queryByRole("img")).toBeNull();
  });
  it("handles a single category as 100%", () => {
    render(<DonutChart counts={{ medium: 4 }} order={SEVERITY_ORDER} title="Findings by severity" empty="x" />);
    expect(screen.getByText("100%")).toBeInTheDocument();
    expect(screen.getByRole("img")).toHaveAttribute("aria-label", "Findings by severity: 4 medium");
  });
});

describe("StackedBar", () => {
  it("renders labelled segments and a percentage legend", () => {
    render(
      <StackedBar
        counts={{ confirmed: 1, suspected: 3 }}
        order={["discovered", "suspected", "investigating", "confirmed"]}
        title="Findings by status"
        empty="No findings yet."
      />,
    );
    expect(screen.getByRole("img")).toHaveAttribute("aria-label", "Findings by status: 3 suspected, 1 confirmed");
    expect(screen.getByText("75%")).toBeInTheDocument();
    expect(screen.getByText("25%")).toBeInTheDocument();
  });
  it("is empty with zero total", () => {
    render(<StackedBar counts={{ confirmed: 0 }} order={["confirmed"]} title="t" empty="No findings yet." />);
    expect(screen.getByText("No findings yet.")).toBeInTheDocument();
  });
});

describe("BarChart", () => {
  it("labels bars, shows values and sizes relative to the max", () => {
    render(
      <BarChart
        counts={{ running: 1, completed: 4, failed: 0 }}
        order={["running", "pending", "completed", "failed"]}
        title="Assessments by status"
        empty="No assessments yet."
      />,
    );
    expect(screen.getByLabelText("Assessments by status: 1 running, 4 completed")).toBeInTheDocument();
    expect(screen.getAllByRole("listitem")).toHaveLength(2);
    expect(screen.getByText("4")).toBeInTheDocument();
    expect(document.querySelectorAll<HTMLElement>(".chart-bar")[1].style.width).toContain("100%");
  });
  it("is empty without data", () => {
    render(<BarChart counts={{}} order={["running"]} title="t" empty="No assessments yet." />);
    expect(screen.getByText("No assessments yet.")).toBeInTheDocument();
  });
});

describe("OverviewPage charts", () => {
  function stub(overview: unknown) {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        const path = url.replace("/api/v1", "");
        if (path === "/overview") return json(overview);
        if (path === "/findings") return json([]);
        if (path === "/assessments") return json([]);
        if (path === "/targets") return json([]);
        if (path === "/system/status")
          return json({
            environment: "development",
            llm: { enabled: false, provider: null, model: null },
            allow_private_targets: false,
            allow_self_approval: false,
            session_ttl_minutes: 480,
          });
        return new Response("{}", { status: 404 });
      }),
    );
  }
  const mount = () =>
    render(
      <MemoryRouter>
        <OverviewPage />
      </MemoryRouter>,
    );

  it("renders charts from the overview API", async () => {
    stub({
      targets: 2,
      assessments_by_status: { running: 1, completed: 3 },
      findings_by_severity: { critical: 2, high: 6 },
      findings_by_status: { confirmed: 2, suspected: 6 },
      recent_assessments: [
        { id: "a1", target_name: "Lab", status: "completed", started_at: "2026-01-01T00:00:00Z", finding_count: 8 },
        { id: "a2", target_name: "Edge", status: "running", started_at: "2026-01-02T00:00:00Z", finding_count: 2 },
      ],
    });
    mount();
    expect(await screen.findByLabelText("Findings by severity: 2 critical, 6 high")).toBeInTheDocument();
    expect(screen.getByLabelText("Findings by status: 6 suspected, 2 confirmed")).toBeInTheDocument();
    expect(screen.getByLabelText("Assessments by status: 1 running, 3 completed")).toBeInTheDocument();
    expect(screen.getByText("Counts come from stored findings; no estimate is added.")).toBeInTheDocument();
    expect(document.querySelectorAll(".chart-mini").length).toBe(2);
  });

  it("keeps honest empty states when there is no data", async () => {
    stub({
      targets: 0,
      assessments_by_status: {},
      findings_by_severity: {},
      findings_by_status: {},
      recent_assessments: [],
    });
    mount();
    expect(await screen.findByText("No risk scores yet.")).toBeInTheDocument();
    expect(screen.getAllByText("No assessments yet.").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("No findings yet.").length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText("Not enough history yet.")).toBeInTheDocument();
    expect(screen.queryByText(/no estimate is added/)).toBeNull();
  });
});

const fx = (o: Record<string, unknown> = {}) => ({
  severity: "high" as Severity,
  status: "suspected",
  risk_score: null,
  confidence: 0.5,
  asset_identifier: "a",
  last_seen: "2026-01-01T00:00:00Z",
  ...o,
}) as Parameters<typeof RiskHistogram>[0]["findings"][number];

describe("risk histogram", () => {
  it("bins scores, includes 10 in the top bin and counts missing", () => {
    expect(binRisk([0, 1.9, 2, 5.5, 9.9, 10, null, undefined])).toEqual({ bins: [2, 1, 1, 0, 2], missing: 2 });
    expect(binRisk([])).toEqual({ bins: [0, 0, 0, 0, 0], missing: 0 });
  });
  it("labels the numbers and reports unscored findings", () => {
    render(<RiskHistogram findings={[fx({ risk_score: 9 }), fx({ risk_score: 1 }), fx()]} />);
    expect(screen.getByRole("img").getAttribute("aria-label")).toContain("1 in 0-2");
    expect(screen.getByRole("img").getAttribute("aria-label")).toContain("1 without a score");
    expect(screen.getByText(/1 without a score are not shown/)).toBeInTheDocument();
  });
  it("shows an empty state when nothing is scored", () => {
    render(<RiskHistogram findings={[fx()]} />);
    expect(screen.getByText("No risk scores yet.")).toBeInTheDocument();
  });
});

describe("severity x status matrix", () => {
  it("shows counts, dashes for empty cells and row totals", () => {
    render(
      <SeverityStatusMatrix
        findings={[fx(), fx(), fx({ status: "confirmed" }), fx({ severity: "low", status: "confirmed" })]}
        statuses={["suspected", "confirmed"]}
      />,
    );
    const rows = screen.getAllByRole("row");
    const high = rows.find((r) => within(r).queryByText("high"))!;
    expect(within(high).getByText("2")).toBeInTheDocument();
    expect(within(high).getByText("3")).toBeInTheDocument(); // total
    const crit = rows.find((r) => within(r).queryByText("critical"))!;
    expect(within(crit).getAllByText("–")).toHaveLength(2);
  });
  it("is empty without findings", () => {
    render(<SeverityStatusMatrix findings={[]} statuses={["confirmed"]} />);
    expect(screen.getByText("No findings yet.")).toBeInTheDocument();
  });
});

describe("activity timeline", () => {
  it("groups by day", () => {
    expect(
      activityByDay(
        [{ started_at: "2026-01-02T10:00:00Z" }, { started_at: null }],
        [{ last_seen: "2026-01-01T00:00:00Z" }, { last_seen: "2026-01-02T05:00:00Z" }],
      ),
    ).toEqual([
      { day: "2026-01-01", assessments: 0, findings: 1 },
      { day: "2026-01-02", assessments: 1, findings: 1 },
    ]);
  });
  it("is honest about a single day of history", () => {
    render(<ActivityTimeline assessments={[{ started_at: "2026-01-02T10:00:00Z" }]} findings={[]} />);
    expect(screen.getByText("Not enough history yet.")).toBeInTheDocument();
    expect(screen.queryByRole("img")).toBeNull();
  });
  it("renders two series across two days", () => {
    render(
      <ActivityTimeline
        assessments={[{ started_at: "2026-01-02T10:00:00Z" }]}
        findings={[{ last_seen: "2026-01-01T00:00:00Z" }]}
      />,
    );
    expect(screen.getByRole("img").getAttribute("aria-label")).toContain("2026-01-02: 1 assessments started");
    expect(screen.getByText("Findings last seen")).toBeInTheDocument();
  });
});

describe("top assets and coverage", () => {
  it("ranks assets and caps at six", () => {
    const f = ["a", "a", "b", "c", "d", "e", "f", "g"].map((a) => fx({ asset_identifier: a }));
    render(<TopAssets findings={f} />);
    expect(screen.getAllByRole("listitem")).toHaveLength(6);
    expect(screen.getByLabelText(/^Top affected assets: 2 a, 1 b/)).toBeInTheDocument();
  });
  it("shows average confidence and the confirmed share", () => {
    render(<Coverage findings={[fx({ confidence: 1, status: "confirmed" }), fx({ confidence: 0.5 })]} />);
    expect(screen.getByRole("meter")).toHaveAttribute("aria-valuenow", "75");
    expect(screen.getByRole("img").getAttribute("aria-label")).toContain("1 confirmed, 1 unconfirmed");
  });
  it("is empty with no findings", () => {
    render(<Coverage findings={[]} />);
    expect(screen.getByText("No findings yet.")).toBeInTheDocument();
  });
});
