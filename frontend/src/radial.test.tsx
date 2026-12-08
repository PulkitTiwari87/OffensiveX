import { fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { RadialMap, sectorAngles, type RadialClass } from "./radial";
import { MIN_STRIP, OverviewPage, buildMap } from "./pages/Overview";
import type { Finding } from "./api";

const classes: RadialClass[] = [
  { id: "xss", label: "XSS", count: 3, strips: [{ value: 0.9, tone: "critical" }, { value: 0.4 }, { value: 0.2, tone: "low" }] },
  { id: "hdr", label: "Missing header", count: 1, strips: [{ value: 0.3, tone: "medium" }] },
];

describe("sectorAngles", () => {
  it("covers the circle without overlap and keeps tiny classes visible", () => {
    const a = sectorAngles([1000, 1]);
    expect(a[1].end - a[1].start).toBeGreaterThanOrEqual(4);
    expect(a[0].end).toBeLessThan(a[1].start);
    expect(a[1].end).toBeLessThanOrEqual(360);
    expect(sectorAngles([])).toEqual([]);
  });
});

describe("RadialMap", () => {
  it("renders labelled focusable sectors and a text equivalent with counts", () => {
    render(<RadialMap classes={classes} ariaLabel="Test map" centerValue={4} centerLabel="findings" />);
    expect(screen.getByRole("group", { name: "Test map" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "XSS, 3 items" })).toHaveAttribute("tabindex", "0");
    expect(screen.getByRole("button", { name: "Missing header, 1 item" })).toBeInTheDocument();
    const table = screen.getByRole("table");
    expect(within(table).getByText("XSS").closest("tr")).toHaveTextContent("3");
    expect(screen.getByText("4")).toBeInTheDocument();
  });
  it("selects on click and Enter/Space, and clicking the selected sector clears it", () => {
    const onSelect = vi.fn();
    const { rerender } = render(<RadialMap classes={classes} ariaLabel="m" onSelect={onSelect} />);
    fireEvent.click(screen.getByRole("button", { name: "XSS, 3 items" }));
    expect(onSelect).toHaveBeenLastCalledWith("xss");
    fireEvent.keyDown(screen.getByRole("button", { name: "Missing header, 1 item" }), { key: "Enter" });
    expect(onSelect).toHaveBeenLastCalledWith("hdr");
    fireEvent.keyDown(screen.getByRole("button", { name: "Missing header, 1 item" }), { key: " " });
    expect(onSelect).toHaveBeenCalledTimes(3);
    rerender(<RadialMap classes={classes} ariaLabel="m" onSelect={onSelect} selectedId="xss" />);
    fireEvent.click(screen.getByRole("button", { name: "XSS, 3 items" }));
    expect(onSelect).toHaveBeenLastCalledWith(null);
  });
  it("shows the empty message and no sectors", () => {
    render(<RadialMap classes={[]} ariaLabel="m" emptyMessage="Nothing here." />);
    expect(screen.getAllByText("Nothing here.").length).toBeGreaterThan(0);
    expect(screen.queryAllByRole("button")).toHaveLength(0);
  });
  it("only shows the illustrative caption when asked", () => {
    const { rerender } = render(<RadialMap classes={classes} ariaLabel="m" />);
    expect(screen.queryByText("Illustrative example, not scan data")).toBeNull();
    rerender(<RadialMap classes={classes} ariaLabel="m" illustrative />);
    expect(screen.getByText("Illustrative example, not scan data")).toBeInTheDocument();
  });
  it("draws chords only between known classes", () => {
    const { container } = render(
      <RadialMap classes={classes} ariaLabel="m" links={[{ from: "xss", to: "hdr", weight: 1 }, { from: "xss", to: "zzz" }]} />,
    );
    expect(container.querySelectorAll(".rad-chord")).toHaveLength(1);
  });
});

const fd = (o: Partial<Finding>): Finding =>
  ({
    id: "f",
    severity: "high",
    status: "suspected",
    risk_score: null,
    confidence: 1,
    asset_identifier: "http://a/",
    assessment_id: "as1",
    title: "XSS: reflected",
    source: "scan",
    last_seen: "2026-01-01T00:00:00Z",
    ...o,
  }) as Finding;

describe("buildMap", () => {
  const fs = [
    fd({ id: "1", title: "XSS: a", risk_score: 8 }),
    fd({ id: "2", title: "SQLi: b", asset_identifier: "http://a/" }),
    fd({ id: "3", title: "Header: c", asset_identifier: "http://b/" }),
    fd({ id: "4", title: "Header: d", asset_identifier: "http://b/", risk_score: 2 }),
  ];
  it("groups by title prefix, scales strips relative to the max with a minimum, and chords shared assets", () => {
    const { classes: cs, links, sharedBy } = buildMap(fs, "findings");
    expect(cs.map((c) => [c.id, c.count])).toEqual([["Header", 2], ["SQLi", 1], ["XSS", 1]]);
    expect(cs[2].strips[0].value).toBeCloseTo(1);
    expect(Math.min(...cs.flatMap((c) => c.strips.map((s) => s.value)))).toBeGreaterThanOrEqual(MIN_STRIP);
    expect(sharedBy).toBe("asset");
    expect(links.some((l) => l.from === "SQLi" && l.to === "XSS")).toBe(true);
    expect(links.every((l) => (l.weight ?? 0) >= 0.25)).toBe(true);
  });
  it("falls back to the text after the colon when one prefix covers everything", () => {
    const same = ["X-Frame-Options", "Strict-Transport-Security", "CSP"].map((n, i) =>
      fd({ id: String(i), title: `Missing security header: ${n}` }),
    );
    expect(buildMap(same, "findings").classes.map((c) => c.id).sort()).toEqual(["CSP", "Strict-Transport-Security", "X-Frame-Options"]);
  });
  it("caps at 10 sectors with an Other tail", () => {
    const many = Array.from({ length: 15 }, (_, i) => fd({ id: String(i), title: `C${i}: x` }));
    const cs = buildMap(many, "findings").classes;
    expect(cs).toHaveLength(10);
    expect(cs[9].id).toBe("Other");
  });
  it("assets mode falls back to severity when there is a single asset", () => {
    const one = ["low", "high", "critical"].map((s, i) => fd({ id: String(i), severity: s as Finding["severity"] }));
    expect(buildMap(one, "assets").classes).toHaveLength(3);
  });
  it("falls back to shared assessments for chords, else draws none", () => {
    const base = ["A", "B", "C"].map((n, i) => fd({ id: String(i), title: `${n}: x`, asset_identifier: `http://${n}/`, assessment_id: "as1" }));
    const r = buildMap(base, "findings");
    expect(r.sharedBy).toBe("assessment");
    expect(r.links.length).toBeGreaterThan(0);
    const none = base.map((f, i) => ({ ...f, assessment_id: `as${i}` }));
    expect(buildMap(none, "findings").links).toEqual([]);
    expect(buildMap(none, "findings").sharedBy).toBe("");
  });
  it("never lets an unscored finding's severity outdraw a real risk score", () => {
    const mixed = [
      fd({ id: "1", title: "A: x", severity: "critical", risk_score: null }),
      fd({ id: "2", title: "B: x", severity: "low", risk_score: 9.5 }),
      fd({ id: "3", title: "C: x", severity: "low", risk_score: 4 }),
    ];
    const v = (id: string) => buildMap(mixed, "findings").classes.find((c) => c.id === id)!.strips[0].value;
    expect(v("A")).toBe(MIN_STRIP);
    expect(v("B")).toBeCloseTo(1);
    expect(v("C")).toBeLessThan(v("B"));
    expect(v("C")).toBeGreaterThan(v("A"));
  });
  it("assets mode with no shared class or assessment draws no chords", () => {
    const sep = ["A", "B", "C"].map((n, i) =>
      fd({ id: String(i), title: `T${i}: x`, asset_identifier: `http://${n}/`, assessment_id: `as${i}` }),
    );
    expect(buildMap(sep, "assets").links).toEqual([]);
  });
  it("is empty without findings", () => {
    expect(buildMap([], "findings").classes).toEqual([]);
  });
});

describe("Overview map", () => {
  it("renders the map from stored findings and lists a sector's findings on select", async () => {
    const json = (b: unknown) => new Response(JSON.stringify(b), { status: 200, headers: { "Content-Type": "application/json" } });
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        const p = url.replace("/api/v1", "");
        if (p === "/overview")
          return json({
            targets: 1,
            assessments_by_status: {},
            findings_by_severity: { high: 2 },
            findings_by_status: { suspected: 2 },
            recent_assessments: [],
          });
        if (p === "/system/status")
          return json({ environment: "d", llm: { enabled: false, provider: null, model: null }, allow_private_targets: false, allow_self_approval: false, session_ttl_minutes: 1 });
        if (p === "/findings") return json([fd({ id: "1", title: "XSS: a" }), fd({ id: "2", title: "XSS: b" }), fd({ id: "3", title: "SQLi: c" }), fd({ id: "4", title: "CSRF: d" })]);
        if (p === "/assessments") return json([]);
        if (p === "/targets") return json([{ id: "t1", name: "Lab" }]);
        return new Response("{}", { status: 404 });
      }),
    );
    render(
      <MemoryRouter>
        <OverviewPage />
      </MemoryRouter>,
    );
    const sector = await screen.findByRole("button", { name: "XSS, 2 items" });
    expect(screen.getByText(/4 findings across 1 asset\./)).toBeInTheDocument();
    fireEvent.click(sector);
    expect(await screen.findByRole("link", { name: "XSS: a" })).toHaveAttribute("href", "/findings/1");
  });
});
