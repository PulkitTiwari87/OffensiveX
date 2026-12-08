import { useState, type CSSProperties, type KeyboardEvent } from "react";
import "./radial.css";

export type RadialTone = "critical" | "high" | "medium" | "low" | "info" | "ok";
export interface RadialStrip {
  value: number; // 0..1 length
  tone?: RadialTone;
  label?: string;
}
export interface RadialClass {
  id: string;
  label: string;
  count: number;
  strips: RadialStrip[];
}
export interface RadialLink {
  from: string;
  to: string;
  weight?: number; // 0..1
  dashed?: boolean;
}
export interface RadialSatellite {
  id: string;
  label: string;
  side?: "left" | "right";
}
export interface RadialMapProps {
  classes: RadialClass[];
  links?: RadialLink[];
  satellites?: RadialSatellite[];
  centerLabel?: string;
  centerValue?: string | number;
  ariaLabel: string;
  selectedId?: string | null;
  onSelect?: (id: string | null) => void;
  illustrative?: boolean;
  emptyMessage?: string;
  className?: string;
}

const C = 500;
const R_BASE = 330; // strips start here and grow inward
const R_MAX_LEN = 100;
const R_INNER = 222; // inner hairline ring
const R_ANCHOR = 208;
const R_TICKS = 352;
const R_LABEL = 384;
const VB_Y = 60;
const VB_H = 880;
const GAP = 2; // degrees between sectors
const MIN_ANGLE = 8;

const rad = (deg: number) => ((deg - 90) * Math.PI) / 180;
const pt = (r: number, deg: number) => [C + r * Math.cos(rad(deg)), C + r * Math.sin(rad(deg))] as const;
const f = (n: number) => n.toFixed(2);

/** Sector angles sized by count, with a floor so tiny classes stay visible. */
export function sectorAngles(counts: number[]): { start: number; end: number }[] {
  const n = counts.length;
  if (n === 0) return [];
  const avail = 360 - n * GAP;
  const min = Math.min(MIN_ANGLE, avail / n / 2);
  const rest = avail - n * min;
  const total = counts.reduce((a, b) => a + Math.max(0, b), 0) || 1;
  let at = GAP / 2;
  return counts.map((c) => {
    const size = min + (Math.max(0, c) / total) * rest;
    const s = { start: at, end: at + size };
    at += size + GAP;
    return s;
  });
}

const trunc = (s: string, n = 22) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

function wedge(a0: number, a1: number, r0: number, r1: number) {
  const [x0, y0] = pt(r1, a0);
  const [x1, y1] = pt(r1, a1);
  const [x2, y2] = pt(r0, a1);
  const [x3, y3] = pt(r0, a0);
  const large = a1 - a0 > 180 ? 1 : 0;
  return `M${f(x0)} ${f(y0)}A${r1} ${r1} 0 ${large} 1 ${f(x1)} ${f(y1)}L${f(x2)} ${f(y2)}A${r0} ${r0} 0 ${large} 0 ${f(x3)} ${f(y3)}Z`;
}

export function RadialMap({
  classes,
  links = [],
  satellites = [],
  centerLabel,
  centerValue,
  ariaLabel,
  selectedId = null,
  onSelect,
  illustrative,
  emptyMessage = "Nothing to map yet.",
  className,
}: RadialMapProps) {
  const [hover, setHover] = useState<string | null>(null);
  const active = hover ?? selectedId;
  const angles = sectorAngles(classes.map((c) => c.count));
  const mid = new Map(classes.map((c, i) => [c.id, (angles[i].start + angles[i].end) / 2]));
  const choose = (id: string) => onSelect?.(selectedId === id ? null : id);
  const onKey = (id: string) => (e: KeyboardEvent) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      choose(id);
    }
  };
  const ticks = Array.from({ length: 120 }, (_, i) => i * 3);
  const sats = satellites.map((s, i) => ({ ...s, side: s.side ?? (i % 2 === 0 ? "left" : "right") }));
  // Tight to the drawn content so the ring fills the box; satellites need extra room either side.
  const vbX = sats.length ? -380 : -190;
  const vbW = sats.length ? 1760 : 1380;
  const ratio = +(vbW / VB_H).toFixed(3);

  return (
    <div
      className={`rad-wrap${className ? ` ${className}` : ""}`}
      style={{ "--rad-ratio": ratio } as CSSProperties}
      role="group"
      aria-label={ariaLabel}
    >
      <svg className="rad-svg" viewBox={`${vbX} ${VB_Y} ${vbW} ${VB_H}`} preserveAspectRatio="xMidYMid slice" focusable="false">
        <g className="rad-ticks" aria-hidden="true">
          {ticks.map((d) => {
            const [x0, y0] = pt(R_TICKS, d);
            const [x1, y1] = pt(R_TICKS + (d % 15 === 0 ? 12 : 6), d);
            return <line key={d} x1={f(x0)} y1={f(y0)} x2={f(x1)} y2={f(y1)} />;
          })}
        </g>
        <circle className="rad-ring" cx={C} cy={C} r={R_BASE + 8} aria-hidden="true" />
        <circle className="rad-ring" cx={C} cy={C} r={R_INNER} aria-hidden="true" />
        <circle className="rad-ring rad-ring-faint" cx={C} cy={C} r={R_INNER - 70} aria-hidden="true" />

        <g aria-hidden="true">
          {links.map((l, i) => {
            const a = mid.get(l.from);
            const b = mid.get(l.to);
            if (a === undefined || b === undefined || l.from === l.to) return null;
            const [ax, ay] = pt(R_ANCHOR, a);
            const [bx, by] = pt(R_ANCHOR, b);
            const mx = (ax + bx) / 2;
            const my = (ay + by) / 2;
            const cx = C + (mx - C) * 0.1;
            const cy = C + (my - C) * 0.1;
            const hot = active !== null && (active === l.from || active === l.to);
            return (
              <path
                key={`${l.from}-${l.to}-${i}`}
                className={`rad-chord${hot ? " is-hot" : active ? " is-dim" : ""}`}
                d={`M${f(ax)} ${f(ay)}Q${f(cx)} ${f(cy)} ${f(bx)} ${f(by)}`}
                strokeWidth={0.8 + (l.weight ?? 0.3) * 4}
                strokeDasharray={l.dashed ? "5 6" : undefined}
              />
            );
          })}
        </g>

        {classes.map((c, i) => {
          const { start, end } = angles[i];
          const m = (start + end) / 2;
          const strips = c.strips;
          const k = strips.length;
          const span = end - start - 1.2;
          const [ax, ay] = pt(R_ANCHOR, m);
          const [lx, ly] = pt(R_LABEL, m);
          const cos = Math.cos(rad(m));
          const anchor = cos > 0.25 ? "start" : cos < -0.25 ? "end" : "middle";
          const dy = Math.sin(rad(m)) > 0.7 ? 22 : Math.sin(rad(m)) < -0.7 ? -10 : 8;
          const cls = `rad-sector${active === c.id ? " is-active" : active ? " is-dim" : ""}${selectedId === c.id ? " is-selected" : ""}`;
          const arc = ((span * Math.PI) / 180) * R_BASE;
          const sw = Math.max(1.2, Math.min(14, (arc / Math.max(k, 1)) * 0.6));
          return (
            <g
              key={c.id}
              className={cls}
              role="button"
              tabIndex={0}
              aria-label={`${c.label}, ${c.count} item${c.count === 1 ? "" : "s"}`}
              aria-pressed={selectedId === c.id}
              onClick={() => choose(c.id)}
              onKeyDown={onKey(c.id)}
              onMouseEnter={() => setHover(c.id)}
              onMouseLeave={() => setHover(null)}
              onFocus={() => setHover(c.id)}
              onBlur={() => setHover(null)}
            >
              <path className="rad-hit" d={wedge(start, end, R_INNER, R_BASE + 8)} />
              {strips.map((s, j) => {
                const a = k === 1 ? m : start + 0.6 + (span * j) / (k - 1);
                const len = 6 + Math.max(0, Math.min(1, s.value)) * R_MAX_LEN;
                const [x0, y0] = pt(R_BASE, a);
                const [x1, y1] = pt(R_BASE - len, a);
                return (
                  <line
                    key={j}
                    className="rad-strip"
                    x1={f(x0)}
                    y1={f(y0)}
                    x2={f(x1)}
                    y2={f(y1)}
                    strokeWidth={sw}
                    style={{
                      stroke: s.tone ? `var(--${s.tone})` : undefined,
                      transformOrigin: `${f(x0)}px ${f(y0)}px`,
                      animationDelay: `${Math.min(500, (i * 40 + j * 6) % 520)}ms`,
                    }}
                  />
                );
              })}
              <circle className="rad-anchor" cx={f(ax)} cy={f(ay)} r={8} />
              <circle className="rad-anchor-dot" cx={f(ax)} cy={f(ay)} r={2.6} />
              <text className="rad-label" x={f(lx)} y={f(ly + dy)} textAnchor={anchor}>
                <title>{c.label}</title>
                {trunc(c.label)}
                <tspan className="rad-sub">{` ${c.count}`}</tspan>
              </text>
            </g>
          );
        })}

        <g aria-hidden="true">
          {sats.map((s, i) => {
            const idx = Math.floor(i / 2);
            const y = 300 + idx * 120 + (s.side === "right" ? 40 : 0);
            const x = s.side === "left" ? -250 : 1250;
            return (
              <g key={s.id} className="rad-sat">
                <title>{s.label}</title>
                <circle cx={x} cy={y} r={22} />
                <circle cx={x} cy={y} r={3} className="rad-sat-dot" />
                <text x={x} y={y + 50} textAnchor="middle" className="rad-sat-l">
                  {trunc(s.label, 18)}
                </text>
              </g>
            );
          })}
        </g>

        <g className="rad-centre" aria-hidden="true">
          {classes.length === 0 ? (
            <text x={C} y={C + 6} textAnchor="middle" className="rad-empty">
              {emptyMessage}
            </text>
          ) : (
            <>
              {centerValue !== undefined && (
                <text x={C} y={C + 20} textAnchor="middle" className="rad-value">
                  {centerValue}
                </text>
              )}
              {centerLabel && (
                <text x={C} y={C + 64} textAnchor="middle" className="rad-centre-label">
                  {centerLabel}
                </text>
              )}
            </>
          )}
        </g>
      </svg>
      {illustrative && <p className="rad-caption">Illustrative example, not scan data</p>}
      <div className="sr-only">
      <table>
        <caption>{ariaLabel}</caption>
        <thead>
          <tr>
            <th scope="col">Group</th>
            <th scope="col">Items</th>
          </tr>
        </thead>
        <tbody>
          {classes.map((c) => (
            <tr key={c.id}>
              <th scope="row">{c.label}</th>
              <td>{c.count}</td>
            </tr>
          ))}
          {classes.length === 0 && (
            <tr>
              <td colSpan={2}>{emptyMessage}</td>
            </tr>
          )}
        </tbody>
      </table>
      </div>
    </div>
  );
}
