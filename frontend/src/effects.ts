// Feeds effects.css: tells each card where the pointer is so its spotlight and gradient border can follow it.
// Keep SELECTOR in step with the card list at the top of effects.css.
const SELECTOR = [
  ".lp .mlp-card",
  ".lp .lp-tool",
  ".lp .lp-fstep",
  ".lp .lp-decision",
  ".lp .lp-why li",
  ".lp .lp-pipe li",
  ".lp .lp-modes",
  ".lp .lp-limits",
  ".lp .mlp-panel",
  ".panel:not(.nested)",
  ".stat",
  ".login-card",
  ".auth-card",
].join(",");

export function initSpotlight(): () => void {
  let frame = 0;
  const onMove = (e: PointerEvent) => {
    if (e.pointerType === "touch") return;
    const target = e.target instanceof Element ? e.target : null;
    cancelAnimationFrame(frame);
    frame = requestAnimationFrame(() => {
      // every matching ancestor, so a stat inside a panel lights both
      for (let el = target?.closest<HTMLElement>(SELECTOR); el; el = el.parentElement?.closest<HTMLElement>(SELECTOR)) {
        const r = el.getBoundingClientRect();
        el.style.setProperty("--mx", `${e.clientX - r.left}px`);
        el.style.setProperty("--my", `${e.clientY - r.top}px`);
      }
    });
  };
  document.addEventListener("pointermove", onMove, { passive: true });
  return () => {
    cancelAnimationFrame(frame);
    document.removeEventListener("pointermove", onMove);
  };
}
