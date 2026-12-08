/** OffensiveX mark: a scope ring (the authorized boundary) crossed by an X, with one
 *  arm leaving through a gap in the ring to an ember dot (the attack path).
 *  Uses currentColor for the ring and X so it follows the theme; the dot uses --accent-2. */
export function LogoMark({ size = 28, title }: { size?: number; title?: string }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 48 48"
      role={title ? "img" : undefined}
      aria-label={title}
      aria-hidden={title ? undefined : true}
      focusable="false"
      fill="none"
      className="logo-mark"
    >
      {title ? <title>{title}</title> : null}
      <circle
        cx="24"
        cy="24"
        r="18"
        stroke="currentColor"
        strokeWidth="2.25"
        strokeLinecap="round"
        strokeDasharray="95 18.1"
        transform="rotate(-16 24 24)"
        opacity="0.9"
      />
      <path d="M14.5 14.5 33.5 33.5" stroke="currentColor" strokeWidth="3.5" strokeLinecap="round" />
      <path d="M14.5 33.5 38 10" stroke="currentColor" strokeWidth="3.5" strokeLinecap="round" />
      <circle cx="39.5" cy="8.5" r="3.6" fill="var(--accent-2, #e2573a)" />
      <circle cx="39.5" cy="8.5" r="6.4" stroke="var(--accent-2, #e2573a)" strokeWidth="1" opacity="0.45" />
    </svg>
  );
}

/** Mark + spaced serif wordmark. `compact` hides the wordmark text visually but keeps it for screen readers. */
export function Logo({ size = 26, compact = false }: { size?: number; compact?: boolean }) {
  return (
    <span className="logo">
      <LogoMark size={size} />
      <span className={compact ? "sr-only" : "logo-word"}>OffensiveX</span>
    </span>
  );
}
