// The outcome marks. An attack is a peak and our answer is its reflection.

export type Outcome = "blocked" | "detected" | "logged" | "missed" | "none";

export const outcomeNames: Record<Outcome, string> = {
  blocked: "Blocked",
  detected: "Detected",
  logged: "Logged only",
  missed: "Missed",
  none: "Not compared",
};

const up = "M23 6H37L62 68H46.5L30 27 13.5 68H-2Z";
const down = "M23 144H37L62 82H46.5L30 123 13.5 82H-2Z";
const outline = "M24.5 142H35.5L59 84H47.5L30 127 12.5 84H1Z";

export function Glyph({ outcome }: { outcome: Outcome }) {
  return (
    <svg className="glyph" viewBox="-2 0 64 150" aria-hidden="true">
      {outcome === "none" ? (
        <path d={up} fill="none" stroke="var(--muted-foreground)" strokeWidth="3.4" strokeDasharray="9 8" />
      ) : (
        <path d={up} fill="var(--brand-red)" />
      )}
      {(outcome === "blocked" || outcome === "detected") && <path d={down} fill="var(--brand-blue)" />}
      {outcome === "logged" && <path d={outline} fill="none" stroke="var(--brand-blue)" strokeWidth="3.4" />}
      {outcome === "blocked" && <rect x="-2" y="70.5" width="64" height="9" fill="var(--foreground)" />}
    </svg>
  );
}
