import { useApi } from "../useApi";

type Spread = { count: number; typicalSeconds: number; longestSeconds: number };
type Health = {
  logs: { file: string; host: string; last: string; lagSeconds?: number; lines: number; unreadable: number }[];
  failing: { rule: string; since: string; error: string }[];
  detection: Spread;
  enforcement: Spread;
};

function took(seconds: number) {
  if (seconds < 1) return "under a second";
  if (seconds < 120) return `${Math.round(seconds)} seconds`;
  if (seconds < 7200) return `${Math.round(seconds / 60)} minutes`;
  return `${Math.round(seconds / 3600)} hours`;
}

const spread = (s: Spread, none: string) =>
  s.count === 0 ? none : `typically ${took(s.typicalSeconds)}, at worst ${took(s.longestSeconds)}, over ${s.count.toLocaleString()}`;

/** Whether logs still arrive, rules still run, and how long each step takes. */
export function Health() {
  const { data, failed } = useApi<Health>("/api/health");
  if (failed && !data) return <p>The ARTEXXETRA service did not answer. Check that it is running.</p>;
  if (!data) return null;
  return (
    <section className="panel">
      <h2>Health and delays</h2>
      {data.failing.map((f) => (
        <p key={f.rule} className="warning">
          The rule {f.rule} has been failing since {new Date(f.since).toLocaleString()}: {f.error}
        </p>
      ))}
      <p>Event to alert in the last day: {spread(data.detection, "no alerts raised")}.</p>
      <p>Block to applied on a machine in the last day: {spread(data.enforcement, "nothing confirmed")}.</p>
      <ul className="events">
        {data.logs.map((l) => (
          <li key={l.file}>
            <p className="long">
              <b className="mono">{l.file}</b> last arrived {new Date(l.last).toLocaleString()}
              {l.lagSeconds === undefined ? "" : `, ${took(l.lagSeconds)} after its newest event`}.
              {l.unreadable > 0 && ` ${l.unreadable.toLocaleString()} of ${l.lines.toLocaleString()} recent lines could not be read.`}
            </p>
          </li>
        ))}
      </ul>
    </section>
  );
}
