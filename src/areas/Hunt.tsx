import { type FormEvent, useState } from "react";
import { post } from "../api";

type Verdict = "impacted" | "suspected" | "no evidence" | "not enough data";
type Hit = {
  kind: string;
  value: string;
  feed?: string;
  level: Verdict;
  why: string;
  first: string;
  last: string;
  events: number;
  sources?: string[];
  machines?: string[];
  sites?: string[];
  accounts?: string[];
  examples: string[];
};
export type Result = { verdict: Verdict; searched: number; looked: number; hits: Hit[]; gaps: string[] };

const headings: Record<Verdict, string> = {
  impacted: "Impacted",
  suspected: "Suspected",
  "no evidence": "No evidence of impact",
  "not enough data": "Not enough data to say",
};

const meanings: Record<Verdict, string> = {
  impacted: "Something shows it got in, or one of your machines reached it. Treat it as an incident.",
  suspected: "It is in your logs, and nothing here shows that it got anywhere.",
  "no evidence": "Not found, in logs that could have shown it. That is not proof that nothing happened.",
  "not enough data": "Not found, but your logs could have missed it. This is not an all clear.",
};

export function Hunt() {
  const [indicators, setIndicators] = useState("");
  const [days, setDays] = useState(30);
  const [feeds, setFeeds] = useState(true);
  const [marks, setMarks] = useState(true);
  const [result, setResult] = useState<Result>();
  const [problem, setProblem] = useState("");
  const [busy, setBusy] = useState(false);

  const search = (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setProblem("");
    setResult(undefined);
    post<Result>("/api/hunt", { indicators, days, feeds, marks })
      .then(setResult)
      .catch((error: Error) => setProblem(error.message))
      .finally(() => setBusy(false));
  };

  return (
    <>
      <h1>Hunt</h1>
      <p className="muted">Search everything stored for signs of an attacker, and see what the logs could not show.</p>
      <section className="panel">
        <form onSubmit={search}>
          <label className="field">
            Addresses, domains, paths starting with / or agent: and a name, one to a line
            <textarea rows={6} value={indicators} onChange={(e) => setIndicators(e.target.value)} spellCheck={false} />
          </label>
          <label className="check">
            <input type="checkbox" checked={feeds} onChange={(e) => setFeeds(e.target.checked)} />
            Also your threat intelligence
          </label>
          <label className="check">
            <input type="checkbox" checked={marks} onChange={(e) => setMarks(e.target.checked)} />
            Also names known from ARTEX
          </label>
          <div className="row">
            <label className="field">
              Days back
              <input type="number" min={1} max={3650} value={days} onChange={(e) => setDays(Number(e.target.value))} />
            </label>
            <button type="submit" className="button" disabled={busy}>
              {busy ? "Searching…" : "Search"}
            </button>
          </div>
        </form>
        {problem && <p role="alert">{problem}</p>}
      </section>
      {result && <Answer result={result} />}
    </>
  );
}

export function Answer({ result }: { result: Result }) {
  return (
    <>
      <section className="panel" role="status">
        <h2>{headings[result.verdict]}</h2>
        <p>{meanings[result.verdict]}</p>
        <p className="muted">
          Searched {result.searched.toLocaleString()} events for {result.looked.toLocaleString()} indicators.
        </p>
        {result.gaps.length > 0 && (
          <>
            <h3>What the logs could not show</h3>
            <ul>
              {result.gaps.map((gap) => (
                <li key={gap}>{gap}</li>
              ))}
            </ul>
          </>
        )}
      </section>
      {result.hits.length > 0 && (
        <section className="panel">
          <h2>Found</h2>
          <ul className="events">
            {result.hits.map((hit) => (
              <Found key={`${hit.kind} ${hit.value} ${hit.level} ${hit.why}`} hit={hit} />
            ))}
          </ul>
        </section>
      )}
    </>
  );
}

function Found({ hit }: { hit: Hit }) {
  const lists: [string, string[] | undefined][] = [
    ["From", hit.sources],
    ["Sites", hit.sites],
    ["Machines", hit.machines],
    ["Accounts", hit.accounts],
  ];
  return (
    <li>
      <p className="long">
        <b>{hit.value}</b>: {headings[hit.level].toLowerCase()}, {hit.why}.
      </p>
      <p className="long muted">
        {hit.events.toLocaleString()} {hit.events === 1 ? "event" : "events"}, {new Date(hit.first).toLocaleString()} to{" "}
        {new Date(hit.last).toLocaleString()}.{hit.feed && ` Listed by ${hit.feed}.`}
      </p>
      {lists.map(([name, values]) =>
        values ? (
          <p className="long" key={name}>
            {name}: {values.join(", ")}
          </p>
        ) : null,
      )}
      {hit.examples.map((example) => (
        <p className="long" key={example}>
          <code>{example}</code>
        </p>
      ))}
    </li>
  );
}
