import { type FormEvent, useState } from "react";
import { post } from "../api";
import { useApi } from "../useApi";
import { Answer, type Result } from "./Hunt";

type Indicator = { kind: "address" | "domain" | "path"; value: string; sure: boolean; quote: string };
type Findings = {
  indicators: Indicator[];
  techniques: { id: string; name?: string; quote: string; rules: string[] }[];
  cves: { id: string; quote: string }[];
  hashes: number;
  behaviours: { what: string; quote: string; technique?: string; rules: string[] }[];
  model?: string;
  passed?: string;
  problem?: string;
};
type Kept = { model: boolean; reports: { name: string; indicators: number; until: string }[] };

const key = (i: Indicator) => `${i.kind} ${i.value}`;
const rulesFor = (rules: string[]) => (rules.length ? `Our rules: ${rules.join(", ")}.` : "No rule of ours names it.");

export function Reports() {
  const { data: kept, reload } = useApi<Kept>("/api/reports");
  const [text, setText] = useState("");
  const [model, setModel] = useState(false);
  const [found, setFound] = useState<Findings>();
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [name, setName] = useState("");
  const [hunted, setHunted] = useState<Result>();
  const [problem, setProblem] = useState("");
  const [done, setDone] = useState("");
  const [busy, setBusy] = useState(false);

  const run = (work: () => Promise<void>) => {
    setBusy(true);
    setProblem("");
    setDone("");
    work()
      .catch((error: Error) => setProblem(error.message))
      .finally(() => setBusy(false));
  };

  const read = (event: FormEvent) => {
    event.preventDefault();
    setFound(undefined);
    setHunted(undefined);
    run(async () => {
      const answer = await post<Findings>("/api/reports/read", { text, model });
      setFound(answer);
      setPicked(new Set(answer.indicators.filter((i) => i.sure).map(key)));
    });
  };

  const chosen = found?.indicators.filter((i) => picked.has(key(i))) ?? [];
  const keepable = chosen.filter((i) => i.kind !== "path");

  const hunt = () =>
    run(async () => {
      setHunted(undefined);
      setHunted(await post<Result>("/api/hunt", { indicators: chosen.map((i) => i.value).join("\n"), days: 30, feeds: false, marks: false }));
    });

  const keep = () =>
    run(async () => {
      await post("/api/reports", { name, indicators: keepable.map(({ kind, value }) => ({ kind, value })) });
      setDone(`Kept ${keepable.length}. They are checked against new events, and past ones, within seconds.`);
      reload();
    });

  const remove = (which: string) =>
    run(async () => {
      await post("/api/reports/remove", { name: which });
      reload();
    });

  const toggle = (i: Indicator) => {
    const next = new Set(picked);
    if (!next.delete(key(i))) next.add(key(i));
    setPicked(next);
  };

  return (
    <>
      <h1>Threat reports</h1>
      <p className="muted">Paste a report to see what it names and what our rules cover. Nothing in it is fetched or acted on.</p>
      <section className="panel">
        <form onSubmit={read}>
          <label className="field">
            The report's text
            <textarea rows={10} value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} />
          </label>
          {kept?.model && (
            <label className="check">
              <input type="checkbox" checked={model} onChange={(e) => setModel(e.target.checked)} />
              Also ask the model what the attacker does. This sends the report to it and costs money.
            </label>
          )}
          <button type="submit" className="button" disabled={busy || !text.trim()}>
            {busy ? "Working…" : "Read report"}
          </button>
        </form>
        {problem && <p role="alert">{problem}</p>}
      </section>

      {found && (
        <>
          <section className="panel">
            <h2>Indicators</h2>
            {found.indicators.length === 0 ? (
              <p>No addresses, domains or web paths were found.</p>
            ) : (
              <>
                <p className="muted">
                  Ticked ones were written so they can't be clicked, which is how authors mark hostile ones. Check the rest before you tick
                  them.
                </p>
                <ul className="events">
                  {found.indicators.map((i) => (
                    <li key={key(i)}>
                      <label className="check">
                        <input type="checkbox" checked={picked.has(key(i))} onChange={() => toggle(i)} />
                        <span className="long">
                          <code>{i.value}</code> ({i.kind})
                        </span>
                      </label>
                      <p className="long muted">{i.quote}</p>
                    </li>
                  ))}
                </ul>
                <div className="row">
                  <button type="button" className="button" onClick={hunt} disabled={busy || chosen.length === 0}>
                    Hunt the last 30 days
                  </button>
                  <label className="field">
                    Report name
                    <input value={name} onChange={(e) => setName(e.target.value)} maxLength={100} />
                  </label>
                  <button type="button" className="button quiet" onClick={keep} disabled={busy || !name.trim() || keepable.length === 0}>
                    Keep watching for these
                  </button>
                </div>
                <p className="muted">Keeping adds the addresses and domains to your threat intelligence for 90 days. Paths are only hunted.</p>
              </>
            )}
            {done && <p role="status">{done}</p>}
          </section>
          {hunted && <Answer result={hunted} />}
          <Said found={found} />
        </>
      )}

      {kept && kept.reports.length > 0 && (
        <section className="panel">
          <h2>Kept from reports</h2>
          <ul className="events">
            {kept.reports.map((r) => (
              <li key={r.name}>
                <p className="long">
                  <b>{r.name}</b>: {r.indicators} until {new Date(r.until).toLocaleDateString()}.
                </p>
                <button type="button" className="link" onClick={() => remove(r.name)} disabled={busy}>
                  Remove
                </button>
              </li>
            ))}
          </ul>
        </section>
      )}
    </>
  );
}

function Said({ found }: { found: Findings }) {
  return (
    <section className="panel">
      <h2>What the report says</h2>
      {found.problem && <p role="alert">{found.problem}</p>}
      {found.model && !found.problem && (
        <p className="muted">
          Behaviours from {found.model}
          {found.passed && `, asked because ${found.passed}`}. Each quote is in the report; the description is the model's.
        </p>
      )}
      <ul className="events">
        {found.behaviours.map((b) => (
          <li key={b.quote}>
            <p className="long">
              <b>{b.what}</b> {b.technique}
            </p>
            <p className="long muted">{b.quote}</p>
            {b.technique && <p className="long">{rulesFor(b.rules)}</p>}
          </li>
        ))}
        {found.techniques.map((t) => (
          <li key={t.id}>
            <p className="long">
              <b>{t.id}</b> {t.name}
            </p>
            <p className="long muted">{t.quote}</p>
            <p className="long">{rulesFor(t.rules)}</p>
          </li>
        ))}
        {found.cves.map((c) => (
          <li key={c.id}>
            <p className="long">
              <b>{c.id}</b>
            </p>
            <p className="long muted">{c.quote}</p>
          </li>
        ))}
      </ul>
      {found.behaviours.length + found.techniques.length + found.cves.length === 0 && <p>No techniques or CVE numbers are named.</p>}
      {found.hashes > 0 && <p>It also lists {found.hashes} file hashes, which our logs don't hold.</p>}
    </section>
  );
}
