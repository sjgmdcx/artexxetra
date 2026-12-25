import { type FormEvent, useState } from "react";
import { post } from "../api";
import { Glyph, type Outcome, outcomeNames } from "../outcomes";
import { useApi } from "../useApi";

type LabResult = { id: number; technique: string; outcome: Outcome; task: string; name: string; ran: string; note: string };
type Technique = { id: string; name: string; rules: string[]; results: LabResult[] };
type Data = { version: string; techniques: Technique[] };
type Run = { id: number; task: string; name: string; started: string };

const outcomes: Outcome[] = ["blocked", "detected", "logged", "missed"];

export function Coverage() {
  const { data, failed, reload } = useApi<Data>("/api/coverage");
  const tested = data?.techniques.filter((t) => t.results.length > 0).length ?? 0;

  return (
    <>
      <h1>{data ? `${tested} of ${data.techniques.length} techniques tested` : "Coverage"}</h1>
      <p className="muted">Results come from lab runs that a person records. A rule on its own proves nothing.</p>
      {failed && <p>The ARTEXXETRA service did not answer. Check that it is running.</p>}
      {data && (
        <>
          <section className="panel">
            <h2>Techniques</h2>
            <div className="table" tabIndex={0} role="region" aria-label="Techniques">
              <table>
                <thead>
                  <tr>
                    <th scope="col">Technique</th>
                    <th scope="col">Latest result</th>
                    <th scope="col">Rules that are on</th>
                  </tr>
                </thead>
                <tbody>
                  {data.techniques.map((t) => (
                    <Row key={t.id} technique={t} onChange={reload} />
                  ))}
                </tbody>
              </table>
            </div>
            <p>Names from MITRE ATT&CK {data.version}.</p>
          </section>
          <Record techniques={data.techniques} onSaved={reload} />
        </>
      )}
    </>
  );
}

function Row({ technique, onChange }: { technique: Technique; onChange: () => void }) {
  const [latest, ...earlier] = technique.results;
  const [problem, setProblem] = useState("");

  const remove = (id: number) => {
    post(`/api/coverage/${id}/remove`, {})
      .then(onChange)
      .catch((error: Error) => setProblem(error.message));
  };

  return (
    <tr>
      <td className="long">
        <a href={`https://attack.mitre.org/techniques/${technique.id.replace(".", "/")}/`} target="_blank" rel="noreferrer">
          {technique.id}
        </a>{" "}
        {technique.name}
      </td>
      <td>
        {latest ? (
          <>
            <Mark outcome={latest.outcome} name={outcomeNames[latest.outcome]} />
            <p>
              Task {latest.task}, {new Date(latest.ran).toLocaleDateString()}
              {latest.note && `. ${latest.note}`}
            </p>
            <button type="button" className="link" onClick={() => remove(latest.id)}>
              Remove
            </button>
            {earlier.length > 0 && <p>Before: {earlier.map((r) => outcomeNames[r.outcome]).join(", ")}</p>}
          </>
        ) : (
          <Mark outcome="none" name="Not tested" />
        )}
        <p role="status">{problem}</p>
      </td>
      <td className="long muted">{technique.rules.join(", ") || "No rule"}</td>
    </tr>
  );
}

function Mark({ outcome, name }: { outcome: Outcome; name: string }) {
  return (
    <span className={outcome === "none" ? "mark muted" : "mark"}>
      <Glyph outcome={outcome} />
      {name}
    </span>
  );
}

function Record({ techniques, onSaved }: { techniques: Technique[]; onSaved: () => void }) {
  const { data: runs } = useApi<Run[]>("/api/runs");
  const [message, setMessage] = useState("");

  const save = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    post("/api/coverage", {
      technique: form.get("technique"),
      run: Number(form.get("run")),
      outcome: form.get("outcome"),
      note: form.get("note"),
    })
      .then(() => {
        setMessage("Recorded.");
        onSaved();
      })
      .catch((error: Error) => setMessage(error.message));
  };

  return (
    <section className="panel">
      <h2>Record a lab result</h2>
      {runs?.length === 0 && <p>Import a lab run first, with artexxetra import-run.</p>}
      {runs && runs.length > 0 && (
        <form className="form" onSubmit={save}>
          <label className="field">
            Lab run
            <select name="run">
              {runs.map((run) => (
                <option key={run.id} value={run.id}>
                  Task {run.task}, {new Date(run.started).toLocaleDateString()}: {run.name.slice(0, 60)}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            Technique
            <select name="technique">
              {techniques.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.id} {t.name}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            Result
            <select name="outcome" defaultValue="" required>
              <option value="" disabled>
                Choose
              </option>
              {outcomes.map((o) => (
                <option key={o} value={o}>
                  {outcomeNames[o]}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            Note (optional)
            <input name="note" maxLength={300} />
          </label>
          <div className="row">
            <button className="button" type="submit">
              Record result
            </button>
          </div>
        </form>
      )}
      <p role="status">{message}</p>
    </section>
  );
}
