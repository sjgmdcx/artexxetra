import { type FormEvent, useEffect, useState } from "react";
import { post } from "../api";
import { Runs, type Run } from "../areas/Activity";
import { useSession } from "../shell/session";
import { useApi } from "../useApi";

type Status = { offensive: { state: "not_configured" | "reachable" | "unreachable"; release: string; url?: string; runs: boolean } };

const messages: Record<Status["offensive"]["state"], string> = {
  not_configured: "Not connected. Start ARTEX separately, then set its address.",
  reachable: "Running",
  unreachable: "Not responding. Check that ARTEX is running.",
};

const silent = "The ARTEXXETRA service did not answer. Check that it is running.";

function Engine() {
  const { data, failed } = useApi<Status>("/api/status");
  const status = data?.offensive;
  return (
    <section className="panel" aria-live="polite">
      <h2>ARTEX</h2>
      {failed && <p>{silent}</p>}
      {!failed && !status && <p>Checking ARTEX</p>}
      {status && (
        <>
          <dl>
            <dt>Status</dt>
            <dd>{messages[status.state]}</dd>
            <dt>Approved release</dt>
            <dd className="mono">{status.release}</dd>
          </dl>
          {status.url && (
            <a className="button" href={status.url} target="_blank" rel="noreferrer">
              Open ARTEX
            </a>
          )}
        </>
      )}
    </section>
  );
}

export function Dashboard() {
  return (
    <>
      <h1>Dashboard</h1>
      <p className="muted">Live view and approvals are not connected yet. Run figures come from runs imported after the fact.</p>
      <Engine />
      <Runs />
    </>
  );
}

type ArtexRun = { task: string; name: string; targets: string[]; started: string; limit: string; state: string; message: string };

const runStates: Record<string, string> = {
  starting: "Starting",
  running: "Running",
  stopping: "Stopping",
  imported: "Imported",
  failed: "Needs attention",
};

/** Starts an ARTEX task. ARTEX is told to act on the listed targets only, and to ask before anything else. */
function StartRun({ onChange }: { onChange: () => void }) {
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const targets = String(form.get("targets") ?? "")
      .split(/[\s,]+/)
      .map((t) => t.trim())
      .filter(Boolean);
    setBusy(true);
    setMessage("");
    post("/api/artex/runs", {
      name: form.get("name"),
      goal: form.get("goal"),
      targets,
      minutes: Number(form.get("minutes")),
    })
      .then(() => {
        setMessage("Started. It appears in the list below.");
        event.currentTarget.reset();
        onChange();
      })
      .catch((error: Error) => setMessage(error.message))
      .finally(() => setBusy(false));
  };
  return (
    <section className="panel">
      <h2>Start a run</h2>
      <form onSubmit={submit}>
        <label className="field">
          Name
          <input name="name" maxLength={120} placeholder="Lab shop, Tuesday check" />
        </label>
        <label className="field">
          What the run should do
          <textarea name="goal" rows={3} minLength={10} maxLength={4000} required placeholder="Check the login page of the lab shop for weak passwords." />
        </label>
        <label className="field">
          Targets, one per line or separated by spaces
          <textarea name="targets" rows={3} required placeholder={"10.20.0.15\nshop.lab.example"} />
        </label>
        <label className="field">
          Time limit, in minutes
          <input name="minutes" type="number" min={1} max={240} defaultValue={60} required />
        </label>
        <button className="button" type="submit" disabled={busy}>
          Start run
        </button>
      </form>
      <p role="status">{message}</p>
    </section>
  );
}

/** The runs this service started. Stop pauses one, and it is imported when ARTEX has paused it. */
function RunList({ runs, failed, canStop, onChange }: { runs?: ArtexRun[]; failed: boolean; canStop: boolean; onChange: () => void }) {
  const [message, setMessage] = useState("");
  const stop = (task: string) => {
    setMessage("");
    post(`/api/artex/runs/${task}/stop`, {})
      .then(() => onChange())
      .catch((error: Error) => setMessage(error.message));
  };
  if (failed) return <p>{silent}</p>;
  if (!runs || runs.length === 0) return <p className="muted">No runs started from here yet.</p>;
  return (
    <div className="panel table" tabIndex={0} role="region" aria-label="Runs started from here">
      <table>
        <thead>
          <tr>
            <th scope="col">Run</th>
            <th scope="col">Targets</th>
            <th scope="col">State</th>
            <th scope="col">Limit</th>
            <th scope="col" />
          </tr>
        </thead>
        <tbody>
          {runs.map((r) => (
            <tr key={r.task || r.started}>
              <td className="long">
                {r.name} {r.task && <span className="mono">#{r.task}</span>}
                {r.message && <span className="muted"> {r.message}</span>}
              </td>
              <td className="long mono">{r.targets.join(", ")}</td>
              <td>{runStates[r.state] ?? r.state}</td>
              <td>{new Date(r.limit).toLocaleTimeString()}</td>
              <td>
                {canStop && r.state === "running" && r.task && (
                  <button type="button" className="button quiet" onClick={() => stop(r.task)}>
                    Stop
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <p role="status">{message}</p>
    </div>
  );
}

export function Tasks() {
  const { data: status } = useApi<Status>("/api/status");
  const enabled = status?.offensive.runs ?? false;
  const { data: me } = useSession();
  const canStart = me?.permissions.includes("runs:start") ?? false;
  const canStop = me?.permissions.includes("runs:stop") ?? false;
  const { data: runs, failed, reload } = useApi<ArtexRun[]>("/api/artex/runs");
  return (
    <>
      <h1>Tasks</h1>
      <p className="muted">
        {enabled
          ? "Each run starts with Turbo off and the target gate on, so ARTEX acts only on the targets named here. Approval requests are answered in ARTEX for now."
          : "Runs can't be started from here. The service must be started with -artex-runs, which also needs ARTEX's address and access token."}
      </p>
      <Engine />
      {enabled && canStart && <StartRun onChange={reload} />}
      {enabled && <RunList runs={runs} failed={failed} canStop={canStop} onChange={reload} />}
      <Runs />
    </>
  );
}

type Fix = { run: string; finding: string; name: string; severity: string; tested: string; fix: string };

export function Findings() {
  const { data, failed } = useApi<Fix[]>("/api/fixes");
  return (
    <>
      <h1>Findings</h1>
      <p className="muted">Only findings that ARTEX has retested appear here. A run's full list is in ARTEX.</p>
      {failed && <p>{silent}</p>}
      {data?.length === 0 && <p>No retested findings have been imported.</p>}
      {data && data.length > 0 && (
        <div className="panel table" tabIndex={0} role="region" aria-label="Retested findings">
          <table>
            <thead>
              <tr>
                <th scope="col">Finding</th>
                <th scope="col">Severity</th>
                <th scope="col">Run</th>
                <th scope="col">Retest</th>
              </tr>
            </thead>
            <tbody>
              {data.map((f, i) => (
                <tr key={i}>
                  <td className="long">{f.name || f.finding}</td>
                  <td>{f.severity}</td>
                  <td className="long">{f.run}</td>
                  <td>
                    <a href="/defensive/fixes">{f.fix === "fixed" ? "Fixed" : f.fix === "reproduced" ? "Still works" : "Fix not confirmed"}</a>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

type Step = { seq: number; time: string; tool: string; summary: string; worker: string; requests: number; sent: string[] };

/** Picks an imported run and hands its steps to the page. */
function RunSteps({ title, note, children }: { title: string; note: string; children: (steps: Step[]) => React.ReactNode }) {
  const { data: runs, failed } = useApi<Run[]>("/api/runs");
  const [chosen, setChosen] = useState<number>();
  const run = runs?.find((r) => r.id === chosen) ?? runs?.[0];
  return (
    <>
      <h1>{title}</h1>
      <p className="muted">{note}</p>
      {failed && <p>{silent}</p>}
      {runs?.length === 0 && (
        <p>
          No runs imported yet. Use <code>artexxetra import-run</code> to add one.
        </p>
      )}
      {run && (
        <>
          <label className="field">
            Run
            <select value={run.id} onChange={(e) => setChosen(Number(e.target.value))}>
              {runs!.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.task}. {r.name.slice(0, 60)}
                </option>
              ))}
            </select>
          </label>
          <Steps key={run.id} id={run.id}>
            {children}
          </Steps>
        </>
      )}
    </>
  );
}

function Steps({ id, children }: { id: number; children: (steps: Step[]) => React.ReactNode }) {
  const { data, failed } = useApi<{ steps: Step[] }>(`/api/runs/${id}/replay`);
  // Reading a long run takes a moment, so say so rather than show an empty table.
  const [slow, setSlow] = useState(false);
  useEffect(() => {
    const timer = setTimeout(() => setSlow(true), 300);
    return () => clearTimeout(timer);
  }, []);
  if (data) return <>{children(data.steps)}</>;
  return <p>{failed ? silent : slow ? "Reading the run" : ""}</p>;
}

export function ToolExecution() {
  return (
    <RunSteps title="Tool execution" note="The commands in an imported run.">
      {(steps) => {
        const ran = steps.filter((s) => s.tool);
        if (ran.length === 0) return <p>This run has no recorded commands.</p>;
        return (
          <div className="panel table" tabIndex={0} role="region" aria-label="Commands">
            <table>
              <thead>
                <tr>
                  <th scope="col">Time</th>
                  <th scope="col">Agent</th>
                  <th scope="col">Tool</th>
                  <th scope="col">What it did</th>
                  <th scope="col" className="number">Requests</th>
                </tr>
              </thead>
              <tbody>
                {ran.map((s, i) => (
                  <tr key={i}>
                    <td>{new Date(s.time).toLocaleTimeString()}</td>
                    <td>{s.worker}</td>
                    <td>{s.tool}</td>
                    <td className="long mono">{s.summary}</td>
                    <td className="number">{s.requests.toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        );
      }}
    </RunSteps>
  );
}

export function Traffic() {
  return (
    <RunSteps title="Traffic" note="A sample of the requests each step of an imported run sent. ARTEX holds the full record.">
      {(steps) => {
        const sent = steps.filter((s) => s.sent?.length);
        if (sent.length === 0) return <p>This run has no recorded requests.</p>;
        return sent.map((s, i) => (
          <section className="panel" key={i}>
            <p>
              <b>{new Date(s.time).toLocaleTimeString()}</b> {s.worker} {s.tool}. {s.requests.toLocaleString()} requests.
            </p>
            <pre className="lines">{s.sent.join("\n")}</pre>
          </section>
        ));
      }}
    </RunSteps>
  );
}
