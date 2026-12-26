import { useApi } from "../useApi";

export type Log = { file: string; host: string; stored: number; skipped: number };

type AppEvent = {
  id: number;
  time: string;
  source: string;
  host: string;
  user?: string;
  app: { action: string; object?: string; result: string };
  request?: { method: string; path: string; status: number };
};

export type Run = {
  id: number;
  task: string;
  name: string;
  status: string;
  started: string;
  actions: number;
  requests: number;
  findings: number;
  warnings: string[];
};

export function AppEvents() {
  const { data, failed } = useApi<{ events: AppEvent[] }>("/api/events?kind=app&limit=50");
  const events = data?.events;
  return (
    <section className="panel">
      <h2>Application and sign-in events</h2>
      {failed && <p>The ARTEXXETRA service did not answer. Check that it is running.</p>}
      {events?.length === 0 && <p>None collected yet. Start the service with -app-log to add a log.</p>}
      {events && events.length > 0 && (
        <ul className="events" tabIndex={0} aria-label="Application and sign-in events">
          {events.map((e) => (
            <li key={e.id}>
              <p className="long">
                <b>{e.user ?? "Unknown account"}</b>: {e.app.action} {e.app.object}, {e.app.result}
              </p>
              <p className="long">
                {new Date(e.time).toLocaleString()} from <span className="mono">{e.source}</span>.{" "}
                {e.request ? (
                  <span className="mono">
                    {e.request.method} {e.request.path} {e.request.status}
                  </span>
                ) : (
                  "No matching web request."
                )}
              </p>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

type HostEvent = {
  id: number;
  time: string;
  host: string;
  activity: { type: string; program: string; parent?: string; command?: string; file?: string; name?: string; address?: string; port?: number };
};

function did({ activity: a }: HostEvent) {
  switch (a.type) {
    case "process":
      return `started by ${a.parent || "an unknown program"}: ${a.command || a.program}`;
    case "file":
      return `wrote ${a.file}`;
    case "dns":
      return `looked up ${a.name}`;
    default:
      return `connected to ${a.name ? `${a.name} (${a.address})` : a.address}${a.port ? ` port ${a.port}` : ""}`;
  }
}

export function HostEvents() {
  const { data, failed } = useApi<{ events: HostEvent[] }>("/api/events?kind=host&limit=50");
  const events = data?.events;
  return (
    <section className="panel">
      <h2>Host and outbound events</h2>
      {failed && <p>The ARTEXXETRA service did not answer. Check that it is running.</p>}
      {events?.length === 0 && <p>None collected yet. Start the service with -host-log, or have a machine send its events.</p>}
      {events && events.length > 0 && (
        <ul className="events" tabIndex={0} aria-label="Host and outbound events">
          {events.map((e) => (
            <li key={e.id}>
              <p className="long">
                <b>{e.host}</b>: <span className="mono">{e.activity.program}</span> {did(e)}
              </p>
              <p>{new Date(e.time).toLocaleString()}</p>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

export function Logs() {
  const { data: logs, failed } = useApi<Log[]>("/api/logs");
  return (
    <section className="panel">
      <h2>Logs</h2>
      {failed && <p>The ARTEXXETRA service did not answer. Check that it is running.</p>}
      {logs?.length === 0 && <p>No logs collected yet. Start the service with -web-log or -app-log to add one.</p>}
      {logs && logs.length > 0 && (
        <div className="table" tabIndex={0} role="region" aria-label="Logs">
          <table>
            <thead>
              <tr>
                <th scope="col">Host</th>
                <th scope="col">File</th>
                <th scope="col" className="number">Lines stored</th>
                <th scope="col" className="number">Lines skipped</th>
              </tr>
            </thead>
            <tbody>
              {logs.map((log) => (
                <tr key={log.file}>
                  <td>{log.host}</td>
                  <td className="mono">{log.file}</td>
                  <td className="number">{log.stored.toLocaleString()}</td>
                  <td className="number">{log.skipped.toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

export function Runs() {
  const { data: runs, failed } = useApi<Run[]>("/api/runs");
  return (
    <section className="panel">
      <h2>ARTEX runs</h2>
      {failed && <p>The ARTEXXETRA service did not answer. Check that it is running.</p>}
      {runs?.length === 0 && <p>No runs imported yet. Use artexxetra import-run to add one.</p>}
      {runs && runs.length > 0 && (
        <div className="table" tabIndex={0} role="region" aria-label="ARTEX runs">
          <table>
            <thead>
              <tr>
                <th scope="col">Task</th>
                <th scope="col">Started</th>
                <th scope="col" className="number">Actions</th>
                <th scope="col" className="number">Requests</th>
                <th scope="col" className="number">Findings</th>
              </tr>
            </thead>
            <tbody>
              {runs.map((run) => (
                <tr key={run.id}>
                  <td className="long">
                    {run.task}. {run.name}
                    {run.warnings.map((warning) => (
                      <p key={warning}>{warning}</p>
                    ))}
                  </td>
                  <td>{new Date(run.started).toLocaleString()}</td>
                  <td className="number">{run.actions.toLocaleString()}</td>
                  <td className="number">{run.requests.toLocaleString()}</td>
                  <td className="number">{run.findings.toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
