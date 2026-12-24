import { useApi } from "../useApi";

type WebLog = { file: string; host: string; stored: number; skipped: number };

type Run = {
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

export function Defensive() {
  return (
    <>
      <section className="panel">
        <h2>No detections yet</h2>
        <p>This is where detection, response and coverage will appear as they are built.</p>
      </section>
      <Runs />
      <WebLogs />
    </>
  );
}

function WebLogs() {
  const { data: logs, failed } = useApi<WebLog[]>("/api/logs");
  return (
    <section className="panel">
      <h2>Web logs</h2>
      {failed && <p>The ARTEXXETRA service did not answer. Check that it is running.</p>}
      {logs?.length === 0 && <p>No web logs collected yet. Start the service with -web-log to add one.</p>}
      {logs && logs.length > 0 && (
        <div className="table" tabIndex={0} role="region" aria-label="Web logs">
          <table>
            <thead>
              <tr>
                <th scope="col">Host</th>
                <th scope="col">File</th>
                <th scope="col" className="number">Requests stored</th>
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

function Runs() {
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
