import { useApi } from "../useApi";

type WebLog = { file: string; host: string; stored: number; skipped: number };

export function Defensive() {
  return (
    <>
      <section className="panel">
        <h2>No detections yet</h2>
        <p>This is where detection, response and coverage will appear as they are built.</p>
      </section>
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
