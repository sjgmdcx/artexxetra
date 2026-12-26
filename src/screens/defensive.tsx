import { AppEvents, HostEvents, Logs, type Log } from "../areas/Activity";
import { Health } from "../areas/Health";
import { useApi } from "../useApi";

type WebEvent = { id: number; time: string; source: string; host: string; web?: { method: string; path: string; status: number } };

function WebRequests() {
  const { data, failed } = useApi<{ events: WebEvent[] }>("/api/events?kind=web&limit=50");
  const events = data?.events;
  return (
    <section className="panel">
      <h2>Web requests</h2>
      {failed && <p>The ARTEXXETRA service did not answer. Check that it is running.</p>}
      {events?.length === 0 && <p>None collected yet. Start the service with -web-log to add a log.</p>}
      {events && events.length > 0 && (
        <div className="table" tabIndex={0} role="region" aria-label="Web requests">
          <table>
            <thead>
              <tr>
                <th scope="col">Time</th>
                <th scope="col">From</th>
                <th scope="col">Site</th>
                <th scope="col">Request</th>
                <th scope="col" className="number">Status</th>
              </tr>
            </thead>
            <tbody>
              {events.map((e) => (
                <tr key={e.id}>
                  <td>{new Date(e.time).toLocaleString()}</td>
                  <td className="mono">{e.source}</td>
                  <td>{e.host}</td>
                  <td className="long mono">
                    {e.web?.method} {e.web?.path}
                  </td>
                  <td className="number">{e.web?.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

export function Requests() {
  return (
    <>
      <h1>Requests received</h1>
      <p className="muted">The latest events from your logs.</p>
      <WebRequests />
      <AppEvents />
      <HostEvents />
    </>
  );
}

export function LogSources() {
  return (
    <>
      <h1>Log sources</h1>
      <Logs />
      <Health />
    </>
  );
}

export function ProtectedAssets() {
  const { data, failed } = useApi<Log[]>("/api/logs");
  const hosts = [...new Set(data?.map((l) => l.host))].sort();
  return (
    <>
      <h1>Protected assets</h1>
      <p className="muted">Only what has a log file here is listed. Machines that send their own logs, exposure and patch state are not shown yet.</p>
      {failed && <p>The ARTEXXETRA service did not answer. Check that it is running.</p>}
      {data && hosts.length === 0 && <p>No log files have been read, so nothing is listed.</p>}
      {hosts.length > 0 && (
        <ul className="panel events">
          {hosts.map((host) => (
            <li key={host}>
              <b>{host}</b>
            </li>
          ))}
        </ul>
      )}
    </>
  );
}
