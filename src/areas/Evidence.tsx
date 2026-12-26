import { useState } from "react";
import { post } from "../api";
import { useApi } from "../useApi";

type Row = Record<string, string>;

type Evidence = {
  id: number;
  machine: string;
  asked: string;
  collected?: string;
  paths: string[];
  found?: { processes: Row[]; sockets: Row[]; files: Row[] };
};

/** What a machine reported about itself for one alert. */
export function HostEvidence({ alert, machine }: { alert: number; machine: string }) {
  const [open, setOpen] = useState(false);
  return (
    <details onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>Host evidence from {machine}</summary>
      {open && <Collected alert={alert} machine={machine} />}
    </details>
  );
}

function Collected({ alert, machine }: { alert: number; machine: string }) {
  const { data, failed, reload } = useApi<Evidence[]>(`/api/alerts/${alert}/evidence`);
  const [problem, setProblem] = useState("");
  const mine = data?.filter((e) => e.machine === machine) ?? [];
  const latest = mine.find((e) => e.collected);
  const waiting = mine.some((e) => !e.collected);
  const found = latest?.found;

  const ask = () => {
    setProblem("");
    post(`/api/alerts/${alert}/evidence`, { machine })
      .then(reload)
      .catch((error: Error) => setProblem(error.message));
  };

  return (
    <>
      {failed && <p>The ARTEXXETRA service did not answer.</p>}
      {data && waiting && (
        <p className="muted">Waiting for {machine} to answer. It does so if scripts/collect-evidence.sh runs there.</p>
      )}
      {data && mine.length === 0 && (
        <p className="muted">Nothing collected yet. A machine running scripts/collect-evidence.sh is asked about new alerts by itself.</p>
      )}
      {latest?.collected && found && (
        <>
          <p>Collected {new Date(latest.collected).toLocaleString()}. It shows the machine then, not when the alert fired.</p>
          <Table
            name="Files named by the alert"
            rows={found.files}
            columns={[["path", "Path"], ["size", "Bytes"], ["uid", "Owner"], ["mode", "Mode"], ["sha256", "SHA-256"]]}
          />
          {latest.paths.length > found.files.length && (
            <p className="muted long">
              Not there when collected: {latest.paths.filter((p) => !found.files.some((f) => f.path === p)).join("  ")}
            </p>
          )}
          <Table
            name="Connections and listening ports"
            rows={found.sockets}
            columns={[["pid", "PID"], ["protocol", "Protocol"], ["local_address", "Local"], ["local_port", "Port"], ["remote_address", "Remote"], ["remote_port", "Port"], ["state", "State"]]}
          />
          <Table
            name="Processes"
            rows={found.processes}
            columns={[["pid", "PID"], ["parent", "Parent"], ["uid", "User"], ["path", "Program"], ["cmdline", "Command"], ["on_disk", "On disk"]]}
          />
        </>
      )}
      {data && !waiting && (
        <div className="row">
          <button className="button quiet" type="button" onClick={ask}>
            Collect again
          </button>
        </div>
      )}
      <p role="status">{problem}</p>
    </>
  );
}

function Table({ name, rows, columns }: { name: string; rows: Row[]; columns: [string, string][] }) {
  return (
    <details>
      <summary>
        {name} ({rows.length.toLocaleString()})
      </summary>
      <div className="table scrolls" tabIndex={0} role="region" aria-label={name}>
        <table>
          <thead>
            <tr>
              {columns.map(([key, title]) => (
                <th key={key} scope="col">
                  {title}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.slice(0, 500).map((row, i) => (
              <tr key={i}>
                {columns.map(([key]) => (
                  <td key={key} className={["path", "cmdline", "sha256"].includes(key) ? "mono long" : "mono"}>
                    {row[key]}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {rows.length > 500 && <p className="muted">The first 500 are shown.</p>}
    </details>
  );
}
