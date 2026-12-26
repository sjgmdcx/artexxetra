import { useApi } from "../useApi";

type Entry = { id: number; at: string; actor: string; action: string; subject: string; detail?: string };
type Record = { count: number; head: string; problem?: string; latest: Entry[] };

/** Who or what did each thing, and whether the record still adds up. */
export function Trail() {
  const { data, failed } = useApi<Record>("/api/trail");
  return (
    <>
      <h1>Logs</h1>
      <p className="muted">
        Blocks, containments, approvals and setting changes, with what did each. Nobody signs in yet, so the console can't say which person.
      </p>
      {failed && !data && <p>The ARTEXXETRA service did not answer. Check that it is running.</p>}
      {data && (
        <section className="panel">
          <h2>{data.problem ? "The record has been altered" : data.count === 0 ? "Nothing recorded yet" : "Every entry is as recorded"}</h2>
          {data.problem && <p className="warning">{data.problem}</p>}
          {data.count > 0 && (
            <p className="long">
              Note this to check later that nothing was cut off the end: <span className="mono">{`${data.count}:${data.head}`}</span>
            </p>
          )}
          <ul className="events">
            {data.latest.map((e) => (
              <li key={e.id}>
                <p className="long">
                  <b>{e.action}</b> <span className="mono">{e.subject}</span>. {e.detail}
                </p>
                <p className="muted">
                  {new Date(e.at).toLocaleString()} by {e.actor}
                </p>
              </li>
            ))}
          </ul>
        </section>
      )}
    </>
  );
}
