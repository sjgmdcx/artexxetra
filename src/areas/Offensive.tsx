import { useEffect, useState } from "react";

type OffensiveStatus = {
  state: "not_configured" | "reachable" | "unreachable";
  release: string;
  url?: string;
};

const messages: Record<OffensiveStatus["state"], string> = {
  not_configured: "Not connected. Start ARTEX separately, then set its address.",
  reachable: "Running",
  unreachable: "Not responding. Check that ARTEX is running.",
};

export function Offensive() {
  const [status, setStatus] = useState<OffensiveStatus>();
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    const request = new AbortController();
    fetch("/api/status", { signal: request.signal })
      .then((response) => {
        if (!response.ok) throw new Error(`Status request returned ${response.status}`);
        return response.json();
      })
      .then((body: { offensive: OffensiveStatus }) => setStatus(body.offensive))
      .catch(() => {
        if (!request.signal.aborted) setFailed(true);
      });
    return () => request.abort();
  }, []);

  return (
    <>
      <h1>Offensive</h1>
      <section className="panel" aria-live="polite">
        <h2>ARTEX</h2>
        {failed && <p>The ARTEXXETRA service did not answer. Check that it is running, then reload.</p>}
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
    </>
  );
}
