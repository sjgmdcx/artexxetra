import { type FormEvent, useState } from "react";
import { post } from "../api";
import { BlockSource } from "./Blocks";
import { Case, type Status } from "./Case";
import { HostEvidence } from "./Evidence";
import { useRuleNames } from "../rules";
import { useApi } from "../useApi";

type Closed = { false: number; expected: number };

export type Alert = {
  id: number;
  source: string;
  severity: "low" | "medium" | "high" | "critical";
  first: string;
  last: string;
  closed?: string;
  reason?: string;
  status: Status;
  owner?: string;
  rules: string[];
  next: string;
  test?: string;
  before: Closed;
  ruleHistory?: (Closed & { rule: string })[];
  evidence: {
    id: number;
    rule: string;
    host: string;
    first: string;
    last: string;
    requests: number;
    count: number;
    guesses: number;
    counted: string;
    examples: string[];
    found: string[];
    addresses?: string[];
    foundAs?: string;
    machine?: string;
  }[];
};

// A shape for each severity, so that it does not rest on colour.
const shapes = {
  critical: (
    <>
      <path d="M5 1h6l4 4v6l-4 4H5l-4-4V5z" fill="currentColor" />
      <path d="M8 4.2v4.6M8 11v1.2" stroke="#FFD60A" strokeWidth="1.9" />
    </>
  ),
  high: <path d="M8 1.8 14.8 14H1.2z" fill="none" stroke="currentColor" strokeWidth="1.8" />,
  medium: (
    <>
      <circle cx="8" cy="8" r="6.1" fill="none" stroke="currentColor" strokeWidth="1.8" />
      <path d="M8 2a6 6 0 0 1 0 12z" fill="currentColor" />
    </>
  ),
  low: <circle cx="8" cy="8" r="6.1" fill="none" stroke="currentColor" strokeWidth="1.8" />,
};

function Severity({ of }: { of: Alert["severity"] }) {
  return (
    <span className={`severity ${of}`}>
      <svg viewBox="0 0 16 16" aria-hidden="true">
        {shapes[of]}
      </svg>
      {of.charAt(0).toUpperCase() + of.slice(1)}
    </span>
  );
}

function headline(open: Alert[]) {
  if (open.length === 0) return "No open alerts";
  const urgent = open.filter((a) => a.severity === "critical" || a.severity === "high").length;
  const all = `${open.length.toLocaleString()} open ${open.length === 1 ? "alert" : "alerts"}`;
  return urgent ? `${all}, ${urgent.toLocaleString()} urgent` : `${all}, nothing urgent`;
}

export function Alerts() {
  const { data: alerts, failed, reload } = useApi<Alert[]>("/api/alerts");
  const open = alerts?.filter((a) => !a.closed) ?? [];
  const closed = alerts?.filter((a) => a.closed) ?? [];

  return (
    <>
      <h1>{alerts ? headline(open) : "Alerts"}</h1>
      {failed && <p>The ARTEXXETRA service did not answer. Check that it is running.</p>}
      {alerts?.length === 0 && <p className="muted">An alert appears when a rule that is on notices something.</p>}
      {open.map((alert) => (
        <Card key={alert.id} alert={alert} onChange={reload} />
      ))}
      {closed.length > 0 && (
        <details>
          <summary>Closed ({closed.length.toLocaleString()})</summary>
          {closed.map((alert) => (
            <Card key={alert.id} alert={alert} onChange={reload} />
          ))}
        </details>
      )}
    </>
  );
}

/** How earlier alerts like this one were closed, to judge it by. */
function history(c: Closed) {
  const parts = [];
  if (c.false > 0) parts.push(c.false === 1 ? "1 false alarm" : `${c.false} false alarms`);
  if (c.expected > 0) parts.push(`${c.expected} expected activity`);
  return parts.join(" and ");
}

const reasons = ["Expected activity, such as our own testing", "False alarm", "Dealt with"];

function Card({ alert, onChange }: { alert: Alert; onChange: () => void }) {
  const ruleName = useRuleNames();
  const [problem, setProblem] = useState("");
  const [busy, setBusy] = useState(false);

  const send = (action: "close" | "reopen", body: object) => {
    setBusy(true);
    setProblem("");
    post(`/api/alerts/${alert.id}/${action}`, body)
      .then(onChange)
      .catch((error: Error) => setProblem(error.message))
      .finally(() => setBusy(false));
  };

  const close = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const detail = String(form.get("detail")).trim();
    send("close", { reason: detail ? `${form.get("reason")}: ${detail}` : form.get("reason") });
  };

  const hosts = [...new Set(alert.evidence.map((d) => d.host))];
  const machines = [...new Set(alert.evidence.flatMap((d) => d.machine ?? []))];

  return (
    <article className="panel alert">
      <Severity of={alert.severity} />
      <h2 className="long">
        {alert.rules[0] ?? "Activity"}
        {/* A rule about a whole site names no one address, and the site is said below. */}
        {!alert.source.startsWith("several addresses") && ` from ${alert.source}`}
      </h2>
      <p className="long">
        On {hosts.join(", ")}. {new Date(alert.first).toLocaleString()} to {new Date(alert.last).toLocaleTimeString()}.
        {alert.rules.length > 1 && ` Also: ${alert.rules.slice(1).join(", ")}.`}
      </p>
      {alert.closed ? (
        <p className="long">
          <b>Closed {new Date(alert.closed).toLocaleString()}.</b> {alert.reason}
        </p>
      ) : (
        <p className="next">
          <b>Next step:</b> {alert.next}
        </p>
      )}

      {alert.test && <p className="warning">From a registered test: {alert.test}. Check it is the test before closing it.</p>}
      {history(alert.before) && <p className="muted">Alerts from this source closed before: {history(alert.before)}.</p>}
      {alert.ruleHistory?.map((r) => (
        <p key={r.rule} className="muted">
          {ruleName(r.rule)} closed before: {history(r)}.
        </p>
      ))}

      <details>
        <summary>Evidence ({alert.evidence.length.toLocaleString()})</summary>
        <ul className="events">
          {alert.evidence.map((d) => (
            <li key={d.id}>
              <p>
                <b>{ruleName(d.rule)}</b> on {d.host}: {(d.count || d.guesses).toLocaleString()} {d.counted || "paths that don't exist"}, in{" "}
                {d.requests.toLocaleString()} events. {new Date(d.first).toLocaleString()} to {new Date(d.last).toLocaleTimeString()}.
              </p>
              {d.addresses && <p className="mono long">From {d.addresses.slice(0, 10).join(", ")}
                {d.addresses.length > 10 && ` and ${(d.addresses.length - 10).toLocaleString()} more`}</p>}
              {d.examples.length > 0 && <p className="mono long">Tried {d.examples.join("  ")}</p>}
              {d.found.length > 0 && <p className="mono long">{d.foundAs || "Found"} {d.found.join("  ")}</p>}
            </li>
          ))}
        </ul>
      </details>

      {machines.map((machine) => (
        <HostEvidence key={machine} alert={alert.id} machine={machine} />
      ))}

      {/* Closing and reopening are part of the history, so the case starts again. */}
      <Case key={alert.closed ?? "open"} id={alert.id} status={alert.status} owner={alert.owner} closed={Boolean(alert.closed)} onChange={onChange} />

      {alert.closed ? (
        <div className="row">
          <button className="button quiet" type="button" disabled={busy} onClick={() => send("reopen", {})}>
            Reopen
          </button>
        </div>
      ) : (
        <details>
          <summary>Close this alert</summary>
          <form className="row" onSubmit={close}>
            <label className="field">
              Reason
              <select name="reason">
                {reasons.map((reason) => (
                  <option key={reason}>{reason}</option>
                ))}
              </select>
            </label>
            <label className="field">
              Detail (optional)
              <input name="detail" maxLength={200} />
            </label>
            <button className="button" type="submit" disabled={busy}>
              Close alert
            </button>
          </form>
        </details>
      )}
      {/* Only an address can be blocked, not an account or a whole machine. */}
      {!alert.closed && /^[0-9a-f.:]+(\/64)?$/.test(alert.source) && (
        <BlockSource source={alert.source} reason={`${alert.rules[0] ?? "Alert"} (alert ${alert.id})`} />
      )}
      <p role="status">{problem}</p>
    </article>
  );
}
