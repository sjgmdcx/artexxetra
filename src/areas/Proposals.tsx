import { useState } from "react";
import { post } from "../api";
import { useApi } from "../useApi";

type Proposal = {
  id: number;
  kind: "block" | "challenge" | "machine" | "account" | (string & {});
  source?: string;
  machine?: string;
  account?: string;
  seconds: number;
  reason: string;
  proposer: string;
  asked: string;
  expires: string;
  state: "waiting" | "approved" | "refused" | "expired";
};

const states = { waiting: "Waiting", approved: "Approved", refused: "Refused", expired: "Expired unanswered" };

function length(seconds: number) {
  const [size, unit] = seconds >= 86400 ? [86400, "day"] : seconds >= 3600 ? [3600, "hour"] : [60, "minute"];
  const n = Math.round((seconds / size) * 10) / 10;
  return `${n} ${unit}${n === 1 ? "" : "s"}`;
}

function title(p: Proposal) {
  if (p.kind === "block") return `Block ${p.source}`;
  if (p.kind === "challenge") return `Challenge ${p.source}`;
  if (p.kind === "machine") return `Isolate ${p.machine}`;
  if (p.kind === "account") return `Lock ${p.account} on ${p.machine}`;
  return `Revoke ${p.kind} ${p.account} by ${p.machine}`;
}

/** What the response would do, so that nobody approves it blind. */
function Effect({ of: p }: { of: Proposal }) {
  const blocking = p.kind === "block" || p.kind === "challenge";
  const query = blocking
    ? `/api/blocks/check?source=${encodeURIComponent(p.source ?? "")}`
    : `/api/contain/check?kind=${p.kind}&machine=${encodeURIComponent(p.machine ?? "")}&account=${encodeURIComponent(p.account ?? "")}`;
  const { data, failed } = useApi<{ refusal: string; signedIn?: number; requests?: number; effect?: string[] }>(query);
  if (failed && !data) return <p className="warning">What it would affect could not be checked.</p>;
  if (!data) return <p className="muted">Checking what it would affect</p>;
  if (data.refusal) return <p className="warning">{data.refusal}</p>;
  if (!blocking) {
    return (
      <>
        {data.effect?.map((line) => (
          <p key={line}>{line}</p>
        ))}
      </>
    );
  }
  return (
    <p className={data.signedIn ? "warning" : undefined}>
      Accounts that signed in from it in the last 7 days: {data.signedIn ?? 0}. Requests from it answered normally in the last 24 hours:{" "}
      {(data.requests ?? 0).toLocaleString()}.
    </p>
  );
}

/** Responses that another tool suggests, which wait for a person. */
export function Proposals() {
  const { data: proposals, failed, reload } = useApi<Proposal[]>("/api/proposals");
  const [problem, setProblem] = useState("");
  const waiting = proposals?.filter((p) => p.state === "waiting") ?? [];
  const answered = proposals?.filter((p) => p.state !== "waiting") ?? [];

  const answer = (id: number, approve: boolean) => {
    setProblem("");
    post(`/api/proposals/${id}`, { approve })
      .catch((error: Error) => setProblem(error.message))
      .finally(reload);
  };

  return (
    <>
      <h2>Proposed responses</h2>
      {failed && <p>The proposals could not be read.</p>}
      <p role="status">{problem}</p>
      {proposals && waiting.length === 0 && <p>No response is waiting.</p>}
      {waiting.map((p) => (
        <article key={p.id} className="panel alert">
          <h2 className="long">
            {title(p)} for {length(p.seconds)}
          </h2>
          <p className="long">
            Proposed by {p.proposer} at {new Date(p.asked).toLocaleTimeString()}: {p.reason}
          </p>
          <Effect of={p} />
          <p className="muted">
            Approving does exactly this, once. It expires at {new Date(p.expires).toLocaleTimeString()}.
          </p>
          <div className="row">
            <button className="button" type="button" onClick={() => answer(p.id, true)}>
              Approve
            </button>
            <button className="button quiet" type="button" onClick={() => answer(p.id, false)}>
              Refuse
            </button>
          </div>
        </article>
      ))}
      {answered.length > 0 && (
        <details>
          <summary>Earlier proposals ({answered.length.toLocaleString()})</summary>
          <ul className="events">
            {answered.map((p) => (
              <li key={p.id}>
                <p className="long">
                  <b>{states[p.state]}.</b> {title(p)} for {length(p.seconds)}, from {p.proposer},{" "}
                  {new Date(p.asked).toLocaleString()}. {p.reason}
                </p>
              </li>
            ))}
          </ul>
        </details>
      )}
    </>
  );
}
