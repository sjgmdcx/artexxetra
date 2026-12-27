import { useState } from "react";
import { post } from "../api";
import { useApi } from "../useApi";
import { Proposals } from "./Proposals";
import { Stop } from "./Stop";

type Held = {
  id: number;
  agent: string;
  tool: string;
  arguments: string;
  asked: string;
  state: "waiting" | "approved" | "refused" | "used";
  decided?: string;
};

const states = { waiting: "Waiting", approved: "Approved, not yet used", refused: "Refused", used: "Approved and used" };

/** Tool calls of your own agents that the gate holds until a person answers. */
export function HeldCalls() {
  const { data: calls, failed, reload } = useApi<Held[]>("/api/gate");
  const [problem, setProblem] = useState("");
  const waiting = calls?.filter((c) => c.state === "waiting") ?? [];
  const answered = calls?.filter((c) => c.state !== "waiting") ?? [];

  const answer = (id: number, approve: boolean) => {
    setProblem("");
    post(`/api/gate/${id}`, { approve })
      .then(reload)
      .catch((error: Error) => setProblem(error.message));
  };

  return (
    <>
      <h1>Response approvals</h1>
      {failed && <p>The ARTEXXETRA service did not answer. Check that it is running.</p>}
      <Stop />
      <Proposals />
      <h2>Held tool calls</h2>
      <p className="muted">Tool calls that your agents' gate is holding.</p>
      <p role="status">{problem}</p>
      {calls && waiting.length === 0 && <p>Nothing is waiting.</p>}
      {waiting.map((c) => (
        <article key={c.id} className="panel alert">
          <h2 className="long">
            {c.tool} from {c.agent}
          </h2>
          <p>Asked {new Date(c.asked).toLocaleString()}.</p>
          <p className="mono long">{c.arguments}</p>
          <p className="muted">
            Approving lets this exact call through once, if the agent tries it again within ten minutes.
          </p>
          <div className="row">
            <button className="button" type="button" onClick={() => answer(c.id, true)}>
              Approve
            </button>
            <button className="button quiet" type="button" onClick={() => answer(c.id, false)}>
              Refuse
            </button>
          </div>
        </article>
      ))}
      {answered.length > 0 && (
        <details>
          <summary>Answered ({answered.length.toLocaleString()})</summary>
          <ul className="events">
            {answered.map((c) => (
              <li key={c.id}>
                <p className="long">
                  <b>{states[c.state]}.</b> {c.tool} from {c.agent}, {new Date(c.asked).toLocaleString()}.
                </p>
                <p className="mono long">{c.arguments}</p>
              </li>
            ))}
          </ul>
        </details>
      )}
    </>
  );
}
