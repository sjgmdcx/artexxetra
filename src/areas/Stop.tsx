import { type FormEvent, useState } from "react";
import { post } from "../api";
import { useApi } from "../useApi";

type State = { stop: { since: string; reason: string } | null };

/** One switch that stops every block, containment and refusal until it is ended. */
export function Stop({ onChange }: { onChange?: () => void }) {
  const { data, failed, reload } = useApi<State>("/api/stop");
  const [problem, setProblem] = useState("");

  const send = (path: string, body: object) => {
    setProblem("");
    post(path, body)
      .then(() => {
        reload();
        onChange?.();
      })
      .catch((error: Error) => setProblem(error.message));
  };

  const start = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    send("/api/stop", { reason: new FormData(event.currentTarget).get("reason") });
  };

  if (failed && !data) return <p>Whether the emergency stop is on could not be read.</p>;
  if (!data) return null;

  if (data.stop) {
    return (
      <section className="panel">
        <h2>Emergency stop is on</h2>
        <p className="warning">
          Nothing is blocked, challenged, isolated or locked. Since {new Date(data.stop.since).toLocaleString()}: {data.stop.reason}
        </p>
        <button type="button" className="button" onClick={() => send("/api/stop/end", {})}>
          End the stop
        </button>
        <p className="muted">Ending it applies again every block and containment that has not run out.</p>
        <p role="status">{problem}</p>
      </section>
    );
  }
  return (
    <details>
      <summary>Emergency stop</summary>
      <p>
        Lifts every block, challenge, isolation and lock from the machines, and makes a web firewall started with -server flag attacks without
        refusing them. Attackers who are blocked now will get through. Alerts carry on.
      </p>
      <form className="row" onSubmit={start}>
        <label className="field">
          Reason
          <input name="reason" maxLength={300} required />
        </label>
        <button className="button" type="submit">
          Stop all automated response
        </button>
      </form>
      <p role="status">{problem}</p>
    </details>
  );
}
