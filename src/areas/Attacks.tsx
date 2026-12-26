import { useState } from "react";
import { post } from "../api";
import { useApi } from "../useApi";

type Alert = { id: number; source: string; rules: string[]; severity: string; first: string };
type Story = { steps: { alert: number; why: string[] }[] };
type Answer = { stories: Story[]; alerts: Alert[]; apart: number[] };

export function Attacks() {
  const { data, failed, reload } = useApi<Answer>("/api/stories");
  const [problem, setProblem] = useState("");
  const alerts = new Map(data?.alerts.map((a) => [a.id, a]));

  const set = (id: number, apart: boolean) => {
    setProblem("");
    post(`/api/alerts/${id}/apart`, { apart })
      .then(reload)
      .catch((error: Error) => setProblem(error.message));
  };
  const name = (id: number) => {
    const a = alerts.get(id);
    return a ? `${a.rules[0] ?? "Activity"} from ${a.source}` : `Alert ${id}`;
  };

  return (
    <>
      <h1>{data ? `${data.stories.length} linked attacks` : "Investigations"}</h1>
      <p className="muted">Alerts that look like steps of one attack, in the order they happened. Check each reason before you act on it.</p>
      {failed && <p>The ARTEXXETRA service did not answer. Check that it is running.</p>}
      <p role="status">{problem}</p>
      {data?.stories.length === 0 && <p>No alerts are linked.</p>}
      {data?.stories.map((story) => (
        <section className="panel" key={story.steps[0]?.alert}>
          <h2>{story.steps.length} steps</h2>
          <ol className="events">
            {story.steps.map((step) => (
              <li key={step.alert} className="row">
                <span className="long">
                  <b>{name(step.alert)}</b>, {new Date(alerts.get(step.alert)?.first ?? "").toLocaleString()}. Linked by{" "}
                  {step.why.join(", ")}.
                </span>
                <button type="button" className="button quiet" onClick={() => set(step.alert, true)}>
                  Split off
                </button>
              </li>
            ))}
          </ol>
        </section>
      ))}
      {data && data.apart.length > 0 && (
        <details>
          <summary>Split off ({data.apart.length})</summary>
          <ul className="events">
            {data.apart.map((id) => (
              <li key={id} className="row">
                <span className="long">{name(id)}</span>
                <button type="button" className="button quiet" onClick={() => set(id, false)}>
                  Link again
                </button>
              </li>
            ))}
          </ul>
        </details>
      )}
    </>
  );
}
