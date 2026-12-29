import { type FormEvent, useState } from "react";
import { post } from "../api";
import { useApi } from "../useApi";
import { Investigation } from "./Investigation";

type Entry = { at: string; by?: string; kind: string; detail?: string };

type Answer = {
  timeline: Entry[];
  related: {
    sources: string[];
    hosts: string[];
    machines: string[];
    rules: string[];
    techniques: string[];
    alerts: { id: number; source: string; why: string[] }[];
  };
};

export const statuses = { new: "New", investigating: "Investigating", waiting: "Waiting" };
export type Status = keyof typeof statuses;

const said: Record<string, (detail: string) => string> = {
  status: (d) => `Status set to ${statuses[d as Status] ?? d}`,
  owner: (d) => (d ? `Given to ${d}` : "Nobody has it now"),
  note: (d) => `Note: ${d}`,
  closed: (d) => `Closed. ${d}`,
  reopened: () => "Reopened",
  exported: (d) => `Exported, ${d}`,
  triage: (d) => `AI opinion: ${d.split("\n")[0]}`,
  investigation: (d) => `Investigated: ${d.split("\n")[0]}`,
  question: (d) => d.split("\n").slice(0, 2).join(" "),
};

type Opinion = {
  model: string;
  passed?: string;
  verdict: string;
  floor: string;
  severity: string;
  summary: string;
  next: string;
  points: { claim: string; facts: { id: string; text: string }[] }[];
};

type Props = { id: number; status: Status; owner?: string; closed: boolean; onChange: () => void };

/** Working an alert: who has it, what happened, what it touches and its evidence. */
export function Case(props: Props) {
  const [open, setOpen] = useState(false);
  return (
    <details onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>
        Case: {props.closed ? "Closed" : statuses[props.status]}
        {props.owner && `, ${props.owner}`}
      </summary>
      {open && <Open {...props} />}
    </details>
  );
}

function Open({ id, status, owner, closed, onChange }: Props) {
  const { data, failed, reload } = useApi<Answer>(`/api/alerts/${id}/case`);
  const [problem, setProblem] = useState("");
  const [note, setNote] = useState("");
  const [name, setName] = useState(owner ?? "");
  const [busy, setBusy] = useState(false);

  const [opinion, setOpinion] = useState<Opinion>();
  const ask = () => {
    setBusy(true);
    setProblem("");
    setOpinion(undefined);
    post<Opinion>(`/api/alerts/${id}/triage`, {})
      .then((answer) => {
        setOpinion(answer);
        reload();
      })
      .catch((error: Error) => setProblem(error.message))
      .finally(() => setBusy(false));
  };

  const send = (path: string, body: object, done?: () => void) => {
    setBusy(true);
    setProblem("");
    post(`/api/alerts/${id}/${path}`, body)
      .then(() => {
        done?.();
        reload();
        onChange();
      })
      .catch((error: Error) => setProblem(error.message))
      .finally(() => setBusy(false));
  };

  const download = () => {
    setBusy(true);
    setProblem("");
    fetch(`/api/alerts/${id}/export`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" })
      .then(async (response) => {
        if (!response.ok) throw new Error(`The service answered ${response.status}.`);
        const link = document.createElement("a");
        link.href = URL.createObjectURL(await response.blob());
        link.download = `alert-${id}.json`;
        link.click();
        URL.revokeObjectURL(link.href);
        reload();
      })
      .catch((error: Error) => setProblem(error.message))
      .finally(() => setBusy(false));
  };

  const submit = (path: string, body: object, done?: () => void) => (event: FormEvent) => {
    event.preventDefault();
    send(path, body, done);
  };

  const related = data?.related;
  const lists: [string, string[]][] = related
    ? [
        ["Sources", related.sources],
        ["Sites", related.hosts],
        ["Machines", related.machines],
        ["Rules", related.rules],
        ["ATT&CK", related.techniques],
        ["Linked alerts", related.alerts.map((a) => `${a.id} from ${a.source} (${a.why.join(", ")})`)],
      ]
    : [];

  return (
    <>
      {!closed && (
        <>
          <div className="row">
            <label className="field">
              Status
              <select value={status} disabled={busy} onChange={(e) => send("status", { status: e.target.value })}>
                {Object.entries(statuses).map(([value, label]) => (
                  <option key={value} value={value}>
                    {label}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <form className="row" onSubmit={submit("owner", { owner: name })}>
            <label className="field">
              Owner (a name, as nobody signs in yet)
              <input value={name} maxLength={80} onChange={(e) => setName(e.target.value)} />
            </label>
            <button className="button quiet" type="submit" disabled={busy || name.trim() === (owner ?? "")}>
              Set owner
            </button>
          </form>
        </>
      )}
      <form className="row" onSubmit={submit("notes", { note }, () => setNote(""))}>
        <label className="field">
          Note
          <textarea value={note} rows={2} maxLength={2000} onChange={(e) => setNote(e.target.value)} />
        </label>
        <button className="button quiet" type="submit" disabled={busy || !note.trim()}>
          Add note
        </button>
      </form>
      <Investigation id={id} onChange={reload} />
      <div className="row">
        <button className="button quiet" type="button" disabled={busy} onClick={ask}>
          Ask AI for an opinion
        </button>
      </div>
      {opinion && (
        <div aria-live="polite">
          <p>
            <b>
              AI opinion: {opinion.verdict.replace("-", " ")}, suggested severity {opinion.severity}.
            </b>{" "}
            The rules set {opinion.floor}, and that has not changed.
          </p>
          <p className="long">{opinion.summary}</p>
          <ul className="events">
            {opinion.points.map((point, i) => (
              <li key={i} className="long">
                {point.claim}
                {point.facts.map((fact) => (
                  <small key={fact.id}>
                    {" "}
                    {fact.id}: {fact.text}
                  </small>
                ))}
              </li>
            ))}
          </ul>
          <p className="long">
            <b>Suggested next step:</b> {opinion.next}
          </p>
          <p className="muted">From {opinion.model}.{opinion.passed && ` ${opinion.passed}.`} It can be wrong. It saw no log text, only the facts quoted above and others like them.</p>
        </div>
      )}
      {failed && <p>The case could not be read.</p>}
      {data && (
        <>
          <h3>Timeline</h3>
          <ol className="events">
            {data.timeline.map((e, i) => (
              <li key={i} className="long">
                {new Date(e.at).toLocaleString()}. {said[e.kind]?.(e.detail ?? "") ?? e.detail}
              </li>
            ))}
          </ol>
          <h3>Related</h3>
          <ul className="events">
            {lists
              .filter(([, values]) => values.length > 0)
              .map(([label, values]) => (
                <li key={label} className="long">
                  <b>{label}:</b> {values.join(", ")}
                </li>
              ))}
          </ul>
        </>
      )}
      <div className="row">
        <button className="button quiet" type="button" disabled={busy} onClick={download}>
          Export evidence
        </button>
      </div>
      <p role="status">{problem}</p>
    </>
  );
}
