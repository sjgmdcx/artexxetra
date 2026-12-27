import { type FormEvent, useState } from "react";
import { post } from "../api";
import { useRuleNames } from "../rules";
import { useApi } from "../useApi";

type Policy = { rule: string; mode: "notify" | "dry" | "ask" | "act"; minutes: number; since: string };
type Decision = { id: number; at: string; rule: string; source: string; outcome: string; detail?: string };
type State = { policies: Policy[]; decisions: Decision[]; limit: number; dryRunHours: number };

const modes = { notify: "Only alert", dry: "Dry run", ask: "Ask a person", act: "Block by itself" };

/** Which rules may block without a person, and what each decision was. */
export function Automatic({ onChange }: { onChange: () => void }) {
  const { data, failed, reload } = useApi<State>("/api/policy");
  const { data: rules } = useApi<{ id: string; name: string; enabled: boolean }[]>("/api/rules");
  const name = useRuleNames();
  const [message, setMessage] = useState("");
  const set = data?.policies.filter((p) => p.mode !== "notify") ?? [];

  const save = (rule: string, mode: string, minutes: number) => {
    setMessage("");
    post("/api/policy", { rule, mode, minutes })
      .then(() => {
        setMessage("Saved.");
        reload();
        onChange();
      })
      .catch((error: Error) => setMessage(error.message));
  };

  const add = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    save(String(form.get("rule")), String(form.get("mode")), Number(form.get("minutes")));
  };

  return (
    <section className="panel">
      <h2>Automatic response</h2>
      <p className="muted">
        Every rule raises alerts. Choose which may also block the source. A rule needs a dry run of {Math.round((data?.dryRunHours ?? 24) * 10) / 10} hours before it
        may block by itself, and no more than {data?.limit ?? 10} blocks an hour are made that way.
      </p>
      {failed && <p>The policy could not be read.</p>}
      <ul className="events">
        {set.map((p) => (
          <li key={p.rule} className="row">
            <span className="long">
              <b>{name(p.rule)}.</b> {modes[p.mode]}, for {p.minutes} minutes. Since {new Date(p.since).toLocaleString()}.
            </span>
            {p.mode === "dry" && (
              <button type="button" className="button quiet" onClick={() => save(p.rule, "act", p.minutes)}>
                Block by itself
              </button>
            )}
            <button type="button" className="button quiet" onClick={() => save(p.rule, "notify", p.minutes)}>
              Only alert
            </button>
          </li>
        ))}
      </ul>
      <form className="row" onSubmit={add}>
        <label className="field">
          Rule
          <select name="rule" required>
            {rules
              ?.filter((r) => r.enabled)
              .map((r) => (
                <option key={r.id} value={r.id}>
                  {r.name}
                </option>
              ))}
          </select>
        </label>
        <label className="field">
          When it fires
          <select name="mode" defaultValue="dry">
            <option value="dry">{modes.dry}</option>
            <option value="ask">{modes.ask}</option>
            <option value="act">{modes.act}</option>
          </select>
        </label>
        <label className="field">
          Block for, in minutes
          <input name="minutes" type="number" min={1} max={1440} defaultValue={60} required />
        </label>
        <button className="button" type="submit">
          Save
        </button>
      </form>
      <p role="status">{message}</p>
      {data && data.decisions.length > 0 && (
        <details>
          <summary>Decisions ({data.decisions.length.toLocaleString()} latest)</summary>
          <ul className="events">
            {data.decisions.map((d) => (
              <li key={d.id}>
                <p className="long">
                  <b className="mono">{d.source}</b> {d.outcome}, {new Date(d.at).toLocaleString()}. {name(d.rule)}. {d.detail}
                </p>
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}
