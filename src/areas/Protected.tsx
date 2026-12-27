import { type FormEvent, useState } from "react";
import { post } from "../api";
import { useApi } from "../useApi";

type Entry = { id: number; kind: "own" | "test"; prefix: string; name: string; starts: string; until?: string };
type Known = { entries: Entry[]; lists: { name: string; entries: number }[] };

const when = (text: string) => new Date(text).toLocaleString();

function describes(e: Entry) {
  if (e.kind === "own") return "Your own range";
  const from = new Date(e.starts) > new Date() ? `from ${when(e.starts)} ` : "";
  return `Authorised test ${from}until ${when(e.until ?? "")}`;
}

/** Your own ranges, shared services and authorised tests, which are never blocked. */
export function Protected({ onChange }: { onChange: () => void }) {
  const { data, failed, reload } = useApi<Known>("/api/known");
  const [kind, setKind] = useState("test");
  const [message, setMessage] = useState("");

  const done = () => {
    reload();
    onChange();
  };

  const add = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const element = event.currentTarget;
    const form = new FormData(element);
    // The inputs give local times, which the service takes as moments.
    const time = (field: string) => {
      const value = form.get(field);
      return value ? new Date(String(value)).toISOString() : undefined;
    };
    setMessage("");
    post("/api/known", { kind, source: form.get("source"), name: form.get("name"), starts: time("starts"), until: time("until") })
      .then(() => {
        element.reset();
        setMessage("Added. It will not be blocked.");
        done();
      })
      .catch((error: Error) => setMessage(error.message));
  };

  const remove = (id: number) => {
    setMessage("");
    post(`/api/known/${id}/remove`, {})
      .then(done)
      .catch((error: Error) => setMessage(error.message));
  };

  return (
    <section className="panel">
      <h2>Never blocked</h2>
      <p className="muted">Local and private addresses are always protected. Alerts are still raised for everything here.</p>
      {failed && <p>The list could not be read.</p>}
      <ul className="events">
        {data?.entries.map((e) => (
          <li key={e.id} className="row">
            <span className="long">
              <b className="mono">{e.prefix}</b> {e.name}. {describes(e)}.
            </span>
            <button type="button" className="button quiet" onClick={() => remove(e.id)}>
              Remove
            </button>
          </li>
        ))}
        {data?.lists.map((l) => (
          <li key={l.name}>
            <p className="long">
              {l.name}: {l.entries.toLocaleString()} shared addresses and networks.
            </p>
          </li>
        ))}
      </ul>
      <form className="row" onSubmit={add}>
        <label className="field">
          Kind
          <select value={kind} onChange={(e) => setKind(e.target.value)}>
            <option value="test">Authorised test</option>
            <option value="own">Own range</option>
          </select>
        </label>
        <label className="field">
          Address or network
          <input name="source" placeholder="203.0.113.0/24" required />
        </label>
        <label className="field">
          {kind === "test" ? "Tester and authority" : "What it is"}
          <input name="name" maxLength={200} required />
        </label>
        {kind === "test" && (
          <>
            <label className="field">
              Starts (now if empty)
              <input name="starts" type="datetime-local" />
            </label>
            <label className="field">
              Ends
              <input name="until" type="datetime-local" required />
            </label>
          </>
        )}
        <button className="button" type="submit">
          Add
        </button>
      </form>
      <p role="status">{message}</p>
    </section>
  );
}
