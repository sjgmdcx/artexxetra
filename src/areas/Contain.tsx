import { type FormEvent, useState } from "react";
import { post } from "../api";
import { useApi } from "../useApi";

type Containment = {
  id: number;
  kind: "machine" | "account";
  machine: string;
  account?: string;
  reason: string;
  created: string;
  until: string;
  lifted?: string;
  active: boolean;
};

const lengths = [
  { minutes: 60, name: "1 hour" },
  { minutes: 24 * 60, name: "1 day" },
  { minutes: 7 * 24 * 60, name: "7 days" },
];

const what = (c: Containment) => (c.kind === "machine" ? `Machine ${c.machine}` : `Account ${c.account} on ${c.machine}`);

export function Contain() {
  const { data, reload } = useApi<{ containments: Containment[]; machines: string[] }>("/api/contain");
  const [kind, setKind] = useState("machine");
  const [machine, setMachine] = useState("");
  const [account, setAccount] = useState("");
  const [shown, setShown] = useState<{ asked: string; effect: string[] }>();
  const [problem, setProblem] = useState("");

  const asked = new URLSearchParams({ kind, machine, account: kind === "account" ? account : "" }).toString();
  // What was shown only counts while the choice is still the one it was about.
  const effect = shown?.asked === asked ? shown.effect : undefined;

  const show = (event: FormEvent) => {
    event.preventDefault();
    setProblem("");
    fetch(`/api/contain/check?${asked}`)
      .then((response) => response.json())
      .then((answer: { effect: string[]; refusal: string }) => {
        if (answer.refusal) setProblem(answer.refusal);
        else setShown({ asked, effect: answer.effect });
      })
      .catch(() => setProblem("The ARTEXXETRA service did not answer."));
  };

  const contain = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    setProblem("");
    post("/api/contain", {
      kind,
      machine,
      account: kind === "account" ? account : "",
      minutes: Number(form.get("minutes")),
      reason: form.get("reason"),
      confirm: form.get("confirm") === "on",
    })
      .then(() => {
        setShown(undefined);
        reload();
      })
      .catch((error: Error) => setProblem(error.message));
  };

  const release = (id: number) => {
    setProblem("");
    post(`/api/contain/${id}/release`, {})
      .then(reload)
      .catch((error: Error) => setProblem(error.message));
  };

  return (
    <section className="panel">
      <h2>Contain a machine or account</h2>
      <p className="muted">It takes effect on the machines that run apply-containment.sh, and nowhere else.</p>
      <ul className="events">
        {data?.containments.map((c) => (
          <li key={c.id} className="row">
            <span className="long">
              <b>{what(c)}</b>{" "}
              {c.active
                ? `until ${new Date(c.until).toLocaleString()}`
                : c.lifted
                  ? `released ${new Date(c.lifted).toLocaleString()}`
                  : `ended ${new Date(c.until).toLocaleString()}`}
              . {c.reason}
            </span>
            {c.active && (
              <button type="button" className="button quiet" onClick={() => release(c.id)}>
                Release
              </button>
            )}
          </li>
        ))}
      </ul>
      <form className="row" onSubmit={show}>
        <label className="field">
          Contain
          <select value={kind} onChange={(e) => setKind(e.target.value)}>
            <option value="machine">A machine</option>
            <option value="account">An account</option>
          </select>
        </label>
        <label className="field">
          {kind === "machine" ? "Machine" : "Machine or site"}
          <input list="machines" value={machine} onChange={(e) => setMachine(e.target.value.trim())} />
          <datalist id="machines">
            {data?.machines.map((name) => (
              <option key={name} value={name} />
            ))}
          </datalist>
        </label>
        {kind === "account" && (
          <label className="field">
            Account
            <input value={account} onChange={(e) => setAccount(e.target.value.trim())} />
          </label>
        )}
        <button className="button quiet" type="submit">
          Show the effect
        </button>
      </form>
      {effect && (
        <form onSubmit={contain}>
          {effect.map((line) => (
            <p key={line} className="long">
              {line}
            </p>
          ))}
          <div className="row">
            <label className="field">
              For
              <select name="minutes">
                {lengths.map((l) => (
                  <option key={l.minutes} value={l.minutes}>
                    {l.name}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              Reason
              <input name="reason" maxLength={300} required />
            </label>
          </div>
          <label className="check">
            <input type="checkbox" name="confirm" required /> I have read what this will do
          </label>
          <div className="row">
            <button className="button" type="submit">
              Contain
            </button>
          </div>
        </form>
      )}
      <p role="status">{problem}</p>
    </section>
  );
}
