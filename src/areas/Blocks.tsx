import { type FormEvent, useState } from "react";
import { post } from "../api";
import { useApi } from "../useApi";
import { Contain } from "./Contain";
import { Automatic } from "./Automatic";
import { Protected } from "./Protected";
import { Stop } from "./Stop";

type Report = { machine: string; state: "applied" | "failed" | "removed"; detail?: string; ended: number; at: string };

type Block = {
  id: number;
  source: string;
  reason: string;
  created: string;
  until: string;
  lifted?: string;
  active: boolean;
  challenge?: boolean;
  held?: string;
  machines?: Report[];
};

// artexxetra-enforce reports every few seconds, so a minute of silence means it
// has stopped and can no longer vouch for the block.
const fresh = (r: Report) => Date.now() - new Date(r.at).getTime() < 60_000;

function says(r: Report, active: boolean) {
  const closed = r.ended === 0 ? "" : `, ${r.ended === 1 ? "1 connection" : `${r.ended} connections`} closed`;
  const last = `last heard ${new Date(r.at).toLocaleString()}`;
  if (r.state === "removed") return active ? `Not applied on ${r.machine}` : `Removed from ${r.machine}${closed}`;
  if (r.state === "failed") return `Failed on ${r.machine}${closed}`;
  if (!active) return `Removal not confirmed by ${r.machine}, ${last}`;
  return fresh(r) ? `Applied on ${r.machine}${closed}` : `Was applied on ${r.machine}${closed}, ${last}`;
}

/** What each machine has confirmed. Nothing counts as applied until one says so. */
function Machines({ block }: { block: Block }) {
  if (block.challenge) return null;
  if (!block.machines) return block.active ? <p className="muted">Not yet confirmed by any machine.</p> : null;
  return (
    <>
      {block.machines.map((r) => (
        <p key={r.machine} className={r.state === "failed" || r.detail ? "warning" : "muted"}>
          {says(r, block.active)}. {r.detail}
        </p>
      ))}
    </>
  );
}

type Check = {
  source: string;
  refusal: string;
  accounts: string[];
  signedIn: number;
  requests: number;
  browsers: number;
  sites: string[];
};

const lengths = [
  { minutes: 60, name: "1 hour" },
  { minutes: 24 * 60, name: "1 day" },
  { minutes: 7 * 24 * 60, name: "7 days" },
  { minutes: 30 * 24 * 60, name: "30 days" },
];

export function Blocks() {
  const { data: blocks, failed, reload } = useApi<Block[]>("/api/blocks");
  const [source, setSource] = useState("");
  const [problem, setProblem] = useState("");
  const active = blocks?.filter((b) => b.active) ?? [];
  const past = blocks?.filter((b) => !b.active) ?? [];

  const lift = (id: number) => {
    setProblem("");
    post(`/api/blocks/${id}/lift`, {})
      .then(reload)
      .catch((error: Error) => setProblem(error.message));
  };

  return (
    <>
      <h1>
        {blocks
          ? `${active.filter((b) => !b.challenge && !b.held).length} blocked` +
            (active.some((b) => b.challenge) ? `, ${active.filter((b) => b.challenge).length} challenged` : "")
          : "Blocks"}
      </h1>
      <p className="muted">
        A block takes effect on the machines that run artexxetra-enforce, apply-blocks.sh or a CrowdSec blocker. Only artexxetra-enforce confirms it. A challenge needs a blocker that can show one.
      </p>
      <Stop onChange={reload} />
      {failed && <p>The ARTEXXETRA service did not answer. Check that it is running.</p>}
      {blocks && (
        <section className="panel">
          <h2>In force</h2>
          {active.length === 0 && <p>Nothing is blocked.</p>}
          <ul className="events">
            {active.map((b) => (
              <li key={b.id} className="row">
                <span className="long">
                  <b className="mono">{b.source}</b> {b.challenge ? "challenged " : ""}until {new Date(b.until).toLocaleString()}. {b.reason}
                  {b.held && <p className="warning">Not sent to any machine. {b.held}</p>}
                  <Machines block={b} />
                </span>
                <button type="button" className="button quiet" onClick={() => lift(b.id)}>
                  {b.challenge ? "End challenge" : "Unblock"}
                </button>
              </li>
            ))}
          </ul>
          <p role="status">{problem}</p>
          {past.length > 0 && (
            <details>
              <summary>Ended ({past.length.toLocaleString()})</summary>
              <ul className="events">
                {past.map((b) => (
                  <li key={b.id}>
                    <p className="long">
                      <b className="mono">{b.source}</b> from {new Date(b.created).toLocaleString()},{" "}
                      {b.lifted
                        ? `${b.challenge ? "challenge ended" : "unblocked"} ${new Date(b.lifted).toLocaleString()}`
                        : `${b.challenge ? "challenge " : ""}ended ${new Date(b.until).toLocaleString()}`}
                      . {b.reason}
                    </p>
                    <Machines block={b} />
                  </li>
                ))}
              </ul>
            </details>
          )}
        </section>
      )}
      <section className="panel">
        <h2>Block an address</h2>
        <label className="field">
          Address
          <input value={source} onChange={(e) => setSource(e.target.value.trim())} placeholder="203.0.113.9" />
        </label>
        {source && <BlockSource key={source} source={source} reason="" onDone={reload} />}
      </section>
      <Automatic onChange={reload} />
      <Protected onChange={reload} />
      <Contain />
    </>
  );
}

/** Shows who else a block would affect, then makes it. */
export function BlockSource({ source, reason, onDone }: { source: string; reason: string; onDone?: () => void }) {
  const [open, setOpen] = useState(false);
  return (
    <details onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary>Block this source</summary>
      {open && <BlockForm source={source} reason={reason} onDone={onDone} />}
    </details>
  );
}

function BlockForm({ source, reason, onDone }: { source: string; reason: string; onDone?: () => void }) {
  const { data: check, failed } = useApi<Check>(`/api/blocks/check?source=${encodeURIComponent(source)}`);
  const [message, setMessage] = useState("");

  const send = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const challenge = (event.nativeEvent as SubmitEvent).submitter?.getAttribute("value") === "challenge";
    post("/api/blocks", { source, minutes: Number(form.get("minutes")), reason: form.get("reason"), challenge })
      .then(() => {
        setMessage(`${challenge ? "Challenged" : "Blocked"}. Undo it on the Response actions page.`);
        onDone?.();
      })
      .catch((error: Error) => setMessage(error.message));
  };

  if (failed && !check) return <p>That is not an address that can be checked.</p>;
  if (!check) return <p>Checking who else uses it</p>;
  if (check.refusal) return <p className="warning">{check.refusal}</p>;

  return (
    <>
      <p className={check.signedIn > 0 ? "warning" : undefined}>
        {check.signedIn === 0
          ? "No account signed in from it in the last 7 days."
          : `${check.signedIn === 1 ? "1 account" : `${check.signedIn} accounts`} signed in from it in the last 7 days: ${check.accounts.join(", ")}.`}
      </p>
      <p>
        {check.requests === 0
          ? "No request from it was answered normally in the last 24 hours."
          : `Requests from it answered normally in the last 24 hours: ${check.requests.toLocaleString()}. Kinds of browser: ${check.browsers}. Sites: ${check.sites.join(", ")}.`}
      </p>
      <form className="row" onSubmit={send}>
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
          <input name="reason" defaultValue={reason} maxLength={300} required />
        </label>
        <button className="button" type="submit">
          Block
        </button>
        <button className="button quiet" type="submit" value="challenge">
          Challenge
        </button>
      </form>
      <p role="status">{message}</p>
    </>
  );
}
