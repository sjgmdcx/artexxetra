import { type ReactNode, useEffect, useState } from "react";
import { post } from "../api";
import type { Rule, SavedRule } from "../rules";
import { useApi } from "../useApi";

type Point = { threshold: number; caught: number; falseAlarms: number };

type Result = {
  events: number;
  attacks: number;
  caught: number;
  normal: number;
  falseAlarms: number;
  missed: string[];
  flagged: string[];
  points: Point[];
  warnings: string[];
};

type Traffic = { practice: boolean; attackers?: string[] };

const blank: Rule = {
  id: "",
  name: "",
  kind: "count",
  enabled: true,
  severity: "medium",
  technique: "",
  next: "",
  match: { log: "app", action: "sign-in", result: "failure" },
  per: "source",
  count: "events",
  window: 300,
  threshold: 10,
};

export function Rules() {
  const { data: rules, failed, reload } = useApi<SavedRule[]>("/api/rules");
  const [chosen, setChosen] = useState<string>("path-guessing");
  const saved = rules?.find((rule) => rule.id === chosen);
  // Held here, because saving starts the form again.
  const [message, setMessage] = useState("");

  return (
    <>
      <h1>Rules</h1>
      <p className="muted">Change a rule, see what it would catch and what it would flag by mistake, then save.</p>
      {failed && <p>The ARTEXXETRA service did not answer. Check that it is running.</p>}
      {rules && (
        <>
          <label className="field">
            Rule
            <select
              value={chosen}
              onChange={(event) => {
                setChosen(event.target.value);
                setMessage("");
              }}
            >
              {rules.map((rule) => (
                <option key={rule.id} value={rule.id}>
                  {rule.name}
                  {rule.enabled ? "" : " (off)"}
                </option>
              ))}
              <option value="">New rule</option>
            </select>
          </label>
          <SigmaImport
            onImported={(id) => {
              setChosen(id);
              setMessage("Imported and switched off. Check it below, then switch it on and save.");
              reload();
            }}
          />
          {/* A new version starts the form again. */}
          <Editor
            key={`${chosen}-${saved?.version ?? 0}`}
            saved={saved}
            all={rules}
            message={message}
            setMessage={setMessage}
            onSaved={(id) => {
              setChosen(id);
              reload();
            }}
          />
        </>
      )}
    </>
  );
}

type EditorProps = {
  saved?: SavedRule;
  all: SavedRule[];
  message: string;
  setMessage: (message: string) => void;
  onSaved: (id: string) => void;
};

const decoyLabels: Record<string, string> = {
  "decoy-file": "Decoy paths, one a line, such as /backup/settings.old",
  "decoy-account": "Decoy account names, one a line",
  "decoy-record": "Decoy records, one a line, such as order/900001",
  "decoy-key": "Decoy cloud key IDs, one a line, such as AKIA...",
  "decoy-tool": "Decoy MCP tool names, one a line, such as export_all_secrets",
};

function Editor({ saved, all, message, setMessage, onSaved }: EditorProps) {
  const [rule, setRule] = useState<Rule>(() => {
    if (!saved) return blank;
    const { version, versions, ...definition } = saved;
    return definition;
  });
  const [practice, setPractice] = useState(true);
  const [attackers, setAttackers] = useState("");
  const [exempt, setExempt] = useState(rule.exempt?.join(", ") ?? "");
  const [statuses, setStatuses] = useState(rule.match.statuses?.join(", ") ?? "");
  const [result, setResult] = useState<Result>();
  const [problem, setProblem] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);

  const change = (part: Partial<Rule>) => {
    setRule((old) => ({ ...old, ...part }));
    setMessage("");
  };
  const match = (part: Partial<Rule["match"]>) => change({ match: { ...rule.match, ...part } });
  const traffic: Traffic = { practice, attackers: practice ? [] : attackers.split(/[\s,]+/).filter(Boolean) };

  // Try the rule shortly after the last change. A new rule needs a name and a next step first.
  // Rules on host events have fixed tests in the code, so there is nothing to try.
  const host = rule.match.log === "host";
  const decoy = rule.kind.startsWith("decoy-");
  const stolen = rule.kind === "stolen-credential";
  const mark = rule.kind.startsWith("mark-");
  const cloud = rule.match.log === "cloud";
  const db = rule.match.log === "db";
  const sensor = rule.match.log === "sensor";
  const trap = rule.kind.startsWith("trap-");
  const chain = rule.kind === "chain";
  const sigma = rule.kind.startsWith("sigma");
  const fixed = sigma || chain || host || decoy || trap || stolen || mark || cloud || db || sensor || Boolean(rule.match.flag);
  const net = rule.match.log === "net";
  const [decoys, setDecoys] = useState(rule.decoys?.join("\n") ?? "");
  const tried = { ...rule, id: rule.id || "new", name: rule.name || "New rule", next: rule.next || "Look into it." };
  const asked = JSON.stringify({ rule: tried, traffic });
  useEffect(() => {
    if (fixed) return;
    const request = new AbortController();
    const timer = setTimeout(() => {
      post<Result>("/api/rules/test", JSON.parse(asked), request.signal)
        .then((answer) => {
          setResult(answer);
          setProblem("");
        })
        .catch((error: Error) => {
          if (request.signal.aborted) return;
          setResult(undefined);
          setProblem(error.message);
        });
    }, 300);
    return () => {
      clearTimeout(timer);
      request.abort();
    };
  }, [asked, fixed]);

  const send = (path: string, body: unknown, done: string) => {
    setBusy(true);
    post<{ id: string }>(path, body)
      .then(({ id }) => {
        setMessage(done);
        onSaved(id);
      })
      .catch((error: Error) => setMessage(error.message))
      .finally(() => setBusy(false));
  };

  const paths = rule.kind === "paths";
  const counting = rule.kind === "count";
  const most = Math.max(2, ...(result?.points.map((p) => p.threshold) ?? []), rule.threshold);

  return (
    <>
      <section className="panel">
        <h2>{chain ? "Steps, in order" : fixed ? rule.name : paths ? "Different missing paths from one source" : counting ? "What to count" : rule.name}</h2>
        <div className="form">
          {!saved && (
            <Field label="Kind of rule">
              <select
                value={rule.kind}
                onChange={(e) =>
                  change(e.target.value === "chain" ? { kind: "chain", window: 86400, steps: ["", ""] } : { kind: "count", window: blank.window, steps: undefined })
                }
              >
                <option value="count">Count one thing</option>
                <option value="chain">Chain of other rules</option>
              </select>
            </Field>
          )}
          {(counting || (chain && !saved)) && (
            <Field label="Name">
              <input value={rule.name} maxLength={80} onChange={(e) => change({ name: e.target.value })} />
            </Field>
          )}
          {chain &&
            (rule.steps ?? []).map((step, i) => (
              <Field key={i} label={`Step ${i + 1}`}>
                <select value={step} onChange={(e) => change({ steps: rule.steps?.map((s, n) => (n === i ? e.target.value : s)) })}>
                  <option value="">Choose a rule</option>
                  {all
                    .filter((other) => other.kind !== "chain")
                    .map((other) => (
                      <option key={other.id} value={other.id}>
                        {other.name}
                      </option>
                    ))}
                </select>
              </Field>
            ))}
          {counting && (
            <>
              <Field label="Events from">
                <select
                  value={rule.match.log}
                  onChange={(e) => change({ match: { log: e.target.value } })}
                >
                  <option value="app">Application and sign-in logs</option>
                  <option value="web">Web logs</option>
                </select>
              </Field>
              {rule.match.log === "app" ? (
                <>
                  <Field label="Action (any if empty)">
                    <input value={rule.match.action ?? ""} onChange={(e) => match({ action: e.target.value })} />
                  </Field>
                  <Field label="Result">
                    <select value={rule.match.result ?? ""} onChange={(e) => match({ result: e.target.value })}>
                      <option value="">Any</option>
                      <option value="success">Success</option>
                      <option value="failure">Failure</option>
                      <option value="denied">Denied</option>
                    </select>
                  </Field>
                </>
              ) : (
                <>
                  <Field label="Method (any if empty)">
                    <input value={rule.match.method ?? ""} onChange={(e) => match({ method: e.target.value })} />
                  </Field>
                  <Field label="Path contains">
                    <input value={rule.match.pathContains ?? ""} onChange={(e) => match({ pathContains: e.target.value })} />
                  </Field>
                  <Field label="Status codes, such as 401, 403">
                    <input
                      value={statuses}
                      inputMode="numeric"
                      onChange={(e) => {
                        setStatuses(e.target.value);
                        match({ statuses: (e.target.value.match(/\d{3}/g) ?? []).map(Number) });
                      }}
                    />
                  </Field>
                </>
              )}
              <Field label="Count">
                <select value={rule.count} onChange={(e) => change({ count: e.target.value as Rule["count"] })}>
                  <option value="events">Events</option>
                  <option value="paths">Different paths</option>
                  <option value="accounts">Different accounts</option>
                  <option value="objects">Different objects</option>
                </select>
              </Field>
              <Field label="For each">
                <select value={rule.per} onChange={(e) => change({ per: e.target.value as Rule["per"] })}>
                  <option value="source">Source address</option>
                  <option value="account">Account</option>
                </select>
              </Field>
            </>
          )}
          <Field label={sigma && !host ? "One detection for each source within seconds" : host ? "Seconds from a web request" : counting || chain ? "Within seconds (86,400 is a day, up to 90 days)" : "Within seconds"}>
            <NumberInput value={rule.window} max={counting || chain ? 90 * 86400 : 86400} onChange={(window) => change({ window })} />
          </Field>
          {(counting || chain || paths) && (
            <Field label="Cooldown in seconds: more of the same joins the last detection (0 is off)">
              <input
                type="number"
                min={0}
                max={30 * 86400}
                value={rule.cooldown ?? 0}
                onChange={(e) => change({ cooldown: Number(e.target.value) || undefined })}
              />
            </Field>
          )}
          {rule.sources !== undefined && (
            <Field label="From at least this many addresses">
              <NumberInput value={rule.sources} max={10000} onChange={(sources) => change({ sources })} />
            </Field>
          )}
          {rule.learnDays !== undefined && (
            <Field label="Days spent learning what is usual">
              <input
                type="number"
                min={0}
                max={30}
                value={rule.learnDays}
                onChange={(e) => change({ learnDays: Number(e.target.value) })}
              />
            </Field>
          )}
          {decoy && (
            <>
              <Field label={decoyLabels[rule.kind] ?? "Decoys"}>
                <textarea
                  value={decoys}
                  rows={4}
                  onChange={(e) => {
                    setDecoys(e.target.value);
                    change({ decoys: e.target.value.split("\n").map((a) => a.trim()).filter(Boolean) });
                  }}
                />
              </Field>
              <Field label="Addresses, networks or accounts that may touch them, such as your backup">
                <input
                  value={exempt}
                  onChange={(e) => {
                    setExempt(e.target.value);
                    change({ exempt: e.target.value.split(",").map((a) => a.trim()).filter(Boolean) });
                  }}
                />
              </Field>
            </>
          )}
          {(sigma || host || net || sensor || trap || stolen || mark || cloud || rule.kind === "race" || rule.per === "account" || rule.id === "others-records" || rule.id === "walking-records") && (
            <Field label={db ? "Database accounts or addresses to leave out, such as the nightly export" : cloud ? "Identities, addresses or networks to leave out, such as role/deploy" : stolen ? "Public paths, accounts or addresses to leave out" : trap ? "Your backup, monitoring and scanners, as addresses or networks" : sigma && !host ? "Your own scanners, as addresses, or paths or accounts to leave out" : mark ? "Your own scanners, as addresses or networks, or accounts to leave out" : rule.kind === "race" ? "Paths that may repeat, such as /api/events (end with * to match a start)" : net ? "Approved scanners and monitors, as addresses or networks" : sensor ? "Expected machines, destinations or domains, such as an update service" : host ? "Expected programs, files or addresses (end with * to match a start)" : "Leave out these accounts, such as support staff"}>
              <input
                value={exempt}
                onChange={(e) => {
                  setExempt(e.target.value);
                  change({ exempt: e.target.value.split(",").map((a) => a.trim()).filter(Boolean) });
                }}
              />
            </Field>
          )}
          {paths && (
            <Field label="Or within 24 hours">
              <NumberInput value={rule.longThreshold ?? 1} max={10000} onChange={(longThreshold) => change({ longThreshold })} />
            </Field>
          )}
        </div>
        {chain && (
          <p className="row">
            <button type="button" className="button quiet" disabled={(rule.steps?.length ?? 0) >= 5} onClick={() => change({ steps: [...(rule.steps ?? []), ""] })}>
              Add a step
            </button>
            <button type="button" className="button quiet" disabled={(rule.steps?.length ?? 0) <= 2} onClick={() => change({ steps: rule.steps?.slice(0, -1) })}>
              Remove the last
            </button>
          </p>
        )}
        {sigma && (
          <details>
            <summary>Sigma source</summary>
            <pre className="source" tabIndex={0}>
              {rule.sigma}
            </pre>
          </details>
        )}
        {chain && <p>It fires when one source or account sets off each step in turn, within the time above.</p>}

        {!fixed && (
          <>
        <label className="limit">
          <span>
            Alert at <b>{rule.threshold.toLocaleString()}</b>
          </span>
          <input
            type="range"
            min={1}
            max={most}
            value={rule.threshold}
            onChange={(e) => change({ threshold: Number(e.target.value) })}
          />
        </label>
        <NumberInput value={rule.threshold} max={10000} label="Alert at" onChange={(threshold) => change({ threshold })} />

        <fieldset>
          <legend>Try it on</legend>
          <label>
            <input type="radio" checked={practice} onChange={() => setPractice(true)} /> Practice traffic (made up)
          </label>
          <label>
            <input type="radio" checked={!practice} onChange={() => setPractice(false)} /> Our logs, last 7 days
          </label>
        </fieldset>
        {!practice && (
          <>
            <p>Attacks are what imported ARTEX runs sent. You can add other attacking addresses.</p>
            <Field label="Attacking addresses">
              <input value={attackers} placeholder="192.0.2.66, 203.0.113.0/24" onChange={(e) => setAttackers(e.target.value)} />
            </Field>
          </>
        )}
          </>
        )}
      </section>

      {!fixed && (
      <section className="panel" aria-live="polite">
        <h2>What it would do</h2>
        {problem && <p className="warning">{problem}</p>}
        {!problem && !result && <p>Trying the rule</p>}
        {result && (
          <>
            {result.warnings.map((warning) => (
              <p key={warning} className="warning">
                {warning}
              </p>
            ))}
            <div className="scores">
              <p>
                <b>
                  {result.caught} of {result.attacks}
                </b>
                attackers caught
                {result.missed.length > 0 && <small>Missed: {result.missed.join(", ")}</small>}
              </p>
              <p>
                <b>{result.falseAlarms}</b>
                false alarms among {result.normal.toLocaleString()} others
                {result.flagged.length > 0 && <small>Flagged: {result.flagged.join(", ")}</small>}
              </p>
            </div>
            <div className="table" tabIndex={0} role="region" aria-label="Other limits">
              <table>
                <thead>
                  <tr>
                    <th scope="col">Alert at</th>
                    <th scope="col" className="number">
                      Caught
                    </th>
                    <th scope="col" className="number">
                      False alarms
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {result.points.map((p) => (
                    <tr key={p.threshold} className={p.threshold === rule.threshold ? "now" : undefined}>
                      <td>
                        <button type="button" className="link" onClick={() => change({ threshold: p.threshold })}>
                          {p.threshold.toLocaleString()}
                        </button>
                      </td>
                      <td className="number">{p.caught}</td>
                      <td className="number">{p.falseAlarms}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </section>
      )}

      <section className="panel">
        <h2>Save</h2>
        <div className="form">
          <Field label="Severity">
            <select value={rule.severity} onChange={(e) => change({ severity: e.target.value })}>
              {["low", "medium", "high", "critical"].map((s) => (
                <option key={s} value={s}>
                  {s.charAt(0).toUpperCase() + s.slice(1)}
                </option>
              ))}
            </select>
          </Field>
          <Field label="ATT&CK technique (optional)">
            <input value={rule.technique ?? ""} placeholder="T1110.003" onChange={(e) => change({ technique: e.target.value })} />
          </Field>
          <Field label="Suggested next step">
            <input value={rule.next} maxLength={200} onChange={(e) => change({ next: e.target.value })} />
          </Field>
          <Field label="What changed (optional)">
            <input value={note} maxLength={200} onChange={(e) => setNote(e.target.value)} />
          </Field>
        </div>
        <label className="check">
          <input type="checkbox" checked={rule.enabled} onChange={(e) => change({ enabled: e.target.checked })} /> Rule is on
        </label>
        {!fixed && <p>Saving keeps one attack and one normal example from the traffic above as this rule's tests.</p>}
        <div className="row">
          <button
            className="button"
            type="button"
            disabled={busy || (!fixed && !result)}
            onClick={() => send("/api/rules", { rule, traffic, note }, "Saved.")}
          >
            Save rule
          </button>
        </div>
        <p role="status">{message}</p>

        {saved && saved.versions.length > 0 && (
          <details>
            <summary>Earlier versions</summary>
            <ul className="events">
              {[...saved.versions].reverse().map((v) => (
                <li key={v.version} className="row">
                  <span>
                    Version {v.version}, {new Date(v.saved).toLocaleString()}
                    {v.note && `. ${v.note}`}
                  </span>
                  {v.version !== saved.version && (
                    <button
                      type="button"
                      className="button quiet"
                      disabled={busy}
                      onClick={() => send(`/api/rules/${saved.id}/restore`, { version: v.version }, "Restored.")}
                    >
                      Restore
                    </button>
                  )}
                </li>
              ))}
              {!counting && !sigma && !(chain && saved.id !== "probed-then-injected") && (
                <li className="row">
                  <span>The built-in rule</span>
                  <button
                    type="button"
                    className="button quiet"
                    disabled={busy}
                    onClick={() => send(`/api/rules/${saved.id}/restore`, { version: 0 }, "Restored.")}
                  >
                    Restore
                  </button>
                </li>
              )}
            </ul>
          </details>
        )}
      </section>
    </>
  );
}

type SigmaResult = {
  name: string;
  author: string;
  severity: string;
  log: string;
  warnings: string[];
  events: number;
  matches: number;
  examples: string[];
};

/** Reads a Sigma rule, tries it on the stored events, and saves it switched off. */
function SigmaImport({ onImported }: { onImported: (id: string) => void }) {
  const [source, setSource] = useState("");
  const [result, setResult] = useState<SigmaResult>();
  const [problem, setProblem] = useState("");
  const [busy, setBusy] = useState(false);

  const run = <T,>(path: string, done: (answer: T) => void) => {
    setBusy(true);
    setProblem("");
    post<T>(path, { source })
      .then(done)
      .catch((error: Error) => setProblem(error.message))
      .finally(() => setBusy(false));
  };

  return (
    <details className="panel">
      <summary>Import a Sigma rule</summary>
      <Field label="The rule, as YAML">
        <textarea
          value={source}
          rows={8}
          spellCheck={false}
          onChange={(e) => {
            setSource(e.target.value);
            setResult(undefined);
            setProblem("");
          }}
        />
      </Field>
      <p className="muted">Or choose a file.</p>
      <input
        type="file"
        aria-label="Sigma rule file"
        accept=".yml,.yaml"
        onChange={(e) => {
          e.target.files?.[0]?.text().then((text) => {
            setSource(text);
            setResult(undefined);
            setProblem("");
          });
        }}
      />
      <div className="row">
        <button type="button" className="button quiet" disabled={busy || !source.trim()} onClick={() => run<SigmaResult>("/api/rules/sigma/test", setResult)}>
          Try on stored events
        </button>
        <button
          type="button"
          className="button"
          disabled={busy || !result}
          onClick={() =>
            run<{ id: string }>("/api/rules/sigma", ({ id }) => {
              setSource("");
              setResult(undefined);
              onImported(id);
            })
          }
        >
          Import, switched off
        </button>
      </div>
      {problem && (
        <p className="warning" role="alert">
          {problem}
        </p>
      )}
      {result && (
        <div aria-live="polite">
          <p>
            <b>{result.name}</b>, by {result.author}. {result.matches.toLocaleString()} of {result.events.toLocaleString()} stored events from the
            last 7 days match.
          </p>
          {result.warnings.map((warning) => (
            <p key={warning} className="warning">
              {warning}
            </p>
          ))}
          <ul className="events">
            {result.examples.map((example) => (
              <li key={example}>{example}</li>
            ))}
          </ul>
        </div>
      )}
    </details>
  );
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="field">
      {label}
      {children}
    </label>
  );
}

/** A number box that lets the person clear it while typing. */
function NumberInput({ value, max, label, onChange }: { value: number; max: number; label?: string; onChange: (n: number) => void }) {
  const [text, setText] = useState(String(value));
  useEffect(() => setText(String(value)), [value]);
  return (
    <input
      type="number"
      aria-label={label}
      min={1}
      max={max}
      value={text}
      onChange={(event) => {
        setText(event.target.value);
        const n = Number(event.target.value);
        if (Number.isInteger(n) && n >= 1 && n <= max) onChange(n);
      }}
      onBlur={() => setText(String(value))}
    />
  );
}
