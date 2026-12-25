import { type FormEvent, type KeyboardEvent, useEffect, useRef, useState } from "react";
import { Glyph, type Outcome, outcomeNames } from "../outcomes";
import { useRuleNames } from "../rules";
import { useApi } from "../useApi";

type Step = {
  seq: number;
  time: string;
  tool: string;
  summary: string;
  worker: string;
  outcome: Outcome;
  requests: number;
  matched: number;
  need?: string;
  rules: string[];
  sent: string[];
  seen: string[];
};

type Result = {
  task: string;
  name: string;
  started: string;
  offset: number;
  aligned: boolean;
  manual: boolean;
  sources: string[];
  requests: number;
  matched: number;
  totals: Partial<Record<Outcome, number>>;
  warnings: string[];
  steps: Step[];
};

type Run = { id: number; task: string; name: string; started: string };

const outcomes: Outcome[] = ["blocked", "detected", "logged", "missed", "none"];
const silent = "The ARTEXXETRA service did not answer. Check that it is running.";

export function Replay() {
  const { data: runs, failed } = useApi<Run[]>("/api/runs");
  const [chosen, setChosen] = useState<number>();
  const run = runs?.find((r) => r.id === chosen) ?? runs?.[0];

  if (!run) {
    return (
      <>
        <h1>Replay</h1>
        <section className="panel">
          {failed && <p>{silent}</p>}
          {!failed && !runs && <p>Looking for imported runs</p>}
          {runs && (
            <p>
              No runs imported yet. Finish a task in ARTEX, then run <code>artexxetra import-run</code> with its number.
            </p>
          )}
        </section>
      </>
    );
  }
  return (
    <>
      {runs && runs.length > 1 && (
        <label className="field">
          Run
          <select value={run.id} onChange={(event) => setChosen(Number(event.target.value))}>
            {runs.map((r) => (
              <option key={r.id} value={r.id}>
                {r.task}. {r.name.slice(0, 60)} ({new Date(r.started).toLocaleString()})
              </option>
            ))}
          </select>
        </label>
      )}
      <RunReplay key={run.id} run={run} />
    </>
  );
}

function headline(result: Result) {
  const count = (o: Outcome) => result.totals[o] ?? 0;
  const past = count("logged") + count("missed");
  const compared = past + count("blocked") + count("detected");
  if (compared === 0) return "Nothing to compare in this run";
  if (past === 0) return `All ${compared.toLocaleString()} steps were caught`;
  return `${past.toLocaleString()} of ${compared.toLocaleString()} steps got past us`;
}

function clock(result: Result) {
  if (!result.aligned) return "The clocks are not lined up.";
  const seconds = Math.abs(result.offset);
  const by = result.manual ? "set by you" : `worked out from ${result.matched.toLocaleString()} matching requests`;
  if (seconds === 0) return `The clocks agree, ${by}.`;
  return `Our logs' clock is ${seconds} s ${result.offset > 0 ? "ahead of" : "behind"} ARTEX's, ${by}.`;
}

function RunReplay({ run }: { run: Run }) {
  const [offset, setOffset] = useState<number>();
  const path = `/api/runs/${run.id}/replay${offset === undefined ? "" : `?offset=${offset}`}`;
  const { data: result, failed } = useApi<Result>(path);
  const [selected, setSelected] = useState(0);
  const [filter, setFilter] = useState<Outcome>();
  const lane = useRef<HTMLDivElement>(null);

  const steps = result?.steps.filter((s) => !filter || s.outcome === filter) ?? [];
  const index = Math.min(selected, Math.max(steps.length - 1, 0));
  const step = steps[index];

  useEffect(() => {
    lane.current?.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: "nearest", inline: "nearest" });
  }, [index, filter]);

  if (!result) {
    return (
      <>
        <h1>Replay</h1>
        <p className="muted">{failed ? silent : "Lining up the run"}</p>
      </>
    );
  }

  const onKey = (event: KeyboardEvent) => {
    const to = { ArrowLeft: index - 1, ArrowRight: index + 1, Home: 0, End: steps.length - 1 }[event.key];
    if (to === undefined) return;
    event.preventDefault();
    setSelected(Math.max(0, Math.min(steps.length - 1, to)));
  };

  return (
    <>
      <h1>{headline(result)}</h1>
      <p className="muted">
        ARTEX task {result.task}, {new Date(result.started).toLocaleString()}. {clock(result)}
        {result.sources.length > 0 && ` ARTEX was ${result.sources.join(", ")}.`}
      </p>
      {result.warnings.map((warning) => (
        <p key={warning} className="warning">
          {warning}
        </p>
      ))}

      <div className="key" role="group" aria-label="Show one result">
        {outcomes.map((o) => (
          <button
            key={o}
            type="button"
            aria-pressed={filter === o}
            onClick={() => {
              setFilter(filter === o ? undefined : o);
              setSelected(0);
            }}
          >
            <Glyph outcome={o} />
            <span>
              <b>{(result.totals[o] ?? 0).toLocaleString()}</b> {outcomeNames[o].toLowerCase()}
            </span>
          </button>
        ))}
      </div>

      {steps.length > 0 && (
        <>
          <div className="sides">
            <span>Above: what ARTEX did. Below: what we did.</span>
            <span>
              Step {index + 1} of {steps.length}
            </span>
          </div>
          <div
            ref={lane}
            className="lane"
            role="listbox"
            aria-label="Steps in this run"
            aria-orientation="horizontal"
            aria-activedescendant={`step-${index}`}
            tabIndex={0}
            onKeyDown={onKey}
          >
            {steps.map((s, i) => (
              <div
                key={`${s.seq}-${s.time}`}
                id={`step-${i}`}
                role="option"
                aria-selected={i === index}
                aria-label={`${new Date(s.time).toLocaleTimeString()}, ${s.tool || "requests"}, ${outcomeNames[s.outcome]}`}
                onClick={() => setSelected(i)}
              >
                <Glyph outcome={s.outcome} />
              </div>
            ))}
          </div>
        </>
      )}
      {step ? <Detail step={step} /> : <p className="muted">No steps {filter ? "with this result" : "in this run"}.</p>}

      <ClockForm offset={offset} onSet={setOffset} current={result.offset} />
    </>
  );
}

function answer(step: Step, ruleName: (id: string) => string) {
  const found = `${step.matched.toLocaleString()} of its ${step.requests.toLocaleString()} requests are in our logs.`;
  const names = step.rules.map(ruleName).join(", ");
  switch (step.outcome) {
    case "blocked":
      return `The server refused every request. ${found}`;
    case "detected":
      return `Noticed by: ${names}. ${found}`;
    case "logged":
      return `No rule noticed. ${found}`;
    case "missed":
      return "We have no record of this step.";
    case "none":
      return "ARTEX recorded no request or network command for this step, so there is nothing to match.";
  }
}

function Detail({ step }: { step: Step }) {
  const ruleName = useRuleNames();
  return (
    <div className="two" aria-live="polite">
      <section>
        <p className="who">ARTEX at {new Date(step.time).toLocaleTimeString()}</p>
        <h2>{step.tool || "Requests"}</h2>
        {/* The summary comes from ARTEX, so it is shown as text only. */}
        <p className="summary long">{step.summary}</p>
        {step.sent.length > 0 && <Lines lines={step.sent} total={step.requests} />}
      </section>
      <section>
        <p className="who">Our side</p>
        <h2>{outcomeNames[step.outcome]}</h2>
        <p>{answer(step, ruleName)}</p>
        {step.need && (
          <p className="need">
            <b>Log needed:</b> {step.need}
          </p>
        )}
        {step.seen.length > 0 && <Lines lines={step.seen} total={step.matched} />}
      </section>
    </div>
  );
}

function Lines({ lines, total }: { lines: string[]; total: number }) {
  return (
    <pre className="lines" tabIndex={0}>
      {lines.join("\n")}
      {total > lines.length && `\nand ${(total - lines.length).toLocaleString()} more`}
    </pre>
  );
}

function ClockForm({ offset, current, onSet }: { offset?: number; current: number; onSet: (offset?: number) => void }) {
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    onSet(Number(new FormData(event.currentTarget).get("offset")));
  };
  return (
    <details>
      <summary>Set the clock difference yourself</summary>
      <form className="row" onSubmit={submit}>
        <label className="field">
          Seconds our clock is ahead
          <input name="offset" type="number" min={-900} max={900} step={1} required defaultValue={offset ?? current} />
        </label>
        <button className="button" type="submit">
          Line up again
        </button>
        {offset !== undefined && (
          <button className="button quiet" type="button" onClick={() => onSet(undefined)}>
            Work it out
          </button>
        )}
      </form>
    </details>
  );
}
