import { type FormEvent, useState } from "react";
import { post } from "../api";

type Step = { text: string; kind?: "block" | "isolate" | string; source?: string; machine?: string; seconds?: number };
type Report = {
  playbook: string;
  summary: string;
  verdict: string;
  checks: { question: string; answer: "yes" | "no" | "unknown"; detail?: string }[];
  steps: Step[];
  gaps: string[];
  model: boolean;
};
type Reply = { question: string; answer: string; model: string; passed?: string; facts: { id: string; text: string }[] };

const answers = { yes: "Yes", no: "No", unknown: "Can't tell from the logs" };

/** An alert worked by its playbook, with questions for the model if one is set up. */
export function Investigation({ id, onChange }: { id: number; onChange: () => void }) {
  const [report, setReport] = useState<Report>();
  const [proposed, setProposed] = useState<Set<string>>(new Set());
  const [question, setQuestion] = useState("");
  const [replies, setReplies] = useState<Reply[]>([]);
  const [problem, setProblem] = useState("");
  const [busy, setBusy] = useState(false);

  const run = (work: () => Promise<void>) => {
    setBusy(true);
    setProblem("");
    work()
      .then(onChange)
      .catch((error: Error) => setProblem(error.message))
      .finally(() => setBusy(false));
  };

  const investigate = () =>
    run(async () => {
      setReport(await post<Report>(`/api/alerts/${id}/investigate`, {}));
      setProposed(new Set());
    });

  const propose = (step: Step) =>
    run(async () => {
      await post(`/api/alerts/${id}/propose`, step);
      setProposed((was) => new Set(was).add(step.text));
    });

  const ask = (event: FormEvent) => {
    event.preventDefault();
    run(async () => {
      const reply = await post<Reply>(`/api/alerts/${id}/ask`, { question });
      setReplies((was) => [...was, reply]);
      setQuestion("");
    });
  };

  return (
    <>
      <div className="row">
        <button className="button" type="button" disabled={busy} onClick={investigate}>
          {report ? "Investigate again" : "Investigate"}
        </button>
      </div>
      {problem && <p role="alert">{problem}</p>}
      {report && (
        <div aria-live="polite">
          <h3>{report.playbook} playbook</h3>
          <p>
            <b>{report.summary}</b> Verdict: {report.verdict}.
          </p>
          <ul className="events">
            {report.checks.map((c) => (
              <li key={c.question} className="long">
                {c.question} <b>{answers[c.answer]}</b>
                {c.detail && <small>: {c.detail}</small>}
              </li>
            ))}
          </ul>
          {report.gaps.length > 0 && <p className="long muted">{report.gaps.join(" ")}</p>}
          <h3>What you could do</h3>
          {report.steps.length === 0 && <p>Nothing more is suggested.</p>}
          <ul className="events">
            {report.steps.map((step) => (
              <li key={step.text}>
                <p className="long">{step.text}</p>
                {step.kind &&
                  (proposed.has(step.text) ? (
                    <p>
                      Waiting on <a href="/defensive/approvals">Response approvals</a>.
                    </p>
                  ) : (
                    <button className="button quiet" type="button" disabled={busy} onClick={() => propose(step)}>
                      Propose this
                    </button>
                  ))}
              </li>
            ))}
          </ul>
          {report.model && (
            <>
              {replies.map((reply, i) => (
                <div key={i}>
                  <p className="long">
                    <b>{reply.question}</b>
                  </p>
                  <p className="long">{reply.answer}</p>
                  <p className="long muted">
                    {reply.facts.length ? reply.facts.map((f) => `${f.id}: ${f.text}`).join(" ") : "It cites no fact, so don't rely on it."} From{" "}
                    {reply.model}.{reply.passed && ` ${reply.passed}.`}
                  </p>
                </div>
              ))}
              <form className="row" onSubmit={ask}>
                <label className="field">
                  Ask about this alert (your question goes to the model as you type it)
                  <input value={question} maxLength={500} onChange={(e) => setQuestion(e.target.value)} />
                </label>
                <button className="button quiet" type="submit" disabled={busy || !question.trim()}>
                  Ask
                </button>
              </form>
            </>
          )}
        </div>
      )}
    </>
  );
}
