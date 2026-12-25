import { useApi } from "../useApi";
import { useRuleNames } from "../rules";

type Fix = {
  run: string;
  finding: string;
  name: string;
  severity: string;
  tested: string;
  fix: "fixed" | "reproduced" | "not confirmed";
  rule: "caught" | "missed" | "not checked";
  rules: string[];
};

const fixes = { fixed: "Fixed", reproduced: "Still works", "not confirmed": "Fix not confirmed" };

export function Fixes() {
  const { data, failed } = useApi<Fix[]>("/api/fixes");
  const ruleName = useRuleNames();
  const open = data?.filter((f) => f.fix !== "fixed").length ?? 0;
  return (
    <>
      <h1>{data ? `${open} not confirmed fixed` : "Fixes"}</h1>
      <p className="muted">
        Start a retest in ARTEX, then run import-retests. The fix is ARTEX's verdict. The rule line says whether we noticed the attempt.
      </p>
      {failed && <p>The ARTEXXETRA service did not answer. Check that it is running.</p>}
      {data?.length === 0 && <p>No retests have been imported.</p>}
      {data && data.length > 0 && (
        <section className="panel">
          <ul className="events">
            {data.map((f) => (
              <li key={`${f.run} ${f.finding}`}>
                <p className="long">
                  <b>{f.name || `Finding ${f.finding}`}</b> {f.severity && `(${f.severity})`} in {f.run}
                </p>
                <p className="long">
                  Fix: <b>{fixes[f.fix]}</b>. Our rules: <b>{f.rule}</b>
                  {f.rules.length > 0 && ` by ${f.rules.map(ruleName).join(", ")}`}. Retested {new Date(f.tested).toLocaleString()}.
                </p>
              </li>
            ))}
          </ul>
        </section>
      )}
    </>
  );
}
