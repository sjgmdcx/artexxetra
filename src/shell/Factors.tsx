import { type FormEvent, useState } from "react";
import { post } from "../api";
import { useApi } from "../useApi";
import { makePasskey, passkeysSupported, usePasskey } from "./passkeys";

type Factor = { id: number; kind: "passkey" | "totp"; label: string; created: string; last?: string };
type FactorsView = { factors: Factor[]; requireFactor: boolean; step?: string };
type Enrolment = { secret: string; uri: string };

const ACCOUNT = "/api/account/factors";

function message(error: unknown): string {
  return error instanceof Error ? error.message : "Something went wrong. Try again.";
}

/** The passkeys and authenticator app a person has, with their own set-up. */
export function FactorsPanel({ onChange }: { onChange?: () => void }) {
  const { data, failed, reload } = useApi<FactorsView>(ACCOUNT);
  const [problem, setProblem] = useState("");
  const [busy, setBusy] = useState(false);
  const [name, setName] = useState("");
  const [enrolment, setEnrolment] = useState<Enrolment>();
  const [code, setCode] = useState("");

  const run = async (task: () => Promise<unknown>) => {
    setProblem("");
    setBusy(true);
    try {
      await task();
      reload();
      onChange?.();
    } catch (error) {
      setProblem(message(error));
    } finally {
      setBusy(false);
    }
  };

  const addPasskey = (event: FormEvent) => {
    event.preventDefault();
    void run(async () => {
      const options = await post<{ publicKey: unknown }>(`${ACCOUNT}/passkey/begin`, { label: name.trim() });
      const answer = await makePasskey(options as { publicKey: any });
      await post(`${ACCOUNT}/passkey/finish`, answer);
      setName("");
    });
  };

  const startApp = () =>
    void run(async () => {
      setEnrolment(await post<Enrolment>(`${ACCOUNT}/totp/begin`, {}));
      setCode("");
    });

  const confirmApp = (event: FormEvent) => {
    event.preventDefault();
    void run(async () => {
      await post(`${ACCOUNT}/totp/confirm`, { code: code.trim() });
      setEnrolment(undefined);
      setCode("");
    });
  };

  const remove = (factor: Factor) => {
    if (!window.confirm(`Remove ${factor.label}? You will no longer use it to sign in.`)) return;
    void run(() => post(`${ACCOUNT}/${factor.id}/remove`, {}));
  };

  if (!data) return failed ? <p className="warning">Your second factors could not be read.</p> : null;
  const hasApp = data.factors.some((f) => f.kind === "totp");

  return (
    <section className="panel" aria-label="Second factors">
      <h2>Second factors</h2>
      <p className="muted">
        {data.requireFactor
          ? "Everyone adds a second factor before using the console. Keep at least one."
          : "Add a passkey or an authenticator app, and you will be asked for it each time you sign in."}
      </p>
      {data.factors.length === 0 ? (
        <p className="muted">None yet.</p>
      ) : (
        <ul className="events">
          {data.factors.map((f) => (
            <li key={f.id}>
              <b>{f.label}</b> <span className="muted">{f.kind === "passkey" ? "passkey" : "authenticator app"}</span>{" "}
              <button className="button" type="button" disabled={busy} onClick={() => remove(f)}>
                Remove
              </button>
            </li>
          ))}
        </ul>
      )}

      {passkeysSupported() ? (
        <form onSubmit={addPasskey}>
          <label className="field">
            Name for a new passkey
            <input value={name} maxLength={40} placeholder="Passkey" onChange={(e) => setName(e.target.value)} />
          </label>
          <button className="button" type="submit" disabled={busy}>
            Add a passkey
          </button>
        </form>
      ) : (
        <p className="muted">This browser cannot use passkeys.</p>
      )}

      {!hasApp && !enrolment && (
        <button className="button" type="button" disabled={busy} onClick={startApp}>
          Set up an authenticator app
        </button>
      )}
      {enrolment && (
        <form onSubmit={confirmApp}>
          <p>
            Add this account to your authenticator app, either by opening the link or typing the key. Then enter the six-digit code it shows.
          </p>
          <p>
            <a href={enrolment.uri}>Open in an authenticator app</a>
          </p>
          <p className="mono">{enrolment.secret}</p>
          <label className="field">
            Code from the app
            <input inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} />
          </label>
          <button className="button" type="submit" disabled={busy || code.trim() === ""}>
            Confirm
          </button>
        </form>
      )}
      <p role="status">{problem}</p>
    </section>
  );
}

/** Asks for a second factor after the provider has signed the person in. */
export function SecondFactorStep({ kinds, onDone }: { kinds: string[]; onDone: () => void }) {
  const [problem, setProblem] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);

  const attempt = async (task: () => Promise<unknown>) => {
    setProblem("");
    setBusy(true);
    try {
      await task();
      onDone();
    } catch (error) {
      setProblem(message(error));
    } finally {
      setBusy(false);
    }
  };

  const withPasskey = () =>
    attempt(async () => {
      const options = await post<{ publicKey: unknown }>("/auth/factor/passkey/begin", {});
      await post("/auth/factor/passkey/finish", await usePasskey(options as { publicKey: any }));
    });

  const withCode = (event: FormEvent) => {
    event.preventDefault();
    void attempt(() => post("/auth/factor/app", { code: code.trim() }));
  };

  return (
    <main className="gate panel">
      <h1>Check it is you</h1>
      <p className="muted">Use a passkey on this device, or the code from your authenticator app.</p>
      {kinds.includes("passkey") && passkeysSupported() && (
        <button className="button" type="button" disabled={busy} onClick={withPasskey}>
          Use a passkey
        </button>
      )}
      {kinds.includes("totp") && (
        <form onSubmit={withCode}>
          <label className="field">
            Code from your authenticator app
            <input inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} />
          </label>
          <button className="button" type="submit" disabled={busy || code.trim() === ""}>
            Check code
          </button>
        </form>
      )}
      <p role="status">{problem}</p>
      <form method="post" action="/auth/logout">
        <button className="button" type="submit">
          Sign out
        </button>
      </form>
    </main>
  );
}

/** Asks someone who must have a second factor to add one before the console opens. */
export function EnrolStep({ onDone }: { onDone: () => void }) {
  return (
    <main className="gate">
      <h1>Add a second factor</h1>
      <p className="muted">Your administrator requires a passkey or an authenticator app before you use ARTEXXETRA.</p>
      <FactorsPanel onChange={onDone} />
      <form method="post" action="/auth/logout">
        <button className="button" type="submit">
          Sign out
        </button>
      </form>
    </main>
  );
}
