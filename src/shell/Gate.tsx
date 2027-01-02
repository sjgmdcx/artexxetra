import type { ReactNode } from "react";
import { EnrolStep, SecondFactorStep } from "./Factors";
import { type Me, useSession } from "./session";

/** Shows the console only to someone signed in and given a role. */
export function Gate({ children }: { children: ReactNode }) {
  const { data, failed, reload } = useSession();
  if (!data) {
    return failed ? <p className="panel">The ARTEXXETRA service did not answer. Check that it is running.</p> : null;
  }
  if (!data.signedIn && data.step === "verify") return <SecondFactorStep kinds={data.factors ?? []} onDone={reload} />;
  if (!data.signedIn && data.step === "enrol") return <EnrolStep onDone={reload} />;
  if (!data.signedIn) return <SignIn url={data.signInURL} />;
  if (data.waiting) return <Waiting me={data} />;
  return <>{children}</>;
}

function SignIn({ url }: { url?: string }) {
  return (
    <main className="gate panel">
      <h1>Sign in to ARTEXXETRA</h1>
      <p className="muted">Use the account your administrator set up. Nothing here needs a password kept by ARTEXXETRA.</p>
      {url ? (
        <a className="button" href={url}>
          Sign in
        </a>
      ) : (
        <p>Sign-in is not set up on this service.</p>
      )}
    </main>
  );
}

function Waiting({ me }: { me: Me }) {
  return (
    <main className="gate panel">
      <h1>Waiting for access</h1>
      <p>
        You are signed in as <b>{me.name || me.email}</b>. Nothing is open to you until an administrator gives you a role.
      </p>
      <form method="post" action="/auth/logout">
        <button className="button" type="submit">
          Sign out
        </button>
      </form>
    </main>
  );
}
