import { type FormEvent, useState } from "react";
import { post } from "../api";
import { type Me, useSession } from "../shell/session";
import { FactorsPanel } from "../shell/Factors";
import { useApi } from "../useApi";

type User = {
  id: number;
  issuer: string;
  subject: string;
  name: string;
  email: string;
  first: string;
  last: string;
  disabled: boolean;
  roles: string[];
  groups: string[];
  effective: string[];
};
type Role = { name: string; policies: string[] };
type Group = { name: string; roles: string[] };
type Policy = { name: string; permissions: string[] };
type Access = { users: User[]; roles: Role[]; groups: Group[]; policies: Policy[]; permissions: string[] };

const ACCESS = "/api/access";

/** Runs a change, then asks for the list again. Shows what went wrong in words. */
function useChange(reload: () => void) {
  const [problem, setProblem] = useState("");
  const send = (path: string, body: object, done?: () => void) => {
    setProblem("");
    post(path, body)
      .then(() => {
        done?.();
        reload();
      })
      .catch((error: Error) => setProblem(error.message));
  };
  return { send, problem };
}

/** Checkboxes for picking names from a list. */
function Picks({ label, names, chosen, onChange }: { label: string; names: string[]; chosen: string[]; onChange: (next: string[]) => void }) {
  return (
    <fieldset className="picks">
      <legend>{label}</legend>
      {names.length === 0 && <p className="muted">None yet.</p>}
      {names.map((name) => (
        <label key={name} className="pick">
          <input
            type="checkbox"
            checked={chosen.includes(name)}
            onChange={(e) => onChange(e.target.checked ? [...chosen, name] : chosen.filter((n) => n !== name))}
          />{" "}
          {name}
        </label>
      ))}
    </fieldset>
  );
}

function NoAccess({ problem }: { problem: string }) {
  return <p className="warning">{problem || "The Users section needs the user management permission. Ask an administrator."}</p>;
}

/** Your account: who you are, the role you are using, and switching roles. */
export function Account() {
  const { data: me, reload } = useSession();
  const [problem, setProblem] = useState("");
  if (!me) return null;
  const switchTo = (role: string) => {
    setProblem("");
    post("/api/session/role", { role })
      .then(reload)
      .catch((error: Error) => setProblem(error.message));
  };
  return (
    <>
      <h1>Your account</h1>
      <section className="panel">
        <p>
          <b>{me.name || "Signed in"}</b> {me.email && <span className="muted">{me.email}</span>}
        </p>
        {me.local ? (
          <p className="muted">Sign-in is not set up. This console is open to this machine only.</p>
        ) : (
          <>
            <p className="muted">Provider: {me.issuer}</p>
            <label className="field">
              Role in use
              <select value={me.role ?? ""} onChange={(e) => switchTo(e.target.value)}>
                {me.roles.map((role) => (
                  <option key={role} value={role}>
                    {role}
                  </option>
                ))}
              </select>
            </label>
            <p className="muted">Only the permissions of this role apply until you switch.</p>
            <form method="post" action="/auth/logout">
              <button className="button" type="submit">
                Sign out
              </button>
            </form>
          </>
        )}
        <p role="status">{problem}</p>
      </section>
      {!me.local && <FactorsPanel />}
      <PermissionList me={me} />
    </>
  );
}

function PermissionList({ me }: { me: Me }) {
  return (
    <section className="panel">
      <h2>Permissions in this role</h2>
      {me.permissions.length === 0 ? <p>None.</p> : <p className="mono">{me.permissions.join(", ")}</p>}
    </section>
  );
}

/** Each person who has signed in, with the roles and groups they hold. */
export function Users() {
  const { data, failed, reload } = useApi<Access>(ACCESS);
  const { send, problem } = useChange(reload);
  if (failed && !data) return <NoAccess problem="" />;
  if (!data) return null;
  return (
    <>
      <h1>Users</h1>
      <p className="muted">
        People appear here the first time they sign in. No passwords are kept. Give them roles here. Until then they can do nothing.
      </p>
      {data.users.length === 0 && <p>Nobody has signed in yet.</p>}
      {data.users.map((u) => (
        <UserRow key={u.id} user={u} roles={data.roles} groups={data.groups} send={send} />
      ))}
      <p role="status">{problem}</p>
    </>
  );
}

function UserRow({ user, roles, groups, send }: { user: User; roles: Role[]; groups: Group[]; send: (p: string, b: object, d?: () => void) => void }) {
  const [chosenRoles, setRoles] = useState(user.roles);
  const [chosenGroups, setGroups] = useState(user.groups);
  const base = `${ACCESS}/users/${user.id}`;
  const save = (event: FormEvent) => {
    event.preventDefault();
    send(`${base}/roles`, { roles: chosenRoles }, () => undefined);
    send(`${base}/groups`, { groups: chosenGroups });
  };
  return (
    <section className="panel">
      <h2>
        {user.name || user.email || user.subject} {user.disabled && <span className="warning">disabled</span>}
      </h2>
      <p className="muted">
        {user.email} · {user.issuer} · last signed in {new Date(user.last).toLocaleString()}
      </p>
      <form onSubmit={save}>
        <Picks label="Roles" names={roles.map((r) => r.name)} chosen={chosenRoles} onChange={setRoles} />
        <Picks label="Groups" names={groups.map((g) => g.name)} chosen={chosenGroups} onChange={setGroups} />
        <button className="button" type="submit">
          Save roles and groups
        </button>
      </form>
      <div className="row">
        <button type="button" className="button" onClick={() => send(`${base}/disabled`, { disabled: !user.disabled })}>
          {user.disabled ? "Enable" : "Disable"}
        </button>
        <button type="button" className="button" onClick={() => send(`${base}/remove`, {})}>
          Remove
        </button>
      </div>
    </section>
  );
}

/** Roles: named sets of policies. A person assumes one at a time. */
export function Roles() {
  const { data, failed, reload } = useApi<Access>(ACCESS);
  const { send, problem } = useChange(reload);
  const [policies, setPolicies] = useState<string[]>([]);
  if (failed && !data) return <NoAccess problem="" />;
  if (!data) return null;
  const create = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const name = String(new FormData(event.currentTarget).get("name") ?? "");
    send(`${ACCESS}/roles`, { name, policies }, () => setPolicies([]));
  };
  return (
    <>
      <h1>Roles</h1>
      <p className="muted">A role is a set of policies. Changing a role changes everyone who holds it, on their next request.</p>
      <section className="panel">
        {data.roles.map((r) => (
          <p key={r.name}>
            <b>{r.name}</b> <span className="muted">{r.policies.join(", ") || "no policies"}</span>{" "}
            <button type="button" className="button" onClick={() => send(`${ACCESS}/roles/${encodeURIComponent(r.name)}/remove`, {})}>
              Remove
            </button>
          </p>
        ))}
      </section>
      <form className="panel" onSubmit={create}>
        <h2>New role</h2>
        <label className="field">
          Name
          <input name="name" maxLength={40} required />
        </label>
        <Picks label="Policies" names={data.policies.map((p) => p.name)} chosen={policies} onChange={setPolicies} />
        <button className="button" type="submit">
          Save role
        </button>
      </form>
      <p role="status">{problem}</p>
    </>
  );
}

/** Groups give their roles to everyone in them. */
export function Groups() {
  const { data, failed, reload } = useApi<Access>(ACCESS);
  const { send, problem } = useChange(reload);
  const [chosen, setChosen] = useState<string[]>([]);
  if (failed && !data) return <NoAccess problem="" />;
  if (!data) return null;
  const create = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const name = String(new FormData(event.currentTarget).get("name") ?? "");
    send(`${ACCESS}/groups`, { name, roles: chosen }, () => setChosen([]));
  };
  return (
    <>
      <h1>Groups</h1>
      <p className="muted">A group gives its roles to everyone in it. Add people to a group on the Users page.</p>
      <section className="panel">
        {data.groups.length === 0 && <p>No groups yet.</p>}
        {data.groups.map((g) => (
          <p key={g.name}>
            <b>{g.name}</b> <span className="muted">{g.roles.join(", ") || "no roles"}</span>{" "}
            <button type="button" className="button" onClick={() => send(`${ACCESS}/groups/${encodeURIComponent(g.name)}/remove`, {})}>
              Remove
            </button>
          </p>
        ))}
      </section>
      <form className="panel" onSubmit={create}>
        <h2>New group</h2>
        <label className="field">
          Name
          <input name="name" maxLength={40} required />
        </label>
        <Picks label="Roles" names={data.roles.map((r) => r.name)} chosen={chosen} onChange={setChosen} />
        <button className="button" type="submit">
          Save group
        </button>
      </form>
      <p role="status">{problem}</p>
    </>
  );
}

/** Policies are fixed in the service. This lists what each one allows. */
export function Policies() {
  const { data, failed } = useApi<Access>(ACCESS);
  if (failed && !data) return <NoAccess problem="" />;
  if (!data) return null;
  return (
    <>
      <h1>Policies</h1>
      <p className="muted">A policy lists what is allowed. Anything not allowed is refused. Policies are fixed in this version of ARTEXXETRA.</p>
      {data.policies.map((p) => (
        <section className="panel" key={p.name}>
          <h2>{p.name}</h2>
          <p className="mono">{p.permissions.join(", ")}</p>
        </section>
      ))}
    </>
  );
}

type SignInSettings = {
  enabled: boolean;
  issuer?: string;
  clientID?: string;
  redirectURL?: string;
  clientSecret: boolean;
  firstAdmin: boolean;
  requireFactor: boolean;
  hostNames: string[];
  sessionHours: number;
};

/** How sign-in is set up when the service starts. Read only: the values come from flags and the environment. */
export function SignInSettingsScreen() {
  const { data, failed } = useApi<SignInSettings>("/api/access/sign-in");
  if (failed && !data) return <NoAccess problem="" />;
  if (!data) return null;
  return (
    <>
      <h1>Sign-in</h1>
      <p className="muted">People sign in through one OpenID Connect provider. These values are set when the service starts, with flags and an environment variable.</p>
      {!data.enabled ? (
        <section className="panel">
          <p>Sign-in is off. The console is open only on this machine. To turn it on, start the service with -oidc-issuer, -oidc-client-id and -oidc-redirect-url.</p>
        </section>
      ) : (
        <section className="panel">
          <dl className="facts">
            <dt>Provider</dt>
            <dd className="mono">{data.issuer}</dd>
            <dt>Client ID</dt>
            <dd className="mono">{data.clientID}</dd>
            <dt>Redirect address</dt>
            <dd className="mono">{data.redirectURL}</dd>
            <dt>Client secret</dt>
            <dd>{data.clientSecret ? "Set in the environment" : "Not used (public client)"}</dd>
            <dt>Second factor</dt>
            <dd>{data.requireFactor ? "Required of everyone" : "Optional, asked for by those who add one"}</dd>
            <dt>First administrator</dt>
            <dd>{data.firstAdmin ? "Named at start-up" : "Not named"}</dd>
            <dt>Session length</dt>
            <dd>{data.sessionHours} hours</dd>
            <dt>Host names</dt>
            <dd className="mono">{data.hostNames.length ? data.hostNames.join(", ") : "Local names only"}</dd>
          </dl>
          <p className="muted">Apple sign-in is not built yet. Second factors are added under Your account.</p>
        </section>
      )}
    </>
  );
}
