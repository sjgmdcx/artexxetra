import type { IconName } from "./icons";

export type Area = "offensive" | "defensive" | "settings";
export type Side = "offensive" | "defensive";

/** How much of a screen works against the service today. Never claim more than this. */
export type State = "live" | "partly" | "none";

export const stateNames: Record<State, string> = { live: "Live", partly: "Partly live", none: "Not connected" };

export type Screen = {
  path: string;
  name: string;
  icon: IconName;
  state: State;
  /** The issue that will connect it, where there is one. */
  issue?: number;
  /** What the screen is for. Shown where it isn't connected yet. */
  what: string;
};

const off = (id: string, name: string, icon: IconName, state: State, what: string, issue?: number): Screen => ({
  path: id ? `/offensive/${id}` : "/offensive", name, icon, state, what, issue,
});
const def = (id: string, name: string, icon: IconName, state: State, what: string, issue?: number): Screen => ({
  path: id ? `/defensive/${id}` : "/defensive", name, icon, state, what, issue,
});

/** Each Offensive work screen and its answer on the Defensive side. */
export const pairs: [Screen, Screen][] = [
  [off("", "Dashboard", "dash", "partly", "Runs, findings and what is waiting for you."),
    def("", "Overview", "dash", "live", "What is attacking you, what was stopped and what can't be seen.")],
  [off("chat", "Agent chat", "chat", "none", "Talk to the main agent while it works.", 181),
    def("chat", "Analyst chat", "chat", "none", "Ask about an attack. The agent proposes and a person decides.", 180)],
  [off("tasks", "Tasks", "run", "partly", "Start and follow tests against systems you may test.", 135),
    def("investigations", "Investigations", "find", "live", "Alerts that look like steps of one attack.")],
  [off("findings", "Findings", "bug", "partly", "What ARTEX found.", 182),
    def("alerts", "Attacks", "bell", "live", "Someone using a weakness.")],
  [off("traffic", "Traffic", "traffic", "partly", "What ARTEX sent.", 182),
    def("requests", "Requests received", "traffic", "live", "The same requests, seen from your side.")],
  [off("tools", "Tool execution", "term", "live", "Each command an agent ran."),
    def("actions", "Response actions", "stop", "live", "What was blocked or contained.")],
  [off("recording", "LLM recording", "rec", "none", "Every call to a model, with the prompt and the reply.", 182),
    def("decisions", "Agent decisions", "rec", "none", "What each defence agent asked a model and what a person then did.", 180)],
  [off("assets", "Assets", "asset", "none", "What the engine knows exists.", 183),
    def("assets", "Protected assets", "shield", "partly", "What you defend, and whether anything watches it.", 185)],
  [off("sync", "Asset sync", "sync", "none", "Bring assets in from another source.", 183),
    def("sources", "Log sources", "src", "live", "Where the facts come from.")],
  [off("workspace", "Workspace", "folder", "none", "Files the agents made or downloaded.", 182),
    def("evidence", "Evidence", "folder", "none", "Files kept for a case. Until then, each alert on Attacks holds its own evidence.", 174)],
  [off("approvals", "Approvals", "ok", "none", "Actions an agent wants to take, waiting for a person.", 135),
    def("approvals", "Response approvals", "ok", "live", "Proposed responses and your agents' held tool calls, waiting for a person.")],
];

/** Screens with no Offensive twin. */
export const extras: Screen[] = [
  def("hunt", "Hunt", "find", "live", "Search everything stored for signs of an attacker."),
  def("reports", "Threat reports", "doc", "live", "Turn a report into things you can hunt."),
  def("replay", "Test replay", "replay", "live", "An ARTEX run lined up against what was seen."),
  def("coverage", "Coverage", "grid", "live", "Which techniques have been tested."),
  def("fixes", "Fixes", "check", "live", "Retested findings."),
  def("import", "Import logs", "doc", "none", "Add a log file by hand, check it with the same rules and share the findings.", 176),
  def("team", "Team chat", "users", "none", "Reply to findings, ask agents to investigate and approve corrections.", 176),
];

export const matched: Record<Side, Screen> = {
  offensive: off("matched", "Matched view", "swap", "live", ""),
  defensive: def("matched", "Matched view", "swap", "live", ""),
};

export const work: Record<Side, Screen[]> = {
  offensive: [matched.offensive, ...pairs.map(([o]) => o)],
  defensive: [matched.defensive, ...pairs.map(([, d]) => d), ...extras],
};

const set = (id: string, name: string, icon: IconName, what: string, issue?: number, state: State = "none"): Screen => ({
  path: `/settings/${id}`, name, icon, state, what, issue,
});

export const account = set("account", "Your account", "ok", "Who you are signed in as, and the role you are using.", 134, "live");

export const access: Screen[] = [
  account,
  set("users", "Users", "user", "People appear here the first time they sign in, and are given groups and roles. No passwords are kept.", 134, "live"),
  set("groups", "Groups", "users", "A group gives its roles to everyone in it.", 134, "live"),
  set("roles", "Roles", "key", "A role is a set of policies. A person assumes one role at a time.", 134, "live"),
  set("policies", "Policies", "doc", "A policy lists what is allowed. Anything not allowed is refused.", 134, "live"),
  set("sign-in", "Sign-in", "lock", "How people sign in: the provider, and who may sign in at all. Set with flags when the service starts.", 134, "live"),
];

export type Config = { id: string; name: string; icon: IconName; sides: Record<Side, Screen> };

const config = (id: string, name: string, icon: IconName, o: [State, string, number?], d: [State, string, number?]): Config => ({
  id, name, icon,
  sides: {
    offensive: { path: `/settings/${id}/offensive`, name, icon, state: o[0], what: o[1], issue: o[2] ?? 184 },
    defensive: { path: `/settings/${id}/defensive`, name, icon, state: d[0], what: d[1], issue: d[2] },
  },
});

export const configuration: Config[] = [
  config("models", "Models (LLM)", "llm", ["none", "The models, keys and limits the attack agents use. Today these are set in ARTEX."], ["none", "The models the defence agents will use. There are no defence agents yet.", 180]),
  config("agents", "Agents", "agent", ["none", "The attack agents. Today these are set in ARTEX."], ["none", "Defence agents to set against them.", 180]),
  config("mcp", "MCP", "mcp", ["none", "Outside tools the attack agents may call."], ["none", "Outside tools the defence agents may call.", 180]),
  config("skills", "Skills and playbooks", "skill", ["none", "What the attack agents know how to do."], ["none", "Written steps for one kind of attack.", 180]),
  config("tools", "Tools", "tool", ["none", "What the attack agents can run."], ["none", "The actions defence can take. Blocking and containment work today, on Response actions.", 180]),
  config("notifications", "Notifications", "bell", ["none", "Who is told about a run."], ["live", "Who is told when an attack is found."]),
  config("rules", "Rules", "shield", ["none", "Commands the attack engine must ask about or refuse."], ["live", "The rules that catch attacks."]),
  config("never-touch", "Never touch", "ban", ["none", "Systems the engine must never touch."], ["none", "Addresses no response may act against. Today they are set with -never-block when the service starts.", 167]),
];

export const platform: Config[] = [
  config("general", "General", "cog", ["none", "Limits for the attack engine."], ["none", "How long data is kept. Today events are deleted after 30 days unless -keep says otherwise.", 186]),
  config("logs", "Logs", "log", ["none", "The engine's own log."], ["live", "Approvals, blocks and setting changes, with what did each."]),
];

export type Place = { area: Area; side: Side; screen: Screen; config?: Config };

export const places: Place[] = [
  ...(["offensive", "defensive"] as const).flatMap((side) => work[side].map((screen) => ({ area: side, side, screen }))),
  ...access.map((screen) => ({ area: "settings" as const, side: "defensive" as const, screen })),
  ...[...configuration, ...platform].flatMap((config) =>
    (["offensive", "defensive"] as const).map((side) => ({ area: "settings" as const, side, screen: config.sides[side], config })),
  ),
];

/** Addresses the earlier console used, and where each page is now. */
const moved: Record<string, string> = {
  "/": "/defensive",
  "/defensive/attacks": "/defensive/investigations",
  "/defensive/blocks": "/defensive/actions",
  "/defensive/activity": "/defensive/requests",
  "/defensive/rules": "/settings/rules/defensive",
  "/settings": "/settings/account",
};

export function placeFor(pathname: string): Place {
  const clean = pathname.replace(/\/+$/, "") || "/";
  const path = moved[clean] ?? clean;
  return places.find((p) => p.screen.path === path) ?? places.find((p) => p.screen.path === "/defensive")!;
}
