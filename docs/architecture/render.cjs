// Draws the four architecture diagrams in this folder.
//
//   node docs/architecture/render.cjs
//
// Edit the text in the pages at the bottom and commit this file only. A
// workflow draws the PNGs once it is on main. It needs Node and Playwright with its Chromium:
//
//   npm install --no-save playwright && npx playwright install chromium
//
// Where Playwright has no browser of its own, such as Alpine, install the
// system's Chromium and set CHROMIUM to its path.
//
// Colours: blue is Defensive, red is Offensive. A dashed box is not built yet.
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { pathToFileURL } = require("node:url");
const { chromium } = require("playwright");

const asOf = new Date().toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric" }); // the day drawn

const fonts = path.join(__dirname, "../../src/brand/fonts");
const font = (family, name) =>
  `@font-face{font-family:${family};src:url(${pathToFileURL(path.join(fonts, name + "-latin-wght-normal.woff2"))});font-weight:100 900}`;

const css = `${font("A", "archivo")}${font("I", "inter")}${font("M", "jetbrains-mono")}
*{box-sizing:border-box;margin:0;padding:0}
body{width:720px;background:#fff;color:#0B0A12;font:21px/1.35 I,sans-serif;padding:28px}
h1{font:800 36px/1.1 A;margin-bottom:8px}
.sub{color:#5B596B;font-size:20px;margin-bottom:16px}
.key{display:flex;flex-wrap:wrap;gap:8px 18px;font-size:18px;margin-bottom:22px}
.key span{display:flex;align-items:center;gap:8px}
.key i{width:28px;height:19px;border:3px solid #0B0A12;border-radius:5px;display:inline-block}
.key i.r{border-color:#E0001F;background:#E0001F}.key i.b{border-color:#0033EA;background:#0033EA}.key i.p{border-style:dashed;border-color:#77758a}
.box{border:3px solid #8D8C99;border-radius:14px;padding:13px 16px;background:#fff}
.box b{display:block;font:750 23px/1.2 A;margin-bottom:3px}
.box.red{border-color:#E0001F;background:#FFF4F5}.box.red>b{color:#B80019}
.box.blue{border-color:#0033EA;background:#F3F6FF}.box.blue>b{color:#0033EA}
.box.plan{border-style:dashed;background:#fff;color:#45434f}
.box.plan>b::after{content:"PLANNED";font:700 14px I;letter-spacing:.06em;border:2px dashed #77758a;border-radius:6px;padding:1px 7px;margin-left:10px;vertical-align:3px;color:#5B596B;white-space:nowrap}
.zone{border:2px solid #DDDCE5;border-radius:18px;padding:14px;background:#FAFAFC}
.zone.blue{border:4px solid #0033EA;background:#fff}.zone.red{border:4px solid #E0001F;background:#fff}
.zone.plan{border:3px dashed #8D8C99;background:#fff}
.zt{font:800 22px A;margin-bottom:10px}.blue>.zt{color:#0033EA}.red>.zt{color:#B80019}
.row{display:flex;gap:12px}.row>*{flex:1;min-width:0}
.stack{display:flex;flex-direction:column;gap:10px}
.a{display:flex;justify-content:center;align-items:center;gap:12px;min-height:56px;font-size:18px;color:#45434f;text-align:left;padding:4px 0}
.a svg{flex:none}.a.p{color:#77758a}
.gap{height:22px}
code{font:19px M}`;

// The building blocks. kind is "blue", "red", "plan", "red plan" or nothing.
function arrow(label = "", direction = "down", planned = false) {
  const d = {
    down: "M12 2V40M4 31l8 9 8-9",
    up: "M12 40V2M4 11l8-9 8 9",
    both: "M12 4V38M5 11l7-7 7 7M5 31l7 7 7-7",
  }[direction];
  const dash = planned ? ' stroke-dasharray="6 5"' : "";
  return `<div class="a${planned ? " p" : ""}"><svg width="24" height="42" viewBox="0 0 24 42" fill="none" stroke="${planned ? "#8D8C99" : "#0B0A12"}" stroke-width="3"><path d="${d}"${dash}/></svg><span>${label}</span></div>`;
}
const box = (title, body = "", kind = "") => `<div class="box ${kind}"><b>${title}</b>${body}</div>`;
const zone = (title, inner, kind = "") => `<div class="zone ${kind}"><div class="zt">${title}</div>${inner}</div>`;
const row = (...items) => `<div class="row">${items.join("")}</div>`;
const stack = (...items) => `<div class="stack">${items.join("")}</div>`;
const gap = '<div class="gap"></div>';
const key = '<div class="key"><span><i class="b"></i>Defensive</span><span><i class="r"></i>Offensive</span><span><i></i>Other. Solid is built</span><span><i class="p"></i>Planned</span></div>';

const pages = {
  "1-overview": [
    "Overview",
    `ARTEXXETRA as of ${asOf}. Built is not yet proven: no lab run with an attack tool.`,
    box("A person, in a browser", "Same machine only, or signed in through OpenID Connect.") +
      arrow("HTTP on <code>127.0.0.1:8080</code>", "both") +
      zone("DEFENSIVE: one Go service", stack(
        box("React console", "Offensive, Defensive and Settings. Screens say what is connected.", "blue"),
        box("Collect, detect, alert, respond", "<code>defensive/</code>", "blue"),
        box("SQLite database", "In <code>data/</code>. Events kept 30 days.", "blue"),
        box("Sign-in, users and roles", "OpenID Connect, then a passkey or app code. Roles and groups in the database. Machine tokens for firewalls.", "blue"),
        box("EXXE, log import and team chat", "", "plan"),
      ), "blue") +
      row(arrow("logs in, blocks out", "both"), arrow("reads runs and retests", "up")) +
      row(
        box("Protected systems", "Web and app servers, Linux machines, firewalls, network sensors, honeypots, AWS, Azure, Google Cloud, Kubernetes, Active Directory, Microsoft 365, PostgreSQL, AI apps and MCP servers"),
        zone("OFFENSIVE", stack(
          box("ARTEX v0.7.2", "Separate service with its own database and AI key", "red"),
          box("Our own ARTEX screens", "Status, runs started here (with -artex-runs) and imported runs. The rest say not connected.", "red"),
        ), "red"),
      ) +
      row(arrow("attack", "up"), arrow("tests, in a lab", "down", true)) +
      row(
        box("Real attackers", "Who may be running ARTEX or a changed copy of it"),
        box("Attack lab", "Disposable CVE-Bench targets that say whether an attack worked. A person runs the attacker"),
      ) +
      gap +
      box("GitHub", "Code, workflows, the issue backlog and the project board. See GitHub workflows and board."),
  ],

  "2-defensive": [
    "Inside Defensive",
    "From a log line to an alert, a response and a test",
    zone("What it reads", stack(
      row(box("Web and apps", "NGINX, Apache, app events, sign-ins", "blue"), box("Machines", "Programs, files, connections, DNS lookups, SSH, firewall", "blue")),
      row(box("Cloud and identity", "AWS CloudTrail, Azure Activity, Google Cloud audit, Kubernetes, Active Directory, Microsoft 365", "blue"), box("Data and AI", "PostgreSQL with pgAudit, AI apps, MCP servers", "blue")),
      box("Android phones over ADB", "Commands a client sent to a phone, such as taps, screenshots, messages and installs, one JSON line each, written by the ADB recorder in front of the ADB server. Typed text and file names are not kept.", "blue"),
      box("Network sensors and honeypots", "Zeek, Suricata, Cowrie and OpenCanary, run separately. Only their JSON output is read.", "blue"),
      box("Threat intelligence", "Indicators from STIX 2.1 files, a TAXII 2.1 server such as OpenCTI read every hour, or a threat report a person pastes and picks from. They expire.", "blue"),
      box("Agent tool calls", "agentgateway asks the gate about each call by your own agents. It is allowed, held for approval or refused.", "blue"),
      box("<code>artexxetra-collect</code>", "Turns the Linux audit log into machine events. Tetragon, run separately, can take its place. On Windows, a script sends Sysmon, PowerShell and Defender events.", "blue"),
      box("<code>artexxetra-waf</code>", "A web firewall in front of an application. Flags or refuses attacks with the OWASP Core Rule Set, serves decoys and bait logins, and writes its own web log.", "blue"),
    )) +
      arrow("files followed live, or posted over TLS with a token per sender") +
      box("Parse and mask secrets", "Bad lines are counted and skipped", "blue") + arrow() +
      box("SQLite", "Events, runs, rules, alerts, blocks, test results", "blue") +
      arrow("new events, checked as they arrive") +
      zone("Rule engine: 117 built-in rules, and Sigma rules you import", stack(
        box("Web and sign-ins: 27", "Chains of rules, guessing, mapping, injection, access, passwords, attacks from many addresses, attack tool names, firewall bypass, what our web firewall flags, refuses or slows", "blue"),
        box("Traps, tokens, timing and threat lists: 17", "Decoys, firewall bait logins, honeypots, scans, forged tokens, races, request smuggling, stolen credentials, listed addresses and domains, including past activity", "blue"),
        box("Machines and network: 17", "Outbound connections, server takeover, activity after a break-in on Linux and Windows, tampering with Windows protection, attack agents starting, DNS tunnels, beacons, sensor signatures", "blue"),
        box("Cloud, identity, data and AI: 31", "Cloud keys 4, Kubernetes 5, Active Directory 6, Microsoft 365 4, database 2, AI apps 6, tool servers 3, agent gate 1 (Kubernetes also uses the cloud rules)", "blue"),
        box("Android phones over ADB: 7", "Driving or reading the screen, root, messages and contacts, installs, security settings and ADB moved onto the network", "blue"),
        box("Our own health: 4", "A log that has stopped, a log that cannot be read, a failing rule, an altered record of actions. One failing rule does not stop the others.", "blue"),
      ), "blue") +
      arrow("detections") +
      box("Alerts, linked into attacks", "One alert per source, worked as a case with status, owner, timeline and evidence export. An investigation answers a playbook's questions and proposes responses for a person to approve. A person can ask a model for an opinion or a question, which changes nothing. Alerts sharing an account, session, machine or address are linked.", "blue") +
      box("Host evidence", "For an alert about a machine, its processes, sockets and named files, asked of osquery by <code>scripts/collect-evidence.sh</code>", "blue") +
      box("Alert delivery", "Each new alert, by webhook, chat, email or a file for a SIEM, with OCSF records and retries", "blue") +
      box("Automatic response", "Only for rules a person lets: dry run, ask, or block for a set time, within an hourly limit and after protections", "blue") +
      arrow("a person, or a rule let by one, decides") +
      box("Respond", "Block or challenge a source, isolate a machine or lock an account. Recorded, and can be undone.", "blue") +
      box("Approvals and emergency stop", "Other tools propose a response, and a person approves that exact one before it expires. One switch lifts everything the machines hold.", "blue") +
      box("Never blocked", "Your own ranges, registered authorised tests and imported MISP lists of shared services", "blue") +
      box("Record of actions", "Who or what decided, approved, applied and lifted each one, in a keyed hash chain that shows alteration", "blue") +
      arrow("blocks, over TLS with a key per blocker") +
      box("Identities", "Revoked or disabled by <code>artexxetra-identity</code> (Entra, Active Directory, AWS, Kubernetes) or your application, and read back", "blue") +
      box("Enforced by", "Our enforcement agent, which confirms each block and closes its connections, our firewall script, or CrowdSec blockers. The web firewall refuses attacks by itself when started with <code>-block</code>, and limits request rates with <code>-rate</code>.", "blue") +
      gap +
      zone("Test our defences", stack(
        box("Hunt", "Searches stored events for indicators and says impacted, suspected, no evidence or not enough data", "blue"),
        box("Replay", "Scores each step of an imported ARTEX run", "blue"),
        box("Fixes and ATT&amp;CK coverage", "Whether a fix held on retest, and each technique's latest test result", "blue"),
        box("<code>scorecard</code>", "Replays recorded attacks and ordinary traffic through the rules", "blue"),
      )) +
      gap +
      zone("Look before an attacker does (run by hand or on a schedule)", stack(
        box("<code>scan-mcp</code>", "Lists your MCP tool servers and flags open, changed or poisoned ones", "blue"),
        box("<code>watch-exposure</code>", "Public certificate names and exposed files, via crt.sh", "blue"),
        box("<code>patches</code>", "Ranks flaws using OSV and CISA's exploited list", "blue"),
        box("<code>artexxetra-collect -find-agents</code>", "Looks over a Linux machine for ARTEX, HexStrike and Decepticon", "blue"),
      )),
  ],

  "3-automation": [
    "GitHub workflows and board",
    "How change outside becomes work for us",
    zone("The backlog",
      row(box("ARTEX <code>main</code>", "New features", "red"), box("Threat reports", "12 public feeds"), box("Public ARTEX forks", "Names and commits only")) +
        row(arrow(), arrow()) +
        row(box("Backlog feed", "Mon, Wed, Fri 06:43"), box("Report watch", "Mon, Wed, Fri 06:53"), box("Fork watch", "Mon 07:23")) +
        arrow("open issues labelled <code>defensive-backlog</code>") +
        box("Issues", "Our features, ARTEX changes, threat gaps, report and fork checks") + arrow("added automatically") +
        box("Project board", "GitHub Projects, with issues added by label") + arrow("work taken in title order") +
        box("Code agent", "Follows AGENTS.md. One issue per pull request, diagrams updated with it.") + arrow("pull request") +
        box("CI workflow", "ARTEX pin, format, vet, race tests, full build, diagrams draw, definition of done") + arrow() +
        box("A person reviews and merges", "Lab tests are also for a person, tracked as <code>Lab run:</code> issues") + arrow("if the diagram source changed") +
        box("Redraw diagrams workflow", "Commits the pictures, or opens an issue if it cannot")) +
      gap +
      zone("ARTEX upgrades (times are UTC)",
        box("ARTEX releases", "", "red") + arrow() +
          box("Release check workflow", "Daily 06:17") + arrow("upgrade pull request, checked first") +
          box("A person decides", "Merging approves the new ARTEX version")),
  ],

  "4-deployment": [
    "Where it runs",
    "Nothing is deployed yet. CI builds and tests it.",
    zone("GitHub", stack(
      box("Repositories", "<code>artexxetra</code>, and the <code>artex</code> fork, linked as <code>offensive/</code>"),
      box("Actions and project board"),
    )) +
      arrow("clone, pull requests", "both", true) +
      zone("Agent machine", stack(
        box("Code agent", "Claude Code in Herdr, one project folder", "plan"),
        box("ARTEXXETRA service", "Console on <code>127.0.0.1</code>. Log intake on a second port, TLS only.", "plan"),
      ), "plan") +
      arrow("logs in, block lists out, over TLS", "both", true) +
      zone("Each protected machine", stack(
        box("Collector, enforcement agent and apply scripts", "Sends events. Applies blocks and isolation to its own firewall.", "plan"),
        box("Web firewall", "On web servers, in front of the application", "plan"),
      ), "plan") +
      gap +
      zone("ARTEX lab: a separate virtual machine", stack(
        box("ARTEX v0.7.2 and its workers", "Runner controls Docker inside this machine only", "red plan"),
        box("Lab target", "A system we own", "plan"),
      ), "plan") +
      gap +
      box("Rules at the boundary", "Never import ARTEX's code. Treat all it returns as untrusted. Reach it only by HTTPS or an SSH tunnel. Turbo off and target approval on. No access to defensive data or keys. Block the lab from private networks."),
  ],
};

(async () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), "architecture-"));
  const browser = await chromium.launch(process.env.CHROMIUM ? { executablePath: process.env.CHROMIUM } : {});
  try {
    const page = await browser.newPage({ viewport: { width: 720, height: 600 }, deviceScaleFactor: 2 });
    for (const [name, [title, subtitle, body]] of Object.entries(pages)) {
      const file = path.join(temp, name + ".html");
      fs.writeFileSync(file, `<!doctype html><meta charset="utf-8"><style>${css}</style><h1>${title}</h1><p class="sub">${subtitle}</p>${key}${body}`);
      await page.goto(pathToFileURL(file).href);
      await page.evaluate(() => document.fonts.ready);
      await page.screenshot({ path: path.join(__dirname, name + ".png"), fullPage: true });
      const width = await page.evaluate(() => document.body.scrollWidth);
      if (width > 720) throw new Error(`${name} is wider than the page: ${width}px`);
      console.log(name + ".png");
    }
  } finally {
    await browser.close();
    fs.rmSync(temp, { recursive: true, force: true });
  }
})();
