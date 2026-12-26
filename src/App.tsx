import { useEffect, useRef, useState } from "react";
import type { Alert } from "./areas/Alerts";
import logoOnDark from "./brand/artexxetra-main-on-dark.svg";
import logoOnLight from "./brand/artexxetra-main-on-light.svg";
import { Page } from "./screens";
import { Exxe } from "./shell/Exxe";
import { Icon } from "./shell/icons";
import {
  access, account, configuration, extras, matched, pairs, type Place, placeFor, places, platform, type Screen, type Side, stateNames, work,
} from "./shell/nav";
import { go, usePath } from "./shell/router";
import { ThemeSwitch, useTheme } from "./shell/theme";
import { useApi } from "./useApi";

const sides: [Side, string][] = [["offensive", "Offensive"], ["defensive", "Defensive"]];

function Logo() {
  return (
    <a className="brand" href="/defensive">
      <img className="logo on-light" src={logoOnLight} alt="ARTEXXETRA" />
      <img className="logo on-dark" src={logoOnDark} alt="ARTEXXETRA" />
    </a>
  );
}

function Item({ to, current, name, screen, count }: { to: string; current: boolean; name?: string; screen: Screen; count?: number }) {
  return (
    <a className="item" href={to} aria-current={current ? "page" : undefined}>
      <Icon name={screen.icon} />
      <span>{name ?? screen.name}</span>
      {count ? <span className="count">{count}</span> : null}
    </a>
  );
}

export function App() {
  const path = usePath();
  const place = placeFor(path);
  const theme = useTheme();
  const { data: alerts } = useApi<Alert[]>("/api/alerts");
  const open = alerts?.filter((a) => !a.closed).length;
  const inSettings = place.area === "settings";

  // Where "Back to console" and each side's button lead.
  const last = useRef<Record<Side | "console", string>>({ offensive: "/offensive", defensive: "/defensive", console: "/defensive" });
  if (!inSettings) {
    last.current[place.side] = place.screen.path;
    last.current.console = place.screen.path;
  }
  const [finding, setFinding] = useState(false);

  useEffect(() => {
    document.title = `${place.screen.name} · ARTEXXETRA`;
    document.querySelector(".strip [aria-current]")?.scrollIntoView({ block: "nearest", inline: "center" });
    document.querySelector(".rail [aria-current=page]")?.scrollIntoView({ block: "nearest" });
    setFinding(false);
  }, [place.screen.path]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setFinding((is) => !is);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const switcher = (
    <nav className="sides-switch" aria-label="Areas">
      {sides.map(([side, name]) => (
        <a key={side} className={side} href={last.current[side]} aria-current={place.side === side ? "true" : undefined}>
          {name}
          {side === "defensive" && place.side !== side && open ? <span className="count">{open}</span> : null}
        </a>
      ))}
    </nav>
  );

  const item = (screen: Screen) => (
    <Item key={screen.path} to={screen.path} current={place.screen === screen} screen={screen} count={screen.path === "/defensive/alerts" ? open : undefined} />
  );
  const configItems = (list: typeof configuration) =>
    list.map((c) => <Item key={c.id} to={c.sides[place.side].path} current={place.config === c} screen={c.sides[place.side]} />);

  const settingsItems = (
    <>
      <p className="group">Access</p>
      {access.map(item)}
      <p className="group">Configuration</p>
      {configItems(configuration)}
      <p className="group">Platform</p>
      {configItems(platform)}
    </>
  );

  const tabs = inSettings
    ? access.slice(1, 5)
    : place.side === "offensive"
      ? [pairs[2]![0], pairs[10]![0], pairs[3]![0]]
      : [pairs[3]![1], pairs[2]![1], extras[0]!];

  return (
    <div className="shell" data-area={place.area}>
      <nav className="rail" aria-label={inSettings ? "Settings" : "Main"}>
        <Logo />
        {inSettings ? (
          <>
            <a className="wide" href={last.current.console}>
              <Icon name="back" />
              Back to console
            </a>
            <h2>Settings</h2>
            {settingsItems}
          </>
        ) : (
          <>
            {switcher}
            <button type="button" className="wide" onClick={() => setFinding(true)}>
              <Icon name="find" />
              Find a page
              <kbd>Ctrl K</kbd>
            </button>
            {item(matched[place.side])}
            <p className="group">Work</p>
            {work[place.side].slice(1).map(item)}
            <a className="wide settings-link" href={account.path}>
              <Icon name="cog" />
              Settings
            </a>
          </>
        )}
      </nav>

      <div className="column">
        <div className="top">
          <div className="bar">
            <Logo />
            <p className="crumb">
              {inSettings ? "Settings" : place.side === "offensive" ? "Offensive" : "Defensive"} <span>/</span> <b>{place.screen.name}</b>
            </p>
            {!inSettings && (
              <a className="gear" href={account.path} aria-label="Settings">
                <Icon name="cog" />
              </a>
            )}
            <ThemeSwitch {...theme} />
          </div>
          {inSettings ? (
            <nav className="strip" aria-label="Settings pages">
              {settingsItems}
            </nav>
          ) : (
            switcher
          )}
        </div>
        <main>
          <Scope place={place} />
          <Page key={place.screen.path} screen={place.screen} />
        </main>
      </div>

      <nav className="tabbar" aria-label="Shortcuts">
        {inSettings && (
          <a href={last.current.console}>
            <Icon name="back" />
            Console
          </a>
        )}
        {tabs.map((screen) => (
          <a key={screen.path} href={screen.path} aria-current={place.screen === screen ? "page" : undefined}>
            <Icon name={screen.icon} />
            {screen.name}
          </a>
        ))}
        {!inSettings && (
          <button type="button" onClick={() => setFinding(true)}>
            <Icon name="more" />
            More
          </button>
        )}
      </nav>

      <Exxe />
      {finding && <Finder close={() => setFinding(false)} />}
    </div>
  );
}

/** Above a screen: which side its settings belong to, or the screen that answers it on the other side. */
function Scope({ place }: { place: Place }) {
  if (place.config) {
    return (
      <div className="scope">
        <nav className="sides-switch" aria-label="Which side these settings belong to">
          {sides.map(([side, name]) => (
            <a key={side} className={side} href={place.config!.sides[side].path} aria-current={place.side === side ? "true" : undefined}>
              {name}
            </a>
          ))}
        </nav>
        <span className={`state ${place.screen.state}`}>{stateNames[place.screen.state]}</span>
      </div>
    );
  }
  const pair = pairs.find((p) => p.includes(place.screen));
  if (!pair) return null;
  const other = pair[0] === place.screen ? pair[1] : pair[0];
  return (
    <p className="scope">
      <span className={`state ${place.screen.state}`}>{stateNames[place.screen.state]}</span>
      <a className={`match ${pair[0] === place.screen ? "defensive" : "offensive"}`} href={other.path}>
        <Icon name="swap" />
        {other.name}
      </a>
    </p>
  );
}

/** Finds any page by name. */
function Finder({ close }: { close: () => void }) {
  const [text, setText] = useState("");
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => dialog.current?.showModal(), []);
  const label = (p: Place) => (p.area === "settings" ? `Settings${p.config ? `, ${p.side}` : ""}` : p.side);
  const found = places.filter((p) => `${p.screen.name} ${label(p)}`.toLowerCase().includes(text.toLowerCase()));
  return (
    <dialog ref={dialog} className="finder" aria-label="Find a page" onClose={close} onClick={(e) => e.target === dialog.current && close()}>
      <input
        autoFocus
        aria-label="Find a page"
        placeholder="Go to a page"
        value={text}
        onChange={(e) => setText(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter" && found[0]) {
            go(found[0].screen.path);
            close();
          }
        }}
      />
      <ul>
        {found.map((p) => (
          <li key={p.screen.path}>
            <a href={p.screen.path} onClick={close}>
              <span>{p.screen.name}</span>
              <span className="muted">{label(p)}</span>
            </a>
          </li>
        ))}
      </ul>
    </dialog>
  );
}
