import { Icon } from "../shell/icons";
import { pairs, type Screen, stateNames } from "../shell/nav";

function Half({ screen, side }: { screen: Screen; side: string }) {
  return (
    <a className={side} href={screen.path}>
      <Icon name={screen.icon} />
      <span>{screen.name}</span>
      <span className={`state ${screen.state}`}>{stateNames[screen.state]}</span>
    </a>
  );
}

export function Matched() {
  return (
    <>
      <h1>Matched view</h1>
      <p className="muted">Each Offensive screen and its answer on the Defensive side, with how much of each works today.</p>
      <div className="panel matched">
        {pairs.map(([o, d]) => (
          <div key={o.path}>
            <Half screen={o} side="o" />
            <Half screen={d} side="d" />
          </div>
        ))}
      </div>
    </>
  );
}
