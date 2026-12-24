import { type MouseEvent, useEffect, useState } from "react";
import logoOnDark from "./brand/artexxetra-main-on-dark.svg";
import logoOnLight from "./brand/artexxetra-main-on-light.svg";
import { Defensive } from "./areas/Defensive";
import { Offensive } from "./areas/Offensive";

const areas = [
  { id: "offensive", name: "Offensive", Page: Offensive },
  { id: "defensive", name: "Defensive", Page: Defensive },
] as const;

type Area = (typeof areas)[number];

// The defensive area is the platform's main work, so it is the default page.
function areaFromPath(): Area {
  return areas.find((area) => window.location.pathname.split("/")[1] === area.id) ?? areas[1];
}

export function App() {
  const [current, setCurrent] = useState(areaFromPath);

  useEffect(() => {
    const onBack = () => setCurrent(areaFromPath());
    window.addEventListener("popstate", onBack);
    return () => window.removeEventListener("popstate", onBack);
  }, []);

  useEffect(() => {
    document.title = `${current.name} · ARTEXXETRA`;
  }, [current]);

  const open = (event: MouseEvent, area: Area) => {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    if (window.location.pathname === `/${area.id}`) return;
    window.history.pushState(null, "", `/${area.id}`);
    setCurrent(area);
  };

  return (
    <div data-area={current.id}>
      <header className="header">
        <img className="logo on-light" src={logoOnLight} alt="ARTEXXETRA" />
        <img className="logo on-dark" src={logoOnDark} alt="ARTEXXETRA" />
        <nav className="switch" aria-label="Areas">
          {areas.map((area) => (
            <a
              key={area.id}
              href={`/${area.id}`}
              aria-current={area.id === current.id ? "page" : undefined}
              onClick={(event) => open(event, area)}
            >
              {area.name}
            </a>
          ))}
        </nav>
      </header>
      <main>
        <current.Page key={current.id} />
      </main>
    </div>
  );
}
