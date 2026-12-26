import { useEffect, useState } from "react";
import { Icon } from "./icons";

type Theme = "light" | "dark";
const key = "artexxetra-theme";

// Storage can be refused, such as in a private window. The system's choice then applies.
function saved(): Theme | undefined {
  try {
    const value = window.localStorage.getItem(key);
    return value === "light" || value === "dark" ? value : undefined;
  } catch {
    return undefined;
  }
}

/** The person's choice of light or dark, or the system's until they make one. */
export function useTheme() {
  const system = window.matchMedia("(prefers-color-scheme: dark)");
  const [chosen, setChosen] = useState(saved);
  const [systemDark, setSystemDark] = useState(system.matches);
  const theme: Theme = chosen ?? (systemDark ? "dark" : "light");

  useEffect(() => {
    const onChange = () => setSystemDark(system.matches);
    system.addEventListener("change", onChange);
    return () => system.removeEventListener("change", onChange);
  }, []);
  useEffect(() => {
    document.documentElement.classList.toggle("dark", theme === "dark");
  }, [theme]);

  const choose = (next: Theme) => {
    setChosen(next);
    try {
      window.localStorage.setItem(key, next);
    } catch {
      // The choice still holds until the page is closed.
    }
  };
  return { theme, choose };
}

export function ThemeSwitch({ theme, choose }: ReturnType<typeof useTheme>) {
  return (
    <div className="theme" role="group" aria-label="Appearance">
      {(["light", "dark"] as const).map((value) => (
        <button key={value} type="button" aria-pressed={theme === value} aria-label={value === "light" ? "Light" : "Dark"} onClick={() => choose(value)}>
          <Icon name={value === "light" ? "sun" : "moon"} />
        </button>
      ))}
    </div>
  );
}
