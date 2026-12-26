import { useEffect, useState } from "react";
import onDark from "../brand/exxe-on-dark.svg";
import onLight from "../brand/exxe-on-light.svg";

const Word = () => (
  <>
    <img className="exxe on-light" src={onLight} alt="EXXE" />
    <img className="exxe on-dark" src={onDark} alt="EXXE" />
  </>
);

/** The assistant's place in the console. It has nothing behind it until issue 175 is built. */
export function Exxe() {
  const [open, setOpen] = useState(false);
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => event.key === "Escape" && setOpen(false);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  if (!open) {
    return (
      <button type="button" className="exxe-button" aria-label="Open EXXE, the assistant" onClick={() => setOpen(true)}>
        <Word />
      </button>
    );
  }
  return (
    <aside className="exxe-panel" aria-label="EXXE, the assistant">
      <header>
        <Word />
        <button type="button" className="button quiet" onClick={() => setOpen(false)}>
          Close
        </button>
      </header>
      <p>
        <b>EXXE isn't connected yet.</b>
      </p>
      <p>When it is, it will explain what is going on and suggest setting changes. Nothing will change until you apply it.</p>
      <p>
        <a href="https://github.com/sjgmdcx/artexxetra/issues/175" target="_blank" rel="noreferrer">
          Issue 175
        </a>
      </p>
    </aside>
  );
}
