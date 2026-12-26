import type { Screen } from "../shell/nav";

/** A screen in the design that nothing serves yet. It shows no data and offers no controls. */
export function Pending({ screen }: { screen: Screen }) {
  return (
    <>
      <h1>{screen.name}</h1>
      <section className="panel pending">
        <h2>Not connected yet</h2>
        <p>{screen.what}</p>
        <p>Nothing on this page is live, so it shows nothing. An empty page here says nothing about whether anything has happened.</p>
        {screen.issue && (
          <p>
            <a href={`https://github.com/sjgmdcx/artexxetra/issues/${screen.issue}`} target="_blank" rel="noreferrer">
              Tracked in issue {screen.issue}
            </a>
          </p>
        )}
      </section>
    </>
  );
}
