import type { Alert } from "../areas/Alerts";
import type { Log } from "../areas/Activity";
import { useApi } from "../useApi";

type Block = { active: boolean; challenge?: boolean };
type Stories = { stories: unknown[] };

export function Overview() {
  const alerts = useApi<Alert[]>("/api/alerts");
  const stories = useApi<Stories>("/api/stories");
  const blocks = useApi<Block[]>("/api/blocks");
  const logs = useApi<Log[]>("/api/logs");
  const failed = alerts.failed || stories.failed || blocks.failed || logs.failed;
  const open = alerts.data?.filter((a) => !a.closed);

  // A number is shown only once the service has given it. A missing one is never shown as nought.
  const tiles = [
    { name: "Open alerts", value: open?.length, href: "/defensive/alerts" },
    { name: "Linked attacks", value: stories.data?.stories.length, href: "/defensive/investigations" },
    { name: "Blocks in force", value: blocks.data?.filter((b) => b.active && !b.challenge).length, href: "/defensive/actions" },
    { name: "Log files read", value: logs.data?.length, href: "/defensive/sources" },
  ];

  return (
    <>
      <h1>Overview</h1>
      {failed && <p className="warning">The ARTEXXETRA service did not answer, so these figures may be missing or old.</p>}
      {logs.data?.length === 0 && (
        <p className="warning">No log files have been read. Unless other machines send logs here, an empty list does not mean all is well.</p>
      )}
      <div className="tiles">
        {tiles.map((tile) => (
          <a key={tile.name} className="panel" href={tile.href}>
            <b>{tile.value?.toLocaleString() ?? "Unknown"}</b>
            <span>{tile.name}</span>
          </a>
        ))}
      </div>
    </>
  );
}
