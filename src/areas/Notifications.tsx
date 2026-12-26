import { useApi } from "../useApi";

type Channel = { name: string; waiting: number; sent?: string; error?: string };

export function Notifications() {
  const { data: channels, failed } = useApi<Channel[]>("/api/notifications");
  return (
    <>
      <h1>Notifications</h1>
      <p className="muted">
        Each new alert is sent to these places. They are set in the file given to -notify, which also holds their addresses and keys.
      </p>
      {failed && <p>The ARTEXXETRA service did not answer. Check that it is running.</p>}
      {channels?.length === 0 && <p>Nobody is told about new alerts yet.</p>}
      {channels && channels.length > 0 && (
        <ul className="panel events">
          {channels.map((c) => (
            <li key={c.name}>
              <p>
                <b>{c.name}</b>. {c.waiting === 0 ? "Nothing waiting" : `Waiting to be sent: ${c.waiting.toLocaleString()}`}.{" "}
                {c.sent ? `Last delivery ${new Date(c.sent).toLocaleString()}.` : "Nothing delivered yet."}
              </p>
              {c.error && <p className="warning">The last attempt failed: {c.error}</p>}
            </li>
          ))}
        </ul>
      )}
    </>
  );
}
