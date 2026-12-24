import { useEffect, useState } from "react";

/** Reads path from the service now, then every ten seconds while the page is open. */
export function useApi<T>(path: string): { data?: T; failed: boolean } {
  const [answer, setAnswer] = useState<{ path: string; data: T }>();
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    const request = new AbortController();
    const load = () =>
      fetch(path, { signal: request.signal })
        .then((response) => {
          if (!response.ok) throw new Error(`${path} returned ${response.status}`);
          return response.json();
        })
        .then((body: T) => {
          setAnswer({ path, data: body });
          setFailed(false);
        })
        .catch(() => {
          if (!request.signal.aborted) setFailed(true);
        });
    load();
    const timer = setInterval(load, 10_000);
    return () => {
      clearInterval(timer);
      request.abort();
    };
  }, [path]);

  // An answer to an earlier path is not an answer to this one.
  return { data: answer?.path === path ? answer.data : undefined, failed };
}
