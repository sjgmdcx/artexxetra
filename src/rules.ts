import { useApi } from "./useApi";

export type Rule = {
  id: string;
  name: string;
  kind: string;
  enabled: boolean;
  severity: string;
  technique?: string;
  next: string;
  match: { log: string; method?: string; pathContains?: string; statuses?: number[]; action?: string; result?: string; flag?: string };
  per: "source" | "account" | "host";
  count: "events" | "paths" | "accounts" | "objects";
  window: number;
  threshold: number;
  longThreshold?: number;
  sources?: number;
  learnDays?: number;
  exempt?: string[];
  decoys?: string[];
  steps?: string[];
  cooldown?: number;
  /** The source of an imported Sigma rule. */
  sigma?: string;
};

export type SavedRule = Rule & { version: number; versions: { version: number; note: string; saved: string }[] };

/** Returns a way to turn a rule's id into the name a person gave it. */
export function useRuleNames() {
  const { data } = useApi<SavedRule[]>("/api/rules");
  return (id: string) => data?.find((rule) => rule.id === id)?.name ?? id;
}
