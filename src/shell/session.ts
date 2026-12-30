import { useApi } from "../useApi";

/** Who the console is talking to, and what that person may do with the role in use. */
export type Me = {
  signedIn: boolean;
  local?: boolean;
  waiting?: boolean;
  signInURL?: string;
  name?: string;
  email?: string;
  issuer?: string;
  role?: string;
  roles: string[];
  permissions: string[];
};

export function useSession() {
  return useApi<Me>("/api/session");
}
