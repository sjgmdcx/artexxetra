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
  /** What a person still has to do before they are signed in: "verify" or "enrol". */
  step?: "verify" | "enrol";
  /** The kinds of second factor a person waiting to sign in has: passkey, totp. */
  factors?: string[];
  requireFactor?: boolean;
};

export function useSession() {
  return useApi<Me>("/api/session");
}
