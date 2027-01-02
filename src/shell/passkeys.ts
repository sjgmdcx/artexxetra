// Passkeys in the browser. The service sends and reads WebAuthn options as base64url
// text; the browser wants binary. These helpers convert in both directions.

function decode(text: string): ArrayBuffer {
  const padded = text.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(text.length / 4) * 4, "=");
  const bytes = Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
  return bytes.buffer;
}

function encode(buffer: ArrayBuffer): string {
  let text = "";
  for (const byte of new Uint8Array(buffer)) text += String.fromCharCode(byte);
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Whether this browser can make or use a passkey at all. */
export function passkeysSupported(): boolean {
  return typeof window !== "undefined" && "PublicKeyCredential" in window && !!navigator.credentials;
}

/** Makes a passkey from the options the service sent, and returns it for the service to keep. */
export async function makePasskey(options: { publicKey: any }): Promise<unknown> {
  const publicKey = {
    ...options.publicKey,
    challenge: decode(options.publicKey.challenge),
    user: { ...options.publicKey.user, id: decode(options.publicKey.user.id) },
    excludeCredentials: (options.publicKey.excludeCredentials ?? []).map((c: { id: string; type: string }) => ({ ...c, id: decode(c.id) })),
  };
  const credential = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null;
  if (!credential) throw new Error("No passkey was made.");
  const response = credential.response as AuthenticatorAttestationResponse;
  return {
    id: credential.id,
    rawId: encode(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: encode(response.clientDataJSON),
      attestationObject: encode(response.attestationObject),
    },
  };
}

/** Uses a passkey the service asked for, and returns the answer for the service to check. */
export async function usePasskey(options: { publicKey: any }): Promise<unknown> {
  const publicKey = {
    ...options.publicKey,
    challenge: decode(options.publicKey.challenge),
    allowCredentials: (options.publicKey.allowCredentials ?? []).map((c: { id: string; type: string }) => ({ ...c, id: decode(c.id) })),
  };
  const credential = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
  if (!credential) throw new Error("No passkey was used.");
  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    id: credential.id,
    rawId: encode(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: encode(response.clientDataJSON),
      authenticatorData: encode(response.authenticatorData),
      signature: encode(response.signature),
      userHandle: response.userHandle ? encode(response.userHandle) : null,
    },
  };
}
