/**
 * `features.credentials` of a session (ADR-0009 S3): how many credentials the Gate saw behind one address and client.
 * Counts and the id of the other session only; the credentials and their references are not part of it.
 */
export interface CredentialInfo {
  /** Different credentials seen in the session. */
  seen: number;
  /** Of a shared session: how many of them have a session of their own right now. */
  ownSessions: number;
  /** Of a session of one credential: the session everybody behind the address and client shares. */
  sharedSession: string | null;
}

const count = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) && v > 0 ? v : 0);

export function credentialInfo(features: Record<string, unknown> | null | undefined): CredentialInfo | null {
  const c = features?.credentials;
  if (typeof c !== "object" || c === null || Array.isArray(c)) return null;
  const { seen, own_sessions, shared_session } = c as Record<string, unknown>;
  if (count(seen) === 0) return null;
  return {
    seen: count(seen),
    ownSessions: count(own_sessions),
    sharedSession: typeof shared_session === "string" && shared_session ? shared_session : null,
  };
}
