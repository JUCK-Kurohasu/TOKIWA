import { describe, expect, it } from "vitest";
import { credentialInfo } from "./credentials";

describe("credentialInfo", () => {
  it("reads a shared session", () => {
    const credentials = { seen: 3, max_addresses: 1, judged_apart: true, own_sessions: 2 };
    expect(credentialInfo({ credentials })).toEqual({ seen: 3, ownSessions: 2, sharedSession: null });
  });

  it("reads a session of one credential", () => {
    const credentials = { seen: 1, max_addresses: 1, shared_session: "0197aa", returned: false };
    expect(credentialInfo({ credentials })).toEqual({ seen: 1, ownSessions: 0, sharedSession: "0197aa" });
  });

  it("is null without references and for anything unexpected", () => {
    for (const features of [
      undefined,
      null,
      {},
      { credentials: null },
      { credentials: [1] },
      { credentials: 3 },
    ]) {
      expect(credentialInfo(features)).toBeNull();
    }
    expect(credentialInfo({ credentials: { seen: "3" } })).toBeNull();
    expect(credentialInfo({ credentials: { seen: 2, own_sessions: null, shared_session: 7 } })).toEqual({
      seen: 2,
      ownSessions: 0,
      sharedSession: null,
    });
  });
});
