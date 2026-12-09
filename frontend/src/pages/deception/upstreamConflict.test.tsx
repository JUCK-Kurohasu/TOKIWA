import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "@/api/client";
import type { DeceptionAssetIn } from "@/api/types-ops";
import { UpstreamConflictNotice } from "./UpstreamConflictNotice";
import { createDeceptionAsset, setDeceptionEnabled, upstreamConflictOf } from "./upstreamConflict";

// The two 409 texts of backend/src/tokiwa/deception/service.py (UpstreamRouteConflict / DeceptionConflict).
const UPSTREAM_409 =
  "the upstream already answers '/.env': 12 gate.http event(s) in the last 7 day(s) were served by the upstream " +
  "with a 2xx/3xx status (latest 2026-12-08T10:00:00+00:00, status 200). A decoy there is answered by the Gate for " +
  "every visitor and never reaches the upstream, so legitimate requests to this path would get the decoy. " +
  "Send force=true to create it anyway (recorded in the audit log).";
const DUPLICATE_409 = "an enabled deception asset already serves '/.env'";

const body: DeceptionAssetIn = { kind: "decoy_path", name: "env", path: "/.env", enabled: true };

function json(status: number, data: unknown): Response {
  return new Response(JSON.stringify(data), { status });
}

describe("upstream-route 409 (audit #226): confirm, then resend with force", () => {
  let fetchMock: ReturnType<typeof vi.fn>;
  beforeEach(() => {
    vi.stubGlobal("window", { location: { origin: "http://tokiwa.test" } });
    fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
  });
  afterEach(() => vi.unstubAllGlobals());

  const sent = (i: number) => JSON.parse(String(fetchMock.mock.calls[i][1].body));

  it("creates without force first; after the 409 the same body is resent with force: true", async () => {
    fetchMock
      .mockResolvedValueOnce(json(409, { detail: UPSTREAM_409 }))
      .mockResolvedValueOnce(json(201, { id: "a1", ...body }));

    const err = await createDeceptionAsset(body).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(upstreamConflictOf(err)).toBe(UPSTREAM_409);
    // the first request has no force key at all (not `force: false`)
    expect(sent(0)).toEqual(body);
    expect("force" in sent(0)).toBe(false);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    await createDeceptionAsset(body, { force: true });
    expect(sent(1)).toEqual({ ...body, force: true });
    expect(fetchMock.mock.calls[1][0]).toBe("/api/v1/deception/assets");
  });

  it("enabling: PATCH {enabled: true} first, {enabled: true, force: true} after the confirmation", async () => {
    fetchMock.mockImplementation(async () => json(200, { id: "a 1", enabled: true }));
    await setDeceptionEnabled({ id: "a 1", enabled: false });
    await setDeceptionEnabled({ id: "a 1", enabled: false }, { force: true });
    expect(fetchMock.mock.calls[0][1].method).toBe("PATCH");
    expect(fetchMock.mock.calls[0][0]).toBe("/api/v1/deception/assets/a%201");
    expect(sent(0)).toEqual({ enabled: true });
    expect(sent(1)).toEqual({ enabled: true, force: true });
  });

  it("offers force only for the upstream-route 409, not for a duplicate or another status", () => {
    expect(upstreamConflictOf(new ApiError(409, DUPLICATE_409))).toBeNull();
    expect(upstreamConflictOf(new ApiError(422, UPSTREAM_409))).toBeNull();
    expect(upstreamConflictOf(new Error(UPSTREAM_409))).toBeNull();
    expect(upstreamConflictOf(null)).toBeNull();
    expect(upstreamConflictOf(new ApiError(409, UPSTREAM_409))).toBe(UPSTREAM_409);
  });
});

describe("UpstreamConflictNotice", () => {
  it("shows the server text and a clearly worded confirm button", () => {
    const html = renderToStaticMarkup(
      <UpstreamConflictNotice detail={UPSTREAM_409} action="create" onForce={() => {}} />,
    );
    expect(html).toContain("the upstream already answers");
    expect(html).toContain("12 gate.http event");
    expect(html).toContain("status 200");
    expect(html).toContain("それでも作成する（全利用者に影響しうる）");
    expect(html).toContain('type="button"');
  });

  it("uses the enable wording when the refused request was an enable", () => {
    const html = renderToStaticMarkup(
      <UpstreamConflictNotice detail={UPSTREAM_409} action="enable" onForce={() => {}} />,
    );
    expect(html).toContain("それでも有効にする（全利用者に影響しうる）");
    expect(html).not.toContain("それでも作成する");
  });

  it("disables the button while the resend is running", () => {
    const html = renderToStaticMarkup(
      <UpstreamConflictNotice detail={UPSTREAM_409} action="create" onForce={() => {}} pending />,
    );
    expect(html).toMatch(/<button[^>]*disabled/);
  });
});
