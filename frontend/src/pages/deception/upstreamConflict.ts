/**
 * The "upstream already answers this path" refusal of POST / PATCH /deception/assets (audit #226).
 *
 * The server answers 409 and the text of the problem is in `detail`; `force: true` on the same request creates (or
 * enables / moves) the decoy anyway. A decoy is answered by the Gate for EVERY visitor, so forcing it can break a real
 * route for legitimate users: `force` is therefore never sent by default, only after the person has read the 409 and
 * confirmed.
 */
import { ApiError, api } from "@/api/client";
import type { DeceptionAsset } from "@/api/types";
import type { DeceptionAssetIn } from "@/api/types-ops";
import type { DeceptionForce } from "@/api/types-p9-decoy";

/**
 * Other 409s (a token / path already used by another asset) share the status code, but force would not help there, so
 * they must not get the "create anyway" button. The backend sends no machine-readable code, so the upstream-route
 * refusal is recognised by the sentence `UpstreamRouteConflict` ends with ("Send force=true to create it anyway").
 * TODO(verify): if that message is reworded in backend/src/tokiwa/deception/service.py, change this marker
 * (upstreamConflict.test.ts pins the wording of both refusals).
 */
export const FORCE_MARKER = "force=true";

/** The 409 `detail` when - and only when - it is the upstream-route refusal; null for every other error. */
export function upstreamConflictOf(err: unknown): string | null {
  if (!(err instanceof ApiError) || err.status !== 409) return null;
  return err.message.includes(FORCE_MARKER) ? err.message : null;
}

/** POST /deception/assets. `force` is sent only when true (never `force: false`). */
export function createDeceptionAsset(body: DeceptionAssetIn, opts: { force?: boolean } = {}) {
  const payload: DeceptionAssetIn & DeceptionForce = opts.force ? { ...body, force: true } : body;
  return api.post<DeceptionAsset>("/deception/assets", payload);
}

/** PATCH /deception/assets/{id} flipping `enabled`. Enabling is checked against the upstream; `force` as above. */
export function setDeceptionEnabled(
  asset: Pick<DeceptionAsset, "id" | "enabled">,
  opts: { force?: boolean } = {},
) {
  const body: { enabled: boolean } & DeceptionForce = { enabled: !asset.enabled };
  if (opts.force) body.force = true;
  return api.patch<DeceptionAsset>(`/deception/assets/${encodeURIComponent(asset.id)}`, body);
}
