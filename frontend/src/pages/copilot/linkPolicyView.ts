/**
 * What the Copilot chat passes to <SafeMarkdown> so links follow the server's policy (issue #237):
 * the effective allowed domains (admin-editable) and the URLs that appeared in the conversation's tool results.
 */
import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import { api } from "@/api/client";
import type { CopilotLinkPolicy } from "@/api/types-copilot";
import { buildBlockedKeys } from "@/components/common/linkPolicy";

export interface ChatLinkOptions {
  /** undefined = the built-in list (policy still loading or failed to load: never "any"). */
  allowlist?: readonly string[];
  blockedUrls: ReadonlySet<string>;
  blockAllExternal: boolean;
}

export const LINK_POLICY_KEY = ["copilot", "link-policy"] as const;

export function useLinkPolicyQuery() {
  return useQuery({
    queryKey: LINK_POLICY_KEY,
    queryFn: () => api.get<CopilotLinkPolicy>("/copilot/link-policy"),
    staleTime: 60_000,
  });
}

/**
 * Link options for one conversation. `detailUrls` come with the stored conversation, `liveUrls` with the streaming
 * answer (the live bubble is drawn before the conversation is re-fetched); both are merged.
 */
export function useChatLinkOptions(
  detailUrls: readonly string[] | undefined,
  detailTruncated: boolean | undefined,
  liveUrls: readonly string[] | undefined,
  liveTruncated: boolean | undefined,
): ChatLinkOptions {
  const policy = useLinkPolicyQuery();
  const allowlist = policy.data?.allowed_domains;
  return useMemo(
    () =>
      buildChatLinkOptions(
        allowlist,
        [...(detailUrls ?? []), ...(liveUrls ?? [])],
        !!detailTruncated || !!liveTruncated,
      ),
    [allowlist, detailUrls, liveUrls, detailTruncated, liveTruncated],
  );
}

export function buildChatLinkOptions(
  allowlist: readonly string[] | undefined,
  urls: readonly string[],
  truncated: boolean,
): ChatLinkOptions {
  return { allowlist, blockedUrls: buildBlockedKeys(urls), blockAllExternal: truncated };
}
