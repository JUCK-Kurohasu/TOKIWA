import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";
import type { OutboxItem, Page } from "@/api/types";
import { OutboxCard, outboxRowTone } from "./OutboxCard";

function item(over: Partial<OutboxItem> = {}): OutboxItem {
  return {
    id: "o1",
    created_at: "2026-12-07T00:00:00Z",
    updated_at: "2026-12-07T00:05:00Z",
    status: "pending",
    channel_id: "c1",
    channel_name: "ops-slack",
    channel_kind: "slack",
    destination: "https://hooks.slack.com:443",
    notification_kind: "action.proposed",
    severity: "high",
    title: "block_ip 203.0.113.9 awaiting approval",
    action_id: "act-123",
    attempts: 2,
    next_attempt_at: "2026-12-07T00:10:00Z",
    last_attempt_at: "2026-12-07T00:05:00Z",
    expires_at: "2026-12-08T00:00:00Z",
    sent_at: null,
    last_error: "HTTP 503",
    ...over,
  };
}

function render(items: OutboxItem[], total = items.length): string {
  const qc = new QueryClient();
  const page: Page<OutboxItem> = { items, total, limit: 25, offset: 0 };
  qc.setQueryData(["notify", "outbox", "unreached", 0], page);
  return renderToStaticMarkup(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <OutboxCard />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("unreached notifications (#199)", () => {
  it("lists the channel, state, attempts and a link to the action", () => {
    const html = render([item()]);
    expect(html).toContain("ops-slack");
    expect(html).toContain("再送待ち");
    expect(html).toContain("HTTP 503");
    expect(html).toContain('href="/response?action=act-123"');
    expect(html).toContain("1 件");
    expect(html).toContain("まだ届いていません");
  });

  it("says a given-up row did not reach that channel, and has no link without an action", () => {
    const html = render([item({ status: "failed", action_id: null, next_attempt_at: null })]);
    expect(html).toContain("諦めた");
    expect(html).toContain("このチャネルには届いていません");
    expect(html).not.toContain("/response?action=");
    expect(outboxRowTone({ status: "failed" })).toBe("danger");
  });

  it("shows invisible / bidi characters in the remote error instead of hiding them", () => {
    const html = render([item({ last_error: "denied ‮evil" })]);
    expect(html).toContain("U+202E");
    expect(html).not.toContain("‮");
  });

  it("shows the empty state and the retry / grouping defaults", () => {
    const html = render([]);
    expect(html).toContain("未達の通知はありません");
    expect(html).toContain("notify.proposal_group_seconds");
    expect(html).toContain("notify.outbox_give_up_hours");
  });
});
