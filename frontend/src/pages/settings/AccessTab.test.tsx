import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { Page } from "@/api/types";
import type { AccessLogEntry } from "@/api/types-p10";
import { AccessTab } from "./AccessTab";
import { accessParams, filterSummary, formatSpan, sinceFromHours, windowSeconds } from "./accessLog";

const entry: AccessLogEntry = {
  id: "a1",
  created_at: "2026-12-08T10:00:00+00:00",
  last_at: "2026-12-08T10:04:10+00:00",
  actor: "analyst-1",
  actor_id: "u1",
  role: "analyst",
  route: "alerts.list",
  target: null,
  filters: { severity: "high", offset: 50 },
  hits: 12,
  items: 480,
};

describe("access log helpers", () => {
  it("summarises filters in a stable order and tolerates none", () => {
    expect(filterSummary({ severity: "high", offset: 50 })).toBe("offset=50 severity=high");
    expect(filterSummary({})).toBe("");
    expect(filterSummary(null)).toBe("");
  });

  it("measures the window and formats it compactly", () => {
    expect(windowSeconds(entry)).toBe(250);
    expect(formatSpan(250)).toBe("4m 10s");
    expect(formatSpan(45)).toBe("45s");
    expect(formatSpan(120)).toBe("2m");
    expect(windowSeconds({ created_at: "x", last_at: "y" })).toBe(0);
    expect(windowSeconds({ created_at: "2026-12-08T10:00:10Z", last_at: "2026-12-08T10:00:00Z" })).toBe(0);
  });

  it("sends only filters the API accepts, blanks dropped", () => {
    const since = sinceFromHours(24, Date.parse("2026-12-08T12:00:00Z"));
    expect(since).toBe("2026-12-07T12:00:00.000Z");
    expect(sinceFromHours(0)).toBe("");
    expect(accessParams({ actor: " bob ", route: "alerts.*", target: "", since }, 50, 100)).toEqual({
      actor: "bob",
      route: "alerts.*",
      target: undefined,
      since,
      limit: 50,
      offset: 100,
    });
    expect(accessParams({ actor: "", route: "", target: "", since: "" }, 50, 0).since).toBeUndefined();
  });
});

describe("AccessTab", () => {
  it("renders the rows the API returned", () => {
    const qc = new QueryClient();
    const page: Page<AccessLogEntry> = { items: [entry], total: 1, limit: 50, offset: 0 };
    qc.setQueryData(
      ["audit-access", accessParams({ actor: "", route: "", target: "", since: "" }, 50, 0)],
      page,
    );
    const html = renderToStaticMarkup(
      <QueryClientProvider client={qc}>
        <AccessTab />
      </QueryClientProvider>,
    );
    expect(html).toContain("analyst-1");
    expect(html).toContain("alerts.list");
    expect(html).toContain("offset=50 severity=high");
    expect(html).toContain("480");
    expect(html).toContain("4m 10s");
  });
});
