import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ReadyResponse, RetentionStatus } from "@/api/types";
import type { HealthResponse } from "@/api/types-p9-decoy";
import { ReadinessCard, RetentionCard } from "./HealthCards";
import {
  checkEntries,
  checkTone,
  entryKind,
  mergeHealthChecks,
  orderSettings,
  overallStatus,
} from "./systemStatus";

function wrap(qc: QueryClient, node: React.ReactNode): string {
  return renderToStaticMarkup(<QueryClientProvider client={qc}>{node}</QueryClientProvider>);
}

describe("readiness checks are rendered generically", () => {
  it("shows checks it has never heard of, with a status that is not ok when unknown", () => {
    const ready: ReadyResponse = {
      status: "degraded",
      checks: {
        database_write: { status: "ok" },
        storage: {
          status: "degraded",
          free_percent: 3.2,
          disk_free_bytes: 5 * 1024 * 1024 * 1024,
          degraded_since: "2026-12-07T09:00:00+00:00",
          slimmed_events: 12,
        },
        // a check added by another module later: nothing in the UI knows its name or its keys
        self_monitor: { status: "mystery", detail: "queue ‮backlog", queue_depth: 7, nested: { a: 1 } },
      },
    };
    const qc = new QueryClient();
    qc.setQueryData(["system", "ready"], ready);
    const html = wrap(qc, <ReadinessCard />);
    expect(html).toContain("database_write");
    expect(html).toContain("self_monitor");
    expect(html).toContain("queue_depth");
    expect(html).toContain("3.2%");
    expect(html).toContain("5.00 GiB");
    expect(html).toContain("いずれかのチェックが縮退");
    // an unrecognised status is shown as is and is not styled as ok
    expect(html).toContain("mystery");
    expect(html).toContain("U+202E");
    expect(checkTone("mystery")).toBe("neutral");
    expect(checkTone("ok")).toBe("accent");
    expect(checkTone("degraded")).toBe("danger");
  });

  it("guesses formats from key names and value types", () => {
    expect(entryKind("free_percent", 5)).toBe("percent");
    expect(entryKind("db_bytes", 5)).toBe("bytes");
    expect(entryKind("degraded_since", "2026-12-07T09:00:00+00:00")).toBe("time");
    expect(entryKind("note_at", "not a date")).toBe("text");
    expect(entryKind("x", null)).toBe("null");
    expect(checkEntries({ status: "ok", detail: "d", a: 1 }).map((e) => e.key)).toEqual(["a"]);
  });
});

describe("deception_policy (GET /health, audit #233) on the readiness card", () => {
  const ready: ReadyResponse = { status: "ok", checks: { database_write: { status: "ok" } } };

  function render(health: HealthResponse | undefined): string {
    const qc = new QueryClient();
    qc.setQueryData(["system", "ready"], ready);
    if (health) qc.setQueryData(["system", "health"], health);
    return wrap(qc, <ReadinessCard />);
  }

  it("maps each status to its tone: warning is attention, degraded is bad, unknown stays neutral", () => {
    expect(checkTone("ok")).toBe("accent");
    expect(checkTone("warning")).toBe("warn");
    expect(checkTone("degraded")).toBe("danger");
    expect(checkTone("mystery")).toBe("neutral");
    expect(checkTone(undefined)).toBe("neutral");
  });

  it("shows a warning check with the warn badge and does not call everything normal", () => {
    const html = render({
      status: "ok",
      checks: {
        deception_policy: {
          status: "warning",
          mode: "values_in_policy",
          detail: "the Gate policy carries the honeytoken values",
        },
      },
    });
    expect(html).toContain("deception_policy");
    expect(html).toContain("values_in_policy");
    expect(html).toContain("the Gate policy carries the honeytoken values");
    expect(html).toContain("bg-sev-medium/15");
    expect(html).not.toContain("bg-sev-critical/15");
    expect(html).toContain("注意（warning）のチェックがあります");
    expect(html).not.toContain("すべてのチェックが正常です");
  });

  it("shows a degraded check with the danger badge and the degraded notice", () => {
    const html = render({
      status: "degraded",
      checks: { deception_policy: { status: "degraded", mode: "invalid_key", detail: "bad key" } },
    });
    expect(html).toContain("bg-sev-critical/15");
    expect(html).toContain("invalid_key");
    expect(html).toContain("いずれかのチェックが縮退");
  });

  it("an ok check keeps the all-clear, and without /health nothing is added", () => {
    const ok = render({ status: "ok", checks: { deception_policy: { status: "ok", mode: "derived" } } });
    expect(ok).toContain("deception_policy");
    expect(ok).toContain("すべてのチェックが正常です");
    const none = render(undefined);
    expect(none).not.toContain("deception_policy");
    expect(none).toContain("すべてのチェックが正常です");
  });

  it("merges only the /health-only check, never twice, and takes the worst overall status", () => {
    const health: HealthResponse = {
      status: "ok",
      checks: { deception_policy: { status: "warning" }, sigma: { status: "degraded" } },
    };
    const merged = mergeHealthChecks(ready.checks, health);
    expect(merged.map(([n]) => n)).toEqual(["database_write", "deception_policy"]);
    const dup = mergeHealthChecks({ deception_policy: { status: "ok" } }, health);
    expect(dup).toEqual([["deception_policy", { status: "ok" }]]);
    expect(mergeHealthChecks(undefined, undefined)).toEqual([]);
    expect(overallStatus("ok", merged)).toBe("warning");
    expect(overallStatus("degraded", merged)).toBe("degraded");
    expect(overallStatus("ok", [["x", { status: "degraded" }]])).toBe("degraded");
    expect(overallStatus("ok", [["x", { status: "mystery" }]])).toBe("ok");
  });
});

const RET: RetentionStatus = {
  enabled: true,
  capacity: {
    source: "unknown",
    free_percent: null,
    disk_total_bytes: null,
    disk_free_bytes: null,
    db_bytes: null,
    reusable_bytes: 0,
    pressure: false,
    degraded: false,
    measured_at: null,
  },
  last_run: null,
  settings: {
    initial_delay_minutes: 60,
    events_days: 30,
    audit_days: 0,
    pressure_events_days: 7,
    batch_size: 1000,
  },
};

describe("retention card", () => {
  it("says free space is not measured (not 0 %) and that no run is recorded", () => {
    const qc = new QueryClient();
    qc.setQueryData(["system", "retention"], RET);
    const html = wrap(qc, <RetentionCard />);
    expect(html).toContain("測定できていません");
    expect(html).toContain("retention.max_db_mb");
    expect(html).toContain("実行の記録がありません");
    expect(html).toContain("起動後 60 分");
    // the dry-run count is never requested on its own
    expect(html).toContain("試算する");
    expect(html).not.toContain("試算結果");
  });

  it("shows pressure / degraded storage and the days settings with 0 as for ever", () => {
    const qc = new QueryClient();
    qc.setQueryData(["system", "retention"], {
      ...RET,
      capacity: { ...RET.capacity, free_percent: 4.5, source: "disk", pressure: true, degraded: true },
    });
    const html = wrap(qc, <RetentionCard />);
    expect(html).toContain("4.5%");
    expect(html).toContain("圧迫: 短い保持期間に切替中");
    expect(html).toContain("縮退: 本文を保存していません");
    expect(html).toContain("無期限");
    expect(
      orderSettings(RET.settings)
        .map(([k]) => k)
        .slice(0, 3),
    ).toEqual(["events_days", "audit_days", "pressure_events_days"]);
  });
});
