import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { LogSourceStats, SensorStatus, SensorStatusResponse } from "@/api/types";
import { SensorsPanel } from "./SensorsPanel";
import { bytesText, clockVerdict, logSourceFreshness, skewText, startupMissed } from "./sensorStatus";

function sensor(over: Partial<SensorStatus> = {}): SensorStatus {
  return {
    sensor_id: "web-1",
    last_seen: "2026-12-07T10:00:00Z",
    clock_state: "ok",
    clock_offset_seconds: 0.4,
    clock_alerting: false,
    datasets: [],
    log_sources: [],
    ...over,
  };
}

function logSource(over: Partial<LogSourceStats> = {}): LogSourceStats {
  return {
    sensor_id: "web-1",
    host: "web-1",
    source: "nginx:/var/log/nginx/access.log",
    parser: "nginx",
    reported_at: new Date().toISOString(),
    window_seconds: 60,
    lines: 1200,
    lines_window: 40,
    errors: 0,
    unparsed: 0,
    bad_time: 0,
    dropped_bytes: 0,
    lag_bytes: 0,
    size_bytes: 5000,
    rotations: 0,
    truncations: 0,
    startup: null,
    ...over,
  };
}

function render(sensors: SensorStatus[]): string {
  const qc = new QueryClient();
  const data: SensorStatusResponse = {
    generated_at: "2026-12-07T10:00:00Z",
    observing_since: "2026-12-07T09:00:00Z",
    threshold_seconds: 120,
    window_seconds: 600,
    alert_after_seconds: 300,
    log_sources_window_seconds: 21600,
    sensors,
  };
  qc.setQueryData(["sensors", "status"], data);
  return renderToStaticMarkup(
    <QueryClientProvider client={qc}>
      <SensorsPanel />
    </QueryClientProvider>,
  );
}

describe("sensor status helpers (#218 / #196 / #200)", () => {
  it("treats unknown and unrecognised clock states as unknown, never as ok", () => {
    expect(clockVerdict(sensor({ clock_state: "unknown", clock_offset_seconds: null })).state).toBe(
      "unknown",
    );
    const odd = clockVerdict({
      clock_state: "weird" as never,
      clock_alerting: false,
      clock_offset_seconds: 3,
    });
    expect(odd).toEqual({ state: "unknown", alerting: false, offsetSeconds: null });
    expect(clockVerdict(sensor({ clock_state: "behind", clock_offset_seconds: -400 })).offsetSeconds).toBe(
      -400,
    );
  });

  it("words offsets in seconds, minutes and hours", () => {
    expect(skewText(-45, "ja")).toBe("45 秒");
    expect(skewText(300, "ja")).toBe("5 分");
    expect(skewText(-7380, "ja")).toBe("2 時間 3 分");
    expect(skewText(90, "en")).toBe("2 min");
  });

  it("calls a report stale after three intervals (at least three minutes)", () => {
    const now = Date.parse("2026-12-07T10:10:00Z");
    expect(logSourceFreshness({ reported_at: "2026-12-07T10:08:00Z", window_seconds: 60 }, now).stale).toBe(
      false,
    );
    expect(logSourceFreshness({ reported_at: "2026-12-07T10:05:00Z", window_seconds: 60 }, now).stale).toBe(
      true,
    );
    expect(logSourceFreshness({ reported_at: "garbage", window_seconds: 60 }, now).stale).toBe(true);
  });

  it("keeps lost-byte counts as lower bounds and null as unknown", () => {
    expect(startupMissed(null)).toEqual({ kind: "unknown" });
    expect(startupMissed(0)).toEqual({ kind: "none" });
    expect(startupMissed(2048)).toEqual({ kind: "at_least", bytes: 2048 });
    expect(bytesText(64 * 1024 * 1024)).toBe("64.0 MiB");
  });
});

describe("sensor status panel", () => {
  it("shows an unknown clock as unknown (not ok) and explains why", () => {
    const html = render([sensor({ clock_state: "unknown", clock_offset_seconds: null })]);
    expect(html).toContain("時計: 不明");
    expect(html).toContain("正常という意味ではありません");
    expect(html).not.toContain("時計: 正常");
  });

  it("adds the caveat that behind cannot be told from late delivery, and the per-worker scope", () => {
    const html = render([
      sensor({
        clock_state: "behind",
        clock_offset_seconds: -400,
        clock_alerting: true,
        datasets: [
          {
            dataset: "nginx.access",
            offset_seconds: -400,
            state: "behind",
            since: "2026-12-07T09:50:00Z",
            alerting: true,
            events: 10,
            clamped_events: 0,
            last_clamped_at: null,
            last_clamped_lead_seconds: null,
          },
        ],
      }),
    ]);
    expect(html).toContain("時計の遅れか、配送の遅れか区別できません");
    expect(html).toContain("アラート中");
    expect(html).toContain("-7 分 以上");
    expect(html).toContain("再起動で空になり");
  });

  it("does not print a sign for an offset that rounds to zero seconds", () => {
    const html = render([
      sensor({
        clock_offset_seconds: -0.3,
        datasets: [
          {
            dataset: "agent.health",
            offset_seconds: -0.3,
            state: "ok",
            since: null,
            alerting: false,
            events: 1,
            clamped_events: 0,
            last_clamped_at: null,
            last_clamped_lead_seconds: null,
          },
        ],
      }),
    ]);
    expect(html).toContain("0 秒");
    expect(html).not.toContain("-0 秒");
  });

  it("shows log-source lag, loss as a lower bound and an unknown startup loss", () => {
    const html = render([
      sensor({
        log_sources: [
          logSource({
            lag_bytes: 3 * 1024 * 1024,
            dropped_bytes: 4096,
            errors: 2,
            startup: {
              reported_at: "2026-12-07T09:00:00Z",
              state: "rotated",
              unread_bytes: 1024,
              skipped_bytes: 0,
              missed_bytes: null,
              rotated_path: null,
              rotated_unread_bytes: 2048,
            },
          }),
        ],
      }),
    ]);
    expect(html).toContain("nginx:/var/log/nginx/access.log");
    expect(html).toContain("3.00 MiB");
    expect(html).toContain("≥ 4.00 KiB");
    expect(html).toContain("欠落: 不明");
    expect(html).toContain("ローテーション");
    expect(html).toContain("要確認: 1");
  });

  it("shows invisible characters of a sender-chosen sensor id", () => {
    const html = render([sensor({ sensor_id: "evil‮name" })]);
    expect(html).toContain("U+202E");
  });
});
