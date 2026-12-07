import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";
import type { TkEvent } from "@/api/types";
import { EventDetail } from "./EventDetail";
import { EventNoteBadges, EventNotes } from "./EventNotes";
import { isBodyScrubbed, isStorageDegraded, readSynSummary, synSummaryLine } from "./eventNotes";

function ev(over: Partial<TkEvent> = {}): TkEvent {
  return {
    id: "e1",
    timestamp: "2026-12-07T10:00:00Z",
    kind: "http",
    dataset: "gate.http",
    tags: [],
    labels: {},
    ...over,
  } as TkEvent;
}

const SYN = ev({
  kind: "connection",
  dataset: "host.connections",
  source: null,
  destination: { ip: "10.0.0.5", port: 443 },
  labels: {
    connection_summary: "syn_recv",
    syn_recv_new: "1523",
    syn_recv_total: "4096",
    syn_recv_sources: "1400",
    syn_recv_sample: "198.51.100.1, 198.51.100.2",
  },
});

describe("degraded storage (#171)", () => {
  it("is recognised by the tag or by the server-owned label", () => {
    expect(isStorageDegraded(ev({ tags: ["storage_degraded"] }))).toBe(true);
    expect(isStorageDegraded(ev({ labels: { "ingest.storage": "degraded" } }))).toBe(true);
    expect(isStorageDegraded(ev({ labels: { "ingest.storage": "ok" } }))).toBe(false);
    expect(isStorageDegraded(ev())).toBe(false);
    expect(isBodyScrubbed(ev({ tags: ["body_scrubbed"] }))).toBe(true);
  });

  it("tells the reader the body was not stored, and that detection saw the full event", () => {
    const html = renderToStaticMarkup(<EventNotes event={ev({ tags: ["storage_degraded"] })} />);
    expect(html).toContain("容量逼迫のため本文を保存していません");
    expect(html).toContain("検知とアラートは、保存前の完全なイベントで行われています");
    expect(renderToStaticMarkup(<EventNotes event={ev()} />)).toBe("");
    expect(renderToStaticMarkup(<EventNoteBadges event={ev({ tags: ["storage_degraded"] })} />)).toContain(
      "本文なし",
    );
    expect(renderToStaticMarkup(<EventNoteBadges event={ev()} />)).toBe("");
  });

  it("is shown inside an opened event", () => {
    const html = renderToStaticMarkup(
      <MemoryRouter>
        <EventDetail event={ev({ tags: ["storage_degraded"] })} defaultOpen />
      </MemoryRouter>,
    );
    expect(html).toContain("容量逼迫のため本文を保存していません");
  });
});

describe("SYN_RECV summary (#216)", () => {
  it("is not an individual connection: counts and a sample, no source", () => {
    const s = readSynSummary(SYN);
    expect(s).toMatchObject({ newCount: 1523, total: 4096, sources: 1400, port: 443, localIp: "10.0.0.5" });
    expect(s?.sample).toEqual(["198.51.100.1", "198.51.100.2"]);
    expect(synSummaryLine(s as NonNullable<typeof s>, "ja")).toContain("個別の接続ではありません");
    const html = renderToStaticMarkup(<EventNotes event={SYN} />);
    expect(html).toContain("個別の接続ではありません");
    expect(html).toContain("1523 件");
    expect(html).toContain("198.51.100.2");
    expect(html).toContain("送信元（source）がありません");
  });

  it("parses sensor-written labels defensively", () => {
    const bad = ev({
      ...SYN,
      labels: { connection_summary: "syn_recv", syn_recv_new: "lots", syn_recv_sample: ",,x‮y," },
    });
    const s = readSynSummary(bad);
    expect(s?.newCount).toBeNull();
    expect(s?.total).toBeNull();
    const html = renderToStaticMarkup(<EventNotes event={bad} />);
    expect(html).toContain("不明");
    expect(html).toContain("U+202E");
    expect(html).not.toContain("‮");
  });

  it("is only the summary of a connection event", () => {
    expect(readSynSummary(ev({ labels: { connection_summary: "syn_recv" } }))).toBeNull(); // kind=http
    expect(readSynSummary(ev({ kind: "connection", labels: { connection_summary: "other" } }))).toBeNull();
    expect(readSynSummary(ev({ kind: "connection" }))).toBeNull();
  });

  it("does not show up as an individual connection in an opened event header", () => {
    const html = renderToStaticMarkup(
      <MemoryRouter>
        <EventDetail event={SYN} />
      </MemoryRouter>,
    );
    expect(html).toContain("SYN_RECV サマリ");
  });
});
