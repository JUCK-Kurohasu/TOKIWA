/**
 * Admin-only editor for the external domains Copilot answers may link to (issue #237).
 * Format = the server's `notify.allowed_hosts`: "example.com" = that host only, ".example.com" = the domain and
 * every subdomain. The server validates (host names only, no wildcards / IPs / public suffixes) and audit-logs.
 */
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Link2 } from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "@/api/client";
import type { CopilotLinkPolicy } from "@/api/types-copilot";
import { ApiErrorState } from "@/components/common/QueryView";
import { useCan } from "@/components/common/RoleGate";
import { Time } from "@/components/common/Time";
import { Button, Dialog, Textarea } from "@/components/ui";
import { useLocal } from "@/lib/i18n";
import { LINK_POLICY_KEY, useLinkPolicyQuery } from "./linkPolicyView";

const strings = {
  ja: {
    open: "リンクの許可ドメイン",
    title: "Copilot 回答内リンクの許可ドメイン",
    intro: "回答中の https リンクのうち、ここに載っているドメインだけがクリックできます。1 行に 1 件。",
    format:
      "書式: 「example.com」はそのホストだけ、「.example.com」はそのドメインと全サブドメイン。ワイルドカード（*）・IP・スキーム・パスは使えません。GitHub Pages などの共用ホスティングは入れないでください。",
    taint:
      "許可ドメイン上でも、同じ会話のツール結果（テレメトリ）に現れた URL はクリックできません（変更不可。設定 copilot.block_tool_result_urls）。",
    originConfig: "既定（設定ファイル）を使用中",
    originRuntime: "管理者の設定を使用中",
    by: "更新者",
    save: "保存",
    reset: "既定に戻す",
    close: "閉じる",
    saved: "保存しました",
  },
  en: {
    open: "Link domains",
    title: "Allowed domains for links in Copilot answers",
    intro:
      "Of the https links in an answer, only those on the domains listed here are clickable. One per line.",
    format:
      'Format: "example.com" = that host only, ".example.com" = the domain and all its subdomains. No wildcards (*), IP addresses, schemes or paths. Do not add shared hosting such as GitHub Pages.',
    taint:
      "Even on an allowed domain, a URL that appeared in a tool result (telemetry) of the same conversation is not clickable (fixed; config copilot.block_tool_result_urls).",
    originConfig: "Using the default (config file)",
    originRuntime: "Using the administrator's setting",
    by: "updated by",
    save: "Save",
    reset: "Reset to default",
    close: "Close",
    saved: "Saved",
  },
};

/** One entry per line; blank lines and "#" comments are ignored. */
export function parseDomainLines(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((l) => l.replace(/#.*$/, "").trim())
    .filter(Boolean);
}

function Editor({ open, onClose }: { open: boolean; onClose: () => void }) {
  const L = useLocal(strings);
  const qc = useQueryClient();
  const policy = useLinkPolicyQuery();
  const [draft, setDraft] = useState("");
  const [saved, setSaved] = useState(false);

  const current = policy.data?.allowed_domains;
  useEffect(() => {
    if (open && current) {
      setDraft(current.join("\n"));
      setSaved(false);
    }
  }, [open, current]);

  const done = (p: CopilotLinkPolicy) => {
    qc.setQueryData(LINK_POLICY_KEY, p);
    setDraft(p.allowed_domains.join("\n"));
    setSaved(true);
  };
  const save = useMutation({
    mutationFn: () =>
      api.put<CopilotLinkPolicy>("/copilot/link-policy", { allowed_domains: parseDomainLines(draft) }),
    onSuccess: done,
  });
  const reset = useMutation({
    mutationFn: () => api.delete<CopilotLinkPolicy>("/copilot/link-policy"),
    onSuccess: done,
  });
  const busy = save.isPending || reset.isPending;
  const p = policy.data;

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title={L.title}
      footer={
        <>
          <Button variant="ghost" onClick={() => reset.mutate()} disabled={busy || p?.source !== "runtime"}>
            {L.reset}
          </Button>
          <Button variant="outline" onClick={onClose}>
            {L.close}
          </Button>
          <Button onClick={() => save.mutate()} disabled={busy || !p}>
            {L.save}
          </Button>
        </>
      }
    >
      <div className="space-y-3 text-sm">
        <p>{L.intro}</p>
        <p className="text-xs text-muted">{L.format}</p>
        <Textarea
          value={draft}
          onChange={(e) => {
            setDraft(e.target.value);
            setSaved(false);
          }}
          rows={10}
          spellCheck={false}
          aria-label={L.title}
          className="font-mono text-xs"
        />
        <p className="text-xs text-muted">{L.taint}</p>
        {p && (
          <p className="text-[11px] text-muted">
            {p.source === "runtime" ? L.originRuntime : L.originConfig}
            {p.source === "runtime" && p.updated_at ? (
              <>
                {" "}
                · <Time iso={p.updated_at} />
                {p.updated_by ? ` · ${L.by}: ${p.updated_by}` : ""}
              </>
            ) : null}
          </p>
        )}
        {saved && <p className="text-xs text-ai">{L.saved}</p>}
        {policy.error ? <ApiErrorState error={policy.error} /> : null}
        {save.error ? <ApiErrorState error={save.error} /> : null}
        {reset.error ? <ApiErrorState error={reset.error} /> : null}
      </div>
    </Dialog>
  );
}

export function LinkPolicyButton() {
  const L = useLocal(strings);
  const [open, setOpen] = useState(false);
  const can = useCan();
  if (!can.admin) return null; // the API enforces it; this only hides the button
  return (
    <>
      <Button size="sm" variant="ghost" onClick={() => setOpen(true)} className="w-full justify-start">
        <Link2 className="h-3.5 w-3.5" aria-hidden />
        {L.open}
      </Button>
      <Editor open={open} onClose={() => setOpen(false)} />
    </>
  );
}
