/** Shown when the server refused a decoy because the upstream already answers its path (409, audit #226). */
import { TriangleAlert } from "lucide-react";
import { Notice } from "@/components/common/OpsKit";
import { SafeText } from "@/components/common/SafeText";
import { Button } from "@/components/ui";
import { useLocal } from "@/lib/i18n";

const strings = {
  ja: {
    title: "上流がこのパスにすでに応答しています",
    why: "デコイは Gate が全員に返し、上流へは転送しません。このまま作ると、正規の利用者がこのパスで偽の応答を受け取るおそれがあります。",
    cancelHint: "やめる場合は、何もせずダイアログを閉じるか、パスを変えてください。",
    forceCreate: "それでも作成する（全利用者に影響しうる）",
    forceEnable: "それでも有効にする（全利用者に影響しうる）",
  },
  en: {
    title: "The upstream already answers this path",
    why: "The Gate answers a decoy for every visitor and never forwards it. Creating it anyway can make legitimate users get the fake response on this path.",
    cancelHint: "To back out, just close the dialog or choose another path.",
    forceCreate: "Create anyway (may affect all users)",
    forceEnable: "Enable anyway (may affect all users)",
  },
};

export function UpstreamConflictNotice({
  detail,
  action,
  onForce,
  pending = false,
}: {
  /** The 409 body (`detail`): how many upstream answers the Gate saw, the latest time and status. */
  detail: string;
  action: "create" | "enable";
  onForce: () => void;
  pending?: boolean;
}) {
  const L = useLocal(strings);
  return (
    <Notice
      tone="warn"
      icon={<TriangleAlert className="h-4 w-4 text-sev-medium" aria-hidden />}
      title={L.title}
    >
      <p>
        <SafeText text={detail} />
      </p>
      <p className="mt-1">{L.why}</p>
      <p className="mt-1">{L.cancelHint}</p>
      <div className="mt-2">
        <Button type="button" size="sm" variant="outline" disabled={pending} onClick={onForce}>
          {action === "create" ? L.forceCreate : L.forceEnable}
        </Button>
      </div>
    </Notice>
  );
}
