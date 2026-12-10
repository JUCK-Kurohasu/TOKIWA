/**
 * Shown on the LLM settings page when a stored API key cannot be decrypted (#228): data_dir/llm.key (for a value
 * saved before 2026-12-09: secret.key / server.secret_key) is not the one the key was saved with. The provider is not
 * switched to mock; its calls fail until the key is entered again (or the original llm.key is restored).
 */
import { useLocal } from "@/lib/i18n";

const strings = {
  ja: {
    title: "保存済みの API キーを読み取れません",
    body: "{providers} の API キーは、保存したときとは別の鍵ファイル（data_dir/llm.key）では復号できません。キーを入力し直して保存するか、元の llm.key を戻してください。入れ直すまでこのプロバイダの LLM 呼び出しは失敗します（mock には切り替わりません）。",
  },
  en: {
    title: "The stored API key cannot be read",
    body: "The API key of {providers} cannot be decrypted with the current key file (data_dir/llm.key); it was saved with a different one. Enter the key again and save, or restore the original llm.key. LLM calls of this provider fail until then (it does not fall back to mock).",
  },
};

export function KeyUnreadableNotice({ providers }: { providers: string[] | undefined }) {
  const L = useLocal(strings);
  if (!providers || providers.length === 0) return null;
  return (
    <div role="alert" className="mt-1 rounded-md border border-sev-high p-2 text-[11px]">
      <div className="font-medium text-sev-high">{L.title}</div>
      <p className="text-muted">{L.body.replace("{providers}", providers.join(", "))}</p>
    </div>
  );
}
