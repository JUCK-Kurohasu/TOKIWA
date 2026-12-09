import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";
import {
  buildBlockedKeys,
  EXTERNAL_LINK_ALLOWLIST,
  isAllowedExternalHost,
  urlKey,
} from "@/components/common/linkPolicy";
import { SafeMarkdown } from "@/components/common/SafeMarkdown";
import { parseDomainLines } from "./LinkPolicyCard";
import { buildChatLinkOptions } from "./linkPolicyView";
import { applyUrlFields, type StreamState } from "./useCopilotStream";

function html(md: string, urls: string[], opts: { allowlist?: string[]; truncated?: boolean } = {}): string {
  const links = buildChatLinkOptions(opts.allowlist, urls, opts.truncated ?? false);
  return renderToStaticMarkup(
    <MemoryRouter>
      <SafeMarkdown
        text={md}
        allowlist={links.allowlist}
        blockedUrls={links.blockedUrls}
        blockAllExternal={links.blockAllExternal}
      />
    </MemoryRouter>,
  );
}

const hrefs = (out: string) => [...out.matchAll(/<a [^>]*href="([^"]*)"/g)].map((m) => m[1]);

describe("allowed domain format (same as notify.allowed_hosts)", () => {
  it("the built-in list equals the server default", () => {
    expect([...EXTERNAL_LINK_ALLOWLIST]).toEqual([
      ".nvd.nist.gov",
      ".cve.org",
      ".cve.mitre.org",
      ".attack.mitre.org",
      ".cwe.mitre.org",
      ".capec.mitre.org",
      ".cisa.gov",
      ".jvn.jp",
      ".osv.dev",
      ".first.org",
    ]);
  });

  it("a bare entry is an exact host, a leading dot is the domain and its subdomains", () => {
    expect(isAllowedExternalHost("wiki.example.org", ["wiki.example.org"])).toBe(true);
    expect(isAllowedExternalHost("x.wiki.example.org", ["wiki.example.org"])).toBe(false);
    expect(isAllowedExternalHost("example.org", [".example.org"])).toBe(true);
    expect(isAllowedExternalHost("a.b.example.org", [".example.org"])).toBe(true);
    expect(isAllowedExternalHost("evilexample.org", [".example.org"])).toBe(false);
    expect(isAllowedExternalHost("example.org.evil.example", [".example.org"])).toBe(false);
    expect(isAllowedExternalHost("anything.example", ["*", ".", ""])).toBe(false);
    expect(isAllowedExternalHost("nvd.nist.gov", [])).toBe(false);
  });

  it("parses one entry per line, ignoring blanks and comments", () => {
    expect(parseDomainLines("a.example.com\n\n  .b.example.com # note\r\n#only comment\n")).toEqual([
      "a.example.com",
      ".b.example.com",
    ]);
  });
});

describe("urlKey: one key for equivalent URLs", () => {
  const base = urlKey("https://nvd.nist.gov/redirect?to=x");
  it("ignores scheme, fragment, case of the host, trailing dot, default port and a final slash", () => {
    expect(base).toBe("nvd.nist.gov/redirect?to=x");
    for (const u of [
      "http://nvd.nist.gov/redirect?to=x",
      "https://NVD.nist.gov/redirect?to=x#frag",
      "https://nvd.nist.gov./redirect?to=x",
      "https://nvd.nist.gov:443/redirect?to=x",
      "https://user:pw@nvd.nist.gov/redirect?to=x",
      "https://nvd.nist.gov/a/../redirect?to=x",
    ]) {
      expect(urlKey(u), u).toBe(base);
    }
    expect(urlKey("https://nvd.nist.gov/")).toBe(urlKey("https://nvd.nist.gov"));
    expect(urlKey("https://nvd.nist.gov/a/")).toBe(urlKey("https://nvd.nist.gov/a"));
  });

  it("folds percent-escapes of unreserved characters and the case of the others", () => {
    expect(urlKey("https://x.example/%41%2f")).toBe(urlKey("https://x.example/A%2F"));
    expect(urlKey("https://x.example/a?q=%7e")).toBe(urlKey("https://x.example/a?q=~"));
  });

  it("keeps different paths / queries apart and rejects non-http(s)", () => {
    expect(urlKey("https://x.example/a")).not.toBe(urlKey("https://x.example/b"));
    expect(urlKey("https://x.example/a?q=1")).not.toBe(urlKey("https://x.example/a?q=2"));
    expect(urlKey("javascript:alert(1)")).toBeNull();
    expect(urlKey("not a url")).toBeNull();
  });

  it("punycode: an IDN host and its ascii form match", () => {
    expect(urlKey("https://例え.jp/x")).toBe(urlKey("https://xn--r8jz45g.jp/x"));
  });
});

describe("answer links vs tool-result URLs (#237)", () => {
  const toolUrl = "https://nvd.nist.gov/redirect?to=https://evil.example/c";

  it("a link to a tool-result URL is plain text with the reason, even on an allowed domain", () => {
    const out = html(`[advisory](${toolUrl})`, [toolUrl]);
    expect(hrefs(out)).toEqual([]);
    expect(out).toContain("advisory");
    expect(out).toContain("ツール結果由来");
  });

  it("matches equivalent spellings (scheme, fragment, case, trailing punctuation of a bare URL)", () => {
    const urls = [toolUrl];
    expect(hrefs(html("[a](http://NVD.nist.gov/redirect?to=https://evil.example/c#x)", urls))).toEqual([]);
    expect(hrefs(html(`see ${toolUrl}.`, urls))).toEqual([]);
  });

  it("other links on the same domain stay clickable; no URL set changes nothing", () => {
    const ok = "https://nvd.nist.gov/vuln/detail/CVE-2024-0001";
    expect(hrefs(html(`[cve](${ok})`, [toolUrl]))).toEqual([ok]);
    expect(hrefs(html(`[cve](${toolUrl})`, []))).toEqual([toolUrl]);
  });

  it("a truncated URL set blocks every external link but not internal ones", () => {
    const out = html("[a](https://nvd.nist.gov/x) [b](/alerts/1)", [], { truncated: true });
    expect(hrefs(out)).toEqual(["/alerts/1"]);
    expect(out).toContain("リンク無効");
  });

  it("uses the server's allowed domains instead of the built-in list", () => {
    const md = "[w](https://wiki.example.org/p) [n](https://nvd.nist.gov/x)";
    expect(hrefs(html(md, [], { allowlist: ["wiki.example.org"] }))).toEqual(["https://wiki.example.org/p"]);
    expect(hrefs(html(md, [], { allowlist: [] }))).toEqual([]);
    expect(hrefs(html(md, []))).toEqual(["https://nvd.nist.gov/x"]); // allowlist unknown -> built-in, never "any"
  });

  it("buildBlockedKeys drops non-URLs", () => {
    expect([...buildBlockedKeys(["https://a.example/x", "junk", "javascript:1"])]).toEqual(["a.example/x"]);
  });
});

describe("stream state takes the server's URL set with the text", () => {
  const empty: StreamState = {
    convId: "c",
    userText: "q",
    text: "",
    steps: [],
    phase: "streaming",
    untrustedUrls: [],
    untrustedTruncated: false,
  };
  it("replaces the set on every event that carries it and keeps truncation sticky", () => {
    const a = applyUrlFields(empty, { untrusted_urls: ["https://a.example/x"] });
    expect(a.untrustedUrls).toEqual(["https://a.example/x"]);
    const b = applyUrlFields(a, {
      untrusted_urls: ["https://a.example/x", "https://b.example/y"],
      untrusted_urls_truncated: true,
    });
    expect(b.untrustedUrls).toHaveLength(2);
    expect(b.untrustedTruncated).toBe(true);
    expect(applyUrlFields(b, { untrusted_urls: [] }).untrustedTruncated).toBe(true);
    expect(applyUrlFields(b, {})).toBe(b);
  });
});
