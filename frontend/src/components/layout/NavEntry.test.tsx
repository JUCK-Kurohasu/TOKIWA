import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Bot } from "lucide-react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";
import type { AppRoute } from "@/routes";
import { NavEntry } from "./AppShell";

const gated: AppRoute = {
  path: "/copilot",
  component: () => null,
  nav: { label: { ja: "コパイロット", en: "Copilot" }, icon: Bot, section: "investigate", order: 25 },
  navAccess: "/copilot/access",
};

function render(route: AppRoute, access?: { allowed: boolean }): string {
  const client = new QueryClient();
  if (access) client.setQueryData(["nav-access", route.navAccess], access);
  return renderToStaticMarkup(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <NavEntry route={route} />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("sidebar entries gated by a server setting (#234)", () => {
  it("hides the Copilot entry when the server says the user may not use it", () => {
    expect(render(gated, { allowed: false })).toBe("");
  });

  it("shows it when allowed", () => {
    expect(render(gated, { allowed: true })).toContain('href="/copilot"');
  });

  it("hides it until the answer is known (no flash for viewers)", () => {
    expect(render(gated)).toBe("");
  });

  it("leaves routes without navAccess alone", () => {
    const plain: AppRoute = { ...gated, path: "/alerts", navAccess: undefined };
    expect(render(plain)).toContain('href="/alerts"');
  });
});
