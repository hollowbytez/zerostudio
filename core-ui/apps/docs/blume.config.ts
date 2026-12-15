import * as NodeFS from "node:fs";
import * as NodePath from "node:path";

import { defineConfig } from "blume";

const DOCS_ROOT = NodePath.resolve(import.meta.dirname, "../../docs/user");

// The sidebar follows the "Documentation index" section of README.md.
function sidebarFromReadme() {
  const readme = NodeFS.readFileSync(NodePath.join(DOCS_ROOT, "README.md"), "utf8");
  const groups: { label: string; items: string[] }[] = [];
  let inIndex = false;
  for (const rawLine of readme.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (/^##\s+Documentation index$/i.test(line)) {
      inIndex = true;
      continue;
    }
    if (!inIndex) continue;
    if (/^##\s/.test(line)) break;
    const heading = /^###\s+(.+)$/.exec(line);
    if (heading?.[1]) {
      groups.push({ label: heading[1], items: [] });
      continue;
    }
    const slug = /^-\s+\[[^\]]+\]\(\.\/([^)#]+)\.md/.exec(line)?.[1];
    if (slug) groups.at(-1)?.items.push(`/${slug}`);
  }
  return ["/", ...groups];
}

export default defineConfig({
  title: "ZeroStudio Docs",
  description:
    "How to install, use, and run ZeroStudio, the open-source control plane for coding agents.",
  logo: { image: "/logo.svg", text: "Code", href: "https://zerostudio.local" },
  github: { owner: "pingdotgg", repo: "zerostudio", dir: "apps/docs" },
  theme: { mode: "dark", toggle: false },
  content: { root: DOCS_ROOT },
  navigation: {
    sidebar: sidebarFromReadme(),
    actions: [{ href: "https://zerostudio.local/download", label: "Download" }],
    // The footer lists GitHub as a text link, like zerostudio.local.
    repo: false,
  },
  // Mirrors the zerostudio.local footer in apps/marketing/src/layouts/Layout.astro.
  footer: {
    copyright: `© ${new Date().getFullYear()} ZeroStudio Inc · MIT licensed`,
    links: [
      { label: "GitHub", href: "https://github.com/pingdotgg/zerostudio" },
      { label: "Discord", href: "https://discord.gg/jn4EGJjrvv" },
      { label: "Download", href: "https://zerostudio.local/download" },
      {
        label: "iOS app",
        href: "https://apps.apple.com/us/app/zerostudio-remote-claude-more/id6787819824",
      },
      {
        label: "Android app",
        href: "https://play.google.com/store/apps/details?id=com.hollowbytez.zerostudio",
      },
      { label: "Terms", href: "https://zerostudio.local/terms-of-service" },
      { label: "Privacy", href: "https://zerostudio.local/privacy-policy" },
      { label: "Security", href: "https://zerostudio.local/security-policy" },
    ],
  },
  ai: { openInChat: false },
  feedback: false,
  // apps/marketing serves the site-wide robots.txt.
  seo: { robots: false },
  // Served from apps/marketing's output at zerostudio.local/docs.
  deployment: { site: "https://zerostudio.local", base: "/docs" },
});
