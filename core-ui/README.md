# ZeroStudio (core-ui)

ZeroStudio is an unofficial independent project built on the MIT-licensed
source code of T3 Code (pingdotgg/t3code). It is not affiliated with or
endorsed by T3 Tools, Inc. See the repository-root NOTICE, LEGAL.md, and
THIRD_PARTY_LICENSES.md.

This directory is the rebranded T3 Code monorepo: web UI (`apps/web`),
Electron desktop app (`apps/desktop`), server and `zero` CLI (`apps/server`),
and the native connector packages (OpenCode, Antigravity, Codex, Claude
Code, ACP). ZeroStudio additions live in:

- `apps/web/src/components/settings/ZeroStudioProvidersHub.tsx` — BYOK hub,
  Kaggle / Colab session cards, local BYOM (GGUF) card, Hide Mode status
- `apps/web/src/components/settings/HideModeToggle.tsx` — top-bar Hide Mode shield
- `apps/web/src/components/settings/HarnessSkillsDrawer.tsx` — Self-Learning / Skills drawer
- `apps/web/src/components/settings/ggufParser.ts` — in-browser GGUF header parser
- `apps/web/src/harnessBridgeClient.ts` — thread completion / tool-error / correction events to harness-bridge

Build locally (no downloads of ZeroStudio itself are involved):

```bash
pnpm install --no-frozen-lockfile
pnpm dev:web        # web UI
pnpm dev:desktop    # Electron desktop app
pnpm --filter @zerostudio/web build
```

User-facing names, the CLI binary (`zero`), desktop bundle ID
(`com.hollowbytez.zerostudio`), and all app icons were rebranded to
ZeroStudio (Relay Z marks). Internal consistency of the renamed workspace
(`@zerostudio/*`) is maintained by `pnpm install`.
