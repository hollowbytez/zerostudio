export type CloudGpuKind = "kaggle" | "colab" | "other-gpu";

export interface PrivacyRoutingInput {
  readonly hideMode: boolean;
  readonly providerKind: "api" | "cloud-gpu" | "local";
  readonly enabledGpus: ReadonlyArray<CloudGpuKind>;
}

export interface PrivacyBadge {
  readonly badge: string;
  readonly route: "api" | "single-gpu" | "dual-gpu" | "blocked" | "local" | "cloud-direct";
  readonly blocked: boolean;
  readonly code: string | null;
  readonly notice: string | null;
}

export const HIDE_MODE_STORAGE_KEY = "zerostudio:hide-mode";
export const CLOUD_GPUS_STORAGE_KEY = "zerostudio:cloud-gpus";

export function resolvePrivacyBadge(input: PrivacyRoutingInput): PrivacyBadge {
  if (input.providerKind === "local") {
    return {
      badge: "Local BYOM: prompts never leave this machine (Hide Mode N/A)",
      route: "local",
      blocked: false,
      code: null,
      notice: null,
    };
  }
  if (input.providerKind === "api") {
    return {
      // oxlint-disable-next-line zerostudio/no-em-dash-copy -- verbatim spec-mandated privacy status string
      badge: "Wire TLS Only — Provider Sees Prompt (Hide Mode N/A)",
      route: "api",
      blocked: false,
      code: null,
      notice: null,
    };
  }
  const hasKaggle = input.enabledGpus.includes("kaggle");
  const hasColab = input.enabledGpus.includes("colab");
  const hasOther = input.enabledGpus.includes("other-gpu");
  if (hasKaggle && hasColab) {
    return {
      badge: "Blocked: Kaggle + Google Colab rejected (0x3002)",
      route: "blocked",
      blocked: true,
      code: "0x3002",
      notice:
        // oxlint-disable-next-line zerostudio/no-untranslated-copy -- spec notice string asserted by unit tests
        "Kaggle and Google Colab share the same operator, so pairing them would let one operator collude across both MODE_B3 parties and break independence. Enable Kaggle plus a non-Google GPU, or a single cloud GPU with Hide Mode.",
    };
  }
  if (!input.hideMode) {
    return {
      badge: "Direct cloud GPU: Hide Mode off, provider sees the workload",
      route: "cloud-direct",
      blocked: false,
      code: null,
      notice: null,
    };
  }
  if (hasKaggle && hasOther) {
    return {
      badge: "MODE_B3 2PC + SPDZ MACs (Kaggle + independent non-Google GPU)",
      route: "dual-gpu",
      blocked: false,
      code: null,
      notice: null,
    };
  }
  const singleCount = (hasKaggle ? 1 : 0) + (hasColab ? 1 : 0) + (hasOther ? 1 : 0);
  if (singleCount === 1) {
    return {
      badge: "PQ ZEONP + 64 KB Chaff + Haystack-32 (1/32 VRAM Ambiguity)",
      route: "single-gpu",
      blocked: false,
      code: null,
      notice: null,
    };
  }
  return {
    badge: "Enable Kaggle, Colab, or another cloud GPU to use Hide Mode routing",
    route: "cloud-direct",
    blocked: false,
    code: null,
    notice: null,
  };
}

export function loadHideMode(): boolean {
  try {
    return globalThis.localStorage?.getItem(HIDE_MODE_STORAGE_KEY) === "true";
  } catch {
    return false;
  }
}

export function saveHideMode(enabled: boolean): void {
  try {
    globalThis.localStorage?.setItem(HIDE_MODE_STORAGE_KEY, enabled ? "true" : "false");
    globalThis.dispatchEvent(new Event("zerostudio:hide-mode-changed"));
  } catch {}
}

export function loadEnabledGpus(): Array<CloudGpuKind> {
  try {
    const raw = globalThis.localStorage?.getItem(CLOUD_GPUS_STORAGE_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (v): v is CloudGpuKind => v === "kaggle" || v === "colab" || v === "other-gpu",
    );
  } catch {
    return [];
  }
}

export function saveEnabledGpus(gpus: ReadonlyArray<CloudGpuKind>): void {
  try {
    globalThis.localStorage?.setItem(CLOUD_GPUS_STORAGE_KEY, JSON.stringify([...gpus]));
    globalThis.dispatchEvent(new Event("zerostudio:cloud-gpus-changed"));
  } catch {}
}
