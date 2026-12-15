import { describe, expect, it } from "vite-plus/test";

import { resolvePrivacyBadge } from "./zerostudioPrivacy";

describe("resolvePrivacyBadge", () => {
  it("reports wire TLS only for closed-source APIs", () => {
    const result = resolvePrivacyBadge({
      hideMode: true,
      providerKind: "api",
      enabledGpus: [],
    });
    expect(result.badge).toBe("Wire TLS Only — Provider Sees Prompt (Hide Mode N/A)");
    expect(result.route).toBe("api");
    expect(result.blocked).toBe(false);
  });

  it("uses single-GPU PQ routing with Hide Mode on", () => {
    const result = resolvePrivacyBadge({
      hideMode: true,
      providerKind: "cloud-gpu",
      enabledGpus: ["kaggle"],
    });
    expect(result.badge).toBe("PQ ZEONP + 64 KB Chaff + Haystack-32 (1/32 VRAM Ambiguity)");
    expect(result.route).toBe("single-gpu");
  });

  it("uses MODE_B3 for Kaggle plus an independent GPU", () => {
    const result = resolvePrivacyBadge({
      hideMode: true,
      providerKind: "cloud-gpu",
      enabledGpus: ["kaggle", "other-gpu"],
    });
    expect(result.badge).toContain("MODE_B3 2PC + SPDZ MACs");
    expect(result.route).toBe("dual-gpu");
  });

  it("hard-blocks Kaggle plus Colab with code 0x3002", () => {
    const result = resolvePrivacyBadge({
      hideMode: true,
      providerKind: "cloud-gpu",
      enabledGpus: ["kaggle", "colab"],
    });
    expect(result.blocked).toBe(true);
    expect(result.code).toBe("0x3002");
    expect(result.notice).toContain("same operator");
  });

  it("reports local routing for BYOM", () => {
    const result = resolvePrivacyBadge({
      hideMode: false,
      providerKind: "local",
      enabledGpus: [],
    });
    expect(result.route).toBe("local");
    expect(result.badge).toContain("Local BYOM");
  });
});
