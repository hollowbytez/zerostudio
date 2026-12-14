import { ShieldCheckIcon, ShieldIcon } from "lucide-react";
import { useEffect, useState } from "react";

import { cn } from "~/lib/utils";
import { loadEnabledGpus, loadHideMode, saveHideMode } from "./zerostudioPrivacy";

export function useHideModeState(): {
  readonly hideMode: boolean;
  readonly setHideMode: (enabled: boolean) => void;
  readonly enabledGpus: ReadonlyArray<"kaggle" | "colab" | "other-gpu">;
} {
  const [hideMode, setHideModeState] = useState<boolean>(() => loadHideMode());
  const [enabledGpus, setEnabledGpus] = useState<ReadonlyArray<"kaggle" | "colab" | "other-gpu">>(
    () => loadEnabledGpus(),
  );
  useEffect(() => {
    const refresh = () => {
      setHideModeState(loadHideMode());
      setEnabledGpus(loadEnabledGpus());
    };
    globalThis.addEventListener("zerostudio:hide-mode-changed", refresh);
    globalThis.addEventListener("zerostudio:cloud-gpus-changed", refresh);
    globalThis.addEventListener("storage", refresh);
    return () => {
      globalThis.removeEventListener("zerostudio:hide-mode-changed", refresh);
      globalThis.removeEventListener("zerostudio:cloud-gpus-changed", refresh);
      globalThis.removeEventListener("storage", refresh);
    };
  }, []);
  return {
    hideMode,
    setHideMode: (enabled) => {
      setHideModeState(enabled);
      saveHideMode(enabled);
    },
    enabledGpus,
  };
}

export function HideModeToggle({ compact = false }: { readonly compact?: boolean }) {
  const { hideMode, setHideMode } = useHideModeState();
  const Icon = hideMode ? ShieldCheckIcon : ShieldIcon;
  return (
    <button
      type="button"
      aria-pressed={hideMode}
      onClick={() => setHideMode(!hideMode)}
      className={cn(
        "inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-md border px-2 py-1 text-xs font-medium transition-colors focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-ring",
        hideMode
          ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
          : "border-input bg-background text-muted-foreground hover:text-foreground",
      )}
      title={
        hideMode
          ? "Hide Mode on — PQ transport routing for cloud GPUs"
          : "Hide Mode off — enable PQ transport routing for cloud GPUs"
      }
    >
      <Icon className="size-3.5" aria-hidden />
      <span>Hide Mode</span>
      {!compact ? <span aria-hidden>{hideMode ? "On" : "Off"}</span> : null}
    </button>
  );
}
