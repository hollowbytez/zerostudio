import { ShieldCheckIcon, ShieldIcon } from "lucide-react";
import { useSyncExternalStore } from "react";
import { T, useGT } from "gt-react";

import { cn } from "~/lib/utils";
import {
  loadEnabledGpus,
  loadHideMode,
  saveHideMode,
  type CloudGpuKind,
} from "./zerostudioPrivacy";

const SUBSCRIBE_EVENTS = [
  "zerostudio:hide-mode-changed",
  "zerostudio:cloud-gpus-changed",
  "storage",
] as const;

function subscribe(onChange: () => void): () => void {
  for (const event of SUBSCRIBE_EVENTS) globalThis.addEventListener(event, onChange);
  return () => {
    for (const event of SUBSCRIBE_EVENTS) globalThis.removeEventListener(event, onChange);
  };
}

let cachedGpuRaw: string | null = null;
let cachedGpus: ReadonlyArray<CloudGpuKind> = [];

function gpuSnapshot(): ReadonlyArray<CloudGpuKind> {
  let raw: string | null = null;
  try {
    raw = globalThis.localStorage?.getItem("zerostudio:cloud-gpus") ?? null;
  } catch {}
  if (raw !== cachedGpuRaw) {
    cachedGpuRaw = raw;
    cachedGpus = loadEnabledGpus();
  }
  return cachedGpus;
}

function hideModeSnapshot(): boolean {
  return loadHideMode();
}

export function useHideModeState(): {
  readonly hideMode: boolean;
  readonly setHideMode: (enabled: boolean) => void;
  readonly enabledGpus: ReadonlyArray<CloudGpuKind>;
} {
  const hideMode = useSyncExternalStore(subscribe, hideModeSnapshot, hideModeSnapshot);
  const enabledGpus = useSyncExternalStore(subscribe, gpuSnapshot, gpuSnapshot);
  return {
    hideMode,
    setHideMode: (enabled) => saveHideMode(enabled),
    enabledGpus,
  };
}

export function HideModeToggle({ compact = false }: { readonly compact?: boolean }) {
  const gt = useGT();
  const { hideMode, setHideMode } = useHideModeState();
  const Icon = hideMode ? ShieldCheckIcon : ShieldIcon;
  return (
    <button
      type="button"
      aria-pressed={hideMode}
      aria-label={gt`Hide Mode`}
      onClick={() => setHideMode(!hideMode)}
      className={cn(
        "inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-md border px-2 py-1 text-xs font-medium transition-colors focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
        hideMode
          ? "border-success/50 bg-success/10 text-success"
          : "border-input bg-background text-muted-foreground hover:text-foreground",
      )}
    >
      <Icon className="size-3.5" aria-hidden />
      <span>
        <T>Hide Mode</T>
      </span>
      {!compact ? <span aria-hidden>{hideMode ? <T>On</T> : <T>Off</T>}</span> : null}
    </button>
  );
}
