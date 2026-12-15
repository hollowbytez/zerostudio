export type HarnessEventKind = "thread_complete" | "tool_error" | "user_correction" | "reflection";

export interface HarnessEvent {
  readonly kind: HarnessEventKind;
  readonly thread_id: string;
  readonly summary: string;
  readonly detail: string;
}

const BRIDGE_URL = "http://127.0.0.1:47831";
const recent = new Map<string, number>();

export function reportHarnessEvent(event: HarnessEvent): void {
  const key = `${event.kind}:${event.summary}:${event.detail.slice(0, 120)}`;
  const now = Date.now();
  const last = recent.get(key);
  if (last !== undefined && now - last < 60_000) return;
  recent.set(key, now);
  void fetch(`${BRIDGE_URL}/events`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(event),
    keepalive: true,
  }).catch(() => {});
}

export function reportToolError(label: string, detail: string): void {
  reportHarnessEvent({
    kind: "tool_error",
    thread_id: "zerostudio-commands",
    summary: label,
    detail: detail.slice(0, 2000),
  });
}

export function reportThreadComplete(label: string, detail: string): void {
  reportHarnessEvent({
    kind: "thread_complete",
    thread_id: "zerostudio-commands",
    summary: label,
    detail: detail.slice(0, 2000),
  });
}

export function reportUserCorrection(summary: string, detail: string): void {
  reportHarnessEvent({
    kind: "user_correction",
    thread_id: "zerostudio-ui",
    summary,
    detail: detail.slice(0, 2000),
  });
}
