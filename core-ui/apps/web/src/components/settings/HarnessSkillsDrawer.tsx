import { useEffect, useState } from "react";
import { BotIcon, XIcon } from "lucide-react";
import { useGT } from "gt-react";

import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Input } from "../ui/input";
import { reportUserCorrection } from "../../harnessBridgeClient";
import { useStableCallback } from "../../hooks/useStableCallback";

const BRIDGE_URL = "http://127.0.0.1:47831";

interface SkillSummary {
  readonly name: string;
  readonly path: string;
  readonly enabled: boolean;
  readonly pinned: boolean;
  readonly preview: string;
}

interface SkillDetail {
  readonly name: string;
  readonly content: string;
  readonly diff: string;
  readonly enabled: boolean;
  readonly pinned: boolean;
}

export function HarnessSkillsDrawer() {
  const gt = useGT();
  const [open, setOpen] = useState(false);
  const [skills, setSkills] = useState<Array<SkillSummary>>([]);
  const [selected, setSelected] = useState<SkillDetail | null>(null);
  const [draft, setDraft] = useState("");
  const [threadId, setThreadId] = useState("");
  const [correction, setCorrection] = useState("");
  const [status, setStatus] = useState("");

  const refresh = useStableCallback(async () => {
    try {
      const res = await fetch(`${BRIDGE_URL}/skills`);
      const body: unknown = await res.json();
      if (typeof body === "object" && body !== null && "skills" in body) {
        setSkills((body as { skills: Array<SkillSummary> }).skills);
        setStatus("");
      }
    } catch {
      setStatus(
        gt`Harness bridge unreachable at ${BRIDGE_URL}. Start it with harness-bridge; learned skills live in ~/.local/share/zerostudio/harness/skills.`,
      );
    }
  });

  // oxlint-disable-next-line zerostudio/no-unreasoned-state-sync -- syncs the skills list from harness-bridge whenever the drawer opens
  useEffect(() => {
    if (open) void refresh();
  }, [open, refresh]);

  const loadSkill = async (name: string) => {
    try {
      const res = await fetch(`${BRIDGE_URL}/skills/${encodeURIComponent(name)}`);
      const body = (await res.json()) as SkillDetail;
      setSelected(body);
      setDraft(body.content);
    } catch {}
  };

  const toggle = async (name: string) => {
    await fetch(`${BRIDGE_URL}/skills/${encodeURIComponent(name)}/toggle`, { method: "POST" });
    await refresh();
    if (selected?.name === name) await loadSkill(name);
  };

  const pin = async (name: string, pinned: boolean) => {
    await fetch(`${BRIDGE_URL}/skills/${encodeURIComponent(name)}/pin`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ pinned }),
    });
    await refresh();
    if (selected?.name === name) await loadSkill(name);
  };

  const saveEdit = async () => {
    if (!selected) return;
    await fetch(`${BRIDGE_URL}/skills/${encodeURIComponent(selected.name)}/edit`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ content: draft }),
    });
    await refresh();
    await loadSkill(selected.name);
    setStatus(gt`Skill saved.`);
  };

  const reflect = async () => {
    try {
      const res = await fetch(`${BRIDGE_URL}/reflect`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ thread_id: threadId }),
      });
      const body: unknown = await res.json();
      setStatus(JSON.stringify(body));
      await refresh();
    } catch {
      setStatus(gt`Reflection failed: bridge unreachable.`);
    }
  };

  return (
    <>
      <Button size="sm" variant="outline" onClick={() => setOpen(true)}>
        <BotIcon className="size-3.5" aria-hidden />
        {gt`Skills`}
      </Button>
      {open ? (
        <div
          className="fixed inset-0 z-50 flex justify-end"
          role="dialog"
          aria-label={gt`Self-Learning / Skills`}
        >
          <button
            type="button"
            aria-label={gt`Close skills drawer`}
            className="absolute inset-0 bg-black/40"
            onClick={() => setOpen(false)}
          />
          <div className="relative flex h-full w-full max-w-xl flex-col overflow-hidden border-l bg-background shadow-xl">
            <div className="flex items-center justify-between border-b p-4">
              <div>
                <h2 className="text-sm font-semibold">{gt`Self-Learning / Skills`}</h2>
                <p className="text-xs text-muted-foreground">
                  {gt`harness2 Propose–Probe–Compose lessons from thread completions, tool errors, and corrections.`}
                </p>
              </div>
              <Button
                size="sm"
                variant="ghost"
                onClick={() => setOpen(false)}
                aria-label={gt`Close`}
              >
                <XIcon className="size-4" aria-hidden />
              </Button>
            </div>
            <div className="border-b p-4">
              <div className="flex gap-2">
                <Input
                  value={threadId}
                  onChange={(e) => setThreadId(e.target.value)}
                  placeholder={gt`Thread ID for reflection`}
                />
                <Button size="sm" variant="outline" onClick={() => void reflect()}>
                  {gt`Reflect`}
                </Button>
                <Button size="sm" variant="ghost" onClick={() => void refresh()}>
                  {gt`Refresh`}
                </Button>
              </div>
              {status ? (
                <p className="mt-2 break-all text-xs text-muted-foreground">{status}</p>
              ) : null}
              <div className="mt-3 flex gap-2">
                <Input
                  value={correction}
                  onChange={(e) => setCorrection(e.target.value)}
                  placeholder={gt`Teach a correction (e.g. always run tests first)`}
                />
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    if (!correction.trim()) return;
                    reportUserCorrection(correction.trim(), "");
                    setCorrection("");
                    globalThis.setTimeout(() => void refresh(), 500);
                  }}
                >
                  {gt`Teach`}
                </Button>
              </div>
            </div>
            <div className="min-h-0 flex-1 overflow-auto p-4">
              {skills.length === 0 ? (
                <p className="text-sm text-muted-foreground">
                  {gt`No learned skills yet. Skills appear here after harness-bridge captures a thread completion, tool error, or correction.`}
                </p>
              ) : (
                <ul className="space-y-2">
                  {skills.map((skill) => (
                    <li key={skill.name} className="rounded-md border p-3">
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          className="text-sm font-medium underline-offset-2 hover:underline"
                          onClick={() => void loadSkill(skill.name)}
                        >
                          {skill.name}
                        </button>
                        <Badge variant={skill.enabled ? "success" : "outline"}>
                          {skill.enabled ? gt`Enabled` : gt`Disabled`}
                        </Badge>
                        {skill.pinned ? <Badge variant="info">{gt`Pinned`}</Badge> : null}
                      </div>
                      <p className="mt-1 line-clamp-2 text-xs text-muted-foreground">
                        {skill.preview}
                      </p>
                      <div className="mt-2 flex gap-2">
                        <Button size="sm" variant="ghost" onClick={() => void toggle(skill.name)}>
                          {skill.enabled ? gt`Disable` : gt`Enable`}
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => void pin(skill.name, !skill.pinned)}
                        >
                          {skill.pinned ? gt`Unpin` : gt`Pin`}
                        </Button>
                      </div>
                    </li>
                  ))}
                </ul>
              )}
              {selected ? (
                <div className="mt-4 space-y-3">
                  <h3 className="text-sm font-medium">{selected.name}</h3>
                  <label className="block text-xs">
                    {gt`SKILL.md (editable)`}
                    <textarea
                      className="mt-1 h-64 w-full rounded-md border bg-transparent p-2 font-mono text-2xs"
                      value={draft}
                      onChange={(e) => setDraft(e.target.value)}
                    />
                  </label>
                  <Button size="sm" variant="outline" onClick={() => void saveEdit()}>
                    {gt`Save skill`}
                  </Button>
                  {selected.diff ? (
                    <div>
                      <p className="text-xs font-medium">{gt`Before / after diff`}</p>
                      <pre className="mt-1 max-h-48 overflow-auto rounded bg-muted/50 p-2 text-2xs whitespace-pre-wrap">
                        {selected.diff}
                      </pre>
                    </div>
                  ) : null}
                </div>
              ) : null}
            </div>
          </div>
        </div>
      ) : null}
    </>
  );
}
