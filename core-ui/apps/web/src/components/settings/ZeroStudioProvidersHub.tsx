import { useEffect, useRef, useState } from "react";
import { msg, T, useGT } from "gt-react";

import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Input } from "../ui/input";
import { m } from "~/i18n/messages";
import { useStableCallback } from "../../hooks/useStableCallback";
import { HarnessSkillsDrawer } from "./HarnessSkillsDrawer";
import { useHideModeState } from "./HideModeToggle";
import { resolvePrivacyBadge, saveEnabledGpus, type CloudGpuKind } from "./zerostudioPrivacy";
import {
  buildConfigToml,
  parseGgufHeader,
  suggestConfig,
  type GgufSummary,
  type SuggestedConfig,
} from "./ggufParser";

const BRIDGE_URL = "http://127.0.0.1:47831";
const ENGINE_URL = "http://127.0.0.1:18080";

const BYOK_PROVIDERS = [
  { id: "openai", label: msg("OpenAI"), hint: msg("GPT models via API key") },
  { id: "anthropic", label: msg("Anthropic"), hint: msg("Claude models via API key") },
  { id: "gemini", label: msg("Google Gemini"), hint: msg("Gemini models via API key") },
  { id: "openrouter", label: msg("OpenRouter"), hint: msg("Unified OpenAI-compatible gateway") },
  { id: "nvidia-nim", label: msg("NVIDIA NIM"), hint: msg("NVIDIA inference microservices") },
  { id: "custom", label: msg("Custom endpoint"), hint: msg("Any OpenAI-compatible endpoint") },
] as const;

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

async function encryptSecret(passphrase: string, secret: string): Promise<string> {
  const encoder = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const material = await crypto.subtle.importKey(
    "raw",
    encoder.encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  const key = await crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 210_000, hash: "SHA-256" },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, encoder.encode(secret));
  return JSON.stringify({
    v: 1,
    kdf: "PBKDF2-SHA256",
    cipher: "AES-GCM-256",
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    data: bytesToBase64(new Uint8Array(cipher)),
  });
}

function hasStoredKey(providerId: string): boolean {
  try {
    return globalThis.localStorage?.getItem(`zerostudio:byok:${providerId}`) !== null;
  } catch {
    return false;
  }
}

interface ProviderDetect {
  readonly kaggle?: { readonly cli: string | null; readonly auth: boolean };
  readonly colab?: { readonly cli: string | null; readonly auth: boolean };
}

function CloudGpuCard(props: {
  readonly id: CloudGpuKind;
  readonly title: string;
  readonly description: string;
  readonly enabled: boolean;
  readonly onToggle: (enabled: boolean) => void;
  readonly detect: ProviderDetect | null;
  readonly blocked: boolean;
}) {
  const gt = useGT();
  const [logs, setLogs] = useState("");
  const [status, setStatus] = useState("");
  const pollRef = useRef<ReturnType<typeof globalThis.setInterval> | null>(null);
  // oxlint-disable-next-line zerostudio/no-unreasoned-state-sync -- clears the log polling timer on unmount
  useEffect(() => {
    return () => {
      if (pollRef.current !== null) globalThis.clearInterval(pollRef.current);
    };
  }, []);
  const detectInfo =
    props.id === "kaggle"
      ? props.detect?.kaggle
      : props.id === "colab"
        ? props.detect?.colab
        : undefined;
  const fetchLogs = async () => {
    try {
      const res = await fetch(`${BRIDGE_URL}/providers/logs?provider=${props.id}`);
      const body: unknown = await res.json();
      if (typeof body === "object" && body !== null && "logs" in body) {
        setLogs(String((body as { logs: unknown }).logs));
      }
    } catch {}
  };
  const startSession = async () => {
    props.onToggle(true);
    setStatus(gt`Preparing RAM-only session…`);
    try {
      const res = await fetch(`${BRIDGE_URL}/providers/${props.id}/start`, { method: "POST" });
      const body: unknown = await res.json();
      setStatus(JSON.stringify(body));
      void fetchLogs();
      pollRef.current = globalThis.setInterval(() => void fetchLogs(), 3000);
    } catch {
      setStatus(
        gt`Harness bridge unreachable at ${BRIDGE_URL}. Start harness-bridge to launch sessions.`,
      );
    }
  };
  const stopSession = async () => {
    props.onToggle(false);
    if (pollRef.current !== null) globalThis.clearInterval(pollRef.current);
    pollRef.current = null;
    try {
      await fetch(`${BRIDGE_URL}/providers/${props.id}/stop`, { method: "POST" });
      setStatus(gt`Session stopped.`);
    } catch {
      setStatus(gt`Session marked stopped locally.`);
    }
    void fetchLogs();
  };
  return (
    <div className="rounded-lg border p-4">
      <div className="flex items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <h3 className="text-sm font-medium">{props.title}</h3>
            {props.blocked ? <Badge variant="destructive">0x3002</Badge> : null}
          </div>
          <p className="mt-1 text-xs text-muted-foreground">{props.description}</p>
        </div>
        <label className="flex shrink-0 items-center gap-2 text-xs">
          <input
            type="checkbox"
            checked={props.enabled}
            onChange={(e) => props.onToggle(e.target.checked)}
          />
          <span>{props.enabled ? gt`Enabled` : gt`Disabled`}</span>
        </label>
      </div>
      {detectInfo ? (
        <p className="mt-2 text-xs text-muted-foreground">
          {gt`CLI ${{ cli: detectInfo.cli ?? gt`not found` }}, auth file ${{ auth: detectInfo.auth ? gt`present` : gt`missing` }}`}
        </p>
      ) : null}
      <div className="mt-3 flex flex-wrap gap-2">
        <Button size="sm" variant="outline" onClick={() => void startSession()}>
          {gt`Start RAM-only session`}
        </Button>
        <Button size="sm" variant="outline" onClick={() => void stopSession()}>
          {gt`Stop`}
        </Button>
        <Button size="sm" variant="ghost" onClick={() => void fetchLogs()}>
          {gt`Refresh logs`}
        </Button>
      </div>
      {status ? <p className="mt-2 break-all text-xs text-muted-foreground">{status}</p> : null}
      {logs ? (
        <pre className="mt-2 max-h-40 overflow-auto rounded bg-muted/50 p-2 text-2xs whitespace-pre-wrap">
          {logs}
        </pre>
      ) : null}
    </div>
  );
}

function LocalByomCard() {
  const gt = useGT();
  const [fileName, setFileName] = useState("");
  const [summary, setSummary] = useState<GgufSummary | null>(null);
  const [tuning, setTuning] = useState<SuggestedConfig | null>(null);
  const [extra, setExtra] = useState({
    modelPath: "",
    mmprojPath: "",
    port: 18080,
    idleTimeoutSecs: 300,
  });
  const [error, setError] = useState("");
  const [engineStatus, setEngineStatus] = useState("");
  const [dragOver, setDragOver] = useState(false);
  const fileRef = useRef<HTMLInputElement | null>(null);

  const loadFile = async (file: File) => {
    setError("");
    setFileName(file.name);
    setExtra((prev) => ({ ...prev, modelPath: `~/models/${file.name}` }));
    try {
      const head = await file.slice(0, 16 * 1024 * 1024).arrayBuffer();
      const parsed = parseGgufHeader(head);
      setSummary(parsed);
      const cores = globalThis.navigator.hardwareConcurrency ?? 4;
      const memGb =
        typeof (globalThis.navigator as Navigator & { deviceMemory?: number }).deviceMemory ===
        "number"
          ? ((globalThis.navigator as Navigator & { deviceMemory?: number }).deviceMemory ?? 8) *
            1024 *
            1024 *
            1024
          : 8 * 1024 * 1024 * 1024;
      setTuning(
        suggestConfig({
          summary: parsed,
          fileSize: file.size,
          totalRamBytes: memGb,
          availableRamBytes: Math.floor(memGb * 0.6),
          cpuCores: cores,
          gpuVramBytes: 0,
        }),
      );
    } catch (e) {
      setSummary(null);
      setTuning(null);
      setError(e instanceof Error ? e.message : gt`Could not parse GGUF header`);
    }
  };

  const stem = fileName.replace(/\.gguf$/i, "") || "model";
  const configPath = `~/.config/zerostudio/models/${stem}.toml`;
  const toml =
    tuning === null
      ? ""
      : buildConfigToml({
          modelPath: extra.modelPath || fileName,
          mmprojPath: extra.mmprojPath,
          threads: tuning.threads,
          ctxSize: tuning.ctxSize,
          kvCacheType: tuning.kvCacheType,
          flashAttn: tuning.flashAttn,
          nGpuLayers: tuning.nGpuLayers,
          port: extra.port,
          idleTimeoutSecs: extra.idleTimeoutSecs,
          oomRisk: tuning.oomRisk,
        });

  const downloadToml = () => {
    const blob = new Blob([toml], { type: "text/toml" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `${stem}.toml`;
    anchor.click();
    URL.revokeObjectURL(url);
  };

  const startEngine = useStableCallback(async () => {
    try {
      const res = await fetch(`${ENGINE_URL}/health`);
      const body: unknown = await res.json();
      setEngineStatus(JSON.stringify(body));
      return;
    } catch {}
    setEngineStatus(gt`Starting zero-engine-ctl via harness-bridge...`);
    try {
      const res = await fetch(`${BRIDGE_URL}/engine/start`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ toml, stem, config: configPath }),
      });
      const body: unknown = await res.json();
      setEngineStatus(JSON.stringify(body));
      for (let attempt = 0; attempt < 12; attempt += 1) {
        try {
          const health = await fetch(`${ENGINE_URL}/health`);
          const healthBody: unknown = await health.json();
          setEngineStatus(JSON.stringify(healthBody));
          return;
        } catch {
          await new Promise((resolve) => globalThis.setTimeout(resolve, 1000));
        }
      }
    } catch {
      setEngineStatus(
        gt`zero-engine-ctl not reachable on ${ENGINE_URL} and harness-bridge could not start it. Run: zero-engine-ctl serve --config ${{ path: configPath }}`,
      );
    }
  });

  const startedRef = useRef(false);
  // oxlint-disable-next-line zerostudio/no-unreasoned-state-sync -- syncs supervisor reachability from the loopback zero-engine-ctl service on mount
  useEffect(() => {
    if (startedRef.current) return;
    startedRef.current = true;
    void startEngine();
  }, [startEngine]);

  const unload = async () => {
    try {
      await fetch(`${ENGINE_URL}/unload`, { method: "POST" });
      setEngineStatus(gt`Unloaded.`);
    } catch {
      setEngineStatus(gt`zero-engine-ctl unreachable; nothing to unload.`);
    }
  };

  return (
    <div className="rounded-lg border p-4">
      <h3 className="text-sm font-medium">{gt`Local zero-engine (BYOM)`}</h3>
      <p className="mt-1 text-xs text-muted-foreground">
        {gt`ZeroStudio never downloads model weights. Drop a .gguf file you already own; the header is parsed locally and an optimal config is generated here.`}
      </p>
      <div
        className={`mt-3 rounded-md border border-dashed p-4 text-center text-sm ${dragOver ? "border-primary bg-primary/5" : ""}`}
        onDragOver={(e) => {
          e.preventDefault();
          setDragOver(true);
        }}
        onDragLeave={() => setDragOver(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragOver(false);
          const dropped = e.dataTransfer.files.item(0);
          if (dropped) void loadFile(dropped);
        }}
      >
        <p className="text-muted-foreground">
          {fileName ? fileName : gt`Drag and drop a .gguf model here, or`}
        </p>
        <input
          ref={fileRef}
          type="file"
          accept=".gguf"
          className="mt-2 hidden"
          onChange={(e) => {
            const picked = e.target.files?.item(0);
            if (picked) void loadFile(picked);
          }}
        />
        <Button size="sm" variant="outline" onClick={() => fileRef.current?.click()}>
          {gt`Choose .gguf file`}
        </Button>
        <p className="mt-1 text-2xs text-muted-foreground">
          {gt`Full path on disk is set by gguf_inspect / zero-engine-ctl detect; this card shows the file name.`}
        </p>
      </div>
      {error ? <p className="mt-2 text-xs text-destructive">{error}</p> : null}
      {summary ? (
        <dl className="mt-3 grid grid-cols-2 gap-x-4 gap-y-1 text-xs">
          <dt className="text-muted-foreground">{gt`Architecture`}</dt>
          <dd>{summary.architecture ?? gt`Unknown`}</dd>
          <dt className="text-muted-foreground">{gt`Parameters`}</dt>
          <dd>{summary.parameterCount?.toLocaleString() ?? gt`Unknown`}</dd>
          <dt className="text-muted-foreground">{gt`Quant`}</dt>
          <dd>{summary.fileTypeLabel ?? gt`Unknown`}</dd>
          <dt className="text-muted-foreground">{gt`Native context`}</dt>
          <dd>{summary.contextLength?.toLocaleString() ?? gt`Unknown`}</dd>
          <dt className="text-muted-foreground">{gt`Chat template`}</dt>
          <dd>{summary.hasChatTemplate ? gt`Present` : gt`Absent`}</dd>
          <dt className="text-muted-foreground">{gt`OOM risk`}</dt>
          <dd>{tuning?.oomRisk ?? gt`Unknown`}</dd>
        </dl>
      ) : null}
      {tuning ? (
        <div className="mt-3 space-y-2 text-xs">
          <label className="block">
            {gt`Model file path on disk`}
            <Input
              className="mt-1"
              value={extra.modelPath}
              onChange={(e) => setExtra((prev) => ({ ...prev, modelPath: e.target.value }))}
            />
          </label>
          <label className="block">
            {gt`Vision projector (mmproj) path, optional`}
            <Input
              className="mt-1"
              value={extra.mmprojPath}
              onChange={(e) => setExtra((prev) => ({ ...prev, mmprojPath: e.target.value }))}
              placeholder="~/models/model-mmproj.gguf"
            />
          </label>
          <label className="block">
            {gt`Threads`}: {tuning.threads}
            <input
              type="range"
              min={1}
              max={16}
              className="mt-1 w-full"
              value={tuning.threads}
              onChange={(e) => setTuning({ ...tuning, threads: Number(e.target.value) })}
            />
          </label>
          <label className="block">
            {gt`Context size`}: {tuning.ctxSize.toLocaleString()}
            <input
              type="range"
              min={1024}
              max={65536}
              step={1024}
              className="mt-1 w-full"
              value={tuning.ctxSize}
              onChange={(e) => setTuning({ ...tuning, ctxSize: Number(e.target.value) })}
            />
          </label>
          <label className="block">
            {gt`GPU layers`}
            <input
              type="range"
              min={0}
              max={Math.max(1, summary?.blockCount ?? 1)}
              className="mt-1 w-full"
              value={tuning.nGpuLayers}
              onChange={(e) => setTuning({ ...tuning, nGpuLayers: Number(e.target.value) })}
            />
            <span>{tuning.nGpuLayers}</span>
          </label>
          <div className="flex flex-wrap items-center gap-3">
            <label className="flex items-center gap-1">
              {gt`KV cache`}
              <select
                className="rounded border bg-background px-1 py-0.5"
                value={tuning.kvCacheType}
                onChange={(e) => setTuning({ ...tuning, kvCacheType: e.target.value })}
              >
                <option value="q4_0">q4_0</option>
                <option value="q8_0">q8_0</option>
                <option value="f16">f16</option>
              </select>
            </label>
            <label className="flex items-center gap-1">
              <input
                type="checkbox"
                checked={tuning.flashAttn}
                onChange={(e) => setTuning({ ...tuning, flashAttn: e.target.checked })}
              />
              {gt`Flash attention`}
            </label>
          </div>
          <div>
            <p className="text-muted-foreground">
              {gt`Config`}: <code className="break-all">{configPath}</code>
            </p>
            <pre className="mt-1 max-h-48 overflow-auto rounded bg-muted/50 p-2 text-2xs whitespace-pre-wrap">
              {toml}
            </pre>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="outline" onClick={downloadToml}>
              {gt`Download config (.toml)`}
            </Button>
            <Button
              size="sm"
              variant="outline"
              onClick={() => {
                void navigator.clipboard?.writeText(configPath);
                setEngineStatus(gt`Config path copied: ${{ path: configPath }}`);
              }}
            >
              {gt`Reveal Config File`}
            </Button>
            <Button size="sm" variant="outline" onClick={() => void startEngine()}>
              {gt`Start / Status`}
            </Button>
            <Button size="sm" variant="outline" onClick={() => void unload()}>
              {gt`Unload`}
            </Button>
          </div>
          {engineStatus ? <p className="break-all text-muted-foreground">{engineStatus}</p> : null}
          <p className="text-muted-foreground">
            {gt`Endpoint (OpenAI-compatible, loopback)`}: <code>{ENGINE_URL}/v1</code>
          </p>
        </div>
      ) : (
        <p className="mt-3 text-xs text-muted-foreground">
          {gt`Missing a model file? ZeroStudio does not download weights: get one from an external source such as`}{" "}
          <a
            className="underline"
            href="https://huggingface.co/models?other=gguf"
            target="_blank"
            rel="noreferrer noopener"
          >
            <T>Hugging Face</T>
          </a>{" "}
          {gt`and drop it above.`}
        </p>
      )}
    </div>
  );
}

export function ZeroStudioProvidersHub() {
  const gt = useGT();
  const { hideMode, setHideMode, enabledGpus } = useHideModeState();
  const gpus = enabledGpus;
  const [passphrase, setPassphrase] = useState("");
  const [keys, setKeys] = useState<Record<string, string>>({});
  const [saved, setSaved] = useState<Record<string, boolean>>(() =>
    Object.fromEntries(BYOK_PROVIDERS.map((p) => [p.id, hasStoredKey(p.id)])),
  );
  const [detect, setDetect] = useState<ProviderDetect | null>(null);
  const [saveStatus, setSaveStatus] = useState("");

  const toggleGpu = (id: CloudGpuKind, enabled: boolean) => {
    const next = enabled ? Array.from(new Set([...gpus, id])) : gpus.filter((g) => g !== id);
    saveEnabledGpus(next);
  };

  const badge = resolvePrivacyBadge({
    hideMode,
    providerKind: gpus.length > 0 ? "cloud-gpu" : "api",
    enabledGpus: gpus,
  });

  const runDetect = async () => {
    try {
      const res = await fetch(`${BRIDGE_URL}/providers/detect`);
      const body: unknown = await res.json();
      setDetect(body as ProviderDetect);
    } catch {
      setDetect(null);
      setSaveStatus(gt`Harness bridge unreachable at ${BRIDGE_URL}.`);
    }
  };

  const saveKey = async (providerId: string) => {
    const secret = (keys[providerId] ?? "").trim();
    if (!secret) return;
    if (passphrase.length < 8) {
      setSaveStatus(gt`Enter a vault passphrase of at least 8 characters first.`);
      return;
    }
    try {
      const payload = await encryptSecret(passphrase, secret);
      globalThis.localStorage?.setItem(`zerostudio:byok:${providerId}`, payload);
      setSaved((prev) => ({ ...prev, [providerId]: true }));
      setKeys((prev) => ({ ...prev, [providerId]: "" }));
      setSaveStatus(gt`Saved encrypted (AES-256-GCM, PBKDF2-SHA256). Zero plaintext keys on disk.`);
    } catch {
      setSaveStatus(gt`Encryption failed in this browser context.`);
    }
  };

  return (
    <section className="mt-8 space-y-6" aria-label={gt`ZeroStudio providers hub`}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold">{gt`ZeroStudio Providers`}</h2>
          <p className="text-sm text-muted-foreground">
            {gt`BYOK, cloud GPUs, local BYOM, and Hide Mode privacy routing.`}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <label className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={hideMode}
              aria-label={gt`Hide Mode`}
              onChange={(e) => setHideMode(e.target.checked)}
            />
            {gt`Hide Mode`}
          </label>
          <HarnessSkillsDrawer />
        </div>
      </div>

      <div className="rounded-lg border p-4">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-sm font-medium">{gt`Privacy status`}</span>
          <Badge variant={badge.blocked ? "destructive" : hideMode ? "success" : "outline"}>
            {badge.badge}
          </Badge>
        </div>
        {badge.notice ? (
          <p className="mt-2 text-xs text-destructive" role="alert">
            {badge.notice} ({badge.code})
          </p>
        ) : (
          <p className="mt-2 text-xs text-muted-foreground">
            {gt`Closed-source APIs only ever get wire TLS. Hide Mode routes cloud GPU work through privacy-core transport.`}
          </p>
        )}
      </div>

      <div className="rounded-lg border p-4">
        <h3 className="text-sm font-medium">{gt`BYOK API Hub`}</h3>
        <p className="mt-1 text-xs text-muted-foreground">
          {gt`Keys are encrypted with AES-256-GCM under a passphrase-derived key before storage. The privacy-core Argon2id vault protects transport keys server-side; plaintext keys never touch disk.`}
        </p>
        <label className="mt-3 block text-xs">
          {gt`Vault passphrase`}
          <Input
            type="password"
            className="mt-1 max-w-sm"
            value={passphrase}
            onChange={(e) => setPassphrase(e.target.value)}
            placeholder={gt`At least 8 characters`}
          />
        </label>
        <div className="mt-3 grid gap-3 md:grid-cols-2">
          {BYOK_PROVIDERS.map((provider) => (
            <div key={provider.id} className="rounded-md border p-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-medium">{m(provider.label)}</span>
                {saved[provider.id] ? (
                  <Badge variant="success">{gt`Encrypted`}</Badge>
                ) : (
                  <Badge variant="outline">{gt`No key`}</Badge>
                )}
              </div>
              <p className="mt-0.5 text-2xs text-muted-foreground">{m(provider.hint)}</p>
              <div className="mt-2 flex gap-2">
                <Input
                  type="password"
                  value={keys[provider.id] ?? ""}
                  onChange={(e) => setKeys((prev) => ({ ...prev, [provider.id]: e.target.value }))}
                  placeholder={gt`API key`}
                />
                <Button size="sm" variant="outline" onClick={() => void saveKey(provider.id)}>
                  {gt`Save encrypted`}
                </Button>
              </div>
            </div>
          ))}
        </div>
        {saveStatus ? <p className="mt-2 text-xs text-muted-foreground">{saveStatus}</p> : null}
      </div>

      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-medium">{gt`Cloud GPUs`}</h3>
          <Button size="sm" variant="outline" onClick={() => void runDetect()}>
            {gt`Detect CLIs / auth`}
          </Button>
        </div>
        <CloudGpuCard
          id="kaggle"
          title={gt`Kaggle GPU`}
          description={gt`Guided /dev/shm RAM-only worker-ram session with live logs and clean teardown.`}
          enabled={gpus.includes("kaggle")}
          onToggle={(enabled) => toggleGpu("kaggle", enabled)}
          detect={detect}
          blocked={badge.blocked && gpus.includes("kaggle") && gpus.includes("colab")}
        />
        <CloudGpuCard
          id="colab"
          title={gt`Google Colab`}
          description={gt`Colab CLI/bridge session. Cannot pair with Kaggle (same operator, 0x3002).`}
          enabled={gpus.includes("colab")}
          onToggle={(enabled) => toggleGpu("colab", enabled)}
          detect={detect}
          blocked={badge.blocked && gpus.includes("kaggle") && gpus.includes("colab")}
        />
        <CloudGpuCard
          id="other-gpu"
          title={gt`Other independent GPU`}
          description={gt`A non-Google GPU host for MODE_B3 two-party routing with Kaggle.`}
          enabled={gpus.includes("other-gpu")}
          onToggle={(enabled) => toggleGpu("other-gpu", enabled)}
          detect={detect}
          blocked={false}
        />
      </div>

      <LocalByomCard />
    </section>
  );
}
