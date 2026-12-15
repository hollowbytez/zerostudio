export interface GgufSummary {
  readonly architecture: string | null;
  readonly name: string | null;
  readonly parameterCount: number | null;
  readonly fileTypeLabel: string | null;
  readonly contextLength: number | null;
  readonly embeddingLength: number | null;
  readonly blockCount: number | null;
  readonly hasChatTemplate: boolean;
  readonly tensorCount: number;
  readonly version: number;
}

const FILE_TYPES: Record<number, string> = {
  0: "F32",
  1: "F16",
  2: "Q4_0",
  3: "Q4_1",
  7: "Q8_0",
  8: "Q5_0",
  9: "Q5_1",
  10: "Q2_K",
  11: "Q3_K_S",
  12: "Q3_K_M",
  13: "Q3_K_L",
  14: "Q4_K_S",
  15: "Q4_K_M",
  16: "Q5_K_S",
  17: "Q5_K_M",
  18: "Q6_K",
  19: "IQ2_XXS",
  20: "IQ2_XS",
  21: "Q2_K_S",
  22: "IQ3_XS",
  23: "IQ3_XXS",
  24: "IQ1_S",
  25: "IQ4_NL",
  26: "IQ3_S",
  27: "IQ3_M",
  28: "IQ2_S",
  29: "IQ2_M",
  30: "IQ4_XS",
  31: "IQ1_M",
  32: "BF16",
};

class Cursor {
  private offset = 0;
  constructor(private readonly view: DataView) {}

  u8(): number {
    const v = this.view.getUint8(this.offset);
    this.offset += 1;
    return v;
  }
  u16(): number {
    const v = this.view.getUint16(this.offset, true);
    this.offset += 2;
    return v;
  }
  i16(): number {
    const v = this.view.getInt16(this.offset, true);
    this.offset += 2;
    return v;
  }
  u32(): number {
    const v = this.view.getUint32(this.offset, true);
    this.offset += 4;
    return v;
  }
  i32(): number {
    const v = this.view.getInt32(this.offset, true);
    this.offset += 4;
    return v;
  }
  u64(): bigint {
    const v = this.view.getBigUint64(this.offset, true);
    this.offset += 8;
    return v;
  }
  i64(): bigint {
    const v = this.view.getBigInt64(this.offset, true);
    this.offset += 8;
    return v;
  }
  f32(): number {
    const v = this.view.getFloat32(this.offset, true);
    this.offset += 4;
    return v;
  }
  f64(): number {
    const v = this.view.getFloat64(this.offset, true);
    this.offset += 8;
    return v;
  }
  bytes(n: number): Uint8Array {
    const v = new Uint8Array(this.view.buffer, this.view.byteOffset + this.offset, n);
    this.offset += n;
    return v;
  }
  skip(n: number): void {
    this.offset += n;
  }
  string(): string {
    const len = Number(this.u64());
    const raw = this.bytes(len);
    return new TextDecoder().decode(raw);
  }
  skipValue(type: number): void {
    switch (type) {
      case 0:
      case 1:
      case 7:
        this.skip(1);
        return;
      case 2:
      case 3:
        this.skip(2);
        return;
      case 4:
      case 5:
      case 6:
        this.skip(4);
        return;
      case 10:
      case 11:
      case 12:
        this.skip(8);
        return;
      case 8: {
        const len = Number(this.u64());
        this.skip(len);
        return;
      }
      case 9: {
        const elem = this.u32();
        const len = Number(this.u64());
        if (elem === 8) {
          for (let i = 0; i < len; i++) {
            const sLen = Number(this.u64());
            this.skip(sLen);
          }
          return;
        }
        const sizes: Record<number, number> = {
          0: 1,
          1: 1,
          2: 2,
          3: 2,
          4: 4,
          5: 4,
          6: 4,
          7: 1,
          10: 8,
          11: 8,
          12: 8,
        };
        this.skip((sizes[elem] ?? 8) * len);
        return;
      }
      default:
        throw new Error(`Unsupported GGUF value type ${type}`);
    }
  }
}

export function parseGgufHeader(buffer: ArrayBuffer): GgufSummary {
  const bytes = new Uint8Array(buffer);
  if (
    bytes.length < 4 ||
    bytes[0] !== 0x47 ||
    bytes[1] !== 0x47 ||
    bytes[2] !== 0x55 ||
    bytes[3] !== 0x46
  ) {
    throw new Error("Not a GGUF file (bad magic)");
  }
  const cursor = new Cursor(new DataView(buffer));
  cursor.skip(4);
  const version = cursor.u32();
  const tensorCount = version >= 3 ? Number(cursor.u64()) : cursor.u32();
  const kvCount = version >= 3 ? Number(cursor.u64()) : cursor.u32();
  const values = new Map<string, unknown>();
  for (let i = 0; i < kvCount; i++) {
    const key = cursor.string();
    const type = cursor.u32();
    const wanted =
      key === "general.architecture" ||
      key === "general.name" ||
      key === "general.parameter_count" ||
      key === "general.file_type" ||
      key.endsWith(".context_length") ||
      key.endsWith(".embedding_length") ||
      key.endsWith(".block_count") ||
      key === "tokenizer.chat_template";
    if (!wanted) {
      cursor.skipValue(type);
      continue;
    }
    values.set(key, readValue(cursor, type));
  }
  const architecture =
    typeof values.get("general.architecture") === "string"
      ? (values.get("general.architecture") as string)
      : null;
  const num = (key: string): number | null => {
    const v = values.get(key);
    if (typeof v === "number") return v;
    if (typeof v === "bigint") return Number(v);
    return null;
  };
  const archNum = (suffix: string): number | null => {
    if (!architecture) return null;
    return num(`${architecture}.${suffix}`);
  };
  const fileType = num("general.file_type");
  return {
    architecture,
    name:
      typeof values.get("general.name") === "string"
        ? (values.get("general.name") as string)
        : null,
    parameterCount: num("general.parameter_count"),
    fileTypeLabel: fileType === null ? null : (FILE_TYPES[fileType] ?? null),
    contextLength: archNum("context_length"),
    embeddingLength: archNum("embedding_length"),
    blockCount: archNum("block_count"),
    hasChatTemplate: typeof values.get("tokenizer.chat_template") === "string",
    tensorCount,
    version,
  };
}

function readValue(cursor: Cursor, type: number): unknown {
  switch (type) {
    case 0:
      return cursor.u8();
    case 1:
      return cursor.u8();
    case 2:
      return cursor.u16();
    case 3:
      return cursor.i16();
    case 4:
      return cursor.u32();
    case 5:
      return cursor.i32();
    case 6:
      return cursor.f32();
    case 7:
      return cursor.u8() !== 0;
    case 8:
      return cursor.string();
    case 9: {
      const elem = cursor.u32();
      const len = Number(cursor.u64());
      const out: Array<unknown> = [];
      for (let i = 0; i < Math.min(len, 64); i++) {
        out.push(readValue(cursor, elem));
      }
      for (let i = Math.min(len, 64); i < len; i++) {
        cursor.skipValue(elem);
      }
      return out;
    }
    case 10:
      return cursor.u64();
    case 11:
      return cursor.i64();
    case 12:
      return cursor.f64();
    default:
      throw new Error(`Unsupported GGUF value type ${type}`);
  }
}

export interface SuggestedConfig {
  readonly threads: number;
  readonly ctxSize: number;
  readonly kvCacheType: string;
  readonly flashAttn: boolean;
  readonly nGpuLayers: number;
  readonly oomRisk: string;
}

export function suggestConfig(input: {
  readonly summary: GgufSummary;
  readonly fileSize: number;
  readonly totalRamBytes: number;
  readonly availableRamBytes: number;
  readonly cpuCores: number;
  readonly gpuVramBytes: number;
}): SuggestedConfig {
  const kvCacheType = input.totalRamBytes >= 16 * 1024 * 1024 * 1024 ? "q8_0" : "q4_0";
  const layers = Math.max(1, input.summary.blockCount ?? 32);
  const emb = Math.max(256, input.summary.embeddingLength ?? 4096);
  const bytesPerToken = kvCacheType === "q4_0" ? layers * emb : 2 * layers * emb * 2;
  const nativeCtx = input.summary.contextLength ?? 8192;
  const spare = Math.max(0, Math.floor(input.availableRamBytes * 0.55) - input.fileSize);
  const ctxFromRam = Math.floor(spare / Math.max(1, bytesPerToken));
  let ctxSize = Math.max(2048, Math.floor(Math.min(ctxFromRam, nativeCtx) / 1024) * 1024);
  if (ctxSize > nativeCtx && nativeCtx >= 2048) {
    ctxSize = Math.max(1, Math.floor(nativeCtx / 1024)) * 1024;
  }
  const estimated = input.fileSize + bytesPerToken * ctxSize;
  const oomRisk =
    estimated > input.availableRamBytes
      ? "high"
      : estimated > (input.availableRamBytes * 3) / 4
        ? "medium"
        : "low";
  let nGpuLayers = 0;
  if (input.gpuVramBytes > 0 && layers > 0) {
    const perLayer = Math.floor(input.fileSize / layers);
    nGpuLayers =
      perLayer > 0 ? Math.min(layers, Math.floor(input.gpuVramBytes * 0.8) / perLayer) : layers;
  }
  return {
    threads: Math.max(1, input.cpuCores),
    ctxSize,
    kvCacheType,
    flashAttn: true,
    nGpuLayers,
    oomRisk,
  };
}

export function buildConfigToml(input: {
  readonly modelPath: string;
  readonly mmprojPath: string;
  readonly threads: number;
  readonly ctxSize: number;
  readonly kvCacheType: string;
  readonly flashAttn: boolean;
  readonly nGpuLayers: number;
  readonly port: number;
  readonly idleTimeoutSecs: number;
  readonly oomRisk: string;
}): string {
  const esc = (s: string) => s.replaceAll("\\", "\\\\").replaceAll('"', '\\"');
  return [
    `model_path = "${esc(input.modelPath)}"`,
    `mmproj_path = "${esc(input.mmprojPath)}"`,
    `threads = ${input.threads}`,
    `ctx_size = ${input.ctxSize}`,
    `kv_cache_type = "${esc(input.kvCacheType)}"`,
    `flash_attn = ${input.flashAttn}`,
    `n_gpu_layers = ${input.nGpuLayers}`,
    `port = ${input.port}`,
    `idle_timeout_secs = ${input.idleTimeoutSecs}`,
    `oom_risk = "${esc(input.oomRisk)}"`,
    "",
  ].join("\n");
}
