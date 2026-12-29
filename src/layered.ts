import { compareBytes, normalizeBytesKey, type BytesKeyInput } from "./bytes-directory.js";
import { HexPackError } from "./errors.js";
import { parseKey } from "./keys.js";
import type { ByteSource, HexPackReaderOptions, KeyInput, ReadCallOptions, ReadStats } from "./types.js";
import {
  HexPackV2Reader,
  type BytesKeyValueEntry,
  type ScanPrefixOptions,
} from "./v2.js";

const TEXT_DECODER = new TextDecoder();

export type LayeredPackLayerInput = HexPackV2Reader | ByteSource | Uint8Array;

export interface LayeredReadStats {
  readonly layersChecked: number;
  readonly httpRequests: number;
  readonly bytesFetched: number;
  readonly usefulBytes: number;
  readonly cacheHits: number;
  readonly filterRejections: number;
  readonly durationMs: number;
}

export interface LayeredGetResult {
  readonly key: bigint;
  readonly value: Uint8Array | null;
  /** `true` when a newer layer explicitly deleted `key` with a tombstone. */
  readonly deleted: boolean;
  /** Index in `layers` that resolved `key` (value or tombstone), or `-1` on miss. */
  readonly layerIndex: number;
  readonly stats: LayeredReadStats;
}

export interface LayeredGetManyResult {
  readonly values: Map<bigint, Uint8Array | null>;
  readonly deletedKeys: Set<bigint>;
  readonly stats: LayeredReadStats;
}

export interface LayeredGetBytesResult {
  readonly key: Uint8Array;
  readonly value: Uint8Array | null;
  readonly deleted: boolean;
  readonly layerIndex: number;
  readonly stats: LayeredReadStats;
}

export interface LayeredGetManyBytesResult {
  readonly results: ReadonlyArray<{
    readonly key: Uint8Array;
    readonly value: Uint8Array | null;
    readonly deleted: boolean;
    readonly layerIndex: number;
  }>;
  readonly stats: LayeredReadStats;
}

export interface LayeredScanPrefixResult {
  readonly entries: readonly BytesKeyValueEntry[];
  readonly stats: LayeredReadStats;
}

export interface LayeredGetRangeResult {
  readonly entries: ReadonlyArray<{ readonly key: bigint; readonly value: Uint8Array }>;
  readonly stats: LayeredReadStats;
}

function nowMs(): number {
  return typeof performance !== "undefined" ? performance.now() : Date.now();
}

function addStats(
  acc: {
    layersChecked: number;
    httpRequests: number;
    bytesFetched: number;
    usefulBytes: number;
    cacheHits: number;
    filterRejections: number;
  },
  s: ReadStats,
  filterRejections = 0,
): void {
  acc.layersChecked += 1;
  acc.httpRequests += s.httpRequests;
  acc.bytesFetched += s.bytesFetched;
  acc.usefulBytes += s.usefulBytes;
  acc.cacheHits += s.cacheHits;
  acc.filterRejections += filterRejections;
}

/**
 * Stateless Base + Delta layered archive overlay (`[deltaN, ..., delta1, base]`).
 *
 * Newer layers shadow older layers. Deletion tombstones in a newer layer suppress older values
 * immediately. Embedded Binary Fuse8 filters on delta layers eliminate Leaf/Data Range GETs for
 * untouched keys, making monthly updates and rapid hotfixes zero-rewrite over R2/S3.
 *
 * Works seamlessly across mixed `HPK2` deltas layered over existing `HPK1` base archives.
 */
export class LayeredHexPackReader {
  readonly layers: readonly HexPackV2Reader[];

  constructor(layers: readonly HexPackV2Reader[]) {
    if (layers.length === 0) {
      throw new HexPackError("INVALID_ARGUMENT", "openLayeredPack requires at least one layer");
    }
    this.layers = layers;
  }

  async get(keyInput: KeyInput, options?: ReadCallOptions): Promise<LayeredGetResult> {
    const startMs = nowMs();
    const key = parseKey(keyInput);
    const acc = { layersChecked: 0, httpRequests: 0, bytesFetched: 0, usefulBytes: 0, cacheHits: 0, filterRejections: 0 };

    for (let i = 0; i < this.layers.length; i += 1) {
      const res = await this.layers[i]!.get(key, options);
      addStats(acc, res.stats, res.filterRejected ? 1 : 0);
      if (res.tombstone) {
        return {
          key,
          value: null,
          deleted: true,
          layerIndex: i,
          stats: { ...acc, durationMs: Math.max(0, nowMs() - startMs) },
        };
      }
      if (res.value !== null) {
        return {
          key,
          value: res.value,
          deleted: false,
          layerIndex: i,
          stats: { ...acc, durationMs: Math.max(0, nowMs() - startMs) },
        };
      }
    }

    return {
      key,
      value: null,
      deleted: false,
      layerIndex: -1,
      stats: { ...acc, durationMs: Math.max(0, nowMs() - startMs) },
    };
  }

  async getMany(keysInput: Iterable<KeyInput>, options?: ReadCallOptions): Promise<LayeredGetManyResult> {
    const startMs = nowMs();
    const acc = { layersChecked: 0, httpRequests: 0, bytesFetched: 0, usefulBytes: 0, cacheHits: 0, filterRejections: 0 };
    const values = new Map<bigint, Uint8Array | null>();
    const deletedKeys = new Set<bigint>();
    let pending: bigint[] = [];
    for (const raw of keysInput) {
      const k = parseKey(raw);
      if (!values.has(k)) {
        values.set(k, null);
        pending.push(k);
      }
    }

    for (let i = 0; i < this.layers.length && pending.length > 0; i += 1) {
      const res = await this.layers[i]!.getMany(pending, options);
      addStats(acc, res.stats, res.filterRejections);
      const nextPending: bigint[] = [];
      for (const k of pending) {
        if (res.tombstones.has(k)) {
          deletedKeys.add(k);
          values.set(k, null);
          continue;
        }
        const v = res.values.get(k) ?? null;
        if (v !== null) {
          values.set(k, v);
        } else {
          nextPending.push(k);
        }
      }
      pending = nextPending;
    }

    return {
      values,
      deletedKeys,
      stats: { ...acc, durationMs: Math.max(0, nowMs() - startMs) },
    };
  }

  async has(keyInput: KeyInput, options?: ReadCallOptions): Promise<boolean> {
    const res = await this.get(keyInput, options);
    return res.value !== null && !res.deleted;
  }

  async hasBytes(keyInput: BytesKeyInput, options?: ReadCallOptions): Promise<boolean> {
    const res = await this.getBytes(keyInput, options);
    return res.value !== null && !res.deleted;
  }

  async getBytes(keyInput: BytesKeyInput, options?: ReadCallOptions): Promise<LayeredGetBytesResult> {
    const startMs = nowMs();
    const key = normalizeBytesKey(keyInput);
    const acc = { layersChecked: 0, httpRequests: 0, bytesFetched: 0, usefulBytes: 0, cacheHits: 0, filterRejections: 0 };

    for (let i = 0; i < this.layers.length; i += 1) {
      const res = await this.layers[i]!.getBytes(key, options);
      addStats(acc, res.stats, res.filterRejected ? 1 : 0);
      if (res.tombstone) {
        return {
          key,
          value: null,
          deleted: true,
          layerIndex: i,
          stats: { ...acc, durationMs: Math.max(0, nowMs() - startMs) },
        };
      }
      if (res.value !== null) {
        return {
          key,
          value: res.value,
          deleted: false,
          layerIndex: i,
          stats: { ...acc, durationMs: Math.max(0, nowMs() - startMs) },
        };
      }
    }

    return {
      key,
      value: null,
      deleted: false,
      layerIndex: -1,
      stats: { ...acc, durationMs: Math.max(0, nowMs() - startMs) },
    };
  }

  async getManyBytes(
    keysInput: Iterable<BytesKeyInput>,
    options?: ReadCallOptions,
  ): Promise<LayeredGetManyBytesResult> {
    const startMs = nowMs();
    const acc = { layersChecked: 0, httpRequests: 0, bytesFetched: 0, usefulBytes: 0, cacheHits: 0, filterRejections: 0 };
    const keys: Uint8Array[] = [];
    for (const k of keysInput) keys.push(normalizeBytesKey(k));
    const results: Array<{ key: Uint8Array; value: Uint8Array | null; deleted: boolean; layerIndex: number }> =
      keys.map((key) => ({ key, value: null, deleted: false, layerIndex: -1 }));

    let pendingIdx = keys.map((_, i) => i);
    for (let li = 0; li < this.layers.length && pendingIdx.length > 0; li += 1) {
      const batchKeys = pendingIdx.map((idx) => keys[idx]!);
      const res = await this.layers[li]!.getManyBytes(batchKeys, options);
      addStats(acc, res.stats, res.filterRejections);
      const nextPending: number[] = [];
      for (let j = 0; j < pendingIdx.length; j += 1) {
        const origIdx = pendingIdx[j]!;
        const r = res.results[j]!;
        if (r.tombstone) {
          results[origIdx]!.deleted = true;
          results[origIdx]!.layerIndex = li;
        } else if (r.value !== null) {
          results[origIdx]!.value = r.value;
          results[origIdx]!.layerIndex = li;
        } else {
          nextPending.push(origIdx);
        }
      }
      pendingIdx = nextPending;
    }

    return {
      results,
      stats: { ...acc, durationMs: Math.max(0, nowMs() - startMs) },
    };
  }

  async scanPrefix(
    prefixInput: BytesKeyInput,
    options?: ScanPrefixOptions,
  ): Promise<LayeredScanPrefixResult> {
    const startMs = nowMs();
    const acc = { layersChecked: 0, httpRequests: 0, bytesFetched: 0, usefulBytes: 0, cacheHits: 0, filterRejections: 0 };
    const rawLimit = options?.limit;
    if (rawLimit !== undefined && (!Number.isFinite(rawLimit) || rawLimit < 0 || !Number.isInteger(rawLimit))) {
      throw new HexPackError("INVALID_ARGUMENT", `limit must be a non-negative integer, got ${rawLimit}`);
    }
    const limit = rawLimit ?? Number.POSITIVE_INFINITY;
    if (limit === 0) {
      return { entries: [], stats: { ...acc, durationMs: 0 } };
    }

    // For a single layer, no older layer exists to shadow, so exclude tombstones directly so they
    // never consume `limit` slots. For multi-layer finite limits, bound layer `i` strictly by
    // `limit + sum_{j <= i} header_j.tombstoneCount` (exact upper bound avoiding full-base scans).
    const includeTombstones = this.layers.length > 1;
    let layerLimits: ReadonlyArray<number | undefined>;
    if (!Number.isFinite(limit)) {
      layerLimits = this.layers.map(() => undefined);
    } else if (this.layers.length === 1) {
      layerLimits = [limit];
    } else {
      const headers = await Promise.all(this.layers.map((l) => l.getHeader(options?.signal)));
      let tombSum = 0;
      layerLimits = headers.map((h) => {
        tombSum += h.tombstoneCount;
        return limit + tombSum;
      });
    }

    const layerLists = await Promise.all(
      this.layers.map(async (layer, idx) => {
        const res = await layer.scanPrefixWithTombstones(prefixInput, {
          ...options,
          limit: layerLimits[idx],
          includeTombstones,
        });
        addStats(acc, res.stats);
        return res.entries;
      }),
    );

    // K-way merge in ascending byte order; smallest layerIndex wins ties.
    const cursors = new Int32Array(layerLists.length);
    const out: BytesKeyValueEntry[] = [];

    while (out.length < limit) {
      let bestKey: Uint8Array | null = null;
      for (let li = 0; li < layerLists.length; li += 1) {
        const list = layerLists[li]!;
        const pos = cursors[li]!;
        if (pos >= list.length) continue;
        const k = list[pos]!.key;
        if (bestKey === null || compareBytes(k, bestKey) < 0) {
          bestKey = k;
        }
      }
      if (bestKey === null) break;

      let chosen: { value: Uint8Array | null; tombstone: boolean } | null = null;
      for (let li = 0; li < layerLists.length; li += 1) {
        const list = layerLists[li]!;
        const pos = cursors[li]!;
        if (pos < list.length && compareBytes(list[pos]!.key, bestKey) === 0) {
          if (chosen === null) {
            chosen = { value: list[pos]!.value, tombstone: list[pos]!.tombstone };
          }
          cursors[li] = pos + 1;
        }
      }

      if (chosen && !chosen.tombstone && chosen.value !== null) {
        out.push({
          key: bestKey,
          keyString: TEXT_DECODER.decode(bestKey),
          value: chosen.value,
        });
      }
    }

    return {
      entries: out,
      stats: { ...acc, durationMs: Math.max(0, nowMs() - startMs) },
    };
  }

  async getRange(
    minKeyInput: KeyInput,
    maxKeyInput: KeyInput,
    options?: ReadCallOptions & { readonly limit?: number | undefined },
  ): Promise<LayeredGetRangeResult> {
    const startMs = nowMs();
    const acc = { layersChecked: 0, httpRequests: 0, bytesFetched: 0, usefulBytes: 0, cacheHits: 0, filterRejections: 0 };
    const rawLimit = options?.limit;
    if (rawLimit !== undefined && (!Number.isFinite(rawLimit) || rawLimit < 0 || !Number.isInteger(rawLimit))) {
      throw new HexPackError("INVALID_ARGUMENT", `limit must be a non-negative integer, got ${rawLimit}`);
    }
    const limit = rawLimit ?? Number.POSITIVE_INFINITY;
    if (limit === 0) {
      return { entries: [], stats: { ...acc, durationMs: 0 } };
    }

    const includeTombstones = this.layers.length > 1;
    let layerLimits: ReadonlyArray<number | undefined>;
    if (!Number.isFinite(limit)) {
      layerLimits = this.layers.map(() => undefined);
    } else if (this.layers.length === 1) {
      layerLimits = [limit];
    } else {
      const headers = await Promise.all(this.layers.map((l) => l.getHeader(options?.signal)));
      let tombSum = 0;
      layerLimits = headers.map((h) => {
        tombSum += h.tombstoneCount;
        return limit + tombSum;
      });
    }

    const layerLists = await Promise.all(
      this.layers.map(async (layer, idx) => {
        const res = await layer.getRangeU64WithTombstones(minKeyInput, maxKeyInput, {
          ...options,
          limit: layerLimits[idx],
          includeTombstones,
        });
        addStats(acc, res.stats);
        return res.entries;
      }),
    );

    const cursors = new Int32Array(layerLists.length);
    const out: Array<{ key: bigint; value: Uint8Array }> = [];

    while (out.length < limit) {
      let bestKey: bigint | null = null;
      for (let li = 0; li < layerLists.length; li += 1) {
        const list = layerLists[li]!;
        const pos = cursors[li]!;
        if (pos >= list.length) continue;
        const k = list[pos]!.key;
        if (bestKey === null || k < bestKey) bestKey = k;
      }
      if (bestKey === null) break;

      let chosen: { value: Uint8Array | null; tombstone: boolean } | null = null;
      for (let li = 0; li < layerLists.length; li += 1) {
        const list = layerLists[li]!;
        const pos = cursors[li]!;
        if (pos < list.length && list[pos]!.key === bestKey) {
          if (chosen === null) {
            chosen = { value: list[pos]!.value, tombstone: list[pos]!.tombstone };
          }
          cursors[li] = pos + 1;
        }
      }

      if (chosen && !chosen.tombstone && chosen.value !== null) {
        out.push({ key: bestKey, value: chosen.value });
      }
    }

    return {
      entries: out,
      stats: { ...acc, durationMs: Math.max(0, nowMs() - startMs) },
    };
  }
}

/**
 * Open a stateless layered archive overlay ordered newest-first (`[delta2, delta1, base]`).
 */
export function openLayeredPack(
  layers: readonly LayeredPackLayerInput[],
  readerOptions?: HexPackReaderOptions,
): LayeredHexPackReader {
  const readers = layers.map((layer, idx) => {
    if (layer instanceof HexPackV2Reader) return layer;
    const opts = readerOptions
      ? { ...readerOptions, cacheKey: `${readerOptions.cacheKey ?? "layer"}:${idx}` }
      : undefined;
    if (layer instanceof Uint8Array) {
      return HexPackV2Reader.fromBuffer(layer, opts);
    }
    return new HexPackV2Reader(layer, opts);
  });
  return new LayeredHexPackReader(readers);
}
