import { SharedPromiseCache } from "./cache.js";
import { decompressBytes } from "./compression.js";
import { crc32 } from "./crc32.js";
import { decodeDirectory, decodeWholeBody, lookupDirectory } from "./directory.js";
import { HexPackError, InvalidPackError, NetworkError, StalePackError } from "./errors.js";
import { decodeHeader } from "./header.js";
import { parseKey } from "./keys.js";
import { planRanges } from "./planner.js";
import { blobSource, bufferSource, fetchSource } from "./sources.js";
import {
  DEFAULT_CACHE_MAX_BYTES,
  DEFAULT_MAX_DECOMPRESSED_BYTES,
  DEFAULT_PREFETCH_BYTES,
  HEADER_BYTES,
  MODE_WHOLE,
  type ByteSource,
  type CompressionCodecRegistry,
  type DirectoryEntry,
  type EtagValidationMode,
  type FetchSourceOptions,
  type GetManyResult,
  type GetResult,
  type HexPackHeader,
  type HexPackReaderOptions,
  type KeyInput,
  type RangePlanOptions,
  type RangeSpan,
  type ReadCallOptions,
  type ReadStats,
  type StreamEntry,
  type VerifyOptions,
  type VerifyReport,
} from "./types.js";

const TEXT_DECODER = new TextDecoder();

interface OpenedArchive {
  readonly header: HexPackHeader;
  readonly rootDir: readonly DirectoryEntry[] | null;
  readonly wholeMap: ReadonlyMap<bigint, Uint8Array> | null;
}

interface CallMeter {
  httpRequests: number;
  bytesFetched: number;
  usefulBytes: number;
  cacheHits: number;
  spansRequested: number;
}

interface RawSpanResult {
  readonly bytes: Uint8Array;
  readonly fromCache: boolean;
}

function nowMs(): number {
  return typeof performance !== "undefined" ? performance.now() : Date.now();
}

function finalizeStats(
  mode: 0 | 1,
  meter: CallMeter,
  startMs: number,
): ReadStats {
  const durationMs = Math.max(0, nowMs() - startMs);
  const readAmplification =
    meter.usefulBytes > 0 && meter.bytesFetched > 0
      ? meter.bytesFetched / meter.usefulBytes
      : 0;
  return {
    mode,
    httpRequests: meter.httpRequests,
    bytesFetched: meter.bytesFetched,
    usefulBytes: meter.usefulBytes,
    readAmplification,
    cacheHits: meter.cacheHits,
    spansRequested: meter.spansRequested,
    durationMs,
  };
}

/**
 * HTTP Range and random-access reader for `HPK1` v1 binary archives.
 *
 * Features singleflight in-flight deduplication (`SharedPromiseCache`), bounded LRU caching
 * for parsed directories, `200 OK` full-archive fallback, `ETag` consistency verification,
 * multi-span range coalescing, and streaming decompression-bomb limits.
 */
export class HexPackReader {
  private readonly source: ByteSource;
  private readonly prefetchBytes: number;
  private readonly maxDecompressedBytes: number;
  private readonly etagValidation: EtagValidationMode;
  private readonly conditionalRequests: boolean;
  private readonly defaultRangePlan: RangePlanOptions | undefined;
  private readonly codecs: CompressionCodecRegistry | undefined;

  private readonly openCache: SharedPromiseCache<OpenedArchive>;
  private readonly leafCache: SharedPromiseCache<readonly DirectoryEntry[]>;

  private etag: string | undefined;
  private fullArchiveBytes: Uint8Array | null = null;
  private initialPrefetch: Uint8Array | null = null;
  private metadataLoaded = false;
  private cachedMetadata: unknown = null;

  constructor(source: ByteSource, options?: HexPackReaderOptions) {
    this.source = source;
    this.prefetchBytes = options?.prefetchBytes ?? DEFAULT_PREFETCH_BYTES;
    this.maxDecompressedBytes = options?.maxDecompressedBytes ?? DEFAULT_MAX_DECOMPRESSED_BYTES;
    this.etagValidation = options?.etagValidation ?? "strict";
    this.conditionalRequests = options?.conditionalRequests ?? false;
    this.defaultRangePlan = options?.rangePlan;
    this.codecs = options?.codecs;

    if (!Number.isSafeInteger(this.prefetchBytes) || this.prefetchBytes < HEADER_BYTES) {
      throw new HexPackError(
        "INVALID_ARGUMENT",
        `prefetchBytes must be >= ${HEADER_BYTES}, got ${this.prefetchBytes}`,
      );
    }
    if (!Number.isSafeInteger(this.maxDecompressedBytes) || this.maxDecompressedBytes < 1) {
      throw new HexPackError(
        "INVALID_ARGUMENT",
        `maxDecompressedBytes must be >= 1, got ${this.maxDecompressedBytes}`,
      );
    }

    const cacheMaxBytes = options?.cacheMaxBytes ?? DEFAULT_CACHE_MAX_BYTES;
    // Open state (header + rootDir / wholeMap) always remains pinned once opened.
    this.openCache = new SharedPromiseCache<OpenedArchive>(Number.MAX_SAFE_INTEGER);
    this.leafCache = new SharedPromiseCache<readonly DirectoryEntry[]>(cacheMaxBytes);
  }

  static fromSource(source: ByteSource, options?: HexPackReaderOptions): HexPackReader {
    return new HexPackReader(source, options);
  }

  static fromUrl(
    url: string | URL,
    options?: HexPackReaderOptions & FetchSourceOptions,
  ): HexPackReader {
    const fetchOpts: FetchSourceOptions = {
      fetch: options?.fetch,
      headers: options?.headers,
      credentials: options?.credentials,
      conditionalRequests: options?.conditionalRequests,
    };
    return new HexPackReader(fetchSource(url, fetchOpts), options);
  }

  static fromBytes(
    bytes: Uint8Array | ArrayBuffer,
    options?: HexPackReaderOptions & { readonly etag?: string | undefined },
  ): HexPackReader {
    return new HexPackReader(bufferSource(bytes, { etag: options?.etag }), options);
  }

  static fromBlob(
    blob: Blob,
    options?: HexPackReaderOptions & { readonly etag?: string | undefined },
  ): HexPackReader {
    return new HexPackReader(blobSource(blob, { etag: options?.etag }), options);
  }

  /** Clear cached directories and prefetched slices (useful after a `StalePackError` to reload). */
  reset(): void {
    this.openCache.clear();
    this.leafCache.clear();
    this.etag = undefined;
    this.fullArchiveBytes = null;
    this.initialPrefetch = null;
    this.metadataLoaded = false;
    this.cachedMetadata = null;
  }

  get currentEtag(): string | undefined {
    return this.etag;
  }

  private verifyEtag(responseEtag: string | undefined): void {
    if (this.etag === undefined) {
      if (responseEtag !== undefined) {
        this.etag = responseEtag;
      }
      return;
    }
    if (
      this.etagValidation === "strict" &&
      responseEtag !== undefined &&
      responseEtag !== this.etag
    ) {
      throw new StalePackError(
        `Archive ETag changed mid-read (expected ${this.etag}, got ${responseEtag})`,
        this.etag,
        responseEtag,
      );
    }
  }

  private async fetchRawSpan(
    offset: number,
    length: number,
    expectedArchiveSize: number | null,
    meter: CallMeter,
    signal?: AbortSignal,
  ): Promise<RawSpanResult> {
    if (this.fullArchiveBytes !== null) {
      const end = Math.min(this.fullArchiveBytes.byteLength, offset + length);
      if (expectedArchiveSize !== null && offset + length > this.fullArchiveBytes.byteLength) {
        throw new InvalidPackError(
          `Requested span [${offset}, ${offset + length}) exceeds archive size ${this.fullArchiveBytes.byteLength}`,
        );
      }
      meter.cacheHits += 1;
      return { bytes: this.fullArchiveBytes.subarray(offset, end), fromCache: true };
    }

    if (
      this.initialPrefetch !== null &&
      offset + length <= this.initialPrefetch.byteLength
    ) {
      meter.cacheHits += 1;
      return {
        bytes: this.initialPrefetch.subarray(offset, offset + length),
        fromCache: true,
      };
    }

    let res;
    try {
      res = await this.source.read(offset, length, {
        signal,
        ifMatch: this.conditionalRequests ? this.etag : undefined,
      });
    } catch (err) {
      if (
        err instanceof NetworkError &&
        err.status === 416 &&
        expectedArchiveSize !== null &&
        offset < expectedArchiveSize
      ) {
        throw new StalePackError(
          `Remote archive shrank or changed mid-read (HTTP 416 for valid offset ${offset} < ${expectedArchiveSize})`,
          this.etag,
        );
      }
      throw err;
    }
    this.verifyEtag(res.etag);
    meter.httpRequests += 1;
    meter.bytesFetched += res.bytes.byteLength;

    if (res.fullArchive) {
      this.fullArchiveBytes = res.bytes;
      if (expectedArchiveSize !== null && res.bytes.byteLength !== expectedArchiveSize) {
        throw new InvalidPackError(
          `Archive total size (${res.bytes.byteLength}) does not match header totalArchiveBytes (${expectedArchiveSize})`,
        );
      }
      if (offset + length > res.bytes.byteLength) {
        throw new InvalidPackError(
          `Short read for [${offset}, ${offset + length}): archive is only ${res.bytes.byteLength} bytes`,
        );
      }
      return { bytes: res.bytes.subarray(offset, offset + length), fromCache: false };
    }

    if (
      expectedArchiveSize !== null &&
      res.totalLength !== undefined &&
      res.totalLength !== expectedArchiveSize
    ) {
      throw new InvalidPackError(
        `Source totalLength (${res.totalLength}) disagrees with header totalArchiveBytes (${expectedArchiveSize})`,
      );
    }

    const expectedLen =
      expectedArchiveSize !== null
        ? Math.min(length, Math.max(0, expectedArchiveSize - offset))
        : length;
    if (expectedArchiveSize !== null && res.bytes.byteLength < expectedLen) {
      throw new InvalidPackError(
        `Short range read at [${offset}, ${offset + expectedLen}): got ${res.bytes.byteLength} bytes`,
      );
    }
    return { bytes: res.bytes, fromCache: false };
  }

  private async ensureOpened(
    meter: CallMeter,
    signal?: AbortSignal,
  ): Promise<OpenedArchive> {
    const existing = this.openCache.peek("open");
    if (existing !== undefined) {
      meter.cacheHits += 1;
      return existing;
    }

    let bootHttpRequests = 0;
    let bootBytesFetched = 0;

    const { value, fromCache } = await this.openCache.getOrLoad(
      "open",
      async (internalSignal) => {
        const bootMeter: CallMeter = {
          httpRequests: 0,
          bytesFetched: 0,
          usefulBytes: 0,
          cacheHits: 0,
          spansRequested: 0,
        };

        // GET #1: prefix read [0, prefetchBytes).
        const first = await this.source.read(0, this.prefetchBytes, {
          signal: internalSignal,
        });
        this.verifyEtag(first.etag);
        bootMeter.httpRequests += 1;
        bootMeter.bytesFetched += first.bytes.byteLength;

        if (first.bytes.byteLength < HEADER_BYTES) {
          throw new InvalidPackError(
            `Archive too small: got ${first.bytes.byteLength} bytes, minimum header is ${HEADER_BYTES}`,
          );
        }

        const header = decodeHeader(first.bytes);

        if (
          first.totalLength !== undefined &&
          first.totalLength !== header.totalArchiveBytes
        ) {
          throw new InvalidPackError(
            `Source size (${first.totalLength}) does not match header totalArchiveBytes (${header.totalArchiveBytes})`,
          );
        }

        if (first.fullArchive || first.bytes.byteLength >= header.totalArchiveBytes) {
          if (first.bytes.byteLength < header.totalArchiveBytes) {
            throw new InvalidPackError(
              `Full archive response truncated: got ${first.bytes.byteLength} of ${header.totalArchiveBytes} bytes`,
            );
          }
          this.fullArchiveBytes =
            first.bytes.byteLength === header.totalArchiveBytes
              ? first.bytes
              : first.bytes.subarray(0, header.totalArchiveBytes);
        } else {
          this.initialPrefetch = first.bytes;
        }

        // Read Root Directory (Mode 1) or Whole Body (Mode 0).
        const rootSpan = await this.fetchRawSpan(
          header.rootDirOffset,
          header.rootDirLength,
          header.totalArchiveBytes,
          bootMeter,
          internalSignal,
        );

        const actualRootCrc = crc32(rootSpan.bytes);
        if (actualRootCrc !== header.rootDirCrc32) {
          throw new InvalidPackError(
            `Root directory / body CRC32 mismatch (expected 0x${header.rootDirCrc32.toString(16)}, got 0x${actualRootCrc.toString(16)})`,
          );
        }

        const decompressedRoot = await decompressBytes(
          rootSpan.bytes,
          header.internalCompression,
          this.maxDecompressedBytes,
          this.codecs,
        );

        let opened: OpenedArchive;
        if (header.mode === MODE_WHOLE) {
          const wholeMap = decodeWholeBody(decompressedRoot, header);
          opened = { header, rootDir: null, wholeMap };
        } else {
          const rootDir = decodeDirectory(decompressedRoot, {
            allowLeafPointers: header.hasLeafDirs,
            leafDirsLength: header.leafDirsLength,
            dataLength: header.dataLength,
            payloadCompressionId: header.payloadCompressionId,
          });
          opened = { header, rootDir, wholeMap: null };
        }

        bootHttpRequests = bootMeter.httpRequests;
        bootBytesFetched = bootMeter.bytesFetched;
        return { value: opened, bytes: Math.max(128, decompressedRoot.byteLength) };
      },
      signal,
    );

    if (fromCache) {
      meter.cacheHits += 1;
    } else {
      meter.httpRequests += bootHttpRequests;
      meter.bytesFetched += bootBytesFetched;
    }
    return value;
  }

  /** Fetch and validate the 96-byte HPK1 archive header (plus root directory / whole body). */
  async getHeader(options?: { readonly signal?: AbortSignal | undefined }): Promise<HexPackHeader> {
    const meter: CallMeter = {
      httpRequests: 0,
      bytesFetched: 0,
      usefulBytes: 0,
      cacheHits: 0,
      spansRequested: 0,
    };
    const opened = await this.ensureOpened(meter, options?.signal);
    return opened.header;
  }

  /** Read and parse the optional JSON metadata section (returns `null` if archive has no metadata). */
  async getMetadata<T = unknown>(options?: {
    readonly signal?: AbortSignal | undefined;
  }): Promise<T | null> {
    const meter: CallMeter = {
      httpRequests: 0,
      bytesFetched: 0,
      usefulBytes: 0,
      cacheHits: 0,
      spansRequested: 0,
    };
    const opened = await this.ensureOpened(meter, options?.signal);
    if (this.metadataLoaded) {
      return this.cachedMetadata as T | null;
    }
    const { header } = opened;
    if (header.metadataLength === 0) {
      this.metadataLoaded = true;
      this.cachedMetadata = null;
      return null;
    }
    const rawMeta = await this.fetchRawSpan(
      header.metadataOffset,
      header.metadataLength,
      header.totalArchiveBytes,
      meter,
      options?.signal,
    );
    const actualCrc = crc32(rawMeta.bytes);
    if (actualCrc !== header.metadataCrc32) {
      throw new InvalidPackError(
        `Metadata CRC32 mismatch (expected 0x${header.metadataCrc32.toString(16)}, got 0x${actualCrc.toString(16)})`,
      );
    }
    const decompressed = await decompressBytes(
      rawMeta.bytes,
      header.internalCompression,
      this.maxDecompressedBytes,
      this.codecs,
    );
    let parsed: unknown;
    try {
      parsed = JSON.parse(TEXT_DECODER.decode(decompressed));
    } catch (err) {
      throw new InvalidPackError(
        `Invalid UTF-8 JSON metadata: ${err instanceof Error ? err.message : String(err)}`,
        { cause: err },
      );
    }
    this.metadataLoaded = true;
    this.cachedMetadata = parsed;
    return parsed as T;
  }

  private mergePlanOptions(callOpts?: ReadCallOptions): RangePlanOptions {
    return {
      maxGapBytes: callOpts?.maxGapBytes ?? this.defaultRangePlan?.maxGapBytes,
      maxRequests: callOpts?.maxRequests ?? this.defaultRangePlan?.maxRequests,
      maxSpanBytes: callOpts?.maxSpanBytes ?? this.defaultRangePlan?.maxSpanBytes,
    };
  }

  private async resolveLeafDirectories(
    header: HexPackHeader,
    leafPointers: readonly DirectoryEntry[],
    planOpts: RangePlanOptions,
    meter: CallMeter,
    signal?: AbortSignal,
  ): Promise<Map<string, readonly DirectoryEntry[]>> {
    const resolved = new Map<string, readonly DirectoryEntry[]>();
    const uncached: Array<{ cacheKey: string; absOffset: number; length: number }> = [];
    const seen = new Set<string>();

    for (const ptr of leafPointers) {
      const cacheKey = `leaf:${ptr.offset}:${ptr.length}`;
      if (seen.has(cacheKey)) continue;
      seen.add(cacheKey);
      const cached = this.leafCache.peek(cacheKey);
      if (cached !== undefined) {
        meter.cacheHits += 1;
        resolved.set(cacheKey, cached);
      } else {
        uncached.push({
          cacheKey,
          absOffset: header.leafDirsOffset + ptr.offset,
          length: ptr.length,
        });
      }
    }

    if (uncached.length === 0) return resolved;

    // Single leaf uses SharedPromiseCache directly (singleflight across concurrent requests).
    if (uncached.length === 1) {
      const target = uncached[0]!;
      let leafReqs = 0;
      let leafBytes = 0;
      const { value, fromCache } = await this.leafCache.getOrLoad(
        target.cacheKey,
        async (internalSignal) => {
          const leafMeter: CallMeter = {
            httpRequests: 0,
            bytesFetched: 0,
            usefulBytes: 0,
            cacheHits: 0,
            spansRequested: 0,
          };
          const raw = await this.fetchRawSpan(
            target.absOffset,
            target.length,
            header.totalArchiveBytes,
            leafMeter,
            internalSignal,
          );
          const decompressed = await decompressBytes(
            raw.bytes,
            header.internalCompression,
            this.maxDecompressedBytes,
            this.codecs,
          );
          const entries = decodeDirectory(decompressed, {
            allowLeafPointers: false,
            leafDirsLength: header.leafDirsLength,
            dataLength: header.dataLength,
            payloadCompressionId: header.payloadCompressionId,
          });
          leafReqs = leafMeter.httpRequests;
          leafBytes = leafMeter.bytesFetched;
          return { value: entries, bytes: Math.max(64, entries.length * 40) };
        },
        signal,
      );
      if (fromCache) {
        meter.cacheHits += 1;
      } else {
        meter.httpRequests += leafReqs;
        meter.bytesFetched += leafBytes;
      }
      resolved.set(target.cacheKey, value);
      return resolved;
    }

    // Multiple uncached leaf directories: coalesce into bounded HTTP Range requests.
    const planned = planRanges(
      uncached.map((u) => ({ offset: u.absOffset, length: u.length })),
      planOpts,
    );
    const fetchedSpans = await Promise.all(
      planned.map(async (span) => {
        const res = await this.fetchRawSpan(
          span.offset,
          span.length,
          header.totalArchiveBytes,
          meter,
          signal,
        );
        return { offset: span.offset, bytes: res.bytes };
      }),
    );

    await Promise.all(
      uncached.map(async (target) => {
        const container = fetchedSpans.find(
          (s) =>
            target.absOffset >= s.offset &&
            target.absOffset + target.length <= s.offset + s.bytes.byteLength,
        );
        if (!container) {
          throw new InvalidPackError(
            `Planned leaf directory span missing [${target.absOffset}, +${target.length})`,
          );
        }
        const slice = container.bytes.subarray(
          target.absOffset - container.offset,
          target.absOffset - container.offset + target.length,
        );
        const decompressed = await decompressBytes(
          slice,
          header.internalCompression,
          this.maxDecompressedBytes,
          this.codecs,
        );
        const entries = decodeDirectory(decompressed, {
          allowLeafPointers: false,
          leafDirsLength: header.leafDirsLength,
          dataLength: header.dataLength,
          payloadCompressionId: header.payloadCompressionId,
        });
        this.leafCache.set(target.cacheKey, entries, Math.max(64, entries.length * 40));
        resolved.set(target.cacheKey, entries);
      }),
    );

    return resolved;
  }

  private async resolveKeysToDataSpans(
    opened: OpenedArchive,
    keys: readonly bigint[],
    planOpts: RangePlanOptions,
    meter: CallMeter,
    signal?: AbortSignal,
  ): Promise<Map<bigint, DirectoryEntry | null>> {
    const out = new Map<bigint, DirectoryEntry | null>();
    const rootDir = opened.rootDir!;
    const leafLookups: Array<{ key: bigint; leafPtr: DirectoryEntry }> = [];

    for (const key of keys) {
      if (out.has(key)) continue;
      const hit = lookupDirectory(rootDir, key);
      if (hit === null) {
        out.set(key, null);
      } else if (hit.runLength > 0) {
        out.set(key, hit);
      } else {
        leafLookups.push({ key, leafPtr: hit });
      }
    }

    if (leafLookups.length > 0) {
      const leafMap = await this.resolveLeafDirectories(
        opened.header,
        leafLookups.map((l) => l.leafPtr),
        planOpts,
        meter,
        signal,
      );
      for (const { key, leafPtr } of leafLookups) {
        const cacheKey = `leaf:${leafPtr.offset}:${leafPtr.length}`;
        const leafEntries = leafMap.get(cacheKey);
        const hit = leafEntries ? lookupDirectory(leafEntries, key) : null;
        out.set(key, hit && hit.runLength > 0 ? hit : null);
      }
    }

    return out;
  }

  /** Look up a single `uint64` / H3 hex key and return its payload plus read telemetry. */
  async get(keyInput: KeyInput, options?: ReadCallOptions): Promise<GetResult> {
    const key = parseKey(keyInput);
    const res = await this.getMany([key], options);
    return {
      key,
      value: res.values.get(key) ?? null,
      stats: res.stats,
    };
  }

  /**
   * Look up a batch of keys in minimal HTTP Range requests.
   * Mode 0 answers all keys from the initial single GET; Mode 1 coalesces nearby Hilbert-ordered
   * physical byte spans via `planRanges()` and deduplicates payload decompression.
   */
  async getMany(
    keyInputs: Iterable<KeyInput>,
    options?: ReadCallOptions,
  ): Promise<GetManyResult> {
    const startMs = nowMs();
    const signal = options?.signal;
    const planOpts = this.mergePlanOptions(options);
    const meter: CallMeter = {
      httpRequests: 0,
      bytesFetched: 0,
      usefulBytes: 0,
      cacheHits: 0,
      spansRequested: 0,
    };

    const keys: bigint[] = [];
    const uniqueKeySet = new Set<bigint>();
    for (const rawKey of keyInputs) {
      const k = parseKey(rawKey);
      if (!uniqueKeySet.has(k)) {
        uniqueKeySet.add(k);
        keys.push(k);
      }
    }

    const opened = await this.ensureOpened(meter, signal);
    const { header } = opened;
    const values = new Map<bigint, Uint8Array | null>();

    if (keys.length === 0) {
      return { values, stats: finalizeStats(header.mode, meter, startMs) };
    }

    if (header.mode === MODE_WHOLE) {
      const wholeMap = opened.wholeMap!;
      for (const key of keys) {
        const val = wholeMap.get(key) ?? null;
        values.set(key, val);
        if (val !== null) meter.usefulBytes += val.byteLength;
      }
      return { values, stats: finalizeStats(header.mode, meter, startMs) };
    }

    // Mode 1: resolve every key through Root (and optional Leaf) directory.
    const dataHits = await this.resolveKeysToDataSpans(opened, keys, planOpts, meter, signal);

    // Group present keys by unique on-disk payload span (deduplicates fetches & decompression).
    const spanGroups = new Map<
      string,
      { absOffset: number; length: number; keys: bigint[] }
    >();
    const rawSpansToFetch: RangeSpan[] = [];

    for (const key of keys) {
      const entry = dataHits.get(key) ?? null;
      if (entry === null) {
        values.set(key, null);
        continue;
      }
      if (entry.length === 0) {
        values.set(key, new Uint8Array(0));
        continue;
      }
      const absOffset = header.dataOffset + entry.offset;
      const spanKey = `${absOffset}:${entry.length}`;
      const group = spanGroups.get(spanKey);
      if (group) {
        group.keys.push(key);
      } else {
        spanGroups.set(spanKey, { absOffset, length: entry.length, keys: [key] });
        meter.usefulBytes += entry.length;
        rawSpansToFetch.push({ offset: absOffset, length: entry.length });
      }
    }

    if (rawSpansToFetch.length === 0) {
      return { values, stats: finalizeStats(header.mode, meter, startMs) };
    }

    // Partition spans already resident in initialPrefetch/fullArchive vs needing range fetch.
    const remoteSpans: RangeSpan[] = [];
    for (const span of rawSpansToFetch) {
      const locallyCovered =
        this.fullArchiveBytes !== null ||
        (this.initialPrefetch !== null &&
          span.offset + span.length <= this.initialPrefetch.byteLength);
      if (!locallyCovered) {
        remoteSpans.push(span);
      }
    }

    const planned = remoteSpans.length > 0 ? planRanges(remoteSpans, planOpts) : [];
    meter.spansRequested = planned.length;

    const fetchedBuffers = await Promise.all(
      planned.map(async (span) => {
        const res = await this.fetchRawSpan(
          span.offset,
          span.length,
          header.totalArchiveBytes,
          meter,
          signal,
        );
        return { offset: span.offset, bytes: res.bytes };
      }),
    );

    const extractOnDiskSlice = (absOffset: number, length: number): Uint8Array => {
      if (this.fullArchiveBytes !== null) {
        meter.cacheHits += 1;
        return this.fullArchiveBytes.subarray(absOffset, absOffset + length);
      }
      if (this.initialPrefetch !== null && absOffset + length <= this.initialPrefetch.byteLength) {
        meter.cacheHits += 1;
        return this.initialPrefetch.subarray(absOffset, absOffset + length);
      }
      const holder = fetchedBuffers.find(
        (b) => absOffset >= b.offset && absOffset + length <= b.offset + b.bytes.byteLength,
      );
      if (!holder) {
        throw new InvalidPackError(
          `Missing fetched data span [${absOffset}, ${absOffset + length})`,
        );
      }
      return holder.bytes.subarray(absOffset - holder.offset, absOffset - holder.offset + length);
    };

    await Promise.all(
      Array.from(spanGroups.values()).map(async (group) => {
        const onDisk = extractOnDiskSlice(group.absOffset, group.length);
        const decoded = await decompressBytes(
          onDisk,
          header.payloadCompression,
          this.maxDecompressedBytes,
          this.codecs,
        );
        for (const k of group.keys) {
          values.set(k, decoded);
        }
      }),
    );

    return { values, stats: finalizeStats(header.mode, meter, startMs) };
  }

  /**
   * Stream lookup results incrementally as planned byte ranges complete.
   * Useful for large multi-span queries where callers process entries without holding all payloads at once.
   */
  async *streamMany(
    keyInputs: Iterable<KeyInput>,
    options?: ReadCallOptions,
  ): AsyncGenerator<StreamEntry, void, void> {
    const signal = options?.signal;
    const planOpts = this.mergePlanOptions(options);
    const meter: CallMeter = {
      httpRequests: 0,
      bytesFetched: 0,
      usefulBytes: 0,
      cacheHits: 0,
      spansRequested: 0,
    };

    const keys: bigint[] = [];
    const uniqueKeySet = new Set<bigint>();
    for (const rawKey of keyInputs) {
      const k = parseKey(rawKey);
      if (!uniqueKeySet.has(k)) {
        uniqueKeySet.add(k);
        keys.push(k);
      }
    }

    const opened = await this.ensureOpened(meter, signal);
    const { header } = opened;

    if (header.mode === MODE_WHOLE) {
      const wholeMap = opened.wholeMap!;
      for (const key of keys) {
        yield { key, value: wholeMap.get(key) ?? null };
      }
      return;
    }

    const dataHits = await this.resolveKeysToDataSpans(opened, keys, planOpts, meter, signal);
    const presentGroups = new Map<
      string,
      { absOffset: number; length: number; keys: bigint[] }
    >();

    for (const key of keys) {
      const entry = dataHits.get(key) ?? null;
      if (entry === null) {
        yield { key, value: null };
        continue;
      }
      if (entry.length === 0) {
        yield { key, value: new Uint8Array(0) };
        continue;
      }
      const absOffset = header.dataOffset + entry.offset;
      const spanKey = `${absOffset}:${entry.length}`;
      const group = presentGroups.get(spanKey);
      if (group) {
        group.keys.push(key);
      } else {
        presentGroups.set(spanKey, { absOffset, length: entry.length, keys: [key] });
      }
    }

    const groupsList = Array.from(presentGroups.values());
    if (groupsList.length === 0) return;

    const planned = planRanges(
      groupsList.map((g) => ({ offset: g.absOffset, length: g.length })),
      planOpts,
    );

    for (const span of planned) {
      const spanEnd = span.offset + span.length;
      const raw = await this.fetchRawSpan(
        span.offset,
        span.length,
        header.totalArchiveBytes,
        meter,
        signal,
      );
      const matching = groupsList.filter(
        (g) => g.absOffset >= span.offset && g.absOffset + g.length <= spanEnd,
      );
      for (const group of matching) {
        const onDisk = raw.bytes.subarray(
          group.absOffset - span.offset,
          group.absOffset - span.offset + group.length,
        );
        const decoded = await decompressBytes(
          onDisk,
          header.payloadCompression,
          this.maxDecompressedBytes,
          this.codecs,
        );
        for (const k of group.keys) {
          yield { key: k, value: decoded };
        }
      }
    }
  }

  /**
   * Verify archive structural, CRC32, directory ordering, and optional deep payload integrity.
   */
  async verify(options?: VerifyOptions): Promise<VerifyReport> {
    const deep = options?.deep ?? false;
    const signal = options?.signal;
    const issues: string[] = [];
    const meter: CallMeter = {
      httpRequests: 0,
      bytesFetched: 0,
      usefulBytes: 0,
      cacheHits: 0,
      spansRequested: 0,
    };

    const opened = await this.ensureOpened(meter, signal);
    const { header } = opened;

    // 1. Verify optional metadata section.
    if (header.metadataLength > 0) {
      try {
        await this.getMetadata({ signal });
      } catch (err) {
        issues.push(`Metadata verification failed: ${err instanceof Error ? err.message : String(err)}`);
      }
    }

    const deduplicationRatio =
      header.entryCount > 0 ? 1 - header.uniquePayloadCount / header.entryCount : 0;

    if (header.mode === MODE_WHOLE) {
      const wholeCount = opened.wholeMap?.size ?? 0;
      if (wholeCount !== header.entryCount) {
        issues.push(`Mode 0 entry count mismatch: decoded ${wholeCount}, header ${header.entryCount}`);
      }
      return {
        valid: issues.length === 0,
        header,
        rootEntryCount: wholeCount,
        leafDirectoryCount: 0,
        verifiedEntries: wholeCount,
        deduplicationRatio,
        issues,
      };
    }

    // 2. Verify Mode 1 root & leaf directories.
    const rootDir = opened.rootDir!;
    let leafDirectoryCount = 0;
    let verifiedEntries = 0;
    const uniqueSpans = new Map<string, RangeSpan>();

    const recordDataEntry = (entry: DirectoryEntry): void => {
      verifiedEntries += entry.runLength;
      if (entry.length > 0) {
        const key = `${entry.offset}:${entry.length}`;
        if (!uniqueSpans.has(key)) {
          uniqueSpans.set(key, { offset: header.dataOffset + entry.offset, length: entry.length });
        }
      }
    };

    for (let i = 0; i < rootDir.length; i += 1) {
      const entry = rootDir[i]!;
      if (entry.runLength > 0) {
        recordDataEntry(entry);
        continue;
      }

      leafDirectoryCount += 1;
      try {
        const rawLeaf = await this.fetchRawSpan(
          header.leafDirsOffset + entry.offset,
          entry.length,
          header.totalArchiveBytes,
          meter,
          signal,
        );
        const decLeaf = await decompressBytes(
          rawLeaf.bytes,
          header.internalCompression,
          this.maxDecompressedBytes,
          this.codecs,
        );
        const leafEntries = decodeDirectory(decLeaf, {
          allowLeafPointers: false,
          leafDirsLength: header.leafDirsLength,
          dataLength: header.dataLength,
          payloadCompressionId: header.payloadCompressionId,
        });
        if (leafEntries.length === 0) {
          issues.push(`Leaf directory ${i} is empty`);
          continue;
        }
        if (leafEntries[0]!.key !== entry.key) {
          issues.push(
            `Leaf directory ${i} first key 0x${leafEntries[0]!.key.toString(16)} != root key 0x${entry.key.toString(16)}`,
          );
        }
        if (i + 1 < rootDir.length) {
          const lastLeaf = leafEntries[leafEntries.length - 1]!;
          const maxLeafKey = lastLeaf.key + BigInt(lastLeaf.runLength) - 1n;
          const nextRootKey = rootDir[i + 1]!.key;
          if (maxLeafKey >= nextRootKey) {
            issues.push(`Leaf directory ${i} key range overlaps next root directory key`);
          }
        }
        for (const le of leafEntries) {
          recordDataEntry(le);
        }
      } catch (err) {
        issues.push(
          `Leaf directory ${i} failed validation: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }

    if (verifiedEntries !== header.entryCount) {
      issues.push(
        `Total indexed entries (${verifiedEntries}) does not match header entryCount (${header.entryCount})`,
      );
    }

    // 3. Optional deep check: decompress every unique payload blob in the Data Section.
    if (deep && uniqueSpans.size > 0) {
      const spans = Array.from(uniqueSpans.values());
      const planned = planRanges(spans, {
        maxGapBytes: 64 * 1024,
        maxRequests: Math.max(1, Math.ceil(spans.length / 64)),
        maxSpanBytes: 8 * 1024 * 1024,
      });

      for (const batchSpan of planned) {
        try {
          const rawBatch = await this.fetchRawSpan(
            batchSpan.offset,
            batchSpan.length,
            header.totalArchiveBytes,
            meter,
            signal,
          );
          const matching = spans.filter(
            (s) =>
              s.offset >= batchSpan.offset &&
              s.offset + s.length <= batchSpan.offset + batchSpan.length,
          );
          for (const s of matching) {
            const slice = rawBatch.bytes.subarray(
              s.offset - batchSpan.offset,
              s.offset - batchSpan.offset + s.length,
            );
            await decompressBytes(
              slice,
              header.payloadCompression,
              this.maxDecompressedBytes,
              this.codecs,
            );
          }
        } catch (err) {
          issues.push(
            `Deep payload check failed at offset ${batchSpan.offset}: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
      }
    }

    return {
      valid: issues.length === 0,
      header,
      rootEntryCount: rootDir.length,
      leafDirectoryCount,
      verifiedEntries,
      deduplicationRatio,
      issues,
    };
  }
}
