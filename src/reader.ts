import { SharedPromiseCache, type ByteLruCache } from "./cache.js";
import { decompressBytes } from "./compression.js";
import { crc32 } from "./crc32.js";
import {
  decodeDirectory,
  decodeWholeBody,
  findDirectoryRange,
  lookupDirectory,
} from "./directory.js";
import { HexPackError, InvalidPackError, NetworkError, StalePackError } from "./errors.js";
import { decodeHeader } from "./header.js";
import { MAX_UINT64, parseKey } from "./keys.js";
import { planRanges } from "./planner.js";
import { blobSource, bufferSource, fetchSource, r2Source } from "./sources.js";
import {
  DEFAULT_CACHE_MAX_BYTES,
  DEFAULT_MAX_DECOMPRESSED_BYTES,
  DEFAULT_PREFETCH_BYTES,
  HEADER_BYTES,
  MODE_WHOLE,
  type ByteSource,
  type CompressionCodecRegistry,
  type DirectoryEntry,
  type EntryLocation,
  type EtagValidationMode,
  type FetchSourceOptions,
  type GetManyResult,
  type GetRangeResult,
  type GetResult,
  type GetSliceManyResult,
  type GetSliceResult,
  type HasManyResult,
  type HexPackHeader,
  type HexPackReaderOptions,
  type KeyInput,
  type KeyRangeOptions,
  type KeyValueEntry,
  type LocateManyResult,
  type LocateResult,
  type R2BucketLike,
  type R2SourceOptions,
  type RangePlanOptions,
  type RangeSpan,
  type ReadCallOptions,
  type ReadStats,
  type SliceEntry,
  type SliceRequest,
  type StreamEntry,
  type VerifyOptions,
  type VerifyReport,
} from "./types.js";

const TEXT_DECODER = new TextDecoder();

interface OpenedArchive {
  readonly header: HexPackHeader;
  readonly rootDir: readonly DirectoryEntry[] | null;
  readonly wholeMap: ReadonlyMap<bigint, Uint8Array> | null;
  readonly etag: string | undefined;
  readonly version: string;
}

function archiveVersionTag(header: HexPackHeader, etag: string | undefined): string {
  return `${etag ?? ""}\0${header.totalArchiveBytes}:${header.rootDirCrc32.toString(16)}`;
}

interface CachedPrefixBuffer {
  readonly bytes: Uint8Array;
  readonly etag: string | undefined;
  readonly fullArchive: boolean;
}

function normalizeKeyRangeBounds(
  minKeyInput: KeyInput,
  maxKeyInput: KeyInput,
  options?: KeyRangeOptions,
): { readonly lo: bigint; readonly hi: bigint; readonly limit: number } | null {
  const minRaw = parseKey(minKeyInput);
  const maxRaw = parseKey(maxKeyInput);
  const limit = options?.limit ?? Number.POSITIVE_INFINITY;
  if (
    limit !== Number.POSITIVE_INFINITY &&
    (!Number.isSafeInteger(limit) || limit < 0)
  ) {
    throw new HexPackError(
      "INVALID_ARGUMENT",
      `limit must be a non-negative safe integer or Infinity, got ${limit}`,
    );
  }
  const includeMin = options?.includeMin ?? true;
  const includeMax = options?.includeMax ?? true;
  if (!includeMin && minRaw === MAX_UINT64) return null;
  if (!includeMax && maxRaw === 0n) return null;
  const lo = includeMin ? minRaw : minRaw + 1n;
  const hi = includeMax ? maxRaw : maxRaw - 1n;
  if (lo > hi || limit === 0) return null;
  return { lo, hi, limit };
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
 * Supports singleflight in-flight deduplication (`SharedPromiseCache`), optional external
 * pure-data `HexPackCache` for request-isolated edge runtimes, `200 OK` full-archive fallback,
 * `ETag` / `412` / `416` consistency verification, multi-span range coalescing, and streaming
 * decompression-bomb protection.
 */
export class HexPackReader {
  private readonly source: ByteSource;
  private readonly prefetchBytes: number;
  private readonly maxDecompressedBytes: number;
  private readonly etagValidation: EtagValidationMode;
  private readonly conditionalRequests: boolean;
  private readonly cachePrefixEnabled: boolean;
  private readonly retryOnStale: boolean;
  private readonly onStale: ((error: unknown) => void | Promise<void>) | undefined;
  private readonly defaultRangePlan: RangePlanOptions | undefined;
  private readonly codecs: CompressionCodecRegistry | undefined;
  private readonly cachePrefix: string;

  private readonly openCache: SharedPromiseCache<OpenedArchive>;
  private readonly leafCache: SharedPromiseCache<readonly DirectoryEntry[]>;
  private readonly externalPrefixStore: ByteLruCache<CachedPrefixBuffer> | null;

  private etag: string | undefined;
  private activeVersion: string | null = null;
  private fullArchiveBytes: Uint8Array | null = null;
  private initialPrefetch: Uint8Array | null = null;
  private rawMetadataLoaded = false;
  private cachedRawMetadata: Uint8Array | null = null;

  constructor(source: ByteSource, options?: HexPackReaderOptions) {
    this.source = source;
    this.prefetchBytes = options?.prefetchBytes ?? DEFAULT_PREFETCH_BYTES;
    this.maxDecompressedBytes = options?.maxDecompressedBytes ?? DEFAULT_MAX_DECOMPRESSED_BYTES;
    this.etagValidation = options?.etagValidation ?? "strict";
    this.conditionalRequests = options?.conditionalRequests ?? false;
    this.cachePrefixEnabled = options?.cachePrefix ?? false;
    this.retryOnStale = options?.retryOnStale ?? false;
    this.onStale = options?.onStale;
    this.defaultRangePlan = options?.rangePlan;
    this.codecs = options?.codecs;
    this.cachePrefix = `${options?.cacheKey ?? "default"}\0`;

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

    const deduplicateInFlight = options?.deduplicateInFlight ?? true;
    const externalStore = options?.cache?.store;

    if (externalStore) {
      this.openCache = new SharedPromiseCache<OpenedArchive>(
        externalStore as unknown as ByteLruCache<OpenedArchive>,
        deduplicateInFlight,
      );
      this.leafCache = new SharedPromiseCache<readonly DirectoryEntry[]>(
        externalStore as unknown as ByteLruCache<readonly DirectoryEntry[]>,
        deduplicateInFlight,
      );
      this.externalPrefixStore = this.cachePrefixEnabled
        ? (externalStore as unknown as ByteLruCache<CachedPrefixBuffer>)
        : null;
    } else {
      const cacheMaxBytes = options?.cacheMaxBytes ?? DEFAULT_CACHE_MAX_BYTES;
      this.openCache = new SharedPromiseCache<OpenedArchive>(
        Number.MAX_SAFE_INTEGER,
        deduplicateInFlight,
      );
      this.leafCache = new SharedPromiseCache<readonly DirectoryEntry[]>(
        cacheMaxBytes,
        deduplicateInFlight,
      );
      this.externalPrefixStore = null;
    }
  }

  static fromSource(source: ByteSource, options?: HexPackReaderOptions): HexPackReader {
    return new HexPackReader(source, options);
  }

  static fromUrl(
    url: string | URL,
    options?: HexPackReaderOptions & FetchSourceOptions,
  ): HexPackReader {
    const urlStr = typeof url === "string" ? url : url.toString();
    const fetchOpts: FetchSourceOptions = {
      fetch: options?.fetch,
      headers: options?.headers,
      credentials: options?.credentials,
      conditionalRequests: options?.conditionalRequests,
    };
    return new HexPackReader(fetchSource(urlStr, fetchOpts), {
      ...options,
      cacheKey: options?.cacheKey ?? urlStr,
    });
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

  /** Construct a reader directly over a Cloudflare R2 bucket binding + object key. */
  static fromR2(
    bucket: R2BucketLike,
    key: string,
    options?: HexPackReaderOptions & R2SourceOptions,
  ): HexPackReader {
    return new HexPackReader(
      r2Source(bucket, key, { conditionalRequests: options?.conditionalRequests }),
      {
        ...options,
        cacheKey: options?.cacheKey ?? key,
      },
    );
  }

  /** Clear cached state for this archive (useful after a `StalePackError` to reload). */
  reset(): void {
    this.openCache.deletePrefix(this.cachePrefix);
    this.leafCache.deletePrefix(this.cachePrefix);
    this.externalPrefixStore?.deletePrefix(this.cachePrefix);
    this.etag = undefined;
    this.activeVersion = null;
    this.fullArchiveBytes = null;
    this.initialPrefetch = null;
    this.rawMetadataLoaded = false;
    this.cachedRawMetadata = null;
  }

  /**
   * Version-isolated stale reset: evicts only the stale archive version from shared caches
   * so a concurrent reader that already reloaded a newer version keeps its warm entries intact.
   */
  private resetStaleVersion(): void {
    const staleVersion = this.activeVersion;
    if (staleVersion !== null) {
      this.openCache.deleteIf(this.openCacheKey(), (opened) => opened.version === staleVersion);
      this.leafCache.deletePrefix(`${this.cachePrefix}leaf:${staleVersion}:`);
      this.externalPrefixStore?.delete(this.prefixCacheKey(staleVersion));
    } else {
      this.openCache.delete(this.openCacheKey());
    }
    this.etag = undefined;
    this.activeVersion = null;
    this.fullArchiveBytes = null;
    this.initialPrefetch = null;
    this.rawMetadataLoaded = false;
    this.cachedRawMetadata = null;
  }

  get currentEtag(): string | undefined {
    return this.etag;
  }

  private openCacheKey(): string {
    return `${this.cachePrefix}open`;
  }

  private prefixCacheKey(version: string): string {
    return `${this.cachePrefix}prefix:${version}`;
  }

  private leafCacheKey(version: string, offset: number, length: number): string {
    return `${this.cachePrefix}leaf:${version}:${offset}:${length}`;
  }

  private async runWithStaleRetry<T>(
    signal: AbortSignal | undefined,
    op: (bypassCache: boolean) => Promise<T>,
  ): Promise<T> {
    try {
      return await op(false);
    } catch (err) {
      if (!this.retryOnStale || !(err instanceof StalePackError)) {
        throw err;
      }
      if (signal?.aborted) {
        throw signal.reason instanceof Error
          ? signal.reason
          : new Error("The operation was aborted");
      }
      this.resetStaleVersion();
      if (this.onStale) {
        await this.onStale(err);
      }
      if (signal?.aborted) {
        throw signal.reason instanceof Error
          ? signal.reason
          : new Error("The operation was aborted");
      }
      return await op(true);
    }
  }

  private isLocallyCovered(offset: number, length: number): boolean {
    return (
      this.fullArchiveBytes !== null ||
      (this.initialPrefetch !== null && offset + length <= this.initialPrefetch.byteLength)
    );
  }

  private checkEtagPair(expectedEtag: string | undefined, responseEtag: string | undefined): string | undefined {
    if (expectedEtag === undefined) {
      return responseEtag;
    }
    if (
      this.etagValidation === "strict" &&
      responseEtag !== undefined &&
      responseEtag !== expectedEtag
    ) {
      throw new StalePackError(
        `Archive ETag changed mid-read (expected ${expectedEtag}, got ${responseEtag})`,
        expectedEtag,
        responseEtag,
      );
    }
    return expectedEtag;
  }

  private verifyEtag(responseEtag: string | undefined): void {
    this.etag = this.checkEtagPair(this.etag, responseEtag);
  }

  private async fetchRawSpan(
    offset: number,
    length: number,
    expectedArchiveSize: number | null,
    meter: CallMeter,
    signal?: AbortSignal,
    bypassCache?: boolean,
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
        ...(bypassCache ? { bypassCache: true } : {}),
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
      this.fullArchiveBytes = res.bytes;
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
    bypassCache?: boolean,
  ): Promise<OpenedArchive> {
    const cacheKey = this.openCacheKey();

    let bootHttpRequests = 0;
    let bootBytesFetched = 0;

    const { value, fromCache } = await this.openCache.getOrLoad(
      cacheKey,
      async (internalSignal) => {
        // Keep all boot state strictly local so any transient failure leaves `this.*` unpoisoned.
        let localRequests = 0;
        let localBytesFetched = 0;
        let localEtag: string | undefined;
        let localFull: Uint8Array | null = null;
        let localPrefetch: Uint8Array | null = null;

        // GET #1: prefix read [0, prefetchBytes).
        const first = await this.source.read(0, this.prefetchBytes, {
          signal: internalSignal,
          ...(bypassCache ? { bypassCache: true } : {}),
        });
        localEtag = this.checkEtagPair(localEtag, first.etag);
        localRequests += 1;
        localBytesFetched += first.bytes.byteLength;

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
          localFull =
            first.bytes.byteLength === header.totalArchiveBytes
              ? first.bytes
              : first.bytes.subarray(0, header.totalArchiveBytes);
        } else {
          localPrefetch = first.bytes;
        }

        // Obtain Root Directory (Mode 1) or Whole Body (Mode 0) using local boot state only.
        let rootBytes: Uint8Array;
        const rootEnd = header.rootDirOffset + header.rootDirLength;
        if (localFull !== null) {
          rootBytes = localFull.subarray(header.rootDirOffset, rootEnd);
        } else if (localPrefetch !== null && rootEnd <= localPrefetch.byteLength) {
          rootBytes = localPrefetch.subarray(header.rootDirOffset, rootEnd);
        } else {
          let more;
          try {
            more = await this.source.read(header.rootDirOffset, header.rootDirLength, {
              signal: internalSignal,
              ifMatch: this.conditionalRequests ? localEtag : undefined,
              ...(bypassCache ? { bypassCache: true } : {}),
            });
          } catch (err) {
            if (err instanceof NetworkError && err.status === 416) {
              throw new StalePackError(
                `Remote archive shrank or changed mid-read (HTTP 416 fetching root directory)`,
                localEtag,
              );
            }
            throw err;
          }
          localEtag = this.checkEtagPair(localEtag, more.etag);
          localRequests += 1;
          localBytesFetched += more.bytes.byteLength;

          if (more.fullArchive) {
            if (more.bytes.byteLength !== header.totalArchiveBytes) {
              throw new InvalidPackError(
                `Archive total size (${more.bytes.byteLength}) does not match header (${header.totalArchiveBytes})`,
              );
            }
            localFull = more.bytes;
            rootBytes = localFull.subarray(header.rootDirOffset, rootEnd);
          } else {
            if (
              more.totalLength !== undefined &&
              more.totalLength !== header.totalArchiveBytes
            ) {
              throw new InvalidPackError(
                `Source totalLength (${more.totalLength}) disagrees with header (${header.totalArchiveBytes})`,
              );
            }
            if (more.bytes.byteLength < header.rootDirLength) {
              throw new InvalidPackError(
                `Short read for root directory: got ${more.bytes.byteLength} of ${header.rootDirLength} bytes`,
              );
            }
            rootBytes = more.bytes.subarray(0, header.rootDirLength);
          }
        }

        const actualRootCrc = crc32(rootBytes);
        if (actualRootCrc !== header.rootDirCrc32) {
          throw new InvalidPackError(
            `Root directory / body CRC32 mismatch (expected 0x${header.rootDirCrc32.toString(16)}, got 0x${actualRootCrc.toString(16)})`,
          );
        }

        const decompressedRoot = await decompressBytes(
          rootBytes,
          header.internalCompression,
          this.maxDecompressedBytes,
          this.codecs,
        );

        let opened: OpenedArchive;
        const version = archiveVersionTag(header, localEtag);
        if (header.mode === MODE_WHOLE) {
          const wholeMap = decodeWholeBody(decompressedRoot, header);
          opened = { header, rootDir: null, wholeMap, etag: localEtag, version };
        } else {
          const rootDir = decodeDirectory(decompressedRoot, {
            allowLeafPointers: header.hasLeafDirs,
            leafDirsLength: header.leafDirsLength,
            dataLength: header.dataLength,
            payloadCompressionId: header.payloadCompressionId,
          });
          opened = { header, rootDir, wholeMap: null, etag: localEtag, version };
        }

        // Atomic commit ONLY after full validation & decode succeeded.
        this.etag = localEtag;
        this.activeVersion = version;
        this.fullArchiveBytes = localFull;
        this.initialPrefetch = localPrefetch;
        bootHttpRequests = localRequests;
        bootBytesFetched = localBytesFetched;

        if (this.externalPrefixStore) {
          const prefixBytes = localFull ?? localPrefetch;
          if (prefixBytes !== null) {
            this.externalPrefixStore.set(
              this.prefixCacheKey(version),
              { bytes: prefixBytes, etag: localEtag, fullArchive: localFull !== null },
              prefixBytes.byteLength,
            );
          }
        }

        const cacheCost =
          header.mode === MODE_WHOLE
            ? Math.max(128, decompressedRoot.byteLength)
            : Math.max(128, (opened.rootDir?.length ?? 0) * 40 + HEADER_BYTES);
        return { value: opened, bytes: cacheCost };
      },
      signal,
    );

    if (this.etag !== undefined && value.etag !== undefined) {
      this.verifyEtag(value.etag);
    } else if (this.etag === undefined && value.etag !== undefined) {
      this.etag = value.etag;
    }
    this.activeVersion = value.version;

    if (fromCache) {
      meter.cacheHits += 1;
      // Restore cached [0, P) prefix buffer onto fresh per-request readers when `cachePrefix: true`.
      if (
        this.externalPrefixStore &&
        this.fullArchiveBytes === null &&
        this.initialPrefetch === null
      ) {
        const cachedPrefix = this.externalPrefixStore.get(this.prefixCacheKey(value.version));
        if (cachedPrefix) {
          const etagMatches =
            this.etagValidation === "ignore" ||
            cachedPrefix.etag === undefined ||
            value.etag === undefined ||
            cachedPrefix.etag === value.etag;
          if (etagMatches) {
            if (cachedPrefix.fullArchive) {
              this.fullArchiveBytes = cachedPrefix.bytes;
            } else {
              this.initialPrefetch = cachedPrefix.bytes;
            }
          }
        }
      }
    } else {
      meter.httpRequests += bootHttpRequests;
      meter.bytesFetched += bootBytesFetched;
    }
    return value;
  }

  /** Fetch and validate the 96-byte HPK1 archive header (plus root directory / whole body). */
  async getHeader(options?: { readonly signal?: AbortSignal | undefined }): Promise<HexPackHeader> {
    return this.runWithStaleRetry(options?.signal, async (bypassCache) => {
      const meter: CallMeter = {
        httpRequests: 0,
        bytesFetched: 0,
        usefulBytes: 0,
        cacheHits: 0,
        spansRequested: 0,
      };
      const opened = await this.ensureOpened(meter, options?.signal, bypassCache);
      return opened.header;
    });
  }

  /**
   * Read, CRC32-verify, and decompress the raw optional metadata section as bytes
   * (returns `null` if archive has no metadata). Works for both JSON and custom binary metadata.
   */
  async getRawMetadata(options?: {
    readonly signal?: AbortSignal | undefined;
  }): Promise<Uint8Array | null> {
    return this.runWithStaleRetry(options?.signal, async (bypassCache) => {
      const meter: CallMeter = {
        httpRequests: 0,
        bytesFetched: 0,
        usefulBytes: 0,
        cacheHits: 0,
        spansRequested: 0,
      };
      const opened = await this.ensureOpened(meter, options?.signal, bypassCache);
      if (this.rawMetadataLoaded) {
        return this.cachedRawMetadata ? this.cachedRawMetadata.slice() : null;
      }
      const { header } = opened;
      if (header.metadataLength === 0) {
        this.rawMetadataLoaded = true;
        this.cachedRawMetadata = null;
        return null;
      }
      const rawMeta = await this.fetchRawSpan(
        header.metadataOffset,
        header.metadataLength,
        header.totalArchiveBytes,
        meter,
        options?.signal,
        bypassCache,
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
      this.rawMetadataLoaded = true;
      this.cachedRawMetadata = decompressed;
      return decompressed.slice();
    });
  }

  /** Read and parse the optional UTF-8 JSON metadata section (returns `null` if archive has no metadata). */
  async getMetadata<T = unknown>(options?: {
    readonly signal?: AbortSignal | undefined;
  }): Promise<T | null> {
    const raw = await this.getRawMetadata(options);
    if (raw === null) return null;
    try {
      return JSON.parse(TEXT_DECODER.decode(raw)) as T;
    } catch (err) {
      throw new InvalidPackError(
        `Invalid UTF-8 JSON metadata: ${err instanceof Error ? err.message : String(err)}`,
        { cause: err },
      );
    }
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
    version: string,
    leafPointers: readonly DirectoryEntry[],
    planOpts: RangePlanOptions,
    meter: CallMeter,
    signal?: AbortSignal,
    bypassCache?: boolean,
  ): Promise<Map<string, readonly DirectoryEntry[]>> {
    const resolved = new Map<string, readonly DirectoryEntry[]>();
    if (leafPointers.length === 0) return resolved;

    // Single leaf pointer: go straight through SharedPromiseCache so cache telemetry counts
    // strictly one hit or miss and singleflight deduplicates concurrent callers when enabled.
    if (leafPointers.length === 1) {
      const ptr = leafPointers[0]!;
      const cacheKey = this.leafCacheKey(version, ptr.offset, ptr.length);
      const absOffset = header.leafDirsOffset + ptr.offset;
      let leafReqs = 0;
      let leafBytes = 0;
      const { value, fromCache } = await this.leafCache.getOrLoad(
        cacheKey,
        async (internalSignal) => {
          const leafMeter: CallMeter = {
            httpRequests: 0,
            bytesFetched: 0,
            usefulBytes: 0,
            cacheHits: 0,
            spansRequested: 0,
          };
          const raw = await this.fetchRawSpan(
            absOffset,
            ptr.length,
            header.totalArchiveBytes,
            leafMeter,
            internalSignal,
            bypassCache,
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
      resolved.set(cacheKey, value);
      return resolved;
    }

    const uncached: Array<{ cacheKey: string; absOffset: number; length: number }> = [];
    const seen = new Set<string>();

    for (const ptr of leafPointers) {
      const cacheKey = this.leafCacheKey(version, ptr.offset, ptr.length);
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

    const decodeAndCacheLeaf = async (
      cacheKey: string,
      rawBytes: Uint8Array,
    ): Promise<readonly DirectoryEntry[]> => {
      const decompressed = await decompressBytes(
        rawBytes,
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
      this.leafCache.set(cacheKey, entries, Math.max(64, entries.length * 40));
      resolved.set(cacheKey, entries);
      return entries;
    };

    // Multiple leaf pointers: separate locally-prefetched vs remote before planRanges().
    const localTargets: typeof uncached = [];
    const remoteTargets: typeof uncached = [];
    for (const target of uncached) {
      if (this.isLocallyCovered(target.absOffset, target.length)) {
        localTargets.push(target);
      } else {
        remoteTargets.push(target);
      }
    }

    await Promise.all(
      localTargets.map(async (target) => {
        const raw = await this.fetchRawSpan(
          target.absOffset,
          target.length,
          header.totalArchiveBytes,
          meter,
          signal,
          bypassCache,
        );
        await decodeAndCacheLeaf(target.cacheKey, raw.bytes);
      }),
    );

    if (remoteTargets.length === 0) return resolved;

    const planned = planRanges(
      remoteTargets.map((u) => ({ offset: u.absOffset, length: u.length })),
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
          bypassCache,
        );
        return { offset: span.offset, bytes: res.bytes };
      }),
    );

    await Promise.all(
      remoteTargets.map(async (target) => {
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
        await decodeAndCacheLeaf(target.cacheKey, slice);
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
    bypassCache?: boolean,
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
        opened.version,
        leafLookups.map((l) => l.leafPtr),
        planOpts,
        meter,
        signal,
        bypassCache,
      );
      for (const { key, leafPtr } of leafLookups) {
        const cacheKey = this.leafCacheKey(opened.version, leafPtr.offset, leafPtr.length);
        const leafEntries = leafMap.get(cacheKey);
        const hit = leafEntries ? lookupDirectory(leafEntries, key) : null;
        out.set(key, hit && hit.runLength > 0 ? hit : null);
      }
    }

    return out;
  }

  /**
   * Test whether a single `uint64` / H3 key exists in the archive without fetching or
   * decompressing any Data Section payload bytes.
   */
  async has(keyInput: KeyInput, options?: ReadCallOptions): Promise<boolean> {
    const key = parseKey(keyInput);
    const res = await this.hasMany([key], options);
    return res.present.get(key) === true;
  }

  /**
   * Batch existence check over Root/Leaf directories only (`0` Data Section bytes fetched,
   * `0` payload decompressions).
   */
  async hasMany(
    keyInputs: Iterable<KeyInput>,
    options?: ReadCallOptions,
  ): Promise<HasManyResult> {
    const startMs = nowMs();
    const signal = options?.signal;
    const planOpts = this.mergePlanOptions(options);

    const keys: bigint[] = [];
    const uniqueKeySet = new Set<bigint>();
    for (const rawKey of keyInputs) {
      const k = parseKey(rawKey);
      if (!uniqueKeySet.has(k)) {
        uniqueKeySet.add(k);
        keys.push(k);
      }
    }

    return this.runWithStaleRetry(signal, async (bypassCache) => {
      const meter: CallMeter = {
        httpRequests: 0,
        bytesFetched: 0,
        usefulBytes: 0,
        cacheHits: 0,
        spansRequested: 0,
      };
      const opened = await this.ensureOpened(meter, signal, bypassCache);
      const { header } = opened;
      const present = new Map<bigint, boolean>();

      if (keys.length === 0) {
        return { present, stats: finalizeStats(header.mode, meter, startMs) };
      }

      if (header.mode === MODE_WHOLE) {
        const wholeMap = opened.wholeMap!;
        for (const key of keys) {
          present.set(key, wholeMap.has(key));
        }
        return { present, stats: finalizeStats(header.mode, meter, startMs) };
      }

      const hits = await this.resolveKeysToDataSpans(opened, keys, planOpts, meter, signal, bypassCache);
      for (const key of keys) {
        present.set(key, (hits.get(key) ?? null) !== null);
      }
      return { present, stats: finalizeStats(header.mode, meter, startMs) };
    });
  }

  /**
   * Resolve a single key's physical archive byte span (`offset`, `length`, `payloadCompression`,
   * `etag`) using Root/Leaf directories only (`0` Data Section bytes fetched, `0` payload
   * decompressions). Useful for issuing nested sub-range reads inside large uncompressed entries.
   */
  async locate(keyInput: KeyInput, options?: ReadCallOptions): Promise<LocateResult> {
    const key = parseKey(keyInput);
    const res = await this.locateMany([key], options);
    return {
      key,
      location: res.locations.get(key) ?? null,
      stats: res.stats,
    };
  }

  /**
   * Batch physical byte-span lookup over Root/Leaf directories only (`0` Data Section bytes
   * fetched, `0` payload decompressions). Mode 1 returns exact absolute `[offset, offset + length)`
   * archive byte coordinates; Mode 0 returns `offset: null` with the entry's raw byte length.
   */
  async locateMany(
    keyInputs: Iterable<KeyInput>,
    options?: ReadCallOptions,
  ): Promise<LocateManyResult> {
    const startMs = nowMs();
    const signal = options?.signal;
    const planOpts = this.mergePlanOptions(options);

    const keys: bigint[] = [];
    const uniqueKeySet = new Set<bigint>();
    for (const rawKey of keyInputs) {
      const k = parseKey(rawKey);
      if (!uniqueKeySet.has(k)) {
        uniqueKeySet.add(k);
        keys.push(k);
      }
    }

    return this.runWithStaleRetry(signal, async (bypassCache) => {
      const meter: CallMeter = {
        httpRequests: 0,
        bytesFetched: 0,
        usefulBytes: 0,
        cacheHits: 0,
        spansRequested: 0,
      };
      const opened = await this.ensureOpened(meter, signal, bypassCache);
      const { header } = opened;
      const locations = new Map<bigint, EntryLocation | null>();

      if (keys.length === 0) {
        return { locations, stats: finalizeStats(header.mode, meter, startMs) };
      }

      if (header.mode === MODE_WHOLE) {
        const wholeMap = opened.wholeMap!;
        const etag = this.etag ?? opened.etag;
        for (const key of keys) {
          const val = wholeMap.get(key);
          if (val !== undefined) {
            locations.set(key, {
              offset: null,
              length: val.byteLength,
              payloadCompression: header.payloadCompression,
              ...(etag !== undefined ? { etag } : {}),
            });
          } else {
            locations.set(key, null);
          }
        }
        return { locations, stats: finalizeStats(header.mode, meter, startMs) };
      }

      const hits = await this.resolveKeysToDataSpans(opened, keys, planOpts, meter, signal, bypassCache);
      const etag = this.etag ?? opened.etag;
      for (const key of keys) {
        const entry = hits.get(key) ?? null;
        if (entry === null) {
          locations.set(key, null);
        } else {
          locations.set(key, {
            offset: header.dataOffset + entry.offset,
            length: entry.length,
            payloadCompression: header.payloadCompression,
            ...(etag !== undefined ? { etag } : {}),
          });
        }
      }
      return { locations, stats: finalizeStats(header.mode, meter, startMs) };
    });
  }

  /**
   * Enumerate all keys in the archive in strictly ascending `uint64` order using Root/Leaf
   * directories only (`0` Data Section bytes fetched, `0` payload decompressions).
   */
  async *keys(options?: ReadCallOptions): AsyncGenerator<bigint, void, void> {
    const signal = options?.signal;
    const planOpts = this.mergePlanOptions(options);
    let yielded = 0;

    const runPass = async function* (
      reader: HexPackReader,
      bypassCache: boolean,
    ): AsyncGenerator<bigint, void, void> {
      const meter: CallMeter = {
        httpRequests: 0,
        bytesFetched: 0,
        usefulBytes: 0,
        cacheHits: 0,
        spansRequested: 0,
      };

      const opened = await reader.ensureOpened(meter, signal, bypassCache);
      const { header } = opened;

      if (header.mode === MODE_WHOLE) {
        for (const key of opened.wholeMap!.keys()) {
          if (signal?.aborted) {
            throw signal.reason instanceof Error
              ? signal.reason
              : new Error("The operation was aborted");
          }
          yield key;
          yielded += 1;
        }
        return;
      }

      const LEAF_BATCH_SIZE = 16;
      const rootDir = opened.rootDir!;
      let pendingLeaves: DirectoryEntry[] = [];

      const flushLeaves = async function* (
        batch: readonly DirectoryEntry[],
      ): AsyncGenerator<bigint, void, void> {
        if (batch.length === 0) return;
        if (signal?.aborted) {
          throw signal.reason instanceof Error
            ? signal.reason
            : new Error("The operation was aborted");
        }
        const leafMap = await reader.resolveLeafDirectories(
          header,
          opened.version,
          batch,
          planOpts,
          meter,
          signal,
          bypassCache,
        );
        for (const ptr of batch) {
          const cacheKey = reader.leafCacheKey(opened.version, ptr.offset, ptr.length);
          const leafEntries = leafMap.get(cacheKey);
          if (!leafEntries) continue;
          for (const le of leafEntries) {
            for (let r = 0; r < le.runLength; r += 1) {
              yield le.key + BigInt(r);
              yielded += 1;
            }
          }
        }
      };

      for (const entry of rootDir) {
        if (entry.runLength === 0) {
          pendingLeaves.push(entry);
          if (pendingLeaves.length >= LEAF_BATCH_SIZE) {
            yield* flushLeaves(pendingLeaves);
            pendingLeaves = [];
          }
        } else {
          if (pendingLeaves.length > 0) {
            yield* flushLeaves(pendingLeaves);
            pendingLeaves = [];
          }
          if (signal?.aborted) {
            throw signal.reason instanceof Error
              ? signal.reason
              : new Error("The operation was aborted");
          }
          for (let r = 0; r < entry.runLength; r += 1) {
            yield entry.key + BigInt(r);
            yielded += 1;
          }
        }
      }

      if (pendingLeaves.length > 0) {
        yield* flushLeaves(pendingLeaves);
      }
    };

    try {
      yield* runPass(this, false);
    } catch (err) {
      if (!this.retryOnStale || !(err instanceof StalePackError) || yielded > 0) {
        throw err;
      }
      if (signal?.aborted) {
        throw signal.reason instanceof Error
          ? signal.reason
          : new Error("The operation was aborted");
      }
      this.resetStaleVersion();
      if (this.onStale) {
        await this.onStale(err);
      }
      if (signal?.aborted) {
        throw signal.reason instanceof Error
          ? signal.reason
          : new Error("The operation was aborted");
      }
      yield* runPass(this, true);
    }
  }

  /**
   * Enumerate keys within `[minKey, maxKey]` in strictly ascending `uint64` order using
   * `O(log N)` Root/Leaf directory binary search (`0` Data Section bytes fetched and `0`
   * out-of-range Leaf Directory reads).
   */
  async *keysInRange(
    minKeyInput: KeyInput,
    maxKeyInput: KeyInput,
    options?: KeyRangeOptions,
  ): AsyncGenerator<bigint, void, void> {
    const bounds = normalizeKeyRangeBounds(minKeyInput, maxKeyInput, options);
    if (bounds === null) return;
    const { lo, hi, limit } = bounds;
    const signal = options?.signal;
    const planOpts = this.mergePlanOptions(options);

    let yielded = 0;

    const runPass = async function* (
      reader: HexPackReader,
      bypassCache: boolean,
    ): AsyncGenerator<bigint, void, void> {
      const meter: CallMeter = {
        httpRequests: 0,
        bytesFetched: 0,
        usefulBytes: 0,
        cacheHits: 0,
        spansRequested: 0,
      };
      const opened = await reader.ensureOpened(meter, signal, bypassCache);
      const { header } = opened;

      if (header.mode === MODE_WHOLE) {
        for (const key of opened.wholeMap!.keys()) {
          if (signal?.aborted) {
            throw signal.reason instanceof Error
              ? signal.reason
              : new Error("The operation was aborted");
          }
          if (key < lo) continue;
          if (key > hi) break;
          yield key;
          yielded += 1;
          if (yielded >= limit) return;
        }
        return;
      }

      const rootMatches = findDirectoryRange(opened.rootDir!, lo, hi);
      const LEAF_BATCH_SIZE = 16;
      let pendingLeaves: DirectoryEntry[] = [];

      const flushLeaves = async function* (
        batch: readonly DirectoryEntry[],
      ): AsyncGenerator<bigint, void, void> {
        if (batch.length === 0 || yielded >= limit) return;
        if (signal?.aborted) {
          throw signal.reason instanceof Error
            ? signal.reason
            : new Error("The operation was aborted");
        }
        const leafMap = await reader.resolveLeafDirectories(
          header,
          opened.version,
          batch,
          planOpts,
          meter,
          signal,
          bypassCache,
        );
        for (const ptr of batch) {
          const cacheKey = reader.leafCacheKey(opened.version, ptr.offset, ptr.length);
          const leafEntries = leafMap.get(cacheKey);
          if (!leafEntries) continue;
          const matching = findDirectoryRange(leafEntries, lo, hi);
          for (const le of matching) {
            const runEnd = le.key + BigInt(le.runLength) - 1n;
            const start = le.key < lo ? lo : le.key;
            const end = runEnd > hi ? hi : runEnd;
            for (let k = start; k <= end; k += 1n) {
              yield k;
              yielded += 1;
              if (yielded >= limit) return;
              if (k === MAX_UINT64) break;
            }
          }
        }
      };

      for (const entry of rootMatches) {
        if (yielded >= limit) return;
        if (entry.runLength === 0) {
          pendingLeaves.push(entry);
          if (pendingLeaves.length >= LEAF_BATCH_SIZE) {
            yield* flushLeaves(pendingLeaves);
            pendingLeaves = [];
          }
        } else {
          if (pendingLeaves.length > 0) {
            yield* flushLeaves(pendingLeaves);
            pendingLeaves = [];
            if (yielded >= limit) return;
          }
          if (signal?.aborted) {
            throw signal.reason instanceof Error
              ? signal.reason
              : new Error("The operation was aborted");
          }
          const runEnd = entry.key + BigInt(entry.runLength) - 1n;
          const start = entry.key < lo ? lo : entry.key;
          const end = runEnd > hi ? hi : runEnd;
          for (let k = start; k <= end; k += 1n) {
            yield k;
            yielded += 1;
            if (yielded >= limit) return;
            if (k === MAX_UINT64) break;
          }
        }
      }

      if (pendingLeaves.length > 0 && yielded < limit) {
        yield* flushLeaves(pendingLeaves);
      }
    };

    try {
      yield* runPass(this, false);
    } catch (err) {
      if (!this.retryOnStale || !(err instanceof StalePackError) || yielded > 0) {
        throw err;
      }
      if (signal?.aborted) {
        throw signal.reason instanceof Error
          ? signal.reason
          : new Error("The operation was aborted");
      }
      this.resetStaleVersion();
      if (this.onStale) {
        await this.onStale(err);
      }
      yield* runPass(this, true);
    }
  }

  /**
   * Read all entries whose keys lie within `[minKey, maxKey]` in strictly ascending `uint64`
   * order. Uses `O(log N)` Root/Leaf directory binary search and coalesces matching payload spans
   * in minimal HTTP Range GETs.
   */
  async getRange(
    minKeyInput: KeyInput,
    maxKeyInput: KeyInput,
    options?: KeyRangeOptions,
  ): Promise<GetRangeResult> {
    const startMs = nowMs();
    const bounds = normalizeKeyRangeBounds(minKeyInput, maxKeyInput, options);
    const signal = options?.signal;
    const planOpts = this.mergePlanOptions(options);

    return this.runWithStaleRetry(signal, async (bypassCache) => {
      const meter: CallMeter = {
        httpRequests: 0,
        bytesFetched: 0,
        usefulBytes: 0,
        cacheHits: 0,
        spansRequested: 0,
      };
      const opened = await this.ensureOpened(meter, signal, bypassCache);
      const { header } = opened;

      if (bounds === null) {
        return { entries: [], stats: finalizeStats(header.mode, meter, startMs) };
      }

      const { lo, hi, limit } = bounds;

      if (header.mode === MODE_WHOLE) {
        const entries: KeyValueEntry[] = [];
        for (const [key, val] of opened.wholeMap!.entries()) {
          if (key < lo) continue;
          if (key > hi) break;
          entries.push({ key, value: val.slice() });
          meter.usefulBytes += val.byteLength;
          if (entries.length >= limit) break;
        }
        return { entries, stats: finalizeStats(header.mode, meter, startMs) };
      }

      const rootMatches = findDirectoryRange(opened.rootDir!, lo, hi);
      const matchedPairs: Array<{ key: bigint; entry: DirectoryEntry }> = [];
      const LEAF_BATCH_SIZE = 16;
      let pendingLeaves: DirectoryEntry[] = [];

      const flushLeaves = async (batch: readonly DirectoryEntry[]): Promise<void> => {
        if (batch.length === 0 || matchedPairs.length >= limit) return;
        const leafMap = await this.resolveLeafDirectories(
          header,
          opened.version,
          batch,
          planOpts,
          meter,
          signal,
          bypassCache,
        );
        for (const ptr of batch) {
          const cacheKey = this.leafCacheKey(opened.version, ptr.offset, ptr.length);
          const leafEntries = leafMap.get(cacheKey);
          if (!leafEntries) continue;
          for (const le of findDirectoryRange(leafEntries, lo, hi)) {
            const runEnd = le.key + BigInt(le.runLength) - 1n;
            const start = le.key < lo ? lo : le.key;
            const end = runEnd > hi ? hi : runEnd;
            for (let k = start; k <= end; k += 1n) {
              matchedPairs.push({ key: k, entry: le });
              if (matchedPairs.length >= limit) return;
              if (k === MAX_UINT64) break;
            }
          }
        }
      };

      for (const entry of rootMatches) {
        if (matchedPairs.length >= limit) break;
        if (entry.runLength === 0) {
          pendingLeaves.push(entry);
          if (pendingLeaves.length >= LEAF_BATCH_SIZE) {
            await flushLeaves(pendingLeaves);
            pendingLeaves = [];
          }
        } else {
          if (pendingLeaves.length > 0) {
            await flushLeaves(pendingLeaves);
            pendingLeaves = [];
            if (matchedPairs.length >= limit) break;
          }
          const runEnd = entry.key + BigInt(entry.runLength) - 1n;
          const start = entry.key < lo ? lo : entry.key;
          const end = runEnd > hi ? hi : runEnd;
          for (let k = start; k <= end; k += 1n) {
            matchedPairs.push({ key: k, entry });
            if (matchedPairs.length >= limit) break;
            if (k === MAX_UINT64) break;
          }
        }
      }
      if (pendingLeaves.length > 0 && matchedPairs.length < limit) {
        await flushLeaves(pendingLeaves);
      }

      if (matchedPairs.length === 0) {
        return { entries: [], stats: finalizeStats(header.mode, meter, startMs) };
      }

      const spanGroups = new Map<
        string,
        { absOffset: number; length: number; indices: number[] }
      >();
      const rawSpansToFetch: RangeSpan[] = [];
      const values = new Array<Uint8Array>(matchedPairs.length);

      for (let i = 0; i < matchedPairs.length; i += 1) {
        const entry = matchedPairs[i]!.entry;
        if (entry.length === 0) {
          values[i] = new Uint8Array(0);
          continue;
        }
        const absOffset = header.dataOffset + entry.offset;
        const spanKey = `${absOffset}:${entry.length}`;
        const group = spanGroups.get(spanKey);
        if (group) {
          group.indices.push(i);
        } else {
          spanGroups.set(spanKey, { absOffset, length: entry.length, indices: [i] });
          meter.usefulBytes += entry.length;
          rawSpansToFetch.push({ offset: absOffset, length: entry.length });
        }
      }

      if (rawSpansToFetch.length > 0) {
        const remoteSpans: RangeSpan[] = [];
        for (const span of rawSpansToFetch) {
          if (!this.isLocallyCovered(span.offset, span.length)) {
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
              bypassCache,
            );
            return { offset: span.offset, bytes: res.bytes };
          }),
        );

        const extractOnDiskSlice = (absOffset: number, length: number): Uint8Array => {
          if (this.fullArchiveBytes !== null) {
            meter.cacheHits += 1;
            return this.fullArchiveBytes.subarray(absOffset, absOffset + length);
          }
          if (
            this.initialPrefetch !== null &&
            absOffset + length <= this.initialPrefetch.byteLength
          ) {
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
            for (let j = 0; j < group.indices.length; j += 1) {
              values[group.indices[j]!] = j === 0 ? decoded : decoded.slice();
            }
          }),
        );
      }

      const entries: KeyValueEntry[] = matchedPairs.map((p, idx) => ({
        key: p.key,
        value: values[idx]!,
      }));
      return { entries, stats: finalizeStats(header.mode, meter, startMs) };
    });
  }

  /**
   * Read an exact byte slice `[offset, offset + length)` from an uncompressed entry across both
   * Mode 0 and Mode 1 with automatic `initialPrefetch` hit reuse and strict `ETag` verification.
   *
   * Supports negative `offset` values relative to the entry's end (clamped to `[0, entryLength]`),
   * making nested binary footers/indexes (e.g. `getSlice(key, -64, 64)`) a single Range read.
   */
  async getSlice(
    keyInput: KeyInput,
    offset: number,
    length: number,
    options?: ReadCallOptions,
  ): Promise<GetSliceResult> {
    const res = await this.getSliceMany([{ key: keyInput, offset, length }], options);
    const first = res.slices[0]!;
    return {
      key: first.key,
      value: first.value,
      entryLength: first.entryLength,
      sliceOffset: first.sliceOffset,
      stats: res.stats,
    };
  }

  /**
   * Batch sub-range read across one or many uncompressed entries (including multiple disjoint
   * slices from the same key), coalescing nearby spans via `planRanges()` into minimal HTTP/R2
   * Range requests with `initialPrefetch` hit reuse, strict `ETag` verification, and `retryOnStale`.
   */
  async getSliceMany(
    requests: Iterable<SliceRequest>,
    options?: ReadCallOptions,
  ): Promise<GetSliceManyResult> {
    const startMs = nowMs();
    const signal = options?.signal;
    const planOpts = this.mergePlanOptions(options);

    const parsed: Array<{ readonly key: bigint; readonly offset: number; readonly length: number }> = [];
    for (const req of requests) {
      const key = parseKey(req.key);
      if (!Number.isSafeInteger(req.offset)) {
        throw new HexPackError("INVALID_ARGUMENT", `Slice offset must be a safe integer, got ${req.offset}`);
      }
      if (!Number.isSafeInteger(req.length) || req.length < 0) {
        throw new HexPackError(
          "INVALID_ARGUMENT",
          `Slice length must be a non-negative safe integer, got ${req.length}`,
        );
      }
      parsed.push({ key, offset: req.offset, length: req.length });
    }

    return this.runWithStaleRetry(signal, async (bypassCache) => {
      const meter: CallMeter = {
        httpRequests: 0,
        bytesFetched: 0,
        usefulBytes: 0,
        cacheHits: 0,
        spansRequested: 0,
      };
      const opened = await this.ensureOpened(meter, signal, bypassCache);
      const { header } = opened;

      if (parsed.length === 0) {
        return { slices: [], stats: finalizeStats(header.mode, meter, startMs) };
      }

      if (header.mode === MODE_WHOLE) {
        const wholeMap = opened.wholeMap!;
        const slices: SliceEntry[] = new Array(parsed.length);
        for (let i = 0; i < parsed.length; i += 1) {
          const req = parsed[i]!;
          const val = wholeMap.get(req.key);
          if (val === undefined) {
            slices[i] = { key: req.key, value: null, entryLength: null, sliceOffset: null };
            continue;
          }
          const entryLength = val.byteLength;
          const start =
            req.offset < 0
              ? Math.max(0, entryLength + req.offset)
              : Math.min(entryLength, req.offset);
          const end = Math.min(entryLength, start + req.length);
          const slice = end > start ? val.slice(start, end) : new Uint8Array(0);
          meter.usefulBytes += slice.byteLength;
          slices[i] = { key: req.key, value: slice, entryLength, sliceOffset: start };
        }
        return { slices, stats: finalizeStats(header.mode, meter, startMs) };
      }

      if (header.payloadCompression !== "none") {
        throw new HexPackError(
          "INVALID_ARGUMENT",
          `getSliceMany() requires an uncompressed payload ("none"), got "${header.payloadCompression}"; use getMany() for compressed entries`,
        );
      }

      const uniqueKeys: bigint[] = [];
      const seenKeys = new Set<bigint>();
      for (const req of parsed) {
        if (!seenKeys.has(req.key)) {
          seenKeys.add(req.key);
          uniqueKeys.push(req.key);
        }
      }

      const hits = await this.resolveKeysToDataSpans(
        opened,
        uniqueKeys,
        planOpts,
        meter,
        signal,
        bypassCache,
      );

      const slices: SliceEntry[] = new Array(parsed.length);
      const spanGroups = new Map<
        string,
        {
          absOffset: number;
          length: number;
          targets: Array<{ index: number; key: bigint; entryLength: number; sliceOffset: number }>;
        }
      >();
      const rawSpansToFetch: RangeSpan[] = [];

      for (let i = 0; i < parsed.length; i += 1) {
        const req = parsed[i]!;
        const entry = hits.get(req.key) ?? null;
        if (entry === null) {
          slices[i] = { key: req.key, value: null, entryLength: null, sliceOffset: null };
          continue;
        }
        const entryLength = entry.length;
        const start =
          req.offset < 0
            ? Math.max(0, entryLength + req.offset)
            : Math.min(entryLength, req.offset);
        const end = Math.min(entryLength, start + req.length);
        const sliceLen = Math.max(0, end - start);
        if (sliceLen === 0) {
          slices[i] = {
            key: req.key,
            value: new Uint8Array(0),
            entryLength,
            sliceOffset: start,
          };
          continue;
        }
        const absOffset = header.dataOffset + entry.offset + start;
        const spanKey = `${absOffset}:${sliceLen}`;
        const group = spanGroups.get(spanKey);
        const target = { index: i, key: req.key, entryLength, sliceOffset: start };
        if (group) {
          group.targets.push(target);
        } else {
          spanGroups.set(spanKey, { absOffset, length: sliceLen, targets: [target] });
          meter.usefulBytes += sliceLen;
          rawSpansToFetch.push({ offset: absOffset, length: sliceLen });
        }
      }

      if (rawSpansToFetch.length === 0) {
        return { slices, stats: finalizeStats(header.mode, meter, startMs) };
      }

      const remoteSpans: RangeSpan[] = [];
      for (const span of rawSpansToFetch) {
        if (!this.isLocallyCovered(span.offset, span.length)) {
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
            bypassCache,
          );
          return { offset: span.offset, bytes: res.bytes, fromCache: res.fromCache };
        }),
      );

      for (const group of spanGroups.values()) {
        let sliceBytes: Uint8Array;
        let canTransferZeroCopy = false;

        if (this.fullArchiveBytes !== null) {
          meter.cacheHits += 1;
          sliceBytes = this.fullArchiveBytes.subarray(
            group.absOffset,
            group.absOffset + group.length,
          );
        } else if (
          this.initialPrefetch !== null &&
          group.absOffset + group.length <= this.initialPrefetch.byteLength
        ) {
          meter.cacheHits += 1;
          sliceBytes = this.initialPrefetch.subarray(
            group.absOffset,
            group.absOffset + group.length,
          );
        } else {
          const holder = fetchedBuffers.find(
            (b) =>
              group.absOffset >= b.offset &&
              group.absOffset + group.length <= b.offset + b.bytes.byteLength,
          );
          if (!holder) {
            throw new InvalidPackError(
              `Missing fetched slice span [${group.absOffset}, ${group.absOffset + group.length})`,
            );
          }
          const relStart = group.absOffset - holder.offset;
          if (!holder.fromCache && relStart === 0 && group.length === holder.bytes.byteLength) {
            sliceBytes = holder.bytes;
            canTransferZeroCopy = true;
          } else {
            sliceBytes = holder.bytes.subarray(relStart, relStart + group.length);
          }
        }

        for (let t = 0; t < group.targets.length; t += 1) {
          const target = group.targets[t]!;
          const outBytes =
            canTransferZeroCopy && t === 0 && group.targets.length === 1
              ? sliceBytes
              : sliceBytes.slice();
          slices[target.index] = {
            key: target.key,
            value: outBytes,
            entryLength: target.entryLength,
            sliceOffset: target.sliceOffset,
          };
        }
      }

      return { slices, stats: finalizeStats(header.mode, meter, startMs) };
    });
  }

  /**
   * Convenience wrapper around `getSlice()` reading up to the trailing `maxLength` bytes of an
   * uncompressed entry (ideal for nested footer/trailer indexes across Mode 0 and Mode 1).
   */
  async getSuffix(
    keyInput: KeyInput,
    maxLength: number,
    options?: ReadCallOptions,
  ): Promise<GetSliceResult> {
    if (!Number.isSafeInteger(maxLength) || maxLength < 0) {
      throw new HexPackError(
        "INVALID_ARGUMENT",
        `Suffix length must be a non-negative safe integer, got ${maxLength}`,
      );
    }
    return this.getSlice(keyInput, -maxLength, maxLength, options);
  }

  /**
   * Batched trailing-footer read across multiple uncompressed entries, coalescing nearby suffix
   * spans via `planRanges()` in minimal HTTP/R2 Range requests (Mode 0 & Mode 1).
   */
  async getSuffixMany(
    keyInputs: Iterable<KeyInput>,
    maxLength: number,
    options?: ReadCallOptions,
  ): Promise<GetSliceManyResult> {
    if (!Number.isSafeInteger(maxLength) || maxLength < 0) {
      throw new HexPackError(
        "INVALID_ARGUMENT",
        `Suffix length must be a non-negative safe integer, got ${maxLength}`,
      );
    }
    const requests: SliceRequest[] = [];
    for (const key of keyInputs) {
      requests.push({ key, offset: -maxLength, length: maxLength });
    }
    return this.getSliceMany(requests, options);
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

    const keys: bigint[] = [];
    const uniqueKeySet = new Set<bigint>();
    for (const rawKey of keyInputs) {
      const k = parseKey(rawKey);
      if (!uniqueKeySet.has(k)) {
        uniqueKeySet.add(k);
        keys.push(k);
      }
    }

    return this.runWithStaleRetry(signal, async (bypassCache) => {
      const meter: CallMeter = {
        httpRequests: 0,
        bytesFetched: 0,
        usefulBytes: 0,
        cacheHits: 0,
        spansRequested: 0,
      };
      const opened = await this.ensureOpened(meter, signal, bypassCache);
      const { header } = opened;
      const values = new Map<bigint, Uint8Array | null>();

      if (keys.length === 0) {
        return { values, stats: finalizeStats(header.mode, meter, startMs) };
      }

      if (header.mode === MODE_WHOLE) {
        const wholeMap = opened.wholeMap!;
        for (const key of keys) {
          const val = wholeMap.get(key);
          if (val !== undefined) {
            values.set(key, val.slice());
            meter.usefulBytes += val.byteLength;
          } else {
            values.set(key, null);
          }
        }
        return { values, stats: finalizeStats(header.mode, meter, startMs) };
      }

      // Mode 1: resolve every key through Root (and optional Leaf) directory.
      const dataHits = await this.resolveKeysToDataSpans(
        opened,
        keys,
        planOpts,
        meter,
        signal,
        bypassCache,
      );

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
        if (!this.isLocallyCovered(span.offset, span.length)) {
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
            bypassCache,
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
          for (let i = 0; i < group.keys.length; i += 1) {
            values.set(group.keys[i]!, i === 0 ? decoded : decoded.slice());
          }
        }),
      );

      return { values, stats: finalizeStats(header.mode, meter, startMs) };
    });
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

    const keys: bigint[] = [];
    const uniqueKeySet = new Set<bigint>();
    for (const rawKey of keyInputs) {
      const k = parseKey(rawKey);
      if (!uniqueKeySet.has(k)) {
        uniqueKeySet.add(k);
        keys.push(k);
      }
    }

    let yielded = 0;

    const runPass = async function* (
      reader: HexPackReader,
      bypassCache: boolean,
    ): AsyncGenerator<StreamEntry, void, void> {
      const meter: CallMeter = {
        httpRequests: 0,
        bytesFetched: 0,
        usefulBytes: 0,
        cacheHits: 0,
        spansRequested: 0,
      };

      const opened = await reader.ensureOpened(meter, signal, bypassCache);
      const { header } = opened;

      if (header.mode === MODE_WHOLE) {
        const wholeMap = opened.wholeMap!;
        for (const key of keys) {
          const val = wholeMap.get(key);
          yield { key, value: val !== undefined ? val.slice() : null };
          yielded += 1;
        }
        return;
      }

      const dataHits = await reader.resolveKeysToDataSpans(
        opened,
        keys,
        planOpts,
        meter,
        signal,
        bypassCache,
      );
      const presentGroups = new Map<
        string,
        { absOffset: number; length: number; keys: bigint[] }
      >();
      const immediateEntries: StreamEntry[] = [];

      for (const key of keys) {
        const entry = dataHits.get(key) ?? null;
        if (entry === null) {
          immediateEntries.push({ key, value: null });
          continue;
        }
        if (entry.length === 0) {
          immediateEntries.push({ key, value: new Uint8Array(0) });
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
      const localGroups: typeof groupsList = [];
      const remoteGroups: typeof groupsList = [];
      for (const g of groupsList) {
        if (reader.isLocallyCovered(g.absOffset, g.length)) {
          localGroups.push(g);
        } else {
          remoteGroups.push(g);
        }
      }

      // If no remote fetches are needed, yield absent/empty and locally-covered entries directly.
      if (remoteGroups.length === 0) {
        for (const item of immediateEntries) {
          yield item;
          yielded += 1;
        }
        for (const group of localGroups) {
          const raw = await reader.fetchRawSpan(
            group.absOffset,
            group.length,
            header.totalArchiveBytes,
            meter,
            signal,
            bypassCache,
          );
          const decoded = await decompressBytes(
            raw.bytes,
            header.payloadCompression,
            reader.maxDecompressedBytes,
            reader.codecs,
          );
          for (let i = 0; i < group.keys.length; i += 1) {
            yield { key: group.keys[i]!, value: i === 0 ? decoded : decoded.slice() };
            yielded += 1;
          }
        }
        return;
      }

      remoteGroups.sort((a, b) => a.absOffset - b.absOffset);
      const planned = planRanges(
        remoteGroups.map((g) => ({ offset: g.absOffset, length: g.length })),
        planOpts,
      );

      // Fetch the first remote span BEFORE yielding absent/local entries so a stale cached directory
      // detected on the first remote ETag check can still self-heal cleanly with `yielded === 0`.
      let firstRemoteSpan: RawSpanResult | null = await reader.fetchRawSpan(
        planned[0]!.offset,
        planned[0]!.length,
        header.totalArchiveBytes,
        meter,
        signal,
        bypassCache,
      );

      for (const item of immediateEntries) {
        yield item;
        yielded += 1;
      }

      for (const group of localGroups) {
        const raw = await reader.fetchRawSpan(
          group.absOffset,
          group.length,
          header.totalArchiveBytes,
          meter,
          signal,
          bypassCache,
        );
        const decoded = await decompressBytes(
          raw.bytes,
          header.payloadCompression,
          reader.maxDecompressedBytes,
          reader.codecs,
        );
        for (let i = 0; i < group.keys.length; i += 1) {
          yield { key: group.keys[i]!, value: i === 0 ? decoded : decoded.slice() };
          yielded += 1;
        }
      }

      let cursor = 0;
      for (let sIdx = 0; sIdx < planned.length; sIdx += 1) {
        const span = planned[sIdx]!;
        const spanEnd = span.offset + span.length;
        const raw =
          sIdx === 0 && firstRemoteSpan !== null
            ? firstRemoteSpan
            : await reader.fetchRawSpan(
                span.offset,
                span.length,
                header.totalArchiveBytes,
                meter,
                signal,
                bypassCache,
              );
        if (sIdx === 0) firstRemoteSpan = null;
        while (cursor < remoteGroups.length && remoteGroups[cursor]!.absOffset < span.offset) {
          cursor += 1;
        }
        while (
          cursor < remoteGroups.length &&
          remoteGroups[cursor]!.absOffset + remoteGroups[cursor]!.length <= spanEnd
        ) {
          const group = remoteGroups[cursor]!;
          cursor += 1;
          const onDisk = raw.bytes.subarray(
            group.absOffset - span.offset,
            group.absOffset - span.offset + group.length,
          );
          const decoded = await decompressBytes(
            onDisk,
            header.payloadCompression,
            reader.maxDecompressedBytes,
            reader.codecs,
          );
          for (let i = 0; i < group.keys.length; i += 1) {
            yield { key: group.keys[i]!, value: i === 0 ? decoded : decoded.slice() };
            yielded += 1;
          }
        }
      }
    };

    try {
      yield* runPass(this, false);
    } catch (err) {
      if (!this.retryOnStale || !(err instanceof StalePackError) || yielded > 0) {
        throw err;
      }
      if (signal?.aborted) {
        throw signal.reason instanceof Error
          ? signal.reason
          : new Error("The operation was aborted");
      }
      this.resetStaleVersion();
      if (this.onStale) {
        await this.onStale(err);
      }
      if (signal?.aborted) {
        throw signal.reason instanceof Error
          ? signal.reason
          : new Error("The operation was aborted");
      }
      yield* runPass(this, true);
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

    // 1. Verify optional metadata section (CRC32 + decompression; supports both JSON & raw binary).
    if (header.metadataLength > 0) {
      try {
        await this.getRawMetadata({ signal });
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

    // 3. Optional deep check: O(N) sorted cursor scan decompressing every unique payload blob.
    if (deep && uniqueSpans.size > 0) {
      const spans = Array.from(uniqueSpans.values()).sort((a, b) => a.offset - b.offset);
      const planned = planRanges(spans, {
        maxGapBytes: 64 * 1024,
        maxRequests: Math.max(1, Math.ceil(spans.length / 64)),
        maxSpanBytes: 8 * 1024 * 1024,
      });

      let cursor = 0;
      for (const batchSpan of planned) {
        const batchEnd = batchSpan.offset + batchSpan.length;
        try {
          const rawBatch = await this.fetchRawSpan(
            batchSpan.offset,
            batchSpan.length,
            header.totalArchiveBytes,
            meter,
            signal,
          );
          while (cursor < spans.length && spans[cursor]!.offset < batchSpan.offset) {
            cursor += 1;
          }
          while (cursor < spans.length && spans[cursor]!.offset + spans[cursor]!.length <= batchEnd) {
            const s = spans[cursor]!;
            cursor += 1;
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
          while (cursor < spans.length && spans[cursor]!.offset + spans[cursor]!.length <= batchEnd) {
            cursor += 1;
          }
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
