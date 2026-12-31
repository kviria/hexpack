export type KeyInput = bigint | string | number;

export type ArchiveMode = 0 | 1;

export type CompressionName = "none" | "gzip" | "deflate-raw" | "zstd" | "brotli";
export type CompressionId = 0 | 1 | 2 | 3 | 4;

export type KeyKindName = "uint64" | "h3" | "s2" | "quadkey";

export const ARCHIVE_MAGIC = "HPK1";
export const ARCHIVE_VERSION = 1;
export const HEADER_BYTES = 96;

export const MODE_WHOLE: ArchiveMode = 0;
export const MODE_INDEXED: ArchiveMode = 1;

export const FLAG_CLUSTERED = 0x01;
export const FLAG_DEDUPLICATED = 0x02;
export const FLAG_HAS_LEAF_DIRS = 0x04;
export const KNOWN_FLAGS_MASK = FLAG_CLUSTERED | FLAG_DEDUPLICATED | FLAG_HAS_LEAF_DIRS;

export const DEFAULT_WHOLE_PACK_MAX_BYTES = 128 * 1024;
export const DEFAULT_PREFETCH_BYTES = 128 * 1024;
export const DEFAULT_ROOT_DIR_BUDGET_BYTES = 64 * 1024;
export const DEFAULT_LEAF_TARGET_ENTRIES = 2048;
export const DEFAULT_MAX_DECOMPRESSED_BYTES = 16 * 1024 * 1024;
export const DEFAULT_CACHE_MAX_BYTES = 4 * 1024 * 1024;
export const DEFAULT_HILBERT_ORDER = 16;

export interface HexPackHeader {
  readonly magic: string;
  readonly version: number;
  readonly mode: ArchiveMode;
  readonly flags: number;
  readonly clustered: boolean;
  readonly deduplicated: boolean;
  readonly hasLeafDirs: boolean;
  readonly internalCompression: CompressionName;
  readonly internalCompressionId: CompressionId;
  readonly payloadCompression: CompressionName;
  readonly payloadCompressionId: CompressionId;
  readonly keyKind: number;
  readonly keyKindName: KeyKindName | "custom";
  readonly entryCount: number;
  readonly uniquePayloadCount: number;
  readonly metadataOffset: number;
  readonly metadataLength: number;
  readonly rootDirOffset: number;
  readonly rootDirLength: number;
  readonly leafDirsOffset: number;
  readonly leafDirsLength: number;
  readonly dataOffset: number;
  readonly dataLength: number;
  readonly totalArchiveBytes: number;
  /**
   * Byte offset immediately following all header, metadata, and directory sections
   * (`totalArchiveBytes` in Mode 0; `max(HEADER_BYTES, metadataEnd, rootDirEnd, leafDirsEnd)` in Mode 1).
   * Setting `prefetchBytes >= directoryEndOffset` guarantees all directory lookups complete in 1 cold GET.
   */
  readonly directoryEndOffset: number;
  readonly rootDirCrc32: number;
  readonly metadataCrc32: number;
  readonly headerCrc32: number;
}

export interface DirectoryEntry {
  readonly key: bigint;
  readonly offset: number;
  readonly length: number;
  /** `0` indicates a Leaf Directory pointer; `>= 1` indicates a data run of consecutive keys. */
  readonly runLength: number;
}

export interface PackEntryInput {
  readonly key: KeyInput;
  readonly value: Uint8Array;
  /** Optional `[lat, lng]` coordinates in degrees for 2D Hilbert physical clustering. */
  readonly coord?: readonly [lat: number, lng: number] | undefined;
  /**
   * When `true` and `options.payloadCompression !== "none"`, `value` is treated as already
   * compressed with `payloadCompression` and written directly into Mode 1's Data Section without
   * re-compression. Entries using `precompressed: true` automatically encode as Mode 1 (`INDEXED`).
   */
  readonly precompressed?: boolean | undefined;
}

export interface CompressionCodec {
  compress(data: Uint8Array, dictionary?: Uint8Array): Promise<Uint8Array>;
  decompress(data: Uint8Array, maxBytes: number, dictionary?: Uint8Array): Promise<Uint8Array>;
}

export type CompressionCodecRegistry = Readonly<Partial<Record<CompressionName, CompressionCodec>>>;

export interface EncodeOptions {
  /** Archives `<= wholePackMaxBytes` use Mode 0 (single-GET whole pack). Set `0` to force Mode 1. Default `131072` (128 KiB). */
  readonly wholePackMaxBytes?: number | undefined;
  /** Maximum on-disk byte size for the Mode 1 Root Directory before auto-splitting into 2-level Leaf Directories. Default `65536` (64 KiB). */
  readonly rootDirBudgetBytes?: number | undefined;
  /** Target entries per Leaf Directory when 2-level split is triggered. Default `2048`. */
  readonly leafTargetEntries?: number | undefined;
  /** Compression for Metadata, Directories, and Mode-0 Whole Body. Default `"gzip"`. */
  readonly internalCompression?: CompressionName | undefined;
  /** Compression for Mode-1 individual cell payloads. Default `"gzip"`. */
  readonly payloadCompression?: CompressionName | undefined;
  /** Advisory key kind stored in header. Default `"uint64"`. */
  readonly keyKind?: KeyKindName | number | undefined;
  /** Deduplicate identical payloads by content hash + byte equality. Default `true`. */
  readonly deduplicate?: boolean | undefined;
  /** 2D Hilbert curve order (`1..20`) used when entries supply `coord`. Default `16`. */
  readonly hilbertOrder?: number | undefined;
  /** Optional JSON-serializable metadata (or pre-encoded UTF-8 `Uint8Array`). */
  readonly metadata?: unknown;
  /** Optional custom compression codecs (e.g. `zstd`). */
  readonly codecs?: CompressionCodecRegistry | undefined;
}

export interface ByteRangeReadOptions {
  readonly signal?: AbortSignal | undefined;
  readonly ifMatch?: string | undefined;
  /**
   * Set to `true` during a `retryOnStale` recovery attempt so custom `ByteSource` / edge-cache
   * adapters can bypass stale L1/L2 caches and fetch fresh bytes from origin storage.
   */
  readonly bypassCache?: boolean | undefined;
}

export interface ByteRangeResponse {
  readonly bytes: Uint8Array;
  readonly totalLength?: number | undefined;
  readonly etag?: string | undefined;
  /** True when the underlying transport returned the entire archive (e.g. HTTP 200 fallback). */
  readonly fullArchive?: boolean | undefined;
}

export interface ByteSource {
  read(offset: number, length: number, options?: ByteRangeReadOptions): Promise<ByteRangeResponse>;
  size?(): Promise<number | undefined>;
}

export interface RangeSpan {
  readonly offset: number;
  readonly length: number;
}

export interface RangePlanOptions {
  /** Merge adjacent spans separated by `<= maxGapBytes`. Default `16384` (16 KiB). */
  readonly maxGapBytes?: number | undefined;
  /** Maximum number of coalesced HTTP range requests per batch. Default `4`. */
  readonly maxRequests?: number | undefined;
  /** Hard byte ceiling per coalesced range span (prevents excessive read amplification). Default `2 * 1024 * 1024` (2 MiB). */
  readonly maxSpanBytes?: number | undefined;
}

export interface ReadStats {
  readonly mode: ArchiveMode;
  readonly httpRequests: number;
  readonly bytesFetched: number;
  readonly usefulBytes: number;
  /** `bytesFetched / usefulBytes` (`0` when `usefulBytes === 0`). */
  readonly readAmplification: number;
  readonly cacheHits: number;
  readonly spansRequested: number;
  readonly durationMs: number;
}

export interface GetResult {
  readonly key: bigint;
  readonly value: Uint8Array | null;
  readonly stats: ReadStats;
}

export interface GetSliceResult {
  readonly key: bigint;
  /** Requested payload byte slice (`null` when the key is absent). */
  readonly value: Uint8Array | null;
  /** Total uncompressed payload byte length of the entry (`null` when the key is absent). */
  readonly entryLength: number | null;
  /** Resolved start byte offset within the entry (`0..entryLength`, `null` when absent). */
  readonly sliceOffset: number | null;
  readonly stats: ReadStats;
}

export interface SliceRequest {
  readonly key: KeyInput;
  /** Byte offset inside the uncompressed entry (`< 0` counts backward from entry end). */
  readonly offset: number;
  /** Maximum number of bytes to read (`>= 0`). */
  readonly length: number;
}

export interface SliceEntry {
  readonly key: bigint;
  /** Requested payload byte slice (`null` when the key is absent). */
  readonly value: Uint8Array | null;
  /** Total uncompressed payload byte length of the entry (`null` when the key is absent). */
  readonly entryLength: number | null;
  /** Resolved start byte offset within the entry (`0..entryLength`, `null` when absent). */
  readonly sliceOffset: number | null;
}

export interface GetSliceManyResult {
  /** Slices in the exact order of the input requests (supports multiple disjoint slices per key). */
  readonly slices: readonly SliceEntry[];
  readonly stats: ReadStats;
}

export interface GetManyResult {
  readonly values: Map<bigint, Uint8Array | null>;
  readonly stats: ReadStats;
}

export interface KeyRangeOptions extends ReadCallOptions {
  /** Maximum number of matching keys/entries to return. Default unlimited (`Infinity`). */
  readonly limit?: number | undefined;
  /** Whether `minKey` is inclusive. Default `true`. */
  readonly includeMin?: boolean | undefined;
  /** Whether `maxKey` is inclusive. Default `true`. */
  readonly includeMax?: boolean | undefined;
}

export interface KeyValueEntry {
  readonly key: bigint;
  readonly value: Uint8Array;
}

export interface GetRangeResult {
  readonly entries: readonly KeyValueEntry[];
  readonly stats: ReadStats;
}

export interface HasManyResult {
  readonly present: Map<bigint, boolean>;
  readonly stats: ReadStats;
}

export interface EntryLocation {
  /**
   * Absolute byte offset of the stored payload in the archive (`header.dataOffset + entry.offset`).
   * In Mode 0 (`MODE_WHOLE`), all entries live inside the single compressed Whole Body stream rather
   * than individually addressable Data Section spans, so `offset` is `null` (use `get()` / `getMany()`).
   */
  readonly offset: number | null;
  /** Stored payload byte length in the archive (`entry.length` in Mode 1; raw byte length in Mode 0). */
  readonly length: number;
  /** Payload compression codec declared in the archive header (`"none"` allows direct nested sub-range reads). */
  readonly payloadCompression: CompressionName;
  /** Archive ETag observed while resolving the directory (for consistency checks on follow-up nested reads). */
  readonly etag?: string | undefined;
}

export interface LocateResult {
  readonly key: bigint;
  readonly location: EntryLocation | null;
  readonly stats: ReadStats;
}

export interface LocateManyResult {
  readonly locations: Map<bigint, EntryLocation | null>;
  readonly stats: ReadStats;
}

export interface CacheStats {
  readonly hits: number;
  readonly misses: number;
  readonly evictions: number;
  readonly entries: number;
  readonly byteSize: number;
  readonly maxBytes: number;
}

export interface StreamEntry {
  readonly key: bigint;
  readonly value: Uint8Array | null;
}

export type EtagValidationMode = "strict" | "ignore";

export interface FetchSourceOptions {
  /** Custom `fetch` implementation (defaults to `globalThis.fetch`). */
  readonly fetch?: typeof globalThis.fetch | undefined;
  /** Extra HTTP headers merged onto every request (never overrides `Range`). */
  readonly headers?: Readonly<Record<string, string>> | undefined;
  /** Request credentials mode passed to `fetch`. */
  readonly credentials?: RequestCredentials | undefined;
  /** Send `If-Match` when an ETag is supplied. Default `false` to avoid extra CORS preflight headers unless desired. */
  readonly conditionalRequests?: boolean | undefined;
}

/** Minimal structural shape of a Cloudflare R2 object body (requires zero external type packages). */
export interface R2ObjectBodyLike {
  readonly size?: number | undefined;
  readonly etag?: string | undefined;
  readonly httpEtag?: string | undefined;
  arrayBuffer?: (() => Promise<ArrayBuffer>) | undefined;
}

/** Minimal structural shape of a Cloudflare R2 bucket binding (requires zero external type packages). */
export interface R2BucketLike {
  get(
    key: string,
    options?: {
      readonly range?: { readonly offset: number; readonly length: number } | undefined;
      readonly onlyIf?: { readonly etagMatches?: string | undefined } | undefined;
    },
  ): Promise<R2ObjectBodyLike | null>;
}

export interface R2SourceOptions {
  /**
   * Forward `ifMatch` to R2's native `onlyIf: { etagMatches }` precondition check.
   * Default `false` (validates response `httpEtag`/`etag` via `HexPackReader`'s `etagValidation`).
   */
  readonly conditionalRequests?: boolean | undefined;
}

export interface HexPackCacheLike {
  readonly store: {
    get(key: string): unknown;
    set(key: string, value: unknown, bytes: number): void;
    deletePrefix(prefix: string): void;
    clear(): void;
    readonly byteSize: number;
    readonly size: number;
  };
  evict(cacheKey: string): void;
}

export interface HexPackReaderOptions {
  /** Initial prefix read size in bytes (`Range: bytes=0-(prefetchBytes-1)`). Default `131072` (128 KiB). */
  readonly prefetchBytes?: number | undefined;
  /** Bounded in-memory LRU directory cache budget in bytes (ignored when `cache` is provided). Default `4194304` (4 MiB). */
  readonly cacheMaxBytes?: number | undefined;
  /**
   * Optional external pure-data `HexPackCache` safe to share across per-request readers and multiple
   * archives (including request-isolated edge runtimes).
   */
  readonly cache?: HexPackCacheLike | undefined;
  /** Namespace key inside `cache` when sharing one `HexPackCache` across multiple archives. */
  readonly cacheKey?: string | undefined;
  /**
   * Persist the immutable `[0, prefetchBytes)` initial prefix buffer inside `cache` (under
   * `${cacheKey}\0prefix`) so subsequent per-request readers reuse already-fetched metadata,
   * leaf directories, and prefix-resident payloads with zero redundant Range GETs. Default `false`.
   */
  readonly cachePrefix?: boolean | undefined;
  /**
   * Deduplicate concurrent in-flight header/directory fetches within this reader (`SharedPromiseCache`).
   * Default `true` (ideal for browsers and Node.js). Set `false` in request-isolated edge runtimes
   * where concurrent requests must not await each other's I/O promises.
   */
  readonly deduplicateInFlight?: boolean | undefined;
  /** Maximum allowed decompressed bytes per stream (decompression bomb guard). Default `16777216` (16 MiB). */
  readonly maxDecompressedBytes?: number | undefined;
  /** Validate ETag consistency across ranged reads. Default `"strict"`. */
  readonly etagValidation?: EtagValidationMode | undefined;
  /** Send `If-Match` header on follow-up range reads when source supports it. Default `false`. */
  readonly conditionalRequests?: boolean | undefined;
  /**
   * Automatically recover once from `StalePackError` by resetting this reader's cached state
   * (including its namespace in any shared `HexPackCache`), invoking `onStale`, and retrying the
   * operation once with `bypassCache: true`. Default `false`.
   */
  readonly retryOnStale?: boolean | undefined;
  /** Optional hook invoked before the 1-shot `retryOnStale` retry (e.g. to purge external edge caches or log). */
  readonly onStale?: ((error: unknown) => void | Promise<void>) | undefined;
  /** Default range coalescing options for `getMany`, `getRange`, and `streamMany`. */
  readonly rangePlan?: RangePlanOptions | undefined;
  /** Optional custom compression codecs (e.g. `zstd`). */
  readonly codecs?: CompressionCodecRegistry | undefined;
}

export interface ReadCallOptions extends RangePlanOptions {
  readonly signal?: AbortSignal | undefined;
}

export interface VerifyOptions {
  /** Decompress and read every single payload blob in Mode 1 (slower, full archive integrity check). Default `false`. */
  readonly deep?: boolean | undefined;
  readonly signal?: AbortSignal | undefined;
}

export interface VerifyReport {
  readonly valid: boolean;
  readonly header: HexPackHeader;
  readonly rootEntryCount: number;
  readonly leafDirectoryCount: number;
  readonly verifiedEntries: number;
  readonly deduplicationRatio: number;
  readonly issues: readonly string[];
}
