import { SharedPromiseCache, type ByteLruCache } from "./cache.js";
import { compressBytes, compressionIdToName, compressionNameToId, decompressBytes } from "./compression.js";
import { crc32 } from "./crc32.js";
import {
  decodeDirectory,
  decodeWholeBody,
  encodeDirectory,
  encodeWholeBody,
  findDirectoryRange,
  lookupDirectory,
  type WholeBodyEntry,
} from "./directory.js";
import {
  bytesHasPrefix,
  compareBytes,
  decodeBytesDirectory,
  decodeBytesWholeBody,
  encodeBytesDirectory,
  encodeBytesWholeBody,
  findBytesDirectoryRange,
  lookupBytesDirectory,
  normalizeBytesKey,
  prefixUpperBound,
  type BytesDirectoryEntry,
  type BytesKeyInput,
  type BytesWholeEntry,
} from "./bytes-directory.js";
import { HexPackError, InvalidPackError, NetworkError, StalePackError } from "./errors.js";
import { KeyFilter } from "./filter.js";
import { decodeHeader, resolveKeyKindId } from "./header.js";
import { latLngToHilbert } from "./hilbert.js";
import { MAX_UINT64, parseKey } from "./keys.js";
import { planRanges } from "./planner.js";
import { decodeSolidBlock, encodeSolidBlock } from "./solid-block.js";
import { bufferSource, fetchSource, r2Source } from "./sources.js";
import {
  DEFAULT_CACHE_MAX_BYTES,
  DEFAULT_HILBERT_ORDER,
  DEFAULT_LEAF_TARGET_ENTRIES,
  DEFAULT_MAX_DECOMPRESSED_BYTES,
  DEFAULT_PREFETCH_BYTES,
  DEFAULT_ROOT_DIR_BUDGET_BYTES,
  DEFAULT_WHOLE_PACK_MAX_BYTES,
  FLAG_CLUSTERED,
  FLAG_DEDUPLICATED,
  FLAG_HAS_LEAF_DIRS,
  HEADER_BYTES,
  MODE_INDEXED,
  MODE_WHOLE,
  type ArchiveMode,
  type ByteSource,
  type CompressionCodecRegistry,
  type CompressionId,
  type CompressionName,
  type DirectoryEntry,
  type EtagValidationMode,
  type FetchSourceOptions,
  type GetRangeResult,
  type HexPackHeader,
  type HexPackReaderOptions,
  type KeyInput,
  type KeyKindName,
  type KeyRangeOptions,
  type KeyValueEntry,
  type R2BucketLike,
  type R2SourceOptions,
  type RangePlanOptions,
  type RangeSpan,
  type ReadCallOptions,
  type ReadStats,
} from "./types.js";
import { ByteReader, ByteWriter } from "./varint.js";

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();
const EMPTY_BYTES = new Uint8Array(0);
const COMPRESS_BATCH_SIZE = 32;
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

export const ARCHIVE_V2_MAGIC = "HPK2";
export const ARCHIVE_V2_VERSION = 2;
export const HEADER_V2_BYTES = 128;

export const KEY_MODE_UINT64 = 0;
export const KEY_MODE_BYTES = 1;
export type KeyModeId = typeof KEY_MODE_UINT64 | typeof KEY_MODE_BYTES;
export type KeyModeName = "uint64" | "bytes";

export const FLAG_HAS_FILTER = 0x08;
export const FLAG_HAS_TOMBSTONES = 0x10;
export const FLAG_SOLID_BLOCKS = 0x20;
export const FLAG_HAS_DICT = 0x40;
export const FLAG_SOLID_BLOCK_CRC32 = 0x80;
export const KNOWN_V2_FLAGS_MASK =
  FLAG_CLUSTERED |
  FLAG_DEDUPLICATED |
  FLAG_HAS_LEAF_DIRS |
  FLAG_HAS_FILTER |
  FLAG_HAS_TOMBSTONES |
  FLAG_SOLID_BLOCKS |
  FLAG_HAS_DICT |
  FLAG_SOLID_BLOCK_CRC32;

export type KeyKindV2Name = KeyKindName | "utf8" | "bytes" | "ivf_cluster";

const MAGIC_V2_0 = 0x48; // 'H'
const MAGIC_V2_1 = 0x50; // 'P'
const MAGIC_V2_2 = 0x4b; // 'K'
const MAGIC_V2_3 = 0x32; // '2'
const MAGIC_V1_3 = 0x31; // '1'

function appendSolidBlockCrc32(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(bytes.byteLength + 4);
  out.set(bytes, 0);
  new DataView(out.buffer).setUint32(bytes.byteLength, crc32(bytes), true);
  return out;
}

function verifySolidBlockCrc32(raw: Uint8Array, hasCrc32: boolean): Uint8Array {
  if (!hasCrc32) return raw;
  if (raw.byteLength < 4) {
    throw new InvalidPackError(
      `HPK2 solid block truncated (expected >= 4-byte CRC32 trailer, got ${raw.byteLength} bytes)`,
    );
  }
  const payloadLen = raw.byteLength - 4;
  const storedCrc = new DataView(raw.buffer, raw.byteOffset + payloadLen, 4).getUint32(0, true);
  const computedCrc = crc32(raw, 0, payloadLen);
  if (computedCrc !== storedCrc) {
    throw new InvalidPackError(
      `HPK2 solid block CRC32 mismatch (expected 0x${storedCrc.toString(16)}, got 0x${computedCrc.toString(16)})`,
    );
  }
  return raw.subarray(0, payloadLen);
}

function normalizeKeyRangeBoundsV2(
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

export function resolveKeyKindV2Id(kind: KeyKindV2Name | number | undefined, keyMode: KeyModeId): number {
  if (kind === undefined) return keyMode === KEY_MODE_BYTES ? 4 : 0;
  if (typeof kind === "number") {
    if (!Number.isInteger(kind) || kind < 0 || kind > 255) {
      throw new InvalidPackError(`keyKind must be an integer in [0, 255], got ${kind}`);
    }
    return kind;
  }
  switch (kind) {
    case "utf8":
      return 4;
    case "bytes":
      return 5;
    case "ivf_cluster":
      return 6;
    default:
      return resolveKeyKindId(kind);
  }
}

export function keyKindV2IdToName(id: number): KeyKindV2Name | "custom" {
  switch (id) {
    case 0:
      return "uint64";
    case 1:
      return "h3";
    case 2:
      return "s2";
    case 3:
      return "quadkey";
    case 4:
      return "utf8";
    case 5:
      return "bytes";
    case 6:
      return "ivf_cluster";
    default:
      return "custom";
  }
}

export interface HexPackV2Header {
  readonly magic: "HPK1" | "HPK2";
  readonly version: 1 | 2;
  readonly headerBytes: number;
  readonly mode: ArchiveMode;
  readonly flags: number;
  readonly clustered: boolean;
  readonly deduplicated: boolean;
  readonly hasLeafDirs: boolean;
  readonly hasFilter: boolean;
  readonly hasTombstones: boolean;
  readonly hasSolidBlocks: boolean;
  readonly hasSolidBlockChecksums: boolean;
  readonly hasDict: boolean;
  readonly internalCompression: CompressionName;
  readonly internalCompressionId: CompressionId;
  readonly payloadCompression: CompressionName;
  readonly payloadCompressionId: CompressionId;
  readonly keyMode: KeyModeName;
  readonly keyModeId: KeyModeId;
  readonly keyKind: number;
  readonly keyKindName: KeyKindV2Name | "custom";
  readonly entryCount: number;
  readonly uniquePayloadCount: number;
  readonly tombstoneCount: number;
  readonly metadataOffset: number;
  readonly metadataLength: number;
  readonly filterOffset: number;
  readonly filterLength: number;
  readonly dictOffset: number;
  readonly dictLength: number;
  readonly rootDirOffset: number;
  readonly rootDirLength: number;
  readonly leafDirsOffset: number;
  readonly leafDirsLength: number;
  readonly dataOffset: number;
  readonly dataLength: number;
  readonly totalArchiveBytes: number;
  readonly directoryEndOffset: number;
  readonly rootDirCrc32: number;
  readonly metadataCrc32: number;
  readonly filterCrc32: number;
  readonly dictCrc32: number;
  readonly headerCrc32: number;
}

export interface HeaderV2WriteFields {
  readonly mode: ArchiveMode;
  readonly flags: number;
  readonly internalCompressionId: CompressionId;
  readonly payloadCompressionId: CompressionId;
  readonly keyModeId: KeyModeId;
  readonly keyKind: number;
  readonly entryCount: number;
  readonly uniquePayloadCount: number;
  readonly tombstoneCount: number;
  readonly metadataOffset: number;
  readonly metadataLength: number;
  readonly filterOffset: number;
  readonly filterLength: number;
  readonly dictOffset?: number | undefined;
  readonly dictLength?: number | undefined;
  readonly rootDirOffset: number;
  readonly rootDirLength: number;
  readonly leafDirsOffset: number;
  readonly leafDirsLength: number;
  readonly dataOffset: number;
  readonly dataLength: number;
  readonly totalArchiveBytes: number;
  readonly rootDirCrc32: number;
  readonly metadataCrc32: number;
  readonly filterCrc32: number;
  readonly dictCrc32?: number | undefined;
}

/** Encode a fixed 128-byte `HPK2` archive header with IEEE CRC32 over bytes `[0, 124)`. */
export function encodeHeaderV2(fields: HeaderV2WriteFields): Uint8Array {
  const w = new ByteWriter(HEADER_V2_BYTES);
  w.u8(MAGIC_V2_0);
  w.u8(MAGIC_V2_1);
  w.u8(MAGIC_V2_2);
  w.u8(MAGIC_V2_3);
  w.u8(ARCHIVE_V2_VERSION);
  w.u8(fields.mode);
  w.u8(fields.flags & 0xff);
  w.u8(fields.internalCompressionId);
  w.u8(fields.payloadCompressionId);
  w.u8(fields.keyModeId);
  w.u8(fields.keyKind & 0xff);
  w.u8(0); // reserved0
  w.u32le(fields.entryCount);
  w.u32le(fields.uniquePayloadCount);
  w.u32le(fields.tombstoneCount);
  w.u64le(fields.metadataOffset);
  w.u32le(fields.metadataLength);
  w.u64le(fields.filterOffset);
  w.u32le(fields.filterLength);
  w.u64le(fields.rootDirOffset);
  w.u32le(fields.rootDirLength);
  w.u64le(fields.leafDirsOffset);
  w.u64le(fields.leafDirsLength);
  w.u64le(fields.dataOffset);
  w.u64le(fields.dataLength);
  w.u64le(fields.totalArchiveBytes);
  w.u32le(fields.rootDirCrc32);
  w.u32le(fields.metadataCrc32);
  w.u32le(fields.filterCrc32);
  // Offsets 112..123: optional Dictionary section descriptor (all zero when FLAG_HAS_DICT is unset)
  const dictOffset = fields.dictOffset ?? 0;
  const dictLength = fields.dictLength ?? 0;
  const dictCrc32 = fields.dictCrc32 ?? 0;
  if (dictOffset < 0 || dictOffset > 0xffffffff || dictLength < 0 || dictLength > 0xffffffff) {
    throw new InvalidPackError(`HPK2 dict section exceeds uint32 bounds (${dictOffset}, ${dictLength})`);
  }
  w.u32le(dictOffset);
  w.u32le(dictLength);
  w.u32le(dictCrc32);

  const prefix = w.finish();
  if (prefix.byteLength !== HEADER_V2_BYTES - 4) {
    throw new InvalidPackError(`Internal HPK2 header length mismatch: ${prefix.byteLength}`);
  }
  const full = new Uint8Array(HEADER_V2_BYTES);
  full.set(prefix, 0);
  new DataView(full.buffer).setUint32(HEADER_V2_BYTES - 4, crc32(prefix), true);
  return full;
}

/** Decode and strictly validate a 128-byte `HPK2` header. */
export function decodeHeaderV2(bytes: Uint8Array): HexPackV2Header {
  if (bytes.byteLength < HEADER_V2_BYTES) {
    throw new InvalidPackError(
      `HPK2 header truncated: expected at least ${HEADER_V2_BYTES} bytes, got ${bytes.byteLength}`,
    );
  }
  if (
    bytes[0] !== MAGIC_V2_0 ||
    bytes[1] !== MAGIC_V2_1 ||
    bytes[2] !== MAGIC_V2_2 ||
    bytes[3] !== MAGIC_V2_3
  ) {
    throw new InvalidPackError("Invalid HPK2 magic");
  }

  const storedCrc = new DataView(
    bytes.buffer,
    bytes.byteOffset + HEADER_V2_BYTES - 4,
    4,
  ).getUint32(0, true);
  const computedCrc = crc32(bytes, 0, HEADER_V2_BYTES - 4);
  if (computedCrc !== storedCrc) {
    throw new InvalidPackError(
      `HPK2 header CRC32 mismatch (expected 0x${storedCrc.toString(16)}, got 0x${computedCrc.toString(16)})`,
    );
  }

  const r = new ByteReader(bytes.subarray(0, HEADER_V2_BYTES));
  r.slice(4); // magic
  const version = r.u8();
  if (version !== ARCHIVE_V2_VERSION) {
    throw new InvalidPackError(`Unsupported HPK2 version: ${version}`);
  }
  const rawMode = r.u8();
  if (rawMode !== MODE_WHOLE && rawMode !== MODE_INDEXED) {
    throw new InvalidPackError(`Invalid HPK2 mode: ${rawMode}`);
  }
  const mode: ArchiveMode = rawMode;

  const flags = r.u8();
  if ((flags & ~KNOWN_V2_FLAGS_MASK) !== 0) {
    throw new InvalidPackError(`Unknown reserved HPK2 header flags: 0x${flags.toString(16)}`);
  }

  const internalCompressionId = r.u8() as CompressionId;
  const internalCompression = compressionIdToName(internalCompressionId);
  const payloadCompressionId = r.u8() as CompressionId;
  const payloadCompression = compressionIdToName(payloadCompressionId);

  const rawKeyMode = r.u8();
  if (rawKeyMode !== KEY_MODE_UINT64 && rawKeyMode !== KEY_MODE_BYTES) {
    throw new InvalidPackError(`Invalid HPK2 keyMode: ${rawKeyMode}`);
  }
  const keyModeId: KeyModeId = rawKeyMode;
  const keyMode: KeyModeName = keyModeId === KEY_MODE_BYTES ? "bytes" : "uint64";
  const keyKind = r.u8();
  const reserved0 = r.u8();
  if (reserved0 !== 0) {
    throw new InvalidPackError(`Non-zero HPK2 reserved0: ${reserved0}`);
  }

  const entryCount = r.u32le();
  const uniquePayloadCount = r.u32le();
  const tombstoneCount = r.u32le();
  const metadataOffset = r.u64leSafe();
  const metadataLength = r.u32le();
  const filterOffset = r.u64leSafe();
  const filterLength = r.u32le();
  const rootDirOffset = r.u64leSafe();
  const rootDirLength = r.u32le();
  const leafDirsOffset = r.u64leSafe();
  const leafDirsLength = r.u64leSafe();
  const dataOffset = r.u64leSafe();
  const dataLength = r.u64leSafe();
  const totalArchiveBytes = r.u64leSafe();
  const rootDirCrc32 = r.u32le();
  const metadataCrc32 = r.u32le();
  const filterCrc32 = r.u32le();
  const dictOffset = r.u32le();
  const dictLength = r.u32le();
  const dictCrc32 = r.u32le();
  const headerCrc32 = r.u32le();

  if (totalArchiveBytes < HEADER_V2_BYTES) {
    throw new InvalidPackError(`Invalid HPK2 totalArchiveBytes: ${totalArchiveBytes}`);
  }

  const clustered = (flags & FLAG_CLUSTERED) !== 0;
  const deduplicated = (flags & FLAG_DEDUPLICATED) !== 0;
  const hasLeafDirs = (flags & FLAG_HAS_LEAF_DIRS) !== 0;
  const hasFilter = (flags & FLAG_HAS_FILTER) !== 0;
  const hasTombstones = (flags & FLAG_HAS_TOMBSTONES) !== 0;
  const hasSolidBlocks = (flags & FLAG_SOLID_BLOCKS) !== 0;
  const hasSolidBlockChecksums = (flags & FLAG_SOLID_BLOCK_CRC32) !== 0;
  const hasDict = (flags & FLAG_HAS_DICT) !== 0;

  if (tombstoneCount > entryCount) {
    throw new InvalidPackError(
      `tombstoneCount (${tombstoneCount}) exceeds entryCount (${entryCount})`,
    );
  }
  if (hasTombstones && tombstoneCount === 0) {
    throw new InvalidPackError("Header sets HAS_TOMBSTONES but tombstoneCount is 0");
  }
  if (!hasTombstones && tombstoneCount > 0) {
    throw new InvalidPackError("Header omits HAS_TOMBSTONES but tombstoneCount > 0");
  }
  const liveEntries = entryCount - tombstoneCount;
  if (uniquePayloadCount > liveEntries) {
    throw new InvalidPackError(
      `uniquePayloadCount (${uniquePayloadCount}) exceeds live entries (${liveEntries})`,
    );
  }
  if (liveEntries > 0 && uniquePayloadCount === 0) {
    throw new InvalidPackError("Archive with live entries cannot have zero uniquePayloadCount");
  }

  if (hasFilter && filterLength === 0) {
    throw new InvalidPackError("Header sets HAS_FILTER but filterLength is 0");
  }
  if (!hasFilter && (filterOffset !== 0 || filterLength !== 0 || filterCrc32 !== 0)) {
    throw new InvalidPackError("Header omits HAS_FILTER but filter fields are non-zero");
  }

  if (hasDict && dictLength === 0) {
    throw new InvalidPackError("Header sets HAS_DICT but dictLength is 0");
  }
  if (!hasDict && (dictOffset !== 0 || dictLength !== 0 || dictCrc32 !== 0)) {
    throw new InvalidPackError("Header omits HAS_DICT but dictionary fields (bytes 112..123) are non-zero");
  }
  if (hasDict && payloadCompressionId === 0) {
    throw new InvalidPackError("Header sets HAS_DICT with payloadCompression='none'");
  }

  if (hasSolidBlockChecksums && !hasSolidBlocks) {
    throw new InvalidPackError("Header sets SOLID_BLOCK_CRC32 without SOLID_BLOCKS");
  }

  if (mode === MODE_WHOLE) {
    if (
      leafDirsOffset !== 0 ||
      leafDirsLength !== 0 ||
      dataOffset !== 0 ||
      dataLength !== 0 ||
      payloadCompressionId !== 0 ||
      hasLeafDirs ||
      hasSolidBlocks ||
      hasSolidBlockChecksums ||
      hasDict
    ) {
      throw new InvalidPackError("HPK2 Mode 0 header contains non-zero Mode 1 fields");
    }
  } else {
    if (hasLeafDirs && leafDirsLength === 0) {
      throw new InvalidPackError("HPK2 sets HAS_LEAF_DIRS but leafDirsLength is 0");
    }
    if (!hasLeafDirs && (leafDirsOffset !== 0 || leafDirsLength !== 0)) {
      throw new InvalidPackError("HPK2 omits HAS_LEAF_DIRS but leafDirs section is non-zero");
    }
    if (hasSolidBlocks && liveEntries > 0 && dataLength === 0) {
      throw new InvalidPackError("HPK2 sets SOLID_BLOCKS with live entries but dataLength is 0");
    }
  }

  // Validate present section bounds and non-overlap.
  const sections: Array<{ name: string; start: number; end: number }> = [
    { name: "header", start: 0, end: HEADER_V2_BYTES },
  ];
  const addSection = (name: string, offset: number, length: number, required = false): void => {
    if (length === 0) {
      if (required) throw new InvalidPackError(`Required HPK2 section "${name}" has zero length`);
      if (offset !== 0) {
        throw new InvalidPackError(`Empty HPK2 section "${name}" has non-zero offset ${offset}`);
      }
      return;
    }
    if (offset < HEADER_V2_BYTES || offset + length > totalArchiveBytes) {
      throw new InvalidPackError(
        `HPK2 section "${name}" [${offset}, ${offset + length}) out of bounds [${HEADER_V2_BYTES}, ${totalArchiveBytes})`,
      );
    }
    sections.push({ name, start: offset, end: offset + length });
  };

  addSection("metadata", metadataOffset, metadataLength, false);
  addSection("filter", filterOffset, filterLength, false);
  addSection("dict", dictOffset, dictLength, false);
  addSection("rootDir", rootDirOffset, rootDirLength, true);
  addSection("leafDirs", leafDirsOffset, leafDirsLength, false);
  addSection("data", dataOffset, dataLength, false);

  sections.sort((a, b) => a.start - b.start);
  for (let i = 1; i < sections.length; i += 1) {
    const prev = sections[i - 1]!;
    const cur = sections[i]!;
    if (cur.start < prev.end) {
      throw new InvalidPackError(
        `HPK2 sections "${prev.name}" and "${cur.name}" overlap at byte ${cur.start}`,
      );
    }
  }

  const directoryEndOffset =
    mode === MODE_WHOLE
      ? totalArchiveBytes
      : Math.max(
          HEADER_V2_BYTES,
          metadataLength > 0 ? metadataOffset + metadataLength : 0,
          filterLength > 0 ? filterOffset + filterLength : 0,
          dictLength > 0 ? dictOffset + dictLength : 0,
          rootDirOffset + rootDirLength,
          leafDirsLength > 0 ? leafDirsOffset + leafDirsLength : 0,
        );

  return {
    magic: "HPK2",
    version: 2,
    headerBytes: HEADER_V2_BYTES,
    mode,
    flags,
    clustered,
    deduplicated,
    hasLeafDirs,
    hasFilter,
    hasTombstones,
    hasSolidBlocks,
    hasSolidBlockChecksums,
    hasDict,
    internalCompression,
    internalCompressionId,
    payloadCompression,
    payloadCompressionId,
    keyMode,
    keyModeId,
    keyKind,
    keyKindName: keyKindV2IdToName(keyKind),
    entryCount,
    uniquePayloadCount,
    tombstoneCount,
    metadataOffset,
    metadataLength,
    filterOffset,
    filterLength,
    dictOffset,
    dictLength,
    rootDirOffset,
    rootDirLength,
    leafDirsOffset,
    leafDirsLength,
    dataOffset,
    dataLength,
    totalArchiveBytes,
    directoryEndOffset,
    rootDirCrc32,
    metadataCrc32,
    filterCrc32,
    dictCrc32,
    headerCrc32,
  };
}

/** Lift a decoded `HPK1` header into the unified `HexPackV2Header` shape. */
export function liftV1Header(h: HexPackHeader): HexPackV2Header {
  return {
    magic: "HPK1",
    version: 1,
    headerBytes: HEADER_BYTES,
    mode: h.mode,
    flags: h.flags,
    clustered: h.clustered,
    deduplicated: h.deduplicated,
    hasLeafDirs: h.hasLeafDirs,
    hasFilter: false,
    hasTombstones: false,
    hasSolidBlocks: false,
    hasSolidBlockChecksums: false,
    hasDict: false,
    internalCompression: h.internalCompression,
    internalCompressionId: h.internalCompressionId,
    payloadCompression: h.payloadCompression,
    payloadCompressionId: h.payloadCompressionId,
    keyMode: "uint64",
    keyModeId: KEY_MODE_UINT64,
    keyKind: h.keyKind,
    keyKindName: h.keyKindName,
    entryCount: h.entryCount,
    uniquePayloadCount: h.uniquePayloadCount,
    tombstoneCount: 0,
    metadataOffset: h.metadataOffset,
    metadataLength: h.metadataLength,
    filterOffset: 0,
    filterLength: 0,
    dictOffset: 0,
    dictLength: 0,
    rootDirOffset: h.rootDirOffset,
    rootDirLength: h.rootDirLength,
    leafDirsOffset: h.leafDirsOffset,
    leafDirsLength: h.leafDirsLength,
    dataOffset: h.dataOffset,
    dataLength: h.dataLength,
    totalArchiveBytes: h.totalArchiveBytes,
    directoryEndOffset: h.directoryEndOffset,
    rootDirCrc32: h.rootDirCrc32,
    metadataCrc32: h.metadataCrc32,
    filterCrc32: 0,
    dictCrc32: 0,
    headerCrc32: h.headerCrc32,
  };
}

/** Auto-detect and decode either an `HPK1` (96 B) or `HPK2` (128 B) header. */
export function decodeAnyHeader(bytes: Uint8Array): HexPackV2Header {
  if (bytes.byteLength < 4) {
    throw new InvalidPackError("Archive header truncated (< 4 bytes)");
  }
  if (
    bytes[0] === MAGIC_V2_0 &&
    bytes[1] === MAGIC_V2_1 &&
    bytes[2] === MAGIC_V2_2 &&
    bytes[3] === MAGIC_V1_3
  ) {
    return liftV1Header(decodeHeader(bytes));
  }
  if (
    bytes[0] === MAGIC_V2_0 &&
    bytes[1] === MAGIC_V2_1 &&
    bytes[2] === MAGIC_V2_2 &&
    bytes[3] === MAGIC_V2_3
  ) {
    return decodeHeaderV2(bytes);
  }
  throw new InvalidPackError("Invalid archive magic (expected HPK1 or HPK2)");
}

// ---------------------------------------------------------------------------
// uint64 Tombstone & Solid-Block Directory Codecs
// ---------------------------------------------------------------------------

export interface U64V2DirectoryEntry extends DirectoryEntry {
  readonly tombstone: boolean;
  /** Zero-based item index inside the solid block when `FLAG_SOLID_BLOCKS` is active (`0` otherwise). */
  readonly itemIndex?: number | undefined;
}

export function encodeU64V2Directory(
  entries: readonly U64V2DirectoryEntry[],
  hasTombstones: boolean,
  hasSolidBlocks = false,
): Uint8Array {
  if (!hasTombstones && !hasSolidBlocks) {
    return encodeDirectory(entries);
  }
  const n = entries.length;
  const w = new ByteWriter(Math.max(32, n * 12));
  w.varint(n);
  if (n === 0) return w.finish();

  if (hasTombstones) {
    const tombBits = new Uint8Array(Math.ceil(n / 8));
    for (let i = 0; i < n; i += 1) {
      if (entries[i]!.tombstone) tombBits[i >>> 3]! |= 1 << (i & 7);
    }
    w.bytes(tombBits);
  }

  let prevKey = 0n;
  for (let i = 0; i < n; i += 1) {
    const e = entries[i]!;
    if (i === 0) {
      w.varintBigInt(e.key);
    } else {
      const prev = entries[i - 1]!;
      const minNext = prev.runLength > 0 ? prev.key + BigInt(prev.runLength) : prev.key + 1n;
      if (e.key < minNext) {
        throw new InvalidPackError("u64 v2 directory entries are not strictly ascending");
      }
      w.varintBigInt(e.key - prevKey);
    }
    prevKey = e.key;
  }

  for (let i = 0; i < n; i += 1) {
    const rl = entries[i]!.runLength;
    if (hasSolidBlocks && rl === 0) {
      throw new InvalidPackError("Leaf-pointer u64 directory cannot use solid-block encoding");
    }
    w.varint(rl);
  }
  for (let i = 0; i < n; i += 1) w.varint(entries[i]!.tombstone ? 0 : entries[i]!.length);

  if (hasSolidBlocks) {
    // 0 = same block as previous live entry; 1 = contiguous next block; else offset + 2
    let prevBlockOffset: number | null = null;
    let prevBlockEnd: number | null = null;
    for (let i = 0; i < n; i += 1) {
      const e = entries[i]!;
      if (e.tombstone) {
        w.varintBigInt(0n);
        continue;
      }
      if (prevBlockOffset !== null && e.offset === prevBlockOffset) {
        w.varintBigInt(0n);
      } else if (prevBlockEnd !== null && e.offset === prevBlockEnd) {
        w.varintBigInt(1n);
      } else {
        w.varintBigInt(BigInt(e.offset) + 2n);
      }
      prevBlockOffset = e.offset;
      prevBlockEnd = e.offset + e.length;
    }
    for (let i = 0; i < n; i += 1) {
      const e = entries[i]!;
      w.varint(e.tombstone ? 0 : (e.itemIndex ?? 0));
    }
  } else {
    let prevDataEnd: number | null = null;
    for (let i = 0; i < n; i += 1) {
      const e = entries[i]!;
      if (e.tombstone) {
        w.varintBigInt(0n);
        continue;
      }
      if (e.runLength > 0 && prevDataEnd !== null && e.offset === prevDataEnd) {
        w.varintBigInt(0n);
      } else {
        w.varintBigInt(BigInt(e.offset) + 1n);
      }
      prevDataEnd = e.runLength > 0 ? e.offset + e.length : null;
    }
  }

  return w.finish();
}

export function decodeU64V2Directory(
  bytes: Uint8Array,
  options: {
    readonly allowLeafPointers: boolean;
    readonly hasTombstones: boolean;
    readonly hasSolidBlocks?: boolean | undefined;
    readonly leafDirsLength: number;
    readonly dataLength: number;
    readonly payloadCompressionId: number;
  },
): U64V2DirectoryEntry[] {
  const hasSolid = Boolean(options.hasSolidBlocks);
  if (!options.hasTombstones && !hasSolid) {
    return decodeDirectory(bytes, options).map((e) => ({ ...e, tombstone: false }));
  }

  const r = new ByteReader(bytes);
  const count = r.varint();
  if (count === 0) {
    if (!r.done()) throw new InvalidPackError("Empty u64 v2 directory has trailing bytes");
    return [];
  }

  const bitsetBytes = options.hasTombstones ? Math.ceil(count / 8) : 0;
  const perEntryMin = hasSolid ? 5 : 4;
  if (bitsetBytes + count * perEntryMin > r.remaining) {
    throw new InvalidPackError(`u64 v2 directory entry count (${count}) exceeds buffer capacity`);
  }
  const tombBits = options.hasTombstones ? r.slice(bitsetBytes) : null;
  const isTomb = (i: number): boolean =>
    tombBits !== null && (tombBits[i >>> 3]! & (1 << (i & 7))) !== 0;

  const keys = new Array<bigint>(count);
  for (let i = 0; i < count; i += 1) {
    const delta = r.varintBigInt();
    if (i === 0) {
      keys[0] = delta;
    } else {
      const next = keys[i - 1]! + delta;
      if (next > MAX_UINT64) throw new InvalidPackError("u64 v2 directory key overflows uint64");
      keys[i] = next;
    }
  }

  const runLengths = new Array<number>(count);
  for (let i = 0; i < count; i += 1) {
    const rl = r.varint();
    if (rl === 0 && !options.allowLeafPointers) {
      throw new InvalidPackError("Leaf u64 v2 directory cannot contain leaf pointers");
    }
    if (rl === 0 && hasSolid) {
      throw new InvalidPackError("Solid-block u64 v2 directory cannot contain leaf pointers");
    }
    if (rl === 0 && isTomb(i)) {
      throw new InvalidPackError("Leaf pointer cannot be marked as tombstone");
    }
    runLengths[i] = rl;
  }

  for (let i = 1; i < count; i += 1) {
    const prevKey = keys[i - 1]!;
    const prevRun = runLengths[i - 1]!;
    const minNext = prevRun > 0 ? prevKey + BigInt(prevRun) : prevKey + 1n;
    if (keys[i]! < minNext) {
      throw new InvalidPackError("u64 v2 directory keys overlap or are not ascending");
    }
  }
  if (count > 0 && runLengths[count - 1]! > 0) {
    if (keys[count - 1]! + BigInt(runLengths[count - 1]!) - 1n > MAX_UINT64) {
      throw new InvalidPackError("u64 v2 directory runLength overflows uint64");
    }
  }

  const lengths = new Array<number>(count);
  for (let i = 0; i < count; i += 1) {
    const len = r.varint();
    const rl = runLengths[i]!;
    const tomb = isTomb(i);
    if (rl === 0 && len === 0) throw new InvalidPackError("Leaf pointer has zero length");
    if (tomb && len !== 0) throw new InvalidPackError("Tombstone must have zero length");
    if (!tomb && rl > 0 && len === 0 && (options.payloadCompressionId !== 0 || hasSolid)) {
      throw new InvalidPackError(
        hasSolid ? "Solid block entry cannot have zero length" : "Compressed data payload cannot have zero length",
      );
    }
    lengths[i] = len;
  }

  if (hasSolid) {
    const offsets = new Array<number>(count);
    let prevBlockOffset: number | null = null;
    let prevBlockEnd: number | null = null;
    for (let i = 0; i < count; i += 1) {
      const rawOff = r.varintBigInt();
      const tomb = isTomb(i);
      const len = lengths[i]!;
      if (tomb) {
        if (rawOff !== 0n) throw new InvalidPackError("Tombstone must have offset marker 0");
        offsets[i] = 0;
        continue;
      }
      let offsetBig: bigint;
      if (rawOff === 0n) {
        if (prevBlockOffset === null) {
          throw new InvalidPackError("Invalid same-block offset marker (0) in u64 solid directory");
        }
        offsetBig = BigInt(prevBlockOffset);
      } else if (rawOff === 1n) {
        if (prevBlockEnd === null) {
          throw new InvalidPackError("Invalid contiguous-block offset marker (1) in u64 solid directory");
        }
        offsetBig = BigInt(prevBlockEnd);
      } else {
        offsetBig = rawOff - 2n;
      }
      if (offsetBig > MAX_SAFE_BIGINT) {
        throw new InvalidPackError("u64 v2 directory offset exceeds JS safe integer range");
      }
      const offset = Number(offsetBig);
      if (offset < 0 || offset + len > options.dataLength) {
        throw new InvalidPackError(`u64 v2 solid directory entry ${i} out of data bounds`);
      }
      offsets[i] = offset;
      prevBlockOffset = offset;
      prevBlockEnd = offset + len;
    }

    const entries = new Array<U64V2DirectoryEntry>(count);
    for (let i = 0; i < count; i += 1) {
      const itemIndex = r.varint();
      const tomb = isTomb(i);
      if (tomb && itemIndex !== 0) {
        throw new InvalidPackError("Tombstone must have itemIndex 0");
      }
      entries[i] = tomb
        ? { key: keys[i]!, offset: 0, length: 0, runLength: runLengths[i]!, tombstone: true, itemIndex: 0 }
        : {
            key: keys[i]!,
            offset: offsets[i]!,
            length: lengths[i]!,
            runLength: runLengths[i]!,
            tombstone: false,
            itemIndex,
          };
    }

    if (!r.done()) {
      throw new InvalidPackError(`u64 v2 directory has ${r.remaining} trailing bytes`);
    }
    return entries;
  }

  const entries = new Array<U64V2DirectoryEntry>(count);
  let prevDataEnd: number | null = null;
  for (let i = 0; i < count; i += 1) {
    const rawOff = r.varintBigInt();
    const rl = runLengths[i]!;
    const tomb = isTomb(i);
    const len = lengths[i]!;

    if (tomb) {
      if (rawOff !== 0n) throw new InvalidPackError("Tombstone must have offset marker 0");
      entries[i] = { key: keys[i]!, offset: 0, length: 0, runLength: rl, tombstone: true };
      continue;
    }

    let offsetBig: bigint;
    if (rawOff === 0n) {
      if (rl === 0 || prevDataEnd === null) {
        throw new InvalidPackError("Invalid contiguous offset marker (0) in u64 v2 directory");
      }
      offsetBig = BigInt(prevDataEnd);
    } else {
      offsetBig = rawOff - 1n;
    }
    if (offsetBig > MAX_SAFE_BIGINT) {
      throw new InvalidPackError("u64 v2 directory offset exceeds JS safe integer range");
    }
    const offset = Number(offsetBig);
    const limit = rl === 0 ? options.leafDirsLength : options.dataLength;
    if (offset < 0 || offset + len > limit) {
      throw new InvalidPackError(`u64 v2 directory entry ${i} out of section bounds`);
    }
    entries[i] = { key: keys[i]!, offset, length: len, runLength: rl, tombstone: false };
    prevDataEnd = rl > 0 ? offset + len : null;
  }

  if (!r.done()) {
    throw new InvalidPackError(`u64 v2 directory has ${r.remaining} trailing bytes`);
  }
  return entries;
}

export interface U64WholeV2Entry {
  readonly key: bigint;
  readonly value: Uint8Array | null;
  readonly tombstone: boolean;
}

function encodeU64V2WholeBody(
  sorted: readonly U64WholeV2Entry[],
  uniqueValues: readonly Uint8Array[],
  valueIndices: readonly number[] | null,
  hasTombstones: boolean,
): Uint8Array {
  if (!hasTombstones) {
    const plain: WholeBodyEntry[] = sorted.map((e) => ({ key: e.key, value: e.value! }));
    return encodeWholeBody(plain, uniqueValues, valueIndices);
  }
  const n = sorted.length;
  const w = new ByteWriter(Math.max(32, n * 16));
  w.varint(n);
  if (n === 0) return w.finish();

  const tombBits = new Uint8Array(Math.ceil(n / 8));
  for (let i = 0; i < n; i += 1) {
    if (sorted[i]!.tombstone) tombBits[i >>> 3]! |= 1 << (i & 7);
  }
  w.bytes(tombBits);

  let prevKey = 0n;
  for (let i = 0; i < n; i += 1) {
    const key = sorted[i]!.key;
    if (i === 0) w.varintBigInt(key);
    else {
      if (key <= prevKey) throw new InvalidPackError("Mode 0 u64 keys must be ascending");
      w.varintBigInt(key - prevKey);
    }
    prevKey = key;
  }

  if (valueIndices === null) {
    for (let i = 0; i < n; i += 1) w.varint(sorted[i]!.tombstone ? 0 : sorted[i]!.value!.byteLength);
    for (let i = 0; i < n; i += 1) {
      if (!sorted[i]!.tombstone && sorted[i]!.value!.byteLength > 0) w.bytes(sorted[i]!.value!);
    }
  } else {
    for (let i = 0; i < n; i += 1) w.varint(sorted[i]!.tombstone ? 0 : valueIndices[i]!);
    w.varint(uniqueValues.length);
    for (let i = 0; i < uniqueValues.length; i += 1) w.varint(uniqueValues[i]!.byteLength);
    for (let i = 0; i < uniqueValues.length; i += 1) w.bytes(uniqueValues[i]!);
  }
  return w.finish();
}

function decodeU64V2WholeBody(
  bytes: Uint8Array,
  header: HexPackV2Header,
): Map<bigint, { value: Uint8Array | null; tombstone: boolean }> {
  if (!header.hasTombstones) {
    // Reuse HPK1 decoder directly via compatible view
    const compat = {
      ...header,
      magic: "HPK1",
      version: 1,
      keyKindName: "uint64" as const,
    } as unknown as HexPackHeader;
    const m = decodeWholeBody(bytes, compat);
    const out = new Map<bigint, { value: Uint8Array | null; tombstone: boolean }>();
    for (const [k, v] of m) out.set(k, { value: v, tombstone: false });
    return out;
  }

  const r = new ByteReader(bytes);
  const count = r.varint();
  if (count !== header.entryCount) {
    throw new InvalidPackError(`Mode 0 u64 entryCount mismatch (${count} vs ${header.entryCount})`);
  }
  const out = new Map<bigint, { value: Uint8Array | null; tombstone: boolean }>();
  if (count === 0) {
    if (!r.done()) throw new InvalidPackError("Empty Mode 0 u64 body has trailing bytes");
    return out;
  }

  const bitsetBytes = Math.ceil(count / 8);
  if (bitsetBytes + count * 2 > r.remaining) {
    throw new InvalidPackError(
      `Mode 0 u64 entryCount (${count}) exceeds buffer capacity (${r.remaining} bytes)`,
    );
  }
  const tombBits = r.slice(bitsetBytes);
  const isTomb = (i: number): boolean => (tombBits[i >>> 3]! & (1 << (i & 7))) !== 0;

  const keys = new Array<bigint>(count);
  for (let i = 0; i < count; i += 1) {
    const d = r.varintBigInt();
    if (i === 0) keys[0] = d;
    else {
      if (d === 0n) throw new InvalidPackError("Duplicate key in Mode 0 u64 body");
      const next = keys[i - 1]! + d;
      if (next > MAX_UINT64) throw new InvalidPackError("Mode 0 u64 key overflow");
      keys[i] = next;
    }
  }

  if (!header.deduplicated) {
    const lengths = new Array<number>(count);
    let total = 0;
    for (let i = 0; i < count; i += 1) {
      const len = r.varint();
      if (isTomb(i) && len !== 0) throw new InvalidPackError("Mode 0 tombstone has non-zero length");
      lengths[i] = len;
      total += len;
    }
    if (total !== r.remaining) throw new InvalidPackError("Mode 0 payload length mismatch");
    for (let i = 0; i < count; i += 1) {
      out.set(
        keys[i]!,
        isTomb(i) ? { value: null, tombstone: true } : { value: r.slice(lengths[i]!), tombstone: false },
      );
    }
  } else {
    const indices = new Array<number>(count);
    for (let i = 0; i < count; i += 1) indices[i] = r.varint();
    const uniqueCount = r.varint();
    if (uniqueCount !== header.uniquePayloadCount) {
      throw new InvalidPackError("Mode 0 uniquePayloadCount mismatch");
    }
    if (uniqueCount > r.remaining) {
      throw new InvalidPackError(
        `Mode 0 uniquePayloadCount (${uniqueCount}) exceeds remaining buffer (${r.remaining} bytes)`,
      );
    }
    const uLens = new Array<number>(uniqueCount);
    let total = 0;
    for (let i = 0; i < uniqueCount; i += 1) {
      const l = r.varint();
      uLens[i] = l;
      total += l;
    }
    if (total !== r.remaining) throw new InvalidPackError("Mode 0 unique payload size mismatch");
    const uniqueVals = new Array<Uint8Array>(uniqueCount);
    for (let i = 0; i < uniqueCount; i += 1) uniqueVals[i] = r.slice(uLens[i]!);
    for (let i = 0; i < count; i += 1) {
      if (isTomb(i)) {
        out.set(keys[i]!, { value: null, tombstone: true });
      } else {
        const idx = indices[i]!;
        if (idx >= uniqueCount) throw new InvalidPackError("Mode 0 payload index out of range");
        out.set(keys[i]!, { value: uniqueVals[idx]!, tombstone: false });
      }
    }
  }

  if (!r.done()) throw new InvalidPackError("Mode 0 u64 body has trailing bytes");
  return out;
}

// ---------------------------------------------------------------------------
// HPK2 Encoder (uint64 & bytes keys, Binary Fuse8 filter, tombstones, 2-level dirs)
// ---------------------------------------------------------------------------

export interface PackV2U64EntryInput {
  readonly key: KeyInput;
  readonly value?: Uint8Array | undefined;
  readonly tombstone?: boolean | undefined;
  readonly coord?: readonly [lat: number, lng: number] | undefined;
  readonly precompressed?: boolean | undefined;
}

export interface PackV2BytesEntryInput {
  readonly key: BytesKeyInput;
  readonly value?: Uint8Array | undefined;
  readonly tombstone?: boolean | undefined;
  readonly coord?: readonly [lat: number, lng: number] | undefined;
  readonly precompressed?: boolean | undefined;
}

export type PackV2EntryInput = PackV2U64EntryInput | PackV2BytesEntryInput;

export interface EncodeV2Options {
  /** Key space mode: `"uint64"` (default) or `"bytes"` (arbitrary byte/UTF-8 string keys). */
  readonly keyMode?: KeyModeName | undefined;
  /** Embed an uncompressed Binary Fuse8 membership filter for 0-GET miss rejection. Default `true`. */
  readonly enableFilter?: boolean | undefined;
  /** Archives `<= wholePackMaxBytes` use Mode 0. Set `0` to force Mode 1. Default `131072` (128 KiB). */
  readonly wholePackMaxBytes?: number | undefined;
  /** Maximum Root Directory compressed bytes before splitting into 2-level Leaf Directories. Default `65536`. */
  readonly rootDirBudgetBytes?: number | undefined;
  /** Target entries per Leaf Directory when 2-level split is triggered. Default `2048`. */
  readonly leafTargetEntries?: number | undefined;
  /** Compression for Metadata, Directories, and Mode-0 Whole Body. Default `"gzip"`. */
  readonly internalCompression?: CompressionName | undefined;
  /** Compression for Mode-1 payloads. Default `"gzip"`. */
  readonly payloadCompression?: CompressionName | undefined;
  /** Advisory key kind stored in header. */
  readonly keyKind?: KeyKindV2Name | number | undefined;
  /** Deduplicate identical payloads by content hash + byte equality. Default `true`. */
  readonly deduplicate?: boolean | undefined;
  /** 2D Hilbert curve order (`1..20`) when entries supply `coord`. Default `16`. */
  readonly hilbertOrder?: number | undefined;
  /**
   * Enable Mode-1 Hilbert Solid-Block Packing by grouping physically adjacent unique payloads into
   * compressed solid blocks up to `solidBlockTargetBytes` uncompressed bytes (e.g. `65536` or `131072`).
   * Omit or leave `undefined` for standard per-entry Mode-1 compression.
   */
  readonly solidBlockTargetBytes?: number | undefined;
  /**
   * Append a trailing 4-byte little-endian IEEE CRC32 checksum to each on-disk Mode-1 solid block
   * (`FLAG_SOLID_BLOCK_CRC32`) and verify it before decompression on read and `verify({ deep: true })`.
   * Opt-in (default `false`) for full backward compatibility with `v0.8.0` readers.
   * Requires `solidBlockTargetBytes`.
   */
  readonly solidBlockChecksums?: boolean | undefined;
  /**
   * Optional raw archive-level shared compression dictionary embedded in the `HPK2` prefix `dict`
   * section (`FLAG_HAS_DICT`) and passed to `payloadCompression` codecs (e.g. trained `zstd` or
   * `deflate-raw` dictionary). Requires `payloadCompression !== "none"`.
   */
  readonly dictionary?: Uint8Array | undefined;
  /** Optional JSON-serializable metadata or raw `Uint8Array`. */
  readonly metadata?: unknown;
  /** Optional custom compression codecs (e.g. `zstd`, `brotli`, or dictionary-capable `deflate-raw`). */
  readonly codecs?: CompressionCodecRegistry | undefined;
}

export interface EncodedPackV2Sections {
  readonly header: HexPackV2Header;
  readonly headerBytes: Uint8Array;
  readonly metadataBytes: Uint8Array;
  readonly filterBytes: Uint8Array;
  readonly dictBytes: Uint8Array;
  readonly rootDirBytes: Uint8Array;
  readonly leafDirsBytes: Uint8Array;
  readonly dataBlobs: readonly Uint8Array[];
  readonly solidBlockCount: number;
  readonly totalArchiveBytes: number;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function payloadHashKey(bytes: Uint8Array): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x050c5d1f;
  for (let i = 0; i < bytes.byteLength; i += 1) {
    const b = bytes[i]!;
    h1 ^= b;
    h1 = Math.imul(h1, 0x01000193) >>> 0;
    h2 ^= b ^ (i & 0xff);
    h2 = Math.imul(h2, 0x01000193) >>> 0;
  }
  return `${bytes.byteLength}:${h1.toString(16)}:${h2.toString(16)}`;
}

function concatSegments(segments: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const s of segments) total += s.byteLength;
  const out = new Uint8Array(total);
  let pos = 0;
  for (const s of segments) {
    if (s.byteLength === 0) continue;
    out.set(s, pos);
    pos += s.byteLength;
  }
  return out;
}

async function collectAll<T>(input: Iterable<T> | AsyncIterable<T>): Promise<T[]> {
  const out: T[] = [];
  if (input !== null && typeof input === "object" && Symbol.iterator in input) {
    for (const item of input as Iterable<T>) out.push(item);
    return out;
  }
  if (input !== null && typeof input === "object" && Symbol.asyncIterator in input) {
    for await (const item of input as AsyncIterable<T>) out.push(item);
    return out;
  }
  throw new HexPackError("INVALID_ARGUMENT", "Entries must be an Iterable or AsyncIterable");
}

async function encodeMetaV2(
  metadata: unknown,
  internalCompression: CompressionName,
  codecs?: CompressionCodecRegistry,
): Promise<{ bytes: Uint8Array; offset: number; crc: number }> {
  if (metadata === undefined) return { bytes: EMPTY_BYTES, offset: 0, crc: 0 };
  let raw: Uint8Array;
  if (metadata instanceof Uint8Array) {
    raw = metadata;
  } else {
    const json = JSON.stringify(metadata);
    if (typeof json !== "string") {
      throw new HexPackError("INVALID_ARGUMENT", "Metadata must be JSON-serializable or Uint8Array");
    }
    raw = TEXT_ENCODER.encode(json);
  }
  const bytes = await compressBytes(raw, internalCompression, codecs);
  return { bytes, offset: bytes.byteLength > 0 ? HEADER_V2_BYTES : 0, crc: bytes.byteLength > 0 ? crc32(bytes) : 0 };
}

/**
 * Encode an `HPK2` archive into structured sections (shared by in-memory `encodePackV2`
 * and streaming Node.js `writePackV2File`).
 */
export async function encodePackV2Sections(
  entriesInput: Iterable<PackV2EntryInput> | AsyncIterable<PackV2EntryInput>,
  options?: EncodeV2Options,
): Promise<EncodedPackV2Sections> {
  const keyModeName: KeyModeName = options?.keyMode ?? "uint64";
  if (keyModeName !== "uint64" && keyModeName !== "bytes") {
    throw new HexPackError("INVALID_ARGUMENT", `Invalid keyMode: ${String(keyModeName)}`);
  }
  const keyModeId: KeyModeId = keyModeName === "bytes" ? KEY_MODE_BYTES : KEY_MODE_UINT64;
  const enableFilter = options?.enableFilter ?? true;
  const wholePackMaxBytes = options?.wholePackMaxBytes ?? DEFAULT_WHOLE_PACK_MAX_BYTES;
  const rootDirBudgetBytes = options?.rootDirBudgetBytes ?? DEFAULT_ROOT_DIR_BUDGET_BYTES;
  const leafTargetEntries = options?.leafTargetEntries ?? DEFAULT_LEAF_TARGET_ENTRIES;
  if (!Number.isSafeInteger(wholePackMaxBytes) || wholePackMaxBytes < 0) {
    throw new HexPackError("INVALID_ARGUMENT", `wholePackMaxBytes must be >= 0, got ${wholePackMaxBytes}`);
  }
  if (!Number.isSafeInteger(rootDirBudgetBytes) || rootDirBudgetBytes < 64) {
    throw new HexPackError("INVALID_ARGUMENT", `rootDirBudgetBytes must be >= 64, got ${rootDirBudgetBytes}`);
  }
  if (!Number.isSafeInteger(leafTargetEntries) || leafTargetEntries < 2) {
    throw new HexPackError("INVALID_ARGUMENT", `leafTargetEntries must be >= 2, got ${leafTargetEntries}`);
  }
  const internalCompression: CompressionName = options?.internalCompression ?? "gzip";
  const payloadCompression: CompressionName = options?.payloadCompression ?? "gzip";
  const internalCompressionId = compressionNameToId(internalCompression);
  const payloadCompressionId = compressionNameToId(payloadCompression);
  const keyKind = resolveKeyKindV2Id(options?.keyKind, keyModeId);
  const deduplicate = options?.deduplicate ?? true;
  const hilbertOrder = options?.hilbertOrder ?? DEFAULT_HILBERT_ORDER;
  const codecs = options?.codecs;
  const solidBlockTargetBytes = options?.solidBlockTargetBytes;
  if (solidBlockTargetBytes !== undefined) {
    if (!Number.isSafeInteger(solidBlockTargetBytes) || solidBlockTargetBytes < 1) {
      throw new HexPackError(
        "INVALID_ARGUMENT",
        `solidBlockTargetBytes must be a positive safe integer, got ${solidBlockTargetBytes}`,
      );
    }
  }
  const solidBlockChecksums = Boolean(options?.solidBlockChecksums);
  if (solidBlockChecksums && solidBlockTargetBytes === undefined) {
    throw new HexPackError("INVALID_ARGUMENT", "solidBlockChecksums requires solidBlockTargetBytes");
  }
  const rawDictionary = options?.dictionary;
  if (rawDictionary !== undefined && !(rawDictionary instanceof Uint8Array)) {
    throw new HexPackError("INVALID_ARGUMENT", "dictionary must be a Uint8Array");
  }
  const hasInputDict = rawDictionary !== undefined && rawDictionary.byteLength > 0;
  if (hasInputDict && payloadCompressionId === 0) {
    throw new HexPackError(
      "INVALID_ARGUMENT",
      'Archive dictionary requires payloadCompression !== "none"',
    );
  }
  if (hasInputDict && rawDictionary.byteLength > 0xffffffff) {
    throw new HexPackError("INVALID_ARGUMENT", "dictionary exceeds 4 GiB header limit");
  }

  const rawList = await collectAll(entriesInput);

  interface NormItem {
    readonly u64Key: bigint;
    readonly bytesKey: Uint8Array;
    readonly value: Uint8Array | null;
    readonly tombstone: boolean;
    readonly hilbert: number | null;
    readonly precompressed: boolean;
  }

  const normalized: NormItem[] = [];
  let hasAnyCoord = false;
  let hasAnyPrecompressed = false;
  let tombstoneCount = 0;
  let rawPayloadTotal = 0;

  for (const item of rawList) {
    const tombstone = Boolean(item.tombstone);
    if (tombstone) {
      tombstoneCount += 1;
    } else if (!(item.value instanceof Uint8Array)) {
      throw new HexPackError("INVALID_ARGUMENT", "Non-tombstone HPK2 entry must supply a Uint8Array value");
    }
    const val = tombstone ? null : item.value!;
    const precompressed = !tombstone && Boolean(item.precompressed) && payloadCompressionId !== 0;
    if (precompressed) {
      if (solidBlockTargetBytes !== undefined) {
        throw new HexPackError(
          "INVALID_ARGUMENT",
          "Cannot combine precompressed: true entries with solidBlockTargetBytes",
        );
      }
      if (!val || val.byteLength === 0) {
        throw new HexPackError("INVALID_ARGUMENT", "precompressed payload cannot be empty");
      }
      if (payloadCompression === "gzip" && (val.byteLength < 2 || val[0] !== 0x1f || val[1] !== 0x8b)) {
        throw new HexPackError("INVALID_ARGUMENT", "precompressed gzip payload is missing 0x1f 0x8b magic");
      }
      hasAnyPrecompressed = true;
    }
    if (val) rawPayloadTotal += val.byteLength;

    let hilbert: number | null = null;
    if (!tombstone && item.coord !== undefined) {
      hasAnyCoord = true;
      hilbert = latLngToHilbert(item.coord[0], item.coord[1], hilbertOrder);
    }

    if (keyModeId === KEY_MODE_UINT64) {
      const k = parseKey((item as PackV2U64EntryInput).key);
      normalized.push({ u64Key: k, bytesKey: EMPTY_BYTES, value: val, tombstone, hilbert, precompressed });
    } else {
      const k = normalizeBytesKey((item as PackV2BytesEntryInput).key);
      normalized.push({ u64Key: 0n, bytesKey: k, value: val, tombstone, hilbert, precompressed });
    }
  }

  // Sort strictly ascending & reject duplicate keys.
  if (keyModeId === KEY_MODE_UINT64) {
    normalized.sort((a, b) => (a.u64Key < b.u64Key ? -1 : a.u64Key > b.u64Key ? 1 : 0));
    for (let i = 1; i < normalized.length; i += 1) {
      if (normalized[i]!.u64Key === normalized[i - 1]!.u64Key) {
        throw new HexPackError("INVALID_ARGUMENT", `Duplicate uint64 key: ${normalized[i]!.u64Key}`);
      }
    }
  } else {
    normalized.sort((a, b) => compareBytes(a.bytesKey, b.bytesKey));
    for (let i = 1; i < normalized.length; i += 1) {
      if (compareBytes(normalized[i]!.bytesKey, normalized[i - 1]!.bytesKey) === 0) {
        throw new HexPackError("INVALID_ARGUMENT", "Duplicate byte key in HPK2 archive");
      }
    }
  }

  const entryCount = normalized.length;
  const hasTombstones = tombstoneCount > 0;
  const meta = await encodeMetaV2(options?.metadata, internalCompression, codecs);

  // Build Binary Fuse8 filter if enabled and archive is non-empty.
  let filterBytes: Uint8Array = EMPTY_BYTES;
  if (enableFilter && entryCount > 0) {
    const filter =
      keyModeId === KEY_MODE_UINT64
        ? KeyFilter.buildFromU64(normalized.map((e) => e.u64Key))
        : KeyFilter.buildFromBytes(normalized.map((e) => e.bytesKey));
    filterBytes = filter.encode();
  }
  const hasFilter = filterBytes.byteLength > 0;
  const filterOffset = hasFilter ? HEADER_V2_BYTES + meta.bytes.byteLength : 0;
  const filterCrc32 = hasFilter ? crc32(filterBytes) : 0;

  // Deduplicate live values (preserving precompressed status separately to avoid mixing codecs).
  const uniqueValues: Uint8Array[] = [];
  const uniquePrecompressed: boolean[] = [];
  const uniqueHilbert: number[] = [];
  const entryToUnique = new Int32Array(entryCount).fill(-1);

  if (deduplicate) {
    const buckets = new Map<string, number[]>();
    for (let i = 0; i < entryCount; i += 1) {
      const item = normalized[i]!;
      if (item.tombstone) continue;
      const val = item.value!;
      const hk = `${item.precompressed ? "P" : "R"}:${payloadHashKey(val)}`;
      let bucket = buckets.get(hk);
      let foundIdx = -1;
      if (bucket) {
        for (const uIdx of bucket) {
          if (bytesEqual(uniqueValues[uIdx]!, val)) {
            foundIdx = uIdx;
            break;
          }
        }
      }
      if (foundIdx === -1) {
        foundIdx = uniqueValues.length;
        uniqueValues.push(val);
        uniquePrecompressed.push(item.precompressed);
        uniqueHilbert.push(item.hilbert ?? Number.MAX_SAFE_INTEGER);
        if (!bucket) {
          bucket = [];
          buckets.set(hk, bucket);
        }
        bucket.push(foundIdx);
      } else if (item.hilbert !== null && item.hilbert < uniqueHilbert[foundIdx]!) {
        uniqueHilbert[foundIdx] = item.hilbert;
      }
      entryToUnique[i] = foundIdx;
    }
  } else {
    for (let i = 0; i < entryCount; i += 1) {
      const item = normalized[i]!;
      if (item.tombstone) continue;
      const uIdx = uniqueValues.length;
      uniqueValues.push(item.value!);
      uniquePrecompressed.push(item.precompressed);
      uniqueHilbert.push(item.hilbert ?? Number.MAX_SAFE_INTEGER);
      entryToUnique[i] = uIdx;
    }
  }

  const uniquePayloadCount = uniqueValues.length;
  const isActuallyDedup = deduplicate && uniquePayloadCount < entryCount - tombstoneCount;

  // Decide Mode 0 (WHOLE) vs Mode 1 (INDEXED).
  const canUseWhole =
    !hasAnyPrecompressed &&
    !(hasInputDict && uniquePayloadCount > 0) &&
    (entryCount === 0 || (wholePackMaxBytes > 0 && rawPayloadTotal + entryCount * 20 <= wholePackMaxBytes * 2));

  if (canUseWhole) {
    const rawWhole =
      keyModeId === KEY_MODE_UINT64
        ? encodeU64V2WholeBody(
            normalized.map((e) => ({ key: e.u64Key, value: e.value, tombstone: e.tombstone })),
            uniqueValues,
            isActuallyDedup ? Array.from(entryToUnique) : null,
            hasTombstones,
          )
        : encodeBytesWholeBody(
            normalized.map((e) => ({ key: e.bytesKey, value: e.value, tombstone: e.tombstone })),
            uniqueValues,
            isActuallyDedup ? Array.from(entryToUnique) : null,
            hasTombstones,
          );
    const wholeCompressed = await compressBytes(rawWhole, internalCompression, codecs);
    const rootDirOffset = HEADER_V2_BYTES + meta.bytes.byteLength + filterBytes.byteLength;
    const totalArchiveBytes = rootDirOffset + wholeCompressed.byteLength;

    if (entryCount === 0 || totalArchiveBytes <= wholePackMaxBytes) {
      let flags = 0;
      if (isActuallyDedup) flags |= FLAG_DEDUPLICATED;
      if (hasFilter) flags |= FLAG_HAS_FILTER;
      if (hasTombstones) flags |= FLAG_HAS_TOMBSTONES;

      const headerBytes = encodeHeaderV2({
        mode: MODE_WHOLE,
        flags,
        internalCompressionId,
        payloadCompressionId: 0,
        keyModeId,
        keyKind,
        entryCount,
        uniquePayloadCount,
        tombstoneCount,
        metadataOffset: meta.offset,
        metadataLength: meta.bytes.byteLength,
        filterOffset,
        filterLength: filterBytes.byteLength,
        dictOffset: 0,
        dictLength: 0,
        rootDirOffset,
        rootDirLength: wholeCompressed.byteLength,
        leafDirsOffset: 0,
        leafDirsLength: 0,
        dataOffset: 0,
        dataLength: 0,
        totalArchiveBytes,
        rootDirCrc32: crc32(wholeCompressed),
        metadataCrc32: meta.crc,
        filterCrc32,
        dictCrc32: 0,
      });
      return {
        header: decodeHeaderV2(headerBytes),
        headerBytes,
        metadataBytes: meta.bytes,
        filterBytes,
        dictBytes: EMPTY_BYTES,
        rootDirBytes: wholeCompressed,
        leafDirsBytes: EMPTY_BYTES,
        dataBlobs: [],
        solidBlockCount: 0,
        totalArchiveBytes,
      };
    }
  }

  // --- Mode 1 (INDEXED) ---
  const hasDict = hasInputDict && uniquePayloadCount > 0;
  const dictBytes = hasDict ? rawDictionary.slice() : EMPTY_BYTES;
  const dictOffset = hasDict ? HEADER_V2_BYTES + meta.bytes.byteLength + filterBytes.byteLength : 0;
  const dictCrc32 = hasDict ? crc32(dictBytes) : 0;
  const activeDict = hasDict ? dictBytes : undefined;
  const actuallySolidBlocks = solidBlockTargetBytes !== undefined && uniquePayloadCount > 0;
  const actuallySolidBlockChecksums = actuallySolidBlocks && solidBlockChecksums;

  // Order unique blobs physically by Hilbert code (when coords present) or key order.
  const physicalOrder = Array.from({ length: uniquePayloadCount }, (_, i) => i);
  if (hasAnyCoord) {
    physicalOrder.sort((a, b) => uniqueHilbert[a]! - uniqueHilbert[b]! || a - b);
  }

  const uniqueOffset = new Float64Array(uniquePayloadCount);
  const uniqueLength = new Uint32Array(uniquePayloadCount);
  const uniqueItemIndex = new Uint32Array(uniquePayloadCount);
  let compressedBlobs: Uint8Array[];
  let solidBlockCount = 0;
  let dataLength = 0;

  if (actuallySolidBlocks) {
    // Partition physically ordered unique payloads into Hilbert solid blocks <= solidBlockTargetBytes.
    const blockPlans: number[][] = [];
    let curGroup: number[] = [];
    let curRawBytes = 0;
    for (let pos = 0; pos < uniquePayloadCount; pos += 1) {
      const uIdx = physicalOrder[pos]!;
      const itemLen = uniqueValues[uIdx]!.byteLength;
      if (curGroup.length > 0 && curRawBytes + itemLen > solidBlockTargetBytes) {
        blockPlans.push(curGroup);
        curGroup = [];
        curRawBytes = 0;
      }
      curGroup.push(uIdx);
      curRawBytes += itemLen;
    }
    if (curGroup.length > 0) blockPlans.push(curGroup);

    solidBlockCount = blockPlans.length;
    compressedBlobs = new Array<Uint8Array>(solidBlockCount);
    for (let start = 0; start < solidBlockCount; start += COMPRESS_BATCH_SIZE) {
      const end = Math.min(solidBlockCount, start + COMPRESS_BATCH_SIZE);
      await Promise.all(
        Array.from({ length: end - start }, async (_, idx) => {
          const bIdx = start + idx;
          const group = blockPlans[bIdx]!;
          const rawBlock = encodeSolidBlock(group.map((u) => uniqueValues[u]!));
          const comp = await compressBytes(rawBlock, payloadCompression, codecs, activeDict);
          compressedBlobs[bIdx] = actuallySolidBlockChecksums ? appendSolidBlockCrc32(comp) : comp;
        }),
      );
    }

    for (let bIdx = 0; bIdx < solidBlockCount; bIdx += 1) {
      const group = blockPlans[bIdx]!;
      const compBlock = compressedBlobs[bIdx]!;
      const blockOffset = dataLength;
      const blockLen = compBlock.byteLength;
      for (let itemIdx = 0; itemIdx < group.length; itemIdx += 1) {
        const uIdx = group[itemIdx]!;
        uniqueOffset[uIdx] = blockOffset;
        uniqueLength[uIdx] = blockLen;
        uniqueItemIndex[uIdx] = itemIdx;
      }
      dataLength += blockLen;
    }
  } else {
    compressedBlobs = new Array<Uint8Array>(uniquePayloadCount);
    for (let start = 0; start < uniquePayloadCount; start += COMPRESS_BATCH_SIZE) {
      const end = Math.min(uniquePayloadCount, start + COMPRESS_BATCH_SIZE);
      await Promise.all(
        Array.from({ length: end - start }, async (_, idx) => {
          const uIdx = physicalOrder[start + idx]!;
          compressedBlobs[start + idx] = uniquePrecompressed[uIdx]
            ? uniqueValues[uIdx]!
            : await compressBytes(uniqueValues[uIdx]!, payloadCompression, codecs, activeDict);
        }),
      );
    }

    for (let pos = 0; pos < uniquePayloadCount; pos += 1) {
      const uIdx = physicalOrder[pos]!;
      const blob = compressedBlobs[pos]!;
      uniqueOffset[uIdx] = dataLength;
      uniqueLength[uIdx] = blob.byteLength;
      dataLength += blob.byteLength;
    }
  }

  // Build Root (+ optional 2-level Leaf) Directory.
  let rootDirBytes: Uint8Array;
  let leafDirsBytes: Uint8Array = EMPTY_BYTES;
  let hasLeafDirs = false;

  if (keyModeId === KEY_MODE_UINT64) {
    // Collapse consecutive identical-payload keys into RLE runs (never merging tombstones with live runs).
    const flat: U64V2DirectoryEntry[] = [];
    for (let i = 0; i < entryCount; i += 1) {
      const item = normalized[i]!;
      const uIdx = entryToUnique[i]!;
      const offset = item.tombstone ? 0 : uniqueOffset[uIdx]!;
      const length = item.tombstone ? 0 : uniqueLength[uIdx]!;
      const itemIndex = item.tombstone ? 0 : uniqueItemIndex[uIdx]!;
      const prev = flat.length > 0 ? flat[flat.length - 1] : undefined;
      if (
        prev &&
        prev.tombstone === item.tombstone &&
        prev.offset === offset &&
        prev.length === length &&
        (prev.itemIndex ?? 0) === itemIndex &&
        prev.key + BigInt(prev.runLength) === item.u64Key
      ) {
        flat[flat.length - 1] = { ...prev, runLength: prev.runLength + 1 };
      } else {
        flat.push({
          key: item.u64Key,
          offset,
          length,
          runLength: 1,
          tombstone: item.tombstone,
          ...(actuallySolidBlocks ? { itemIndex } : {}),
        });
      }
    }

    const singleRoot = await compressBytes(
      encodeU64V2Directory(flat, hasTombstones, actuallySolidBlocks),
      internalCompression,
      codecs,
    );

    if (singleRoot.byteLength <= rootDirBudgetBytes || flat.length <= leafTargetEntries) {
      rootDirBytes = singleRoot;
    } else {
      hasLeafDirs = true;
      let chunkSize = leafTargetEntries;
      for (;;) {
        const leafSegments: Uint8Array[] = [];
        const rootPointers: U64V2DirectoryEntry[] = [];
        let leafOffsetCursor = 0;
        for (let i = 0; i < flat.length; i += chunkSize) {
          const chunk = flat.slice(i, i + chunkSize);
          const leafComp = await compressBytes(
            encodeU64V2Directory(chunk, hasTombstones, actuallySolidBlocks),
            internalCompression,
            codecs,
          );
          rootPointers.push({
            key: chunk[0]!.key,
            offset: leafOffsetCursor,
            length: leafComp.byteLength,
            runLength: 0,
            tombstone: false,
          });
          leafSegments.push(leafComp);
          leafOffsetCursor += leafComp.byteLength;
        }
        const candRoot = await compressBytes(
          encodeU64V2Directory(rootPointers, false, false),
          internalCompression,
          codecs,
        );
        if (candRoot.byteLength <= rootDirBudgetBytes || chunkSize >= flat.length) {
          leafDirsBytes = concatSegments(leafSegments);
          rootDirBytes = candRoot;
          break;
        }
        chunkSize *= 2;
      }
    }
  } else {
    // keyMode === "bytes"
    const flat: BytesDirectoryEntry[] = [];
    for (let i = 0; i < entryCount; i += 1) {
      const item = normalized[i]!;
      const uIdx = entryToUnique[i]!;
      flat.push({
        key: item.bytesKey,
        offset: item.tombstone ? 0 : uniqueOffset[uIdx]!,
        length: item.tombstone ? 0 : uniqueLength[uIdx]!,
        isLeafPointer: false,
        tombstone: item.tombstone,
        ...(actuallySolidBlocks ? { itemIndex: item.tombstone ? 0 : uniqueItemIndex[uIdx]! } : {}),
      });
    }

    const singleRoot = await compressBytes(
      encodeBytesDirectory(flat, { hasTombstones, hasSolidBlocks: actuallySolidBlocks }),
      internalCompression,
      codecs,
    );

    if (singleRoot.byteLength <= rootDirBudgetBytes || flat.length <= leafTargetEntries) {
      rootDirBytes = singleRoot;
    } else {
      hasLeafDirs = true;
      let chunkSize = leafTargetEntries;
      for (;;) {
        const leafSegments: Uint8Array[] = [];
        const rootPointers: BytesDirectoryEntry[] = [];
        let leafOffsetCursor = 0;
        for (let i = 0; i < flat.length; i += chunkSize) {
          const chunk = flat.slice(i, i + chunkSize);
          const leafComp = await compressBytes(
            encodeBytesDirectory(chunk, { hasTombstones, hasSolidBlocks: actuallySolidBlocks }),
            internalCompression,
            codecs,
          );
          rootPointers.push({
            key: chunk[0]!.key,
            offset: leafOffsetCursor,
            length: leafComp.byteLength,
            isLeafPointer: true,
            tombstone: false,
          });
          leafSegments.push(leafComp);
          leafOffsetCursor += leafComp.byteLength;
        }
        const candRoot = await compressBytes(
          encodeBytesDirectory(rootPointers, { hasTombstones: false, hasSolidBlocks: false }),
          internalCompression,
          codecs,
        );
        if (candRoot.byteLength <= rootDirBudgetBytes || chunkSize >= flat.length) {
          leafDirsBytes = concatSegments(leafSegments);
          rootDirBytes = candRoot;
          break;
        }
        chunkSize *= 2;
      }
    }
  }

  let flags = 0;
  if (hasAnyCoord) flags |= FLAG_CLUSTERED;
  if (isActuallyDedup) flags |= FLAG_DEDUPLICATED;
  if (hasLeafDirs) flags |= FLAG_HAS_LEAF_DIRS;
  if (hasFilter) flags |= FLAG_HAS_FILTER;
  if (hasTombstones) flags |= FLAG_HAS_TOMBSTONES;
  if (actuallySolidBlocks) flags |= FLAG_SOLID_BLOCKS;
  if (actuallySolidBlockChecksums) flags |= FLAG_SOLID_BLOCK_CRC32;
  if (hasDict) flags |= FLAG_HAS_DICT;

  const rootDirOffset =
    HEADER_V2_BYTES + meta.bytes.byteLength + filterBytes.byteLength + dictBytes.byteLength;
  const leafDirsOffset = hasLeafDirs ? rootDirOffset + rootDirBytes.byteLength : 0;
  const dataOffset =
    dataLength > 0 ? rootDirOffset + rootDirBytes.byteLength + leafDirsBytes.byteLength : 0;
  const totalArchiveBytes =
    rootDirOffset + rootDirBytes.byteLength + leafDirsBytes.byteLength + dataLength;

  const headerBytes = encodeHeaderV2({
    mode: MODE_INDEXED,
    flags,
    internalCompressionId,
    payloadCompressionId,
    keyModeId,
    keyKind,
    entryCount,
    uniquePayloadCount,
    tombstoneCount,
    metadataOffset: meta.offset,
    metadataLength: meta.bytes.byteLength,
    filterOffset,
    filterLength: filterBytes.byteLength,
    dictOffset,
    dictLength: dictBytes.byteLength,
    rootDirOffset,
    rootDirLength: rootDirBytes.byteLength,
    leafDirsOffset,
    leafDirsLength: leafDirsBytes.byteLength,
    dataOffset,
    dataLength,
    totalArchiveBytes,
    rootDirCrc32: crc32(rootDirBytes),
    metadataCrc32: meta.crc,
    filterCrc32,
    dictCrc32,
  });

  return {
    header: decodeHeaderV2(headerBytes),
    headerBytes,
    metadataBytes: meta.bytes,
    filterBytes,
    dictBytes,
    rootDirBytes,
    leafDirsBytes,
    dataBlobs: compressedBlobs,
    solidBlockCount,
    totalArchiveBytes,
  };
}

/** Encode an `HPK2` archive into a single contiguous `Uint8Array`. */
export async function encodePackV2(
  entries: Iterable<PackV2EntryInput> | AsyncIterable<PackV2EntryInput>,
  options?: EncodeV2Options,
): Promise<Uint8Array> {
  const s = await encodePackV2Sections(entries, options);
  const out = new Uint8Array(s.totalArchiveBytes);
  let pos = 0;
  const append = (b: Uint8Array) => {
    if (b.byteLength === 0) return;
    out.set(b, pos);
    pos += b.byteLength;
  };
  append(s.headerBytes);
  append(s.metadataBytes);
  append(s.filterBytes);
  append(s.dictBytes);
  append(s.rootDirBytes);
  append(s.leafDirsBytes);
  for (const blob of s.dataBlobs) append(blob);
  return out;
}

// ---------------------------------------------------------------------------
// Unified HPK1 + HPK2 Reader (uint64 + bytes keys, Binary Fuse8, Tombstones, scanPrefix)
// ---------------------------------------------------------------------------

export interface GetV2Result {
  readonly key: bigint;
  readonly value: Uint8Array | null;
  /** `true` when this archive explicitly stores a deletion tombstone for `key`. */
  readonly tombstone: boolean;
  /** `true` when the embedded Binary Fuse8 filter rejected `key` with zero Leaf/Data I/O. */
  readonly filterRejected: boolean;
  readonly stats: ReadStats;
}

export interface GetManyV2Result {
  readonly values: Map<bigint, Uint8Array | null>;
  readonly tombstones: Set<bigint>;
  readonly filterRejections: number;
  readonly stats: ReadStats;
}

export interface GetBytesResult {
  readonly key: Uint8Array;
  readonly value: Uint8Array | null;
  readonly tombstone: boolean;
  readonly filterRejected: boolean;
  readonly stats: ReadStats;
}

export interface GetManyBytesResult {
  /** Entries in the exact order of requested keys. */
  readonly results: ReadonlyArray<{
    readonly key: Uint8Array;
    readonly value: Uint8Array | null;
    readonly tombstone: boolean;
    readonly filterRejected: boolean;
  }>;
  readonly filterRejections: number;
  readonly stats: ReadStats;
}

export interface BytesKeyValueEntry {
  readonly key: Uint8Array;
  readonly keyString: string;
  readonly value: Uint8Array;
}

export interface BytesKeyValueOrTombstoneEntry {
  readonly key: Uint8Array;
  readonly value: Uint8Array | null;
  readonly tombstone: boolean;
}

export interface ScanPrefixOptions extends ReadCallOptions {
  /** Maximum number of matching live entries to return. Default `Infinity`. */
  readonly limit?: number | undefined;
  /** Include explicit tombstone entries in results (used by layered overlays). Default `false`. */
  readonly includeTombstones?: boolean | undefined;
}

export interface ScanPrefixResult {
  readonly entries: readonly BytesKeyValueEntry[];
  readonly stats: ReadStats;
}

export interface VerifyV2Report {
  readonly valid: boolean;
  readonly header: HexPackV2Header;
  readonly rootEntryCount: number;
  readonly leafDirectoryCount: number;
  readonly verifiedEntries: number;
  readonly issues: readonly string[];
}

interface OpenedV2Archive {
  readonly header: HexPackV2Header;
  readonly filter: KeyFilter | null;
  readonly dictionary: Uint8Array | null;
  readonly u64RootDir: readonly U64V2DirectoryEntry[] | null;
  readonly bytesRootDir: readonly BytesDirectoryEntry[] | null;
  readonly u64WholeMap: ReadonlyMap<bigint, { value: Uint8Array | null; tombstone: boolean }> | null;
  readonly bytesWholeEntries: readonly BytesWholeEntry[] | null;
  readonly etag: string | undefined;
  readonly version: string;
}

interface CallMeter {
  httpRequests: number;
  bytesFetched: number;
  usefulBytes: number;
  cacheHits: number;
  spansRequested: number;
}

function nowMs(): number {
  return typeof performance !== "undefined" ? performance.now() : Date.now();
}

function finalizeStats(mode: ArchiveMode, meter: CallMeter, startMs: number): ReadStats {
  const durationMs = Math.max(0, nowMs() - startMs);
  const readAmplification =
    meter.usefulBytes > 0 && meter.bytesFetched > 0 ? meter.bytesFetched / meter.usefulBytes : 0;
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
 * Unified random-access & HTTP Range reader supporting both `HPK1` (v1) and `HPK2` (v2) archives:
 * - Auto-detects `HPK1` (96 B) and `HPK2` (128 B) headers
 * - Supports both `uint64` and prefix-compressed `bytes`/`utf8` string keys + `scanPrefix()`
 * - Zero-copy Binary Fuse8 filter fast-rejection (0 Leaf/Data GETs on negative misses)
 * - Native deletion tombstone awareness for `openLayeredPack()`
 */
export class HexPackV2Reader {
  private readonly source: ByteSource;
  private readonly prefetchBytes: number;
  private readonly maxDecompressedBytes: number;
  private readonly etagValidation: EtagValidationMode;
  private readonly conditionalRequests: boolean;
  private readonly retryOnStale: boolean;
  private readonly onStale: ((error: StalePackError) => void) | undefined;
  private readonly defaultRangePlan: RangePlanOptions | undefined;
  private readonly codecs: CompressionCodecRegistry | undefined;
  private readonly cachePrefix: string;

  private readonly openCache: SharedPromiseCache<OpenedV2Archive>;
  private readonly u64LeafCache: SharedPromiseCache<readonly U64V2DirectoryEntry[]>;
  private readonly bytesLeafCache: SharedPromiseCache<readonly BytesDirectoryEntry[]>;
  private readonly solidBlockCache: SharedPromiseCache<readonly Uint8Array[]>;

  private etag: string | undefined;
  private activeVersion: string | null = null;
  private expectedArchiveSize: number | null = null;
  private fullArchiveBytes: Uint8Array | null = null;
  private initialPrefetch: Uint8Array | null = null;
  private cachedRawMetadata: Uint8Array | null = null;
  private rawMetadataLoaded = false;

  constructor(source: ByteSource, options?: HexPackReaderOptions) {
    this.source = source;
    this.prefetchBytes = options?.prefetchBytes ?? DEFAULT_PREFETCH_BYTES;
    this.maxDecompressedBytes = options?.maxDecompressedBytes ?? DEFAULT_MAX_DECOMPRESSED_BYTES;
    this.etagValidation = options?.etagValidation ?? "strict";
    this.conditionalRequests = options?.conditionalRequests ?? false;
    this.retryOnStale = options?.retryOnStale ?? false;
    this.onStale = options?.onStale;
    this.defaultRangePlan = options?.rangePlan;
    this.codecs = options?.codecs;
    this.cachePrefix = `${options?.cacheKey ?? "v2"}\0`;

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

    const dedup = options?.deduplicateInFlight ?? true;
    const extStore = options?.cache?.store;
    if (extStore) {
      this.openCache = new SharedPromiseCache<OpenedV2Archive>(
        extStore as unknown as ByteLruCache<OpenedV2Archive>,
        dedup,
      );
      this.u64LeafCache = new SharedPromiseCache<readonly U64V2DirectoryEntry[]>(
        extStore as unknown as ByteLruCache<readonly U64V2DirectoryEntry[]>,
        dedup,
      );
      this.bytesLeafCache = new SharedPromiseCache<readonly BytesDirectoryEntry[]>(
        extStore as unknown as ByteLruCache<readonly BytesDirectoryEntry[]>,
        dedup,
      );
      this.solidBlockCache = new SharedPromiseCache<readonly Uint8Array[]>(
        extStore as unknown as ByteLruCache<readonly Uint8Array[]>,
        dedup,
      );
    } else {
      const cap = options?.cacheMaxBytes ?? DEFAULT_CACHE_MAX_BYTES;
      this.openCache = new SharedPromiseCache<OpenedV2Archive>(Number.MAX_SAFE_INTEGER, dedup);
      this.u64LeafCache = new SharedPromiseCache<readonly U64V2DirectoryEntry[]>(cap, dedup);
      this.bytesLeafCache = new SharedPromiseCache<readonly BytesDirectoryEntry[]>(cap, dedup);
      this.solidBlockCache = new SharedPromiseCache<readonly Uint8Array[]>(cap, dedup);
    }
  }

  static fromBuffer(
    buffer: Uint8Array | ArrayBuffer,
    options?: HexPackReaderOptions & { readonly etag?: string | undefined },
  ): HexPackV2Reader {
    return new HexPackV2Reader(bufferSource(buffer, { etag: options?.etag }), options);
  }

  static fromUrl(
    url: string | URL,
    options?: HexPackReaderOptions & FetchSourceOptions,
  ): HexPackV2Reader {
    const urlStr = typeof url === "string" ? url : url.toString();
    return new HexPackV2Reader(fetchSource(urlStr, options), {
      ...options,
      cacheKey: options?.cacheKey ?? urlStr,
    });
  }

  static fromR2(
    bucket: R2BucketLike,
    key: string,
    options?: HexPackReaderOptions & R2SourceOptions,
  ): HexPackV2Reader {
    return new HexPackV2Reader(r2Source(bucket, key, options), {
      ...options,
      cacheKey: options?.cacheKey ?? key,
    });
  }

  get currentEtag(): string | undefined {
    return this.etag;
  }

  /** Clear cached state for this archive (useful after a `StalePackError` to reload). */
  reset(): void {
    this.openCache.deletePrefix(this.cachePrefix);
    this.u64LeafCache.deletePrefix(this.cachePrefix);
    this.bytesLeafCache.deletePrefix(this.cachePrefix);
    this.solidBlockCache.deletePrefix(this.cachePrefix);
    this.etag = undefined;
    this.activeVersion = null;
    this.expectedArchiveSize = null;
    this.fullArchiveBytes = null;
    this.initialPrefetch = null;
    this.cachedRawMetadata = null;
    this.rawMetadataLoaded = false;
  }

  private resetStaleVersion(): void {
    const staleVersion = this.activeVersion;
    const openKey = `${this.cachePrefix}v2:open`;
    if (staleVersion !== null) {
      this.openCache.deleteIf(openKey, (opened) => opened.version === staleVersion);
      this.u64LeafCache.deletePrefix(`${this.cachePrefix}${staleVersion}\0`);
      this.bytesLeafCache.deletePrefix(`${this.cachePrefix}${staleVersion}\0`);
      this.solidBlockCache.deletePrefix(`${this.cachePrefix}${staleVersion}\0`);
    } else {
      this.openCache.delete(openKey);
    }
    this.etag = undefined;
    this.activeVersion = null;
    this.expectedArchiveSize = null;
    this.fullArchiveBytes = null;
    this.initialPrefetch = null;
    this.cachedRawMetadata = null;
    this.rawMetadataLoaded = false;
  }

  private checkEtagPair(current: string | undefined, incoming: string | undefined): string | undefined {
    if (incoming === undefined) return current;
    if (current === undefined) return incoming;
    if (this.etagValidation === "strict" && current !== incoming) {
      throw new StalePackError(`ETag changed from ${current} to ${incoming}`, current, incoming);
    }
    return current;
  }

  private async runWithStaleRetry<T>(fn: (bypassCache: boolean) => Promise<T>): Promise<T> {
    try {
      return await fn(false);
    } catch (err) {
      if (this.retryOnStale && err instanceof StalePackError) {
        this.onStale?.(err);
        this.resetStaleVersion();
        return fn(true);
      }
      throw err;
    }
  }

  private async readSpan(
    offset: number,
    length: number,
    meter: CallMeter,
    signal?: AbortSignal,
    bypassCache?: boolean,
  ): Promise<Uint8Array> {
    if (length === 0) return EMPTY_BYTES;
    if (this.fullArchiveBytes) {
      if (offset + length > this.fullArchiveBytes.byteLength) {
        throw new InvalidPackError(
          `Range [${offset}, ${offset + length}) exceeds full archive length (${this.fullArchiveBytes.byteLength})`,
        );
      }
      meter.cacheHits += 1;
      return this.fullArchiveBytes.subarray(offset, offset + length);
    }
    if (!bypassCache && this.initialPrefetch && offset + length <= this.initialPrefetch.byteLength) {
      meter.cacheHits += 1;
      return this.initialPrefetch.subarray(offset, offset + length);
    }

    meter.httpRequests += 1;
    meter.spansRequested += 1;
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
        this.expectedArchiveSize !== null &&
        offset < this.expectedArchiveSize
      ) {
        throw new StalePackError(
          `Remote archive shrank or changed mid-read (HTTP 416 for offset ${offset} < ${this.expectedArchiveSize})`,
          this.etag,
        );
      }
      throw err;
    }
    this.etag = this.checkEtagPair(this.etag, res.etag);
    meter.bytesFetched += res.bytes.byteLength;
    if (res.fullArchive) {
      if (this.expectedArchiveSize !== null && res.bytes.byteLength !== this.expectedArchiveSize) {
        throw new InvalidPackError(
          `Archive total size (${res.bytes.byteLength}) does not match header totalArchiveBytes (${this.expectedArchiveSize})`,
        );
      }
      this.fullArchiveBytes = res.bytes;
      if (offset + length > res.bytes.byteLength) {
        throw new InvalidPackError(`Range [${offset}, ${offset + length}) exceeds full archive length`);
      }
      return res.bytes.subarray(offset, offset + length);
    }
    if (
      this.expectedArchiveSize !== null &&
      res.totalLength !== undefined &&
      res.totalLength !== this.expectedArchiveSize
    ) {
      throw new InvalidPackError(
        `Source totalLength (${res.totalLength}) disagrees with header totalArchiveBytes (${this.expectedArchiveSize})`,
      );
    }
    if (res.bytes.byteLength < length) {
      throw new NetworkError(
        `Short read at offset ${offset}: expected ${length} bytes, got ${res.bytes.byteLength}`,
      );
    }
    return res.bytes.subarray(0, length);
  }

  private async readCoalescedSpans(
    spans: readonly RangeSpan[],
    meter: CallMeter,
    options?: ReadCallOptions,
    bypassCache?: boolean,
  ): Promise<Map<string, Uint8Array>> {
    const out = new Map<string, Uint8Array>();
    const missing: RangeSpan[] = [];

    for (const sp of spans) {
      const k = `${sp.offset}:${sp.length}`;
      if (out.has(k)) continue;
      if (sp.length === 0) {
        out.set(k, EMPTY_BYTES);
        continue;
      }
      if (this.fullArchiveBytes) {
        if (sp.offset + sp.length > this.fullArchiveBytes.byteLength) {
          throw new InvalidPackError(
            `Range [${sp.offset}, ${sp.offset + sp.length}) exceeds full archive length`,
          );
        }
        meter.cacheHits += 1;
        out.set(k, this.fullArchiveBytes.subarray(sp.offset, sp.offset + sp.length));
        continue;
      }
      if (!bypassCache && this.initialPrefetch && sp.offset + sp.length <= this.initialPrefetch.byteLength) {
        meter.cacheHits += 1;
        out.set(k, this.initialPrefetch.subarray(sp.offset, sp.offset + sp.length));
        continue;
      }
      missing.push(sp);
    }

    if (missing.length === 0) return out;
    const planOpts: RangePlanOptions = {
      maxGapBytes: options?.maxGapBytes ?? this.defaultRangePlan?.maxGapBytes,
      maxRequests: options?.maxRequests ?? this.defaultRangePlan?.maxRequests,
      maxSpanBytes: options?.maxSpanBytes ?? this.defaultRangePlan?.maxSpanBytes,
    };
    const merged = planRanges(missing, planOpts);

    const fetched = await Promise.all(
      merged.map(async (m) => ({
        offset: m.offset,
        bytes: await this.readSpan(m.offset, m.length, meter, options?.signal, bypassCache),
      })),
    );

    for (const sp of missing) {
      const k = `${sp.offset}:${sp.length}`;
      const holder = fetched.find(
        (f) => sp.offset >= f.offset && sp.offset + sp.length <= f.offset + f.bytes.byteLength,
      );
      if (!holder) {
        throw new NetworkError(`Failed to map coalesced span ${k}`);
      }
      const rel = sp.offset - holder.offset;
      out.set(k, holder.bytes.subarray(rel, rel + sp.length));
    }
    return out;
  }

  private async open(meter: CallMeter, signal?: AbortSignal, bypassCache?: boolean): Promise<OpenedV2Archive> {
    const openKey = `${this.cachePrefix}v2:open`;
    let localFullToCommit: Uint8Array | null = null;
    let localPrefetchToCommit: Uint8Array | null = null;

    const loaded = await this.openCache.getOrLoad(
      openKey,
      async (internalSignal) => {
        // Keep ALL boot state strictly local so transient failures never poison `this.*`.
        let localEtag: string | undefined;
        let localFull: Uint8Array | null = null;
        let localPrefetch: Uint8Array;

        meter.httpRequests += 1;
        meter.spansRequested += 1;
        const first = await this.source.read(0, this.prefetchBytes, {
          signal: internalSignal,
          ...(bypassCache ? { bypassCache: true } : {}),
        });
        meter.bytesFetched += first.bytes.byteLength;
        localEtag = this.checkEtagPair(localEtag, first.etag);
        localPrefetch = first.bytes;

        // If caller set prefetchBytes in [96, 127] (HPK1 compat) and archive is HPK2, fetch rest of 128 B header.
        if (
          !first.fullArchive &&
          localPrefetch.byteLength >= 4 &&
          localPrefetch.byteLength < HEADER_V2_BYTES &&
          localPrefetch[0] === MAGIC_V2_0 &&
          localPrefetch[1] === MAGIC_V2_1 &&
          localPrefetch[2] === MAGIC_V2_2 &&
          localPrefetch[3] === MAGIC_V2_3
        ) {
          meter.httpRequests += 1;
          meter.spansRequested += 1;
          const tailHdr = await this.source.read(
            localPrefetch.byteLength,
            HEADER_V2_BYTES - localPrefetch.byteLength,
            {
              signal: internalSignal,
              ifMatch: this.conditionalRequests ? localEtag : undefined,
              ...(bypassCache ? { bypassCache: true } : {}),
            },
          );
          meter.bytesFetched += tailHdr.bytes.byteLength;
          localEtag = this.checkEtagPair(localEtag, tailHdr.etag);
          if (tailHdr.fullArchive) {
            localFull = tailHdr.bytes;
            localPrefetch = tailHdr.bytes;
          } else {
            const stitched = new Uint8Array(localPrefetch.byteLength + tailHdr.bytes.byteLength);
            stitched.set(localPrefetch, 0);
            stitched.set(tailHdr.bytes, localPrefetch.byteLength);
            localPrefetch = stitched;
          }
        }

        const header = decodeAnyHeader(localPrefetch);
        if (first.totalLength !== undefined && first.totalLength !== header.totalArchiveBytes) {
          throw new InvalidPackError(
            `Archive size mismatch: transport=${first.totalLength}, header=${header.totalArchiveBytes}`,
          );
        }
        if (first.fullArchive || localFull !== null) {
          const full = localFull ?? first.bytes;
          if (full.byteLength !== header.totalArchiveBytes) {
            throw new InvalidPackError(
              `Full archive size mismatch: got ${full.byteLength}, header=${header.totalArchiveBytes}`,
            );
          }
          localFull = full;
          localPrefetch = full;
        } else if (localPrefetch.byteLength >= header.totalArchiveBytes) {
          localFull = localPrefetch.subarray(0, header.totalArchiveBytes);
        }

        // If filter + dict + rootDir overflow initialPrefetch, fetch ONE single tail span [have, neededEnd)
        // instead of sequential Range GETs re-reading bytes already in localPrefetch!
        const filterEnd = header.hasFilter && header.filterLength > 0 ? header.filterOffset + header.filterLength : 0;
        const dictEnd = header.hasDict && header.dictLength > 0 ? header.dictOffset + header.dictLength : 0;
        const rootEnd = header.rootDirOffset + header.rootDirLength;
        const neededEnd = Math.max(filterEnd, dictEnd, rootEnd);
        if (localFull === null && neededEnd > localPrefetch.byteLength) {
          const missingStart = localPrefetch.byteLength;
          const missingLen = neededEnd - missingStart;
          meter.httpRequests += 1;
          meter.spansRequested += 1;
          let tail;
          try {
            tail = await this.source.read(missingStart, missingLen, {
              signal: internalSignal,
              ifMatch: this.conditionalRequests ? localEtag : undefined,
              ...(bypassCache ? { bypassCache: true } : {}),
            });
          } catch (err) {
            if (err instanceof NetworkError && err.status === 416) {
              throw new StalePackError(
                `Remote archive shrank or changed mid-read (HTTP 416 fetching prefix tail)`,
                localEtag,
              );
            }
            throw err;
          }
          meter.bytesFetched += tail.bytes.byteLength;
          localEtag = this.checkEtagPair(localEtag, tail.etag);
          if (tail.fullArchive) {
            if (tail.bytes.byteLength !== header.totalArchiveBytes) {
              throw new InvalidPackError(
                `Full archive size mismatch: got ${tail.bytes.byteLength}, header=${header.totalArchiveBytes}`,
              );
            }
            localFull = tail.bytes;
            localPrefetch = tail.bytes;
          } else {
            if (tail.totalLength !== undefined && tail.totalLength !== header.totalArchiveBytes) {
              throw new InvalidPackError(
                `Source totalLength (${tail.totalLength}) disagrees with header (${header.totalArchiveBytes})`,
              );
            }
            if (tail.bytes.byteLength < missingLen) {
              throw new NetworkError(
                `Short prefix tail read at ${missingStart}: expected ${missingLen}, got ${tail.bytes.byteLength}`,
              );
            }
            const stitched = new Uint8Array(neededEnd);
            stitched.set(localPrefetch, 0);
            stitched.set(tail.bytes.subarray(0, missingLen), missingStart);
            localPrefetch = stitched;
          }
        }

        const slicePrefix = (off: number, len: number): Uint8Array => {
          const buf = localFull ?? localPrefetch;
          if (off + len > buf.byteLength) {
            throw new InvalidPackError(`Prefix section [${off}, ${off + len}) out of bounds (${buf.byteLength})`);
          }
          return buf.subarray(off, off + len);
        };

        // Load & verify optional Binary Fuse8 filter (copied cleanly off prefix buffer inside KeyFilter.decode!)
        let filter: KeyFilter | null = null;
        if (header.hasFilter && header.filterLength > 0) {
          const filterRaw = slicePrefix(header.filterOffset, header.filterLength);
          const gotCrc = crc32(filterRaw);
          if (gotCrc !== header.filterCrc32) {
            throw new InvalidPackError(
              `Filter CRC32 mismatch (expected 0x${header.filterCrc32.toString(16)}, got 0x${gotCrc.toString(16)})`,
            );
          }
          filter = KeyFilter.decode(filterRaw);
        }

        // Load & verify optional archive-level shared compression dictionary (copied cleanly off prefix buffer)
        let dictionary: Uint8Array | null = null;
        if (header.hasDict && header.dictLength > 0) {
          const dictRaw = slicePrefix(header.dictOffset, header.dictLength);
          const gotDictCrc = crc32(dictRaw);
          if (gotDictCrc !== header.dictCrc32) {
            throw new InvalidPackError(
              `Dictionary CRC32 mismatch (expected 0x${header.dictCrc32.toString(16)}, got 0x${gotDictCrc.toString(16)})`,
            );
          }
          dictionary = dictRaw.slice();
        }

        // Load & verify Root Directory / Whole Body
        const rootRaw = slicePrefix(header.rootDirOffset, header.rootDirLength);
        const gotRootCrc = crc32(rootRaw);
        if (gotRootCrc !== header.rootDirCrc32) {
          throw new InvalidPackError(
            `Root directory CRC32 mismatch (expected 0x${header.rootDirCrc32.toString(16)}, got 0x${gotRootCrc.toString(16)})`,
          );
        }
        const rootDecomp = await decompressBytes(
          rootRaw,
          header.internalCompression,
          this.maxDecompressedBytes,
          this.codecs,
        );

        let u64RootDir: readonly U64V2DirectoryEntry[] | null = null;
        let bytesRootDir: readonly BytesDirectoryEntry[] | null = null;
        let u64WholeMap: ReadonlyMap<bigint, { value: Uint8Array | null; tombstone: boolean }> | null =
          null;
        let bytesWholeEntries: readonly BytesWholeEntry[] | null = null;

        if (header.mode === MODE_WHOLE) {
          if (header.keyModeId === KEY_MODE_UINT64) {
            u64WholeMap = decodeU64V2WholeBody(rootDecomp, header);
          } else {
            bytesWholeEntries = decodeBytesWholeBody(
              rootDecomp,
              header.entryCount,
              header.uniquePayloadCount,
              header.deduplicated,
              header.hasTombstones,
            );
          }
        } else if (header.keyModeId === KEY_MODE_UINT64) {
          u64RootDir = decodeU64V2Directory(rootDecomp, {
            allowLeafPointers: header.hasLeafDirs,
            hasTombstones: header.hasTombstones && !header.hasLeafDirs,
            hasSolidBlocks: header.hasSolidBlocks && !header.hasLeafDirs,
            leafDirsLength: header.leafDirsLength,
            dataLength: header.dataLength,
            payloadCompressionId: header.payloadCompressionId,
          });
        } else {
          bytesRootDir = decodeBytesDirectory(rootDecomp, {
            allowLeafPointers: header.hasLeafDirs,
            hasTombstones: header.hasTombstones && !header.hasLeafDirs,
            hasSolidBlocks: header.hasSolidBlocks && !header.hasLeafDirs,
            leafDirsLength: header.leafDirsLength,
            dataLength: header.dataLength,
            payloadCompressionId: header.payloadCompressionId,
          });
        }

        const version = `${localEtag ?? ""}\0${header.totalArchiveBytes}:${header.rootDirCrc32.toString(16)}`;
        const opened: OpenedV2Archive = {
          header,
          filter,
          dictionary,
          u64RootDir,
          bytesRootDir,
          u64WholeMap,
          bytesWholeEntries,
          etag: localEtag,
          version,
        };
        // Commit local buffers only after full header + filter + dict + rootDir validation passes!
        localFullToCommit = localFull;
        localPrefetchToCommit = localPrefetch;

        // Honest decoded memory accounting for bounded LRU caches
        const decodedDirBytes =
          header.mode === MODE_WHOLE
            ? rootDecomp.byteLength
            : header.keyModeId === KEY_MODE_BYTES
              ? (bytesRootDir?.length ?? 0) * 140
              : (u64RootDir?.length ?? 0) * 48;
        return {
          value: opened,
          bytes: Math.max(256, header.filterLength + header.dictLength + decodedDirBytes),
        };
      },
      signal,
    );

    if (loaded.fromCache) meter.cacheHits += 1;
    // CRITICAL: Always synchronize `this.etag`, `this.activeVersion`, and `this.expectedArchiveSize`
    // even on warm shared-cache hits so ETag strict validation never silently disables!
    this.etag = this.checkEtagPair(this.etag, loaded.value.etag);
    this.activeVersion = loaded.value.version;
    this.expectedArchiveSize = loaded.value.header.totalArchiveBytes;
    if (localFullToCommit !== null) this.fullArchiveBytes = localFullToCommit;
    if (localPrefetchToCommit !== null) this.initialPrefetch = localPrefetchToCommit;
    return loaded.value;
  }

  async getHeader(signal?: AbortSignal): Promise<HexPackV2Header> {
    const meter: CallMeter = { httpRequests: 0, bytesFetched: 0, usefulBytes: 0, cacheHits: 0, spansRequested: 0 };
    return (await this.open(meter, signal)).header;
  }

  async getFilter(signal?: AbortSignal): Promise<KeyFilter | null> {
    const meter: CallMeter = { httpRequests: 0, bytesFetched: 0, usefulBytes: 0, cacheHits: 0, spansRequested: 0 };
    return (await this.open(meter, signal)).filter;
  }

  /** Return a copy of the embedded raw archive compression dictionary, or `null` when absent. */
  async getDictionary(signal?: AbortSignal): Promise<Uint8Array | null> {
    const meter: CallMeter = { httpRequests: 0, bytesFetched: 0, usefulBytes: 0, cacheHits: 0, spansRequested: 0 };
    const dict = (await this.open(meter, signal)).dictionary;
    return dict ? dict.slice() : null;
  }

  async getMetadataBytes(signal?: AbortSignal): Promise<Uint8Array | null> {
    if (this.rawMetadataLoaded) {
      return this.cachedRawMetadata ? this.cachedRawMetadata.slice() : null;
    }
    const meter: CallMeter = { httpRequests: 0, bytesFetched: 0, usefulBytes: 0, cacheHits: 0, spansRequested: 0 };
    const opened = await this.open(meter, signal);
    const { header } = opened;
    if (header.metadataLength === 0) {
      this.rawMetadataLoaded = true;
      this.cachedRawMetadata = null;
      return null;
    }
    const raw = await this.readSpan(header.metadataOffset, header.metadataLength, meter, signal);
    if (crc32(raw) !== header.metadataCrc32) {
      throw new InvalidPackError("Metadata CRC32 mismatch");
    }
    const decomp = await decompressBytes(raw, header.internalCompression, this.maxDecompressedBytes, this.codecs);
    this.cachedRawMetadata = decomp;
    this.rawMetadataLoaded = true;
    return decomp.slice();
  }

  async getMetadata<T = unknown>(signal?: AbortSignal): Promise<T | null> {
    const bytes = await this.getMetadataBytes(signal);
    if (!bytes) return null;
    try {
      const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      return JSON.parse(text) as T;
    } catch (err) {
      throw new InvalidPackError(`Metadata is not valid UTF-8 JSON: ${String(err)}`);
    }
  }

  private async loadU64Leaf(
    opened: OpenedV2Archive,
    pointer: U64V2DirectoryEntry,
    meter: CallMeter,
    signal?: AbortSignal,
    bypassCache?: boolean,
  ): Promise<readonly U64V2DirectoryEntry[]> {
    const key = `${this.cachePrefix}${opened.version}\0u64leaf:${pointer.offset}:${pointer.length}`;
    const loaded = await this.u64LeafCache.getOrLoad(
      key,
      async (internalSignal) => {
        const raw = await this.readSpan(
          opened.header.leafDirsOffset + pointer.offset,
          pointer.length,
          meter,
          internalSignal,
          bypassCache,
        );
        const decomp = await decompressBytes(
          raw,
          opened.header.internalCompression,
          this.maxDecompressedBytes,
          this.codecs,
        );
        const entries = decodeU64V2Directory(decomp, {
          allowLeafPointers: false,
          hasTombstones: opened.header.hasTombstones,
          hasSolidBlocks: opened.header.hasSolidBlocks,
          leafDirsLength: 0,
          dataLength: opened.header.dataLength,
          payloadCompressionId: opened.header.payloadCompressionId,
        });
        return { value: entries, bytes: Math.max(64, entries.length * 48) };
      },
      signal,
    );
    if (loaded.fromCache) meter.cacheHits += 1;
    return loaded.value;
  }

  private async loadBytesLeaf(
    opened: OpenedV2Archive,
    pointer: BytesDirectoryEntry,
    meter: CallMeter,
    signal?: AbortSignal,
    bypassCache?: boolean,
  ): Promise<readonly BytesDirectoryEntry[]> {
    const key = `${this.cachePrefix}${opened.version}\0bleaf:${pointer.offset}:${pointer.length}`;
    const loaded = await this.bytesLeafCache.getOrLoad(
      key,
      async (internalSignal) => {
        const raw = await this.readSpan(
          opened.header.leafDirsOffset + pointer.offset,
          pointer.length,
          meter,
          internalSignal,
          bypassCache,
        );
        const decomp = await decompressBytes(
          raw,
          opened.header.internalCompression,
          this.maxDecompressedBytes,
          this.codecs,
        );
        const entries = decodeBytesDirectory(decomp, {
          allowLeafPointers: false,
          hasTombstones: opened.header.hasTombstones,
          hasSolidBlocks: opened.header.hasSolidBlocks,
          leafDirsLength: 0,
          dataLength: opened.header.dataLength,
          payloadCompressionId: opened.header.payloadCompressionId,
        });
        return { value: entries, bytes: Math.max(64, entries.length * 128) };
      },
      signal,
    );
    if (loaded.fromCache) meter.cacheHits += 1;
    return loaded.value;
  }

  /**
   * Resolve one or more Mode-1 data entries in parallel with range coalescing,
   * archive-dictionary support, and bounded solid-block decoding & caching.
   */
  private async resolveMode1Entries(
    opened: OpenedV2Archive,
    entries: ReadonlyArray<{ readonly offset: number; readonly length: number; readonly itemIndex?: number | undefined }>,
    meter: CallMeter,
    options?: ReadCallOptions,
    bypassCache?: boolean,
  ): Promise<Uint8Array[]> {
    if (entries.length === 0) return [];
    const dict = opened.dictionary ?? undefined;

    if (opened.header.hasSolidBlocks) {
      // Deduplicate unique solid blocks across the batch and retain cached hits locally (no TOCTOU).
      const uniqueBlocks = new Map<string, { absOffset: number; length: number; cacheKey: string }>();
      for (const e of entries) {
        const absOffset = opened.header.dataOffset + e.offset;
        const bk = `${absOffset}:${e.length}`;
        if (!uniqueBlocks.has(bk)) {
          uniqueBlocks.set(bk, {
            absOffset,
            length: e.length,
            cacheKey: `${this.cachePrefix}${opened.version}\0sblk:${e.offset}:${e.length}`,
          });
        }
      }

      const decodedBlocks = new Map<string, readonly Uint8Array[]>();
      const uncachedSpans: RangeSpan[] = [];
      const uncachedKeys: string[] = [];

      for (const [bk, info] of uniqueBlocks) {
        const cached = !bypassCache ? this.solidBlockCache.peek(info.cacheKey) : undefined;
        if (cached) {
          decodedBlocks.set(bk, cached);
          meter.cacheHits += 1;
        } else {
          uncachedSpans.push({ offset: info.absOffset, length: info.length });
          uncachedKeys.push(bk);
        }
      }

      if (uncachedSpans.length > 0) {
        const rawMap = await this.readCoalescedSpans(uncachedSpans, meter, options, bypassCache);
        await Promise.all(
          uncachedKeys.map(async (bk) => {
            const info = uniqueBlocks.get(bk)!;
            const raw = rawMap.get(bk)!;
            meter.usefulBytes += raw.byteLength;
            const checkedRaw = verifySolidBlockCrc32(raw, opened.header.hasSolidBlockChecksums);
            const decomp = await decompressBytes(
              checkedRaw,
              opened.header.payloadCompression,
              this.maxDecompressedBytes,
              this.codecs,
              dict,
            );
            const items = decodeSolidBlock(decomp);
            decodedBlocks.set(bk, items);
            this.solidBlockCache.set(info.cacheKey, items, Math.max(64, decomp.byteLength));
          }),
        );
      }

      return entries.map((e) => {
        const bk = `${opened.header.dataOffset + e.offset}:${e.length}`;
        const items = decodedBlocks.get(bk)!;
        const idx = e.itemIndex ?? 0;
        if (idx < 0 || idx >= items.length) {
          throw new InvalidPackError(
            `Solid block itemIndex ${idx} out of bounds (block contains ${items.length} items)`,
          );
        }
        return items[idx]!.slice();
      });
    }

    // Standard per-entry Mode-1 path (supports optional archive dictionary)
    const spans: RangeSpan[] = [];
    const uniqueSpanKeys = new Set<string>();
    for (const e of entries) {
      const absOffset = opened.header.dataOffset + e.offset;
      const sk = `${absOffset}:${e.length}`;
      if (!uniqueSpanKeys.has(sk)) {
        uniqueSpanKeys.add(sk);
        spans.push({ offset: absOffset, length: e.length });
      }
    }

    const rawMap = await this.readCoalescedSpans(spans, meter, options, bypassCache);
    const decompCache = new Map<string, Uint8Array>();
    await Promise.all(
      Array.from(uniqueSpanKeys, async (sk) => {
        const raw = rawMap.get(sk)!;
        meter.usefulBytes += raw.byteLength;
        const val = await decompressBytes(
          raw,
          opened.header.payloadCompression,
          this.maxDecompressedBytes,
          this.codecs,
          dict,
        );
        decompCache.set(sk, val);
      }),
    );

    const usedOnce = new Set<string>();
    return entries.map((e) => {
      const sk = `${opened.header.dataOffset + e.offset}:${e.length}`;
      const val = decompCache.get(sk)!;
      if (usedOnce.has(sk) || opened.header.payloadCompression === "none") {
        return val.slice();
      }
      usedOnce.add(sk);
      return val;
    });
  }

  // --- uint64 Key Operations ---

  async get(keyInput: KeyInput, options?: ReadCallOptions): Promise<GetV2Result> {
    return this.runWithStaleRetry(async (bypassCache) => {
      const startMs = nowMs();
      const key = parseKey(keyInput);
      const meter: CallMeter = { httpRequests: 0, bytesFetched: 0, usefulBytes: 0, cacheHits: 0, spansRequested: 0 };
      const opened = await this.open(meter, options?.signal, bypassCache);
      if (opened.header.keyModeId !== KEY_MODE_UINT64) {
        throw new HexPackError("INVALID_ARGUMENT", "Archive uses keyMode='bytes'; call getBytes() instead");
      }

      // Fast Binary Fuse8 filter rejection (0 Leaf/Data GETs!)
      if (opened.filter && !opened.filter.mightContainU64(key)) {
        return {
          key,
          value: null,
          tombstone: false,
          filterRejected: true,
          stats: finalizeStats(opened.header.mode, meter, startMs),
        };
      }

      if (opened.header.mode === MODE_WHOLE) {
        const hit = opened.u64WholeMap!.get(key);
        if (!hit) {
          return { key, value: null, tombstone: false, filterRejected: false, stats: finalizeStats(0, meter, startMs) };
        }
        if (hit.value) meter.usefulBytes += hit.value.byteLength;
        return {
          key,
          value: hit.value ? hit.value.slice() : null,
          tombstone: hit.tombstone,
          filterRejected: false,
          stats: finalizeStats(0, meter, startMs),
        };
      }

      let entry = lookupDirectory(opened.u64RootDir!, key) as U64V2DirectoryEntry | null;
      if (!entry) {
        return { key, value: null, tombstone: false, filterRejected: false, stats: finalizeStats(1, meter, startMs) };
      }
      if (entry.runLength === 0) {
        const leaf = await this.loadU64Leaf(opened, entry, meter, options?.signal, bypassCache);
        entry = lookupDirectory(leaf, key) as U64V2DirectoryEntry | null;
        if (!entry) {
          return { key, value: null, tombstone: false, filterRejected: false, stats: finalizeStats(1, meter, startMs) };
        }
      }
      if (entry.tombstone) {
        return { key, value: null, tombstone: true, filterRejected: false, stats: finalizeStats(1, meter, startMs) };
      }

      const [value] = await this.resolveMode1Entries(opened, [entry], meter, options, bypassCache);
      return {
        key,
        value: value!,
        tombstone: false,
        filterRejected: false,
        stats: finalizeStats(1, meter, startMs),
      };
    });
  }

  async getMany(keysInput: Iterable<KeyInput>, options?: ReadCallOptions): Promise<GetManyV2Result> {
    return this.runWithStaleRetry(async (bypassCache) => {
      const startMs = nowMs();
      const keys: bigint[] = [];
      for (const k of keysInput) keys.push(parseKey(k));
      const meter: CallMeter = { httpRequests: 0, bytesFetched: 0, usefulBytes: 0, cacheHits: 0, spansRequested: 0 };
      const opened = await this.open(meter, options?.signal, bypassCache);
      if (opened.header.keyModeId !== KEY_MODE_UINT64) {
        throw new HexPackError("INVALID_ARGUMENT", "Archive uses keyMode='bytes'; call getManyBytes() instead");
      }

      const values = new Map<bigint, Uint8Array | null>();
      const tombstones = new Set<bigint>();
      let filterRejections = 0;

      if (opened.header.mode === MODE_WHOLE) {
        for (const k of keys) {
          if (values.has(k)) continue;
          if (opened.filter && !opened.filter.mightContainU64(k)) {
            values.set(k, null);
            filterRejections += 1;
            continue;
          }
          const hit = opened.u64WholeMap!.get(k);
          if (!hit) {
            values.set(k, null);
          } else if (hit.tombstone) {
            values.set(k, null);
            tombstones.add(k);
          } else {
            values.set(k, hit.value ? hit.value.slice() : null);
            if (hit.value) meter.usefulBytes += hit.value.byteLength;
          }
        }
        return { values, tombstones, filterRejections, stats: finalizeStats(0, meter, startMs) };
      }

      const leafGroups = new Map<string, { pointer: U64V2DirectoryEntry; keys: bigint[] }>();
      const resolved = new Map<bigint, U64V2DirectoryEntry>();

      for (const k of keys) {
        if (values.has(k)) continue;
        values.set(k, null);
        if (opened.filter && !opened.filter.mightContainU64(k)) {
          filterRejections += 1;
          continue;
        }
        const rootHit = lookupDirectory(opened.u64RootDir!, k) as U64V2DirectoryEntry | null;
        if (!rootHit) continue;
        if (rootHit.runLength === 0) {
          const lk = `${rootHit.offset}:${rootHit.length}`;
          let g = leafGroups.get(lk);
          if (!g) {
            g = { pointer: rootHit, keys: [] };
            leafGroups.set(lk, g);
          }
          g.keys.push(k);
        } else if (rootHit.tombstone) {
          tombstones.add(k);
        } else {
          resolved.set(k, rootHit);
        }
      }

      if (leafGroups.size > 0) {
        // Retain peeked leaves locally to eliminate TOCTOU LRU eviction races!
        const cachedLeaves = new Map<string, readonly U64V2DirectoryEntry[]>();
        const uncachedLeafSpans: RangeSpan[] = [];
        for (const g of leafGroups.values()) {
          const lk = `${this.cachePrefix}${opened.version}\0u64leaf:${g.pointer.offset}:${g.pointer.length}`;
          const hit = this.u64LeafCache.peek(lk);
          if (hit) {
            cachedLeaves.set(lk, hit);
            meter.cacheHits += 1;
          } else {
            uncachedLeafSpans.push({
              offset: opened.header.leafDirsOffset + g.pointer.offset,
              length: g.pointer.length,
            });
          }
        }
        const prefetchedLeaves =
          uncachedLeafSpans.length > 0
            ? await this.readCoalescedSpans(uncachedLeafSpans, meter, options, bypassCache)
            : new Map<string, Uint8Array>();

        for (const g of leafGroups.values()) {
          const lk = `${this.cachePrefix}${opened.version}\0u64leaf:${g.pointer.offset}:${g.pointer.length}`;
          let leaf = cachedLeaves.get(lk);
          if (!leaf) {
            const spanKey = `${opened.header.leafDirsOffset + g.pointer.offset}:${g.pointer.length}`;
            const raw = prefetchedLeaves.get(spanKey)!;
            const decomp = await decompressBytes(
              raw,
              opened.header.internalCompression,
              this.maxDecompressedBytes,
              this.codecs,
            );
            leaf = decodeU64V2Directory(decomp, {
              allowLeafPointers: false,
              hasTombstones: opened.header.hasTombstones,
              hasSolidBlocks: opened.header.hasSolidBlocks,
              leafDirsLength: 0,
              dataLength: opened.header.dataLength,
              payloadCompressionId: opened.header.payloadCompressionId,
            });
            this.u64LeafCache.set(lk, leaf, Math.max(64, leaf.length * 48));
          }
          for (const k of g.keys) {
            const hit = lookupDirectory(leaf, k) as U64V2DirectoryEntry | null;
            if (!hit) continue;
            if (hit.tombstone) tombstones.add(k);
            else resolved.set(k, hit);
          }
        }
      }

      if (resolved.size > 0) {
        const resolvedList = Array.from(resolved.entries());
        const vals = await this.resolveMode1Entries(
          opened,
          resolvedList.map(([, e]) => e),
          meter,
          options,
          bypassCache,
        );
        for (let i = 0; i < resolvedList.length; i += 1) {
          values.set(resolvedList[i]![0], vals[i]!);
        }
      }

      return { values, tombstones, filterRejections, stats: finalizeStats(1, meter, startMs) };
    });
  }

  async has(keyInput: KeyInput, options?: ReadCallOptions): Promise<boolean> {
    const key = parseKey(keyInput);
    const meter: CallMeter = { httpRequests: 0, bytesFetched: 0, usefulBytes: 0, cacheHits: 0, spansRequested: 0 };
    const opened = await this.open(meter, options?.signal);
    if (opened.header.keyModeId !== KEY_MODE_UINT64) {
      throw new HexPackError("INVALID_ARGUMENT", "Archive uses keyMode='bytes'; call hasBytes() instead");
    }
    if (opened.filter && !opened.filter.mightContainU64(key)) return false;
    if (opened.header.mode === MODE_WHOLE) {
      const hit = opened.u64WholeMap!.get(key);
      return Boolean(hit && !hit.tombstone);
    }
    let entry = lookupDirectory(opened.u64RootDir!, key) as U64V2DirectoryEntry | null;
    if (!entry) return false;
    if (entry.runLength === 0) {
      const leaf = await this.loadU64Leaf(opened, entry, meter, options?.signal);
      entry = lookupDirectory(leaf, key) as U64V2DirectoryEntry | null;
    }
    return Boolean(entry && !entry.tombstone);
  }

  // --- Bytes / String Key Operations ---

  async getBytes(keyInput: BytesKeyInput, options?: ReadCallOptions): Promise<GetBytesResult> {
    return this.runWithStaleRetry(async (bypassCache) => {
      const startMs = nowMs();
      const key = normalizeBytesKey(keyInput);
      const meter: CallMeter = { httpRequests: 0, bytesFetched: 0, usefulBytes: 0, cacheHits: 0, spansRequested: 0 };
      const opened = await this.open(meter, options?.signal, bypassCache);
      if (opened.header.keyModeId !== KEY_MODE_BYTES) {
        throw new HexPackError("INVALID_ARGUMENT", "Archive uses keyMode='uint64'; call get() instead");
      }

      if (opened.filter && !opened.filter.mightContainBytes(key)) {
        return {
          key,
          value: null,
          tombstone: false,
          filterRejected: true,
          stats: finalizeStats(opened.header.mode, meter, startMs),
        };
      }

      if (opened.header.mode === MODE_WHOLE) {
        const arr = opened.bytesWholeEntries!;
        let lo = 0;
        let hi = arr.length - 1;
        while (lo <= hi) {
          const mid = (lo + hi) >>> 1;
          const cmp = compareBytes(arr[mid]!.key, key);
          if (cmp === 0) {
            const hit = arr[mid]!;
            if (hit.value) meter.usefulBytes += hit.value.byteLength;
            return {
              key,
              value: hit.value ? hit.value.slice() : null,
              tombstone: hit.tombstone,
              filterRejected: false,
              stats: finalizeStats(0, meter, startMs),
            };
          }
          if (cmp < 0) lo = mid + 1;
          else hi = mid - 1;
        }
        return { key, value: null, tombstone: false, filterRejected: false, stats: finalizeStats(0, meter, startMs) };
      }

      let entry = lookupBytesDirectory(opened.bytesRootDir!, key);
      if (!entry) {
        return { key, value: null, tombstone: false, filterRejected: false, stats: finalizeStats(1, meter, startMs) };
      }
      if (entry.isLeafPointer) {
        const leaf = await this.loadBytesLeaf(opened, entry, meter, options?.signal, bypassCache);
        entry = lookupBytesDirectory(leaf, key);
        if (!entry) {
          return { key, value: null, tombstone: false, filterRejected: false, stats: finalizeStats(1, meter, startMs) };
        }
      }
      if (entry.tombstone) {
        return { key, value: null, tombstone: true, filterRejected: false, stats: finalizeStats(1, meter, startMs) };
      }

      const [value] = await this.resolveMode1Entries(opened, [entry], meter, options, bypassCache);
      return {
        key,
        value: value!,
        tombstone: false,
        filterRejected: false,
        stats: finalizeStats(1, meter, startMs),
      };
    });
  }

  async getManyBytes(keysInput: Iterable<BytesKeyInput>, options?: ReadCallOptions): Promise<GetManyBytesResult> {
    return this.runWithStaleRetry(async (bypassCache) => {
      const startMs = nowMs();
      const keys: Uint8Array[] = [];
      for (const k of keysInput) keys.push(normalizeBytesKey(k));
      const meter: CallMeter = { httpRequests: 0, bytesFetched: 0, usefulBytes: 0, cacheHits: 0, spansRequested: 0 };
      const opened = await this.open(meter, options?.signal, bypassCache);
      if (opened.header.keyModeId !== KEY_MODE_BYTES) {
        throw new HexPackError("INVALID_ARGUMENT", "Archive uses keyMode='uint64'; call getMany() instead");
      }

      let filterRejections = 0;
      const results: Array<{
        key: Uint8Array;
        value: Uint8Array | null;
        tombstone: boolean;
        filterRejected: boolean;
      }> = keys.map((key) => ({ key, value: null, tombstone: false, filterRejected: false }));

      if (opened.header.mode === MODE_WHOLE) {
        const arr = opened.bytesWholeEntries!;
        for (let i = 0; i < keys.length; i += 1) {
          const key = keys[i]!;
          if (opened.filter && !opened.filter.mightContainBytes(key)) {
            results[i]!.filterRejected = true;
            filterRejections += 1;
            continue;
          }
          let lo = 0;
          let hi = arr.length - 1;
          while (lo <= hi) {
            const mid = (lo + hi) >>> 1;
            const cmp = compareBytes(arr[mid]!.key, key);
            if (cmp === 0) {
              results[i]!.value = arr[mid]!.value ? arr[mid]!.value!.slice() : null;
              results[i]!.tombstone = arr[mid]!.tombstone;
              if (arr[mid]!.value) meter.usefulBytes += arr[mid]!.value!.byteLength;
              break;
            }
            if (cmp < 0) lo = mid + 1;
            else hi = mid - 1;
          }
        }
        return { results, filterRejections, stats: finalizeStats(0, meter, startMs) };
      }

      const leafGroups = new Map<string, { pointer: BytesDirectoryEntry; indices: number[] }>();
      const resolvedIndices: Array<{ idx: number; entry: BytesDirectoryEntry }> = [];

      for (let i = 0; i < keys.length; i += 1) {
        const key = keys[i]!;
        if (opened.filter && !opened.filter.mightContainBytes(key)) {
          results[i]!.filterRejected = true;
          filterRejections += 1;
          continue;
        }
        const hit = lookupBytesDirectory(opened.bytesRootDir!, key);
        if (!hit) continue;
        if (hit.isLeafPointer) {
          const lk = `${hit.offset}:${hit.length}`;
          let g = leafGroups.get(lk);
          if (!g) {
            g = { pointer: hit, indices: [] };
            leafGroups.set(lk, g);
          }
          g.indices.push(i);
        } else if (hit.tombstone) {
          results[i]!.tombstone = true;
        } else {
          resolvedIndices.push({ idx: i, entry: hit });
        }
      }

      if (leafGroups.size > 0) {
        // Retain peeked leaves locally to eliminate TOCTOU LRU eviction races!
        const cachedLeaves = new Map<string, readonly BytesDirectoryEntry[]>();
        const uncachedSpans: RangeSpan[] = [];
        for (const g of leafGroups.values()) {
          const lk = `${this.cachePrefix}${opened.version}\0bleaf:${g.pointer.offset}:${g.pointer.length}`;
          const hit = this.bytesLeafCache.peek(lk);
          if (hit) {
            cachedLeaves.set(lk, hit);
            meter.cacheHits += 1;
          } else {
            uncachedSpans.push({
              offset: opened.header.leafDirsOffset + g.pointer.offset,
              length: g.pointer.length,
            });
          }
        }
        const fetchedLeaves =
          uncachedSpans.length > 0
            ? await this.readCoalescedSpans(uncachedSpans, meter, options, bypassCache)
            : new Map<string, Uint8Array>();

        for (const g of leafGroups.values()) {
          const lk = `${this.cachePrefix}${opened.version}\0bleaf:${g.pointer.offset}:${g.pointer.length}`;
          let leaf = cachedLeaves.get(lk);
          if (!leaf) {
            const sk = `${opened.header.leafDirsOffset + g.pointer.offset}:${g.pointer.length}`;
            const decomp = await decompressBytes(
              fetchedLeaves.get(sk)!,
              opened.header.internalCompression,
              this.maxDecompressedBytes,
              this.codecs,
            );
            leaf = decodeBytesDirectory(decomp, {
              allowLeafPointers: false,
              hasTombstones: opened.header.hasTombstones,
              hasSolidBlocks: opened.header.hasSolidBlocks,
              leafDirsLength: 0,
              dataLength: opened.header.dataLength,
              payloadCompressionId: opened.header.payloadCompressionId,
            });
            this.bytesLeafCache.set(lk, leaf, Math.max(64, leaf.length * 128));
          }
          for (const idx of g.indices) {
            const hit = lookupBytesDirectory(leaf, keys[idx]!);
            if (!hit) continue;
            if (hit.tombstone) results[idx]!.tombstone = true;
            else resolvedIndices.push({ idx, entry: hit });
          }
        }
      }

      if (resolvedIndices.length > 0) {
        const vals = await this.resolveMode1Entries(
          opened,
          resolvedIndices.map((r) => r.entry),
          meter,
          options,
          bypassCache,
        );
        for (let i = 0; i < resolvedIndices.length; i += 1) {
          results[resolvedIndices[i]!.idx]!.value = vals[i]!;
        }
      }

      return { results, filterRejections, stats: finalizeStats(1, meter, startMs) };
    });
  }

  async hasBytes(keyInput: BytesKeyInput, options?: ReadCallOptions): Promise<boolean> {
    const key = normalizeBytesKey(keyInput);
    const meter: CallMeter = { httpRequests: 0, bytesFetched: 0, usefulBytes: 0, cacheHits: 0, spansRequested: 0 };
    const opened = await this.open(meter, options?.signal);
    if (opened.header.keyModeId !== KEY_MODE_BYTES) {
      throw new HexPackError("INVALID_ARGUMENT", "Archive uses keyMode='uint64'; call has() instead");
    }
    if (opened.filter && !opened.filter.mightContainBytes(key)) return false;
    if (opened.header.mode === MODE_WHOLE) {
      const arr = opened.bytesWholeEntries!;
      let lo = 0;
      let hi = arr.length - 1;
      while (lo <= hi) {
        const mid = (lo + hi) >>> 1;
        const cmp = compareBytes(arr[mid]!.key, key);
        if (cmp === 0) return !arr[mid]!.tombstone;
        if (cmp < 0) lo = mid + 1;
        else hi = mid - 1;
      }
      return false;
    }
    let entry = lookupBytesDirectory(opened.bytesRootDir!, key);
    if (!entry) return false;
    if (entry.isLeafPointer) {
      const leaf = await this.loadBytesLeaf(opened, entry, meter, options?.signal);
      entry = lookupBytesDirectory(leaf, key);
    }
    return Boolean(entry && !entry.tombstone);
  }

  /**
   * Ordered byte/UTF-8 prefix scan (`scanPrefix("starb")`), reading ONLY overlapping Leaf
   * Directories and coalescing matching payload reads into minimal Range GETs.
   */
  async scanPrefix(
    prefixInput: BytesKeyInput,
    options?: ScanPrefixOptions,
  ): Promise<ScanPrefixResult> {
    const res = await this.scanPrefixWithTombstones(prefixInput, options);
    return {
      entries: res.entries
        .filter((e) => !e.tombstone && e.value !== null)
        .map((e) => ({
          key: e.key,
          keyString: TEXT_DECODER.decode(e.key),
          value: e.value!,
        })),
      stats: res.stats,
    };
  }

  /** Internal/layered helper returning both live entries and tombstones in ascending byte order. */
  async scanPrefixWithTombstones(
    prefixInput: BytesKeyInput,
    options?: ScanPrefixOptions,
  ): Promise<{ entries: readonly BytesKeyValueOrTombstoneEntry[]; stats: ReadStats }> {
    const rawLimit = options?.limit;
    if (rawLimit !== undefined && (!Number.isFinite(rawLimit) || rawLimit < 0 || !Number.isInteger(rawLimit))) {
      throw new HexPackError("INVALID_ARGUMENT", `limit must be a non-negative integer, got ${rawLimit}`);
    }
    return this.runWithStaleRetry(async (bypassCache) => {
      const startMs = nowMs();
      const prefix = normalizeBytesKey(prefixInput);
      const upper = prefixUpperBound(prefix);
      const limit = rawLimit ?? Number.POSITIVE_INFINITY;
      const includeTombstones = options?.includeTombstones ?? false;
      const meter: CallMeter = { httpRequests: 0, bytesFetched: 0, usefulBytes: 0, cacheHits: 0, spansRequested: 0 };
      const opened = await this.open(meter, options?.signal, bypassCache);
      if (opened.header.keyModeId !== KEY_MODE_BYTES) {
        throw new HexPackError("INVALID_ARGUMENT", "scanPrefix() requires keyMode='bytes'");
      }
      if (limit === 0) {
        return { entries: [], stats: finalizeStats(opened.header.mode, meter, startMs) };
      }

      if (opened.header.mode === MODE_WHOLE) {
        const arr = opened.bytesWholeEntries!;
        let lo = 0;
        let hi = arr.length;
        while (lo < hi) {
          const mid = (lo + hi) >>> 1;
          if (compareBytes(arr[mid]!.key, prefix) < 0) lo = mid + 1;
          else hi = mid;
        }
        const out: BytesKeyValueOrTombstoneEntry[] = [];
        for (let i = lo; i < arr.length && out.length < limit; i += 1) {
          const e = arr[i]!;
          if (!bytesHasPrefix(e.key, prefix)) break;
          if (e.tombstone && !includeTombstones) continue;
          if (e.value) meter.usefulBytes += e.value.byteLength;
          out.push({ key: e.key, value: e.value ? e.value.slice() : null, tombstone: e.tombstone });
        }
        return { entries: out, stats: finalizeStats(0, meter, startMs) };
      }

      const rootHits = findBytesDirectoryRange(opened.bytesRootDir!, prefix, upper, true, false);
      const matchedDirEntries: BytesDirectoryEntry[] = [];

      for (const rh of rootHits) {
        if (matchedDirEntries.length >= limit) break;
        if (rh.isLeafPointer) {
          const leaf = await this.loadBytesLeaf(opened, rh, meter, options?.signal, bypassCache);
          const leafHits = findBytesDirectoryRange(leaf, prefix, upper, true, false);
          for (const lh of leafHits) {
            if (!bytesHasPrefix(lh.key, prefix)) continue;
            if (lh.tombstone && !includeTombstones) continue;
            matchedDirEntries.push(lh);
            if (matchedDirEntries.length >= limit) break;
          }
        } else {
          if (!bytesHasPrefix(rh.key, prefix)) continue;
          if (rh.tombstone && !includeTombstones) continue;
          matchedDirEntries.push(rh);
        }
      }

      const liveEntries = matchedDirEntries.filter((e) => !e.tombstone);
      const liveVals = await this.resolveMode1Entries(opened, liveEntries, meter, options, bypassCache);
      let liveCursor = 0;
      const out: BytesKeyValueOrTombstoneEntry[] = [];
      for (const e of matchedDirEntries) {
        if (e.tombstone) {
          out.push({ key: e.key, value: null, tombstone: true });
        } else {
          out.push({ key: e.key, value: liveVals[liveCursor++]!, tombstone: false });
        }
      }

      return { entries: out, stats: finalizeStats(1, meter, startMs) };
    });
  }

  /**
   * Stream live `uint64` keys lying within `[minKey, maxKey]` in strictly ascending order
   * (excluding tombstones, zero payload fetches). API parity with `HexPackReader.keysInRange()`.
   */
  async *keysInRange(
    minKeyInput: KeyInput,
    maxKeyInput: KeyInput,
    options?: KeyRangeOptions,
  ): AsyncGenerator<bigint, void, undefined> {
    const bounds = normalizeKeyRangeBoundsV2(minKeyInput, maxKeyInput, options);
    const signal = options?.signal;
    const meter: CallMeter = { httpRequests: 0, bytesFetched: 0, usefulBytes: 0, cacheHits: 0, spansRequested: 0 };
    const opened = await this.open(meter, signal);
    if (opened.header.keyModeId !== KEY_MODE_UINT64) {
      throw new HexPackError("INVALID_ARGUMENT", "keysInRange requires keyMode='uint64'");
    }
    if (bounds === null) return;
    const { lo, hi, limit } = bounds;
    let yielded = 0;

    if (opened.header.mode === MODE_WHOLE) {
      for (const [k, hit] of opened.u64WholeMap!) {
        if (signal?.aborted) {
          throw signal.reason instanceof Error ? signal.reason : new Error("The operation was aborted");
        }
        if (k < lo) continue;
        if (k > hi) break;
        if (hit.tombstone) continue;
        yield k;
        yielded += 1;
        if (yielded >= limit) return;
      }
      return;
    }

    const rootHits = findDirectoryRange(opened.u64RootDir!, lo, hi) as U64V2DirectoryEntry[];
    for (const rh of rootHits) {
      if (yielded >= limit) return;
      if (signal?.aborted) {
        throw signal.reason instanceof Error ? signal.reason : new Error("The operation was aborted");
      }
      const entries =
        rh.runLength === 0
          ? (findDirectoryRange(await this.loadU64Leaf(opened, rh, meter, signal), lo, hi) as U64V2DirectoryEntry[])
          : [rh];
      for (const e of entries) {
        if (e.tombstone) continue;
        const runEnd = e.key + BigInt(e.runLength) - 1n;
        const startK = e.key < lo ? lo : e.key;
        const endK = runEnd > hi ? hi : runEnd;
        for (let k = startK; k <= endK; k += 1n) {
          yield k;
          yielded += 1;
          if (yielded >= limit) return;
          if (k === MAX_UINT64) break;
        }
      }
    }
  }

  /**
   * Read all live `uint64` entries within `[minKey, maxKey]` in strictly ascending key order
   * (excluding tombstones). API parity with `HexPackReader.getRange()`.
   */
  async getRange(
    minKeyInput: KeyInput,
    maxKeyInput: KeyInput,
    options?: KeyRangeOptions,
  ): Promise<GetRangeResult> {
    const startMs = nowMs();
    const bounds = normalizeKeyRangeBoundsV2(minKeyInput, maxKeyInput, options);
    if (bounds === null) {
      const meter: CallMeter = { httpRequests: 0, bytesFetched: 0, usefulBytes: 0, cacheHits: 0, spansRequested: 0 };
      const opened = await this.open(meter, options?.signal);
      if (opened.header.keyModeId !== KEY_MODE_UINT64) {
        throw new HexPackError("INVALID_ARGUMENT", "getRange requires keyMode='uint64'");
      }
      return { entries: [], stats: finalizeStats(opened.header.mode, meter, startMs) };
    }
    const res = await this.getRangeU64WithTombstones(bounds.lo, bounds.hi, {
      ...options,
      limit: bounds.limit,
      includeTombstones: false,
    });
    const entries: KeyValueEntry[] = res.entries.map((e) => ({
      key: e.key,
      value: e.value!,
    }));
    return { entries, stats: res.stats };
  }

  /** Ordered range scan for `uint64` archives (including optional tombstones for layered merge). */
  async getRangeU64WithTombstones(
    minKeyInput: KeyInput,
    maxKeyInput: KeyInput,
    options?: ReadCallOptions & { readonly limit?: number | undefined; readonly includeTombstones?: boolean | undefined },
  ): Promise<{ entries: Array<{ key: bigint; value: Uint8Array | null; tombstone: boolean }>; stats: ReadStats }> {
    const startMs = nowMs();
    const minKey = parseKey(minKeyInput);
    const maxKey = parseKey(maxKeyInput);
    const limit = options?.limit ?? Number.POSITIVE_INFINITY;
    const includeTombstones = options?.includeTombstones ?? false;
    const meter: CallMeter = { httpRequests: 0, bytesFetched: 0, usefulBytes: 0, cacheHits: 0, spansRequested: 0 };
    const opened = await this.open(meter, options?.signal);
    if (opened.header.keyModeId !== KEY_MODE_UINT64) {
      throw new HexPackError("INVALID_ARGUMENT", "getRangeU64 requires keyMode='uint64'");
    }
    if (minKey > maxKey || limit === 0) {
      return { entries: [], stats: finalizeStats(opened.header.mode, meter, startMs) };
    }

    if (opened.header.mode === MODE_WHOLE) {
      const out: Array<{ key: bigint; value: Uint8Array | null; tombstone: boolean }> = [];
      for (const [k, hit] of opened.u64WholeMap!) {
        if (k < minKey) continue;
        if (k > maxKey) break;
        if (hit.tombstone && !includeTombstones) continue;
        if (hit.value) meter.usefulBytes += hit.value.byteLength;
        out.push({ key: k, value: hit.value ? hit.value.slice() : null, tombstone: hit.tombstone });
        if (out.length >= limit) break;
      }
      return { entries: out, stats: finalizeStats(0, meter, startMs) };
    }

    const rootHits = findDirectoryRange(opened.u64RootDir!, minKey, maxKey) as U64V2DirectoryEntry[];
    const expanded: Array<{ key: bigint; entry: U64V2DirectoryEntry }> = [];
    for (const rh of rootHits) {
      if (expanded.length >= limit) break;
      const entries =
        rh.runLength === 0
          ? (findDirectoryRange(await this.loadU64Leaf(opened, rh, meter, options?.signal), minKey, maxKey) as U64V2DirectoryEntry[])
          : [rh];
      for (const e of entries) {
        if (e.tombstone && !includeTombstones) continue;
        const startK = e.key < minKey ? minKey : e.key;
        const endK = e.key + BigInt(e.runLength) - 1n > maxKey ? maxKey : e.key + BigInt(e.runLength) - 1n;
        for (let k = startK; k <= endK && expanded.length < limit; k += 1n) {
          expanded.push({ key: k, entry: e });
        }
        if (expanded.length >= limit) break;
      }
    }

    const liveExpanded = expanded.filter((x) => !x.entry.tombstone);
    const liveVals = await this.resolveMode1Entries(
      opened,
      liveExpanded.map((x) => x.entry),
      meter,
      options,
    );
    let liveCursor = 0;
    const out: Array<{ key: bigint; value: Uint8Array | null; tombstone: boolean }> = [];
    for (const { key, entry } of expanded) {
      if (entry.tombstone) {
        out.push({ key, value: null, tombstone: true });
      } else {
        out.push({ key, value: liveVals[liveCursor++]!, tombstone: false });
      }
    }
    return { entries: out, stats: finalizeStats(1, meter, startMs) };
  }

  /**
   * Enumerate every live directory entry with its raw physical data span (used internally by
   * zero-recompress `splicePack()` so untouched blobs copy verbatim without decompression).
   */
  async readAllEntriesRaw(signal?: AbortSignal): Promise<{
    header: HexPackV2Header;
    dictionary: Uint8Array | null;
    u64Entries?: Array<{
      key: bigint;
      offset: number;
      length: number;
      itemIndex?: number | undefined;
      rawValue?: Uint8Array | undefined;
      tombstone: boolean;
    }>;
    bytesEntries?: Array<{
      key: Uint8Array;
      offset: number;
      length: number;
      itemIndex?: number | undefined;
      rawValue?: Uint8Array | undefined;
      tombstone: boolean;
    }>;
    readRawSpan: (absOffset: number, length: number) => Promise<Uint8Array>;
    readSolidBlock: (absOffset: number, length: number) => Promise<readonly Uint8Array[]>;
    decompressRawPayload: (raw: Uint8Array) => Promise<Uint8Array>;
  }> {
    const meter: CallMeter = { httpRequests: 0, bytesFetched: 0, usefulBytes: 0, cacheHits: 0, spansRequested: 0 };
    const opened = await this.open(meter, signal);
    const readRawSpan = (absOffset: number, length: number) => this.readSpan(absOffset, length, meter, signal);
    const decompressRawPayload = (raw: Uint8Array) =>
      decompressBytes(
        raw,
        opened.header.payloadCompression,
        this.maxDecompressedBytes,
        this.codecs,
        opened.dictionary ?? undefined,
      );
    const decodedSolidBlocks = new Map<string, readonly Uint8Array[]>();
    const readSolidBlock = async (absOffset: number, length: number): Promise<readonly Uint8Array[]> => {
      const bk = `${absOffset}:${length}`;
      let items = decodedSolidBlocks.get(bk);
      if (!items) {
        const raw = await readRawSpan(absOffset, length);
        const checkedRaw = verifySolidBlockCrc32(raw, opened.header.hasSolidBlockChecksums);
        const decomp = await decompressRawPayload(checkedRaw);
        items = decodeSolidBlock(decomp);
        decodedSolidBlocks.set(bk, items);
      }
      return items;
    };

    if (opened.header.keyModeId === KEY_MODE_UINT64) {
      const out: Array<{
        key: bigint;
        offset: number;
        length: number;
        itemIndex?: number | undefined;
        rawValue?: Uint8Array | undefined;
        tombstone: boolean;
      }> = [];
      if (opened.header.mode === MODE_WHOLE) {
        for (const [k, hit] of opened.u64WholeMap!) {
          out.push({ key: k, offset: 0, length: hit.value?.byteLength ?? 0, rawValue: hit.value ?? undefined, tombstone: hit.tombstone });
        }
      } else {
        for (const re of opened.u64RootDir!) {
          const items = re.runLength === 0 ? await this.loadU64Leaf(opened, re, meter, signal) : [re];
          for (const e of items) {
            for (let i = 0; i < e.runLength; i += 1) {
              out.push({
                key: e.key + BigInt(i),
                offset: opened.header.dataOffset + e.offset,
                length: e.length,
                ...(opened.header.hasSolidBlocks ? { itemIndex: e.itemIndex ?? 0 } : {}),
                tombstone: e.tombstone,
              });
            }
          }
        }
      }
      return {
        header: opened.header,
        dictionary: opened.dictionary ? opened.dictionary.slice() : null,
        u64Entries: out,
        readRawSpan,
        readSolidBlock,
        decompressRawPayload,
      };
    }

    const out: Array<{
      key: Uint8Array;
      offset: number;
      length: number;
      itemIndex?: number | undefined;
      rawValue?: Uint8Array | undefined;
      tombstone: boolean;
    }> = [];
    if (opened.header.mode === MODE_WHOLE) {
      for (const e of opened.bytesWholeEntries!) {
        out.push({ key: e.key, offset: 0, length: e.value?.byteLength ?? 0, rawValue: e.value ?? undefined, tombstone: e.tombstone });
      }
    } else {
      for (const re of opened.bytesRootDir!) {
        const items = re.isLeafPointer ? await this.loadBytesLeaf(opened, re, meter, signal) : [re];
        for (const e of items) {
          out.push({
            key: e.key,
            offset: opened.header.dataOffset + e.offset,
            length: e.length,
            ...(opened.header.hasSolidBlocks ? { itemIndex: e.itemIndex ?? 0 } : {}),
            tombstone: e.tombstone,
          });
        }
      }
    }
    return {
      header: opened.header,
      dictionary: opened.dictionary ? opened.dictionary.slice() : null,
      bytesEntries: out,
      readRawSpan,
      readSolidBlock,
      decompressRawPayload,
    };
  }

  /** Verify header, metadata, filter, dictionary, directories, and optionally all Mode 1 payloads/solid blocks. */
  async verify(options?: { readonly deep?: boolean | undefined; readonly signal?: AbortSignal | undefined }): Promise<VerifyV2Report> {
    const meter: CallMeter = { httpRequests: 0, bytesFetched: 0, usefulBytes: 0, cacheHits: 0, spansRequested: 0 };
    const opened = await this.open(meter, options?.signal);
    const issues: string[] = [];
    const dict = opened.dictionary ?? undefined;

    if (opened.header.metadataLength > 0) {
      await this.getMetadataBytes(options?.signal);
    }

    let rootEntryCount: number;
    let leafDirectoryCount = 0;
    let verifiedEntries = 0;
    let verifiedTombstones = 0;

    if (opened.header.mode === MODE_WHOLE) {
      verifiedEntries = opened.header.entryCount;
      rootEntryCount = opened.header.entryCount;
      if (opened.header.keyModeId === KEY_MODE_UINT64) {
        for (const [k, v] of opened.u64WholeMap!) {
          if (v.tombstone) verifiedTombstones += 1;
          if (opened.filter && !opened.filter.mightContainU64(k)) {
            issues.push(`Filter false negative on u64 key 0x${k.toString(16)}`);
            break;
          }
        }
      } else {
        for (const e of opened.bytesWholeEntries!) {
          if (e.tombstone) verifiedTombstones += 1;
          if (opened.filter && !opened.filter.mightContainBytes(e.key)) {
            issues.push("Filter false negative on byte key");
            break;
          }
        }
      }
    } else if (opened.header.keyModeId === KEY_MODE_UINT64) {
      rootEntryCount = opened.u64RootDir!.length;
      const seenPayloads = new Set<string>();
      const seenBlobs = new Map<string, { span: RangeSpan; maxItemIndex: number }>();
      for (const re of opened.u64RootDir!) {
        const items =
          re.runLength === 0
            ? ((leafDirectoryCount += 1), await this.loadU64Leaf(opened, re, meter, options?.signal))
            : [re];
        if (re.runLength === 0 && items.length === 0) {
          issues.push("Empty u64 leaf directory block");
        }
        for (const e of items) {
          verifiedEntries += e.runLength;
          if (e.tombstone) {
            verifiedTombstones += e.runLength;
          } else {
            const itemIdx = opened.header.hasSolidBlocks ? (e.itemIndex ?? 0) : 0;
            seenPayloads.add(`${e.offset}:${e.length}:${itemIdx}`);
            const bk = `${e.offset}:${e.length}`;
            const cur = seenBlobs.get(bk);
            if (!cur) {
              seenBlobs.set(bk, {
                span: { offset: opened.header.dataOffset + e.offset, length: e.length },
                maxItemIndex: itemIdx,
              });
            } else if (itemIdx > cur.maxItemIndex) {
              cur.maxItemIndex = itemIdx;
            }
          }
          if (opened.filter) {
            for (let i = 0; i < e.runLength; i += 1) {
              if (!opened.filter.mightContainU64(e.key + BigInt(i))) {
                issues.push(`Filter false negative on u64 key 0x${(e.key + BigInt(i)).toString(16)}`);
                break;
              }
            }
          }
        }
      }
      if (verifiedEntries !== opened.header.entryCount) {
        issues.push(`Verified entry count (${verifiedEntries}) != header (${opened.header.entryCount})`);
      }
      if (seenPayloads.size !== opened.header.uniquePayloadCount) {
        issues.push(`Unique payload count (${seenPayloads.size}) != header (${opened.header.uniquePayloadCount})`);
      }
      if (options?.deep && seenBlobs.size > 0) {
        const rawMap = await this.readCoalescedSpans(
          Array.from(seenBlobs.values(), (b) => b.span),
          meter,
          { signal: options.signal, maxSpanBytes: 8 * 1024 * 1024, maxRequests: 64 },
        );
        for (const { span, maxItemIndex } of seenBlobs.values()) {
          const raw = rawMap.get(`${span.offset}:${span.length}`)!;
          const checkedRaw = opened.header.hasSolidBlocks
            ? verifySolidBlockCrc32(raw, opened.header.hasSolidBlockChecksums)
            : raw;
          const decomp = await decompressBytes(
            checkedRaw,
            opened.header.payloadCompression,
            this.maxDecompressedBytes,
            this.codecs,
            dict,
          );
          if (opened.header.hasSolidBlocks) {
            const decoded = decodeSolidBlock(decomp);
            if (maxItemIndex >= decoded.length) {
              issues.push(
                `Solid block at offset ${span.offset} has ${decoded.length} items, but directory references index ${maxItemIndex}`,
              );
            }
          }
        }
      }
    } else {
      rootEntryCount = opened.bytesRootDir!.length;
      const seenPayloads = new Set<string>();
      const seenBlobs = new Map<string, { span: RangeSpan; maxItemIndex: number }>();
      for (const re of opened.bytesRootDir!) {
        const items =
          re.isLeafPointer
            ? ((leafDirectoryCount += 1), await this.loadBytesLeaf(opened, re, meter, options?.signal))
            : [re];
        if (re.isLeafPointer && items.length === 0) {
          issues.push("Empty byte leaf directory block");
        }
        for (const e of items) {
          verifiedEntries += 1;
          if (e.tombstone) {
            verifiedTombstones += 1;
          } else {
            const itemIdx = opened.header.hasSolidBlocks ? (e.itemIndex ?? 0) : 0;
            seenPayloads.add(`${e.offset}:${e.length}:${itemIdx}`);
            const bk = `${e.offset}:${e.length}`;
            const cur = seenBlobs.get(bk);
            if (!cur) {
              seenBlobs.set(bk, {
                span: { offset: opened.header.dataOffset + e.offset, length: e.length },
                maxItemIndex: itemIdx,
              });
            } else if (itemIdx > cur.maxItemIndex) {
              cur.maxItemIndex = itemIdx;
            }
          }
          if (opened.filter && !opened.filter.mightContainBytes(e.key)) {
            issues.push("Filter false negative on byte key");
          }
        }
      }
      if (verifiedEntries !== opened.header.entryCount) {
        issues.push(`Verified byte entry count (${verifiedEntries}) != header (${opened.header.entryCount})`);
      }
      if (seenPayloads.size !== opened.header.uniquePayloadCount) {
        issues.push(`Unique payload count (${seenPayloads.size}) != header (${opened.header.uniquePayloadCount})`);
      }
      if (options?.deep && seenBlobs.size > 0) {
        const rawMap = await this.readCoalescedSpans(
          Array.from(seenBlobs.values(), (b) => b.span),
          meter,
          { signal: options.signal, maxSpanBytes: 8 * 1024 * 1024, maxRequests: 64 },
        );
        for (const { span, maxItemIndex } of seenBlobs.values()) {
          const raw = rawMap.get(`${span.offset}:${span.length}`)!;
          const checkedRaw = opened.header.hasSolidBlocks
            ? verifySolidBlockCrc32(raw, opened.header.hasSolidBlockChecksums)
            : raw;
          const decomp = await decompressBytes(
            checkedRaw,
            opened.header.payloadCompression,
            this.maxDecompressedBytes,
            this.codecs,
            dict,
          );
          if (opened.header.hasSolidBlocks) {
            const decoded = decodeSolidBlock(decomp);
            if (maxItemIndex >= decoded.length) {
              issues.push(
                `Solid block at offset ${span.offset} has ${decoded.length} items, but directory references index ${maxItemIndex}`,
              );
            }
          }
        }
      }
    }

    if (verifiedTombstones !== opened.header.tombstoneCount) {
      issues.push(`Verified tombstone count (${verifiedTombstones}) != header (${opened.header.tombstoneCount})`);
    }

    return {
      valid: issues.length === 0,
      header: opened.header,
      rootEntryCount,
      leafDirectoryCount,
      verifiedEntries,
      issues,
    };
  }
}
