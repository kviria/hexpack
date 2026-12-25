import { compressBytes, compressionNameToId } from "./compression.js";
import { crc32 } from "./crc32.js";
import { encodeDirectory, encodeWholeBody, type WholeBodyEntry } from "./directory.js";
import { HexPackError } from "./errors.js";
import { decodeHeader, encodeHeader, resolveKeyKindId } from "./header.js";
import { latLngToHilbert } from "./hilbert.js";
import { parseKey } from "./keys.js";
import {
  DEFAULT_HILBERT_ORDER,
  DEFAULT_LEAF_TARGET_ENTRIES,
  DEFAULT_ROOT_DIR_BUDGET_BYTES,
  DEFAULT_WHOLE_PACK_MAX_BYTES,
  FLAG_CLUSTERED,
  FLAG_DEDUPLICATED,
  FLAG_HAS_LEAF_DIRS,
  HEADER_BYTES,
  MODE_INDEXED,
  MODE_WHOLE,
  type CompressionCodecRegistry,
  type CompressionId,
  type CompressionName,
  type DirectoryEntry,
  type EncodeOptions,
  type HexPackHeader,
  type PackEntryInput,
} from "./types.js";

const TEXT_ENCODER = new TextEncoder();
const COMPRESS_BATCH_SIZE = 32;
const EMPTY_BYTES = new Uint8Array(0);

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

/** Dual 32-bit FNV-1a bucket key for exact byte-deduplication lookups. */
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
  for (const seg of segments) total += seg.byteLength;
  const out = new Uint8Array(total);
  let pos = 0;
  for (const seg of segments) {
    if (seg.byteLength === 0) continue;
    out.set(seg, pos);
    pos += seg.byteLength;
  }
  return out;
}

interface NormalizedEntry {
  readonly key: bigint;
  readonly value: Uint8Array;
  readonly hilbert: number | null;
  readonly precompressed: boolean;
}

/**
 * Internal section breakdown emitted by `encodePackSections` so both in-memory `encodePack`
 * (single allocation) and Node.js `writePackFile` (streaming writes) avoid extra full-archive copies.
 */
export interface EncodedPackSections {
  readonly header: HexPackHeader;
  readonly headerBytes: Uint8Array;
  readonly metadataBytes: Uint8Array;
  readonly rootDirBytes: Uint8Array;
  readonly leafDirsBytes: Uint8Array;
  readonly dataBlobs: readonly Uint8Array[];
  readonly totalArchiveBytes: number;
}

function isSyncIterable<T>(
  input: Iterable<T> | AsyncIterable<T>,
): input is Iterable<T> {
  return (
    input !== null &&
    typeof input === "object" &&
    Symbol.iterator in input &&
    typeof (input as Iterable<T>)[Symbol.iterator] === "function"
  );
}

function isAsyncIterable<T>(
  input: Iterable<T> | AsyncIterable<T>,
): input is AsyncIterable<T> {
  return (
    input !== null &&
    typeof input === "object" &&
    Symbol.asyncIterator in input &&
    typeof (input as AsyncIterable<T>)[Symbol.asyncIterator] === "function"
  );
}

export interface EncodedMetadataSection {
  readonly metadataBytes: Uint8Array;
  readonly metadataOffset: number;
  readonly metadataCrc32: number;
}

/** Internal helper shared by `encodePackSections` and Node.js spooled `writePackFile`. */
export async function encodeMetadataSection(
  metadata: unknown,
  internalCompression: CompressionName,
  codecs?: CompressionCodecRegistry,
): Promise<EncodedMetadataSection> {
  let metadataBytes: Uint8Array = EMPTY_BYTES;
  if (metadata !== undefined) {
    let rawMeta: Uint8Array;
    if (metadata instanceof Uint8Array) {
      rawMeta = metadata;
    } else {
      const json = JSON.stringify(metadata);
      if (typeof json !== "string") {
        throw new HexPackError(
          "INVALID_ARGUMENT",
          "Metadata must be JSON-serializable or a Uint8Array",
        );
      }
      rawMeta = TEXT_ENCODER.encode(json);
    }
    metadataBytes = await compressBytes(rawMeta, internalCompression, codecs);
  }
  const metadataOffset = metadataBytes.byteLength > 0 ? HEADER_BYTES : 0;
  const metadataCrc32 = metadataBytes.byteLength > 0 ? crc32(metadataBytes) : 0;
  return { metadataBytes, metadataOffset, metadataCrc32 };
}

export interface IndexedArchivePrefix {
  readonly header: HexPackHeader;
  readonly headerBytes: Uint8Array;
  readonly metadataBytes: Uint8Array;
  readonly rootDirBytes: Uint8Array;
  readonly leafDirsBytes: Uint8Array;
  readonly totalArchiveBytes: number;
}

/**
 * Internal helper shared by `encodePackSections` and Node.js spooled `writePackFile` to build
 * the key-sorted RLE directory, optional 2-level Leaf Directories, and 96-byte HPK1 Mode-1 Header.
 */
export async function buildIndexedArchivePrefix(params: {
  readonly sortedKeys: readonly bigint[];
  readonly entryToUnique: Uint32Array;
  readonly uniquePhysicalOffset: Float64Array;
  readonly uniquePhysicalLength: Uint32Array;
  readonly dataLength: number;
  readonly uniqueCount: number;
  readonly allHaveCoords: boolean;
  readonly actuallyDeduplicated: boolean;
  readonly internalCompression: CompressionName;
  readonly internalCompressionId: CompressionId;
  readonly payloadCompressionId: CompressionId;
  readonly keyKind: number;
  readonly rootDirBudgetBytes: number;
  readonly leafTargetEntries: number;
  readonly codecs?: CompressionCodecRegistry | undefined;
  readonly metadata: EncodedMetadataSection;
}): Promise<IndexedArchivePrefix> {
  const {
    sortedKeys,
    entryToUnique,
    uniquePhysicalOffset,
    uniquePhysicalLength,
    dataLength,
    uniqueCount,
    allHaveCoords,
    actuallyDeduplicated,
    internalCompression,
    internalCompressionId,
    payloadCompressionId,
    keyKind,
    rootDirBudgetBytes,
    leafTargetEntries,
    codecs,
    metadata,
  } = params;

  const entryCount = sortedKeys.length;

  // Build key-sorted Mode 1 directory entries with consecutive-key RLE coalescing.
  const dirEntries: Array<{ key: bigint; offset: number; length: number; runLength: number }> = [];
  for (let i = 0; i < entryCount; i += 1) {
    const key = sortedKeys[i]!;
    const uIdx = entryToUnique[i]!;
    const offset = uniquePhysicalOffset[uIdx]!;
    const length = uniquePhysicalLength[uIdx]!;
    const prev = dirEntries.length > 0 ? dirEntries[dirEntries.length - 1] : undefined;
    if (
      prev !== undefined &&
      prev.key + BigInt(prev.runLength) === key &&
      prev.offset === offset &&
      prev.length === length
    ) {
      prev.runLength += 1;
    } else {
      dirEntries.push({ key, offset, length, runLength: 1 });
    }
  }

  // Encode 1-level Root Directory first; automatically promote to 2-level Root + Leaf if > budget.
  let rootDirBytes = await compressBytes(encodeDirectory(dirEntries), internalCompression, codecs);
  let leafDirsBytes: Uint8Array = EMPTY_BYTES;
  let hasLeafDirs = false;

  if (rootDirBytes.byteLength > rootDirBudgetBytes && dirEntries.length > 2) {
    let chunkSize = Math.max(2, Math.min(leafTargetEntries, Math.ceil(dirEntries.length / 2)));

    for (let attempt = 0; attempt < 8; attempt += 1) {
      const leafChunks: DirectoryEntry[][] = [];
      for (let i = 0; i < dirEntries.length; i += chunkSize) {
        leafChunks.push(dirEntries.slice(i, i + chunkSize));
      }

      const compressedLeaves = new Array<Uint8Array>(leafChunks.length);
      for (let start = 0; start < leafChunks.length; start += COMPRESS_BATCH_SIZE) {
        const end = Math.min(leafChunks.length, start + COMPRESS_BATCH_SIZE);
        const batch = leafChunks.slice(start, end);
        const res = await Promise.all(
          batch.map((chunk) => compressBytes(encodeDirectory(chunk), internalCompression, codecs)),
        );
        for (let j = 0; j < res.length; j += 1) {
          compressedLeaves[start + j] = res[j]!;
        }
      }

      const rootPointers: DirectoryEntry[] = [];
      let leafCursor = 0;
      for (let i = 0; i < leafChunks.length; i += 1) {
        const leafBin = compressedLeaves[i]!;
        rootPointers.push({
          key: leafChunks[i]![0]!.key,
          offset: leafCursor,
          length: leafBin.byteLength,
          runLength: 0,
        });
        leafCursor += leafBin.byteLength;
      }

      const candidateRoot = await compressBytes(
        encodeDirectory(rootPointers),
        internalCompression,
        codecs,
      );
      rootDirBytes = candidateRoot;
      leafDirsBytes = concatSegments(compressedLeaves);
      hasLeafDirs = true;

      if (candidateRoot.byteLength <= rootDirBudgetBytes || leafChunks.length <= 2) {
        break;
      }
      chunkSize *= 2;
    }
  }

  let flags = 0;
  if (allHaveCoords) flags |= FLAG_CLUSTERED;
  if (actuallyDeduplicated) flags |= FLAG_DEDUPLICATED;
  if (hasLeafDirs) flags |= FLAG_HAS_LEAF_DIRS;

  const rootDirOffset = HEADER_BYTES + metadata.metadataBytes.byteLength;
  const leafDirsOffset = hasLeafDirs ? rootDirOffset + rootDirBytes.byteLength : 0;
  const dataOffset =
    dataLength > 0 ? rootDirOffset + rootDirBytes.byteLength + leafDirsBytes.byteLength : 0;
  const totalArchiveBytes =
    rootDirOffset + rootDirBytes.byteLength + leafDirsBytes.byteLength + dataLength;

  const headerBytes = encodeHeader({
    mode: MODE_INDEXED,
    flags,
    internalCompressionId,
    payloadCompressionId,
    keyKind,
    entryCount,
    uniquePayloadCount: uniqueCount,
    metadataOffset: metadata.metadataOffset,
    metadataLength: metadata.metadataBytes.byteLength,
    rootDirOffset,
    rootDirLength: rootDirBytes.byteLength,
    leafDirsOffset,
    leafDirsLength: leafDirsBytes.byteLength,
    dataOffset,
    dataLength,
    totalArchiveBytes,
    rootDirCrc32: crc32(rootDirBytes),
    metadataCrc32: metadata.metadataCrc32,
  });

  return {
    header: decodeHeader(headerBytes),
    headerBytes,
    metadataBytes: metadata.metadataBytes,
    rootDirBytes,
    leafDirsBytes,
    totalArchiveBytes,
  };
}

/**
 * Encode an iterable or async iterable of `(key, value, coord?, precompressed?)` entries into
 * discrete `HPK1` v1 binary sections without concatenating the Data Section in memory.
 */
export async function encodePackSections(
  entries: Iterable<PackEntryInput> | AsyncIterable<PackEntryInput>,
  options?: EncodeOptions,
): Promise<EncodedPackSections> {
  const wholePackMaxBytes = options?.wholePackMaxBytes ?? DEFAULT_WHOLE_PACK_MAX_BYTES;
  const rootDirBudgetBytes = options?.rootDirBudgetBytes ?? DEFAULT_ROOT_DIR_BUDGET_BYTES;
  const leafTargetEntries = options?.leafTargetEntries ?? DEFAULT_LEAF_TARGET_ENTRIES;
  const internalCompression = options?.internalCompression ?? "gzip";
  const payloadCompression = options?.payloadCompression ?? "gzip";
  const deduplicate = options?.deduplicate ?? true;
  const hilbertOrder = options?.hilbertOrder ?? DEFAULT_HILBERT_ORDER;
  const codecs = options?.codecs;

  if (!Number.isSafeInteger(wholePackMaxBytes) || wholePackMaxBytes < 0) {
    throw new HexPackError("INVALID_ARGUMENT", `wholePackMaxBytes must be >= 0, got ${wholePackMaxBytes}`);
  }
  if (!Number.isSafeInteger(rootDirBudgetBytes) || rootDirBudgetBytes < 64) {
    throw new HexPackError("INVALID_ARGUMENT", `rootDirBudgetBytes must be >= 64, got ${rootDirBudgetBytes}`);
  }
  if (!Number.isInteger(leafTargetEntries) || leafTargetEntries < 2) {
    throw new HexPackError("INVALID_ARGUMENT", `leafTargetEntries must be >= 2, got ${leafTargetEntries}`);
  }

  const internalCompressionId = compressionNameToId(internalCompression);
  const payloadCompressionId = compressionNameToId(payloadCompression);
  const keyKind = resolveKeyKindId(options?.keyKind);
  const validateGzipMagic = payloadCompression === "gzip" && codecs?.gzip === undefined;

  // Normalize & validate entries (sync fast path for Iterable, async path for AsyncIterable).
  const normalized: NormalizedEntry[] = [];
  let allHaveCoords = true;
  let hasPrecompressed = false;

  const ingestItem = (item: PackEntryInput): void => {
    const key = parseKey(item.key);
    if (!(item.value instanceof Uint8Array)) {
      throw new HexPackError("INVALID_ARGUMENT", "Entry value must be a Uint8Array");
    }
    const precompressed = item.precompressed === true;
    if (precompressed && payloadCompression !== "none") {
      if (item.value.byteLength === 0) {
        throw new HexPackError(
          "INVALID_ARGUMENT",
          `Precompressed payload for key 0x${key.toString(16)} cannot be empty when payloadCompression is "${payloadCompression}"`,
        );
      }
      if (
        validateGzipMagic &&
        (item.value.byteLength < 18 || item.value[0] !== 0x1f || item.value[1] !== 0x8b)
      ) {
        throw new HexPackError(
          "INVALID_ARGUMENT",
          `Precompressed gzip payload for key 0x${key.toString(16)} is not a valid RFC 1952 gzip stream`,
        );
      }
      hasPrecompressed = true;
    }

    let hilbert: number | null = null;
    if (item.coord !== undefined) {
      hilbert = latLngToHilbert(item.coord[0], item.coord[1], hilbertOrder);
    } else {
      allHaveCoords = false;
    }
    normalized.push({ key, value: item.value, hilbert, precompressed });
  };

  if (isSyncIterable(entries)) {
    for (const item of entries) {
      ingestItem(item);
    }
  } else if (isAsyncIterable(entries)) {
    for await (const item of entries) {
      ingestItem(item);
    }
  } else {
    throw new HexPackError("INVALID_ARGUMENT", "entries must be an Iterable or AsyncIterable");
  }

  const entryCount = normalized.length;
  if (entryCount === 0) {
    allHaveCoords = false;
  }

  normalized.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  for (let i = 1; i < entryCount; i += 1) {
    if (normalized[i]!.key === normalized[i - 1]!.key) {
      throw new HexPackError(
        "INVALID_ARGUMENT",
        `Duplicate key in pack input: 0x${normalized[i]!.key.toString(16)}`,
      );
    }
  }

  // Optional Metadata section (compressed with internalCompression).
  const metadata = await encodeMetadataSection(options?.metadata, internalCompression, codecs);
  const { metadataBytes, metadataOffset, metadataCrc32 } = metadata;

  // Empty archive is always encoded as Mode 0.
  if (entryCount === 0) {
    const rawWhole = encodeWholeBody([], [], null);
    const wholeCompressed = await compressBytes(rawWhole, internalCompression, codecs);
    const rootDirOffset = HEADER_BYTES + metadataBytes.byteLength;
    const totalArchiveBytes = rootDirOffset + wholeCompressed.byteLength;
    const headerBytes = encodeHeader({
      mode: MODE_WHOLE,
      flags: 0,
      internalCompressionId,
      payloadCompressionId: 0,
      keyKind,
      entryCount: 0,
      uniquePayloadCount: 0,
      metadataOffset,
      metadataLength: metadataBytes.byteLength,
      rootDirOffset,
      rootDirLength: wholeCompressed.byteLength,
      leafDirsOffset: 0,
      leafDirsLength: 0,
      dataOffset: 0,
      dataLength: 0,
      totalArchiveBytes,
      rootDirCrc32: crc32(wholeCompressed),
      metadataCrc32,
    });
    return {
      header: decodeHeader(headerBytes),
      headerBytes,
      metadataBytes,
      rootDirBytes: wholeCompressed,
      leafDirsBytes: EMPTY_BYTES,
      dataBlobs: [],
      totalArchiveBytes,
    };
  }

  // Content deduplication (exact byte equality after fast dual-FNV bucket lookup).
  // Separate precompressed vs raw buckets when payloadCompression !== "none".
  const uniqueValues: Array<Uint8Array | undefined> = [];
  const uniquePrecompressedFlags: number[] = [];
  const entryToUnique = new Uint32Array(entryCount);
  const sortedKeys = new Array<bigint>(entryCount);
  const sortedHilberts = allHaveCoords ? new Float64Array(entryCount) : null;
  let rawUniqueTotalBytes = 0;

  if (deduplicate) {
    const buckets = new Map<string, number[]>();
    for (let i = 0; i < entryCount; i += 1) {
      const entry = normalized[i]!;
      sortedKeys[i] = entry.key;
      if (sortedHilberts !== null) sortedHilberts[i] = entry.hilbert!;
      const val = entry.value;
      const preFlag = entry.precompressed && payloadCompression !== "none" ? 1 : 0;
      const hashKey =
        payloadCompression === "none"
          ? payloadHashKey(val)
          : `${preFlag}:${payloadHashKey(val)}`;
      const bucket = buckets.get(hashKey);
      let foundIdx = -1;
      if (bucket) {
        for (const candidateIdx of bucket) {
          if (
            uniquePrecompressedFlags[candidateIdx] === preFlag &&
            bytesEqual(uniqueValues[candidateIdx]!, val)
          ) {
            foundIdx = candidateIdx;
            break;
          }
        }
      }
      if (foundIdx >= 0) {
        entryToUnique[i] = foundIdx;
      } else {
        const idx = uniqueValues.length;
        uniqueValues.push(val);
        uniquePrecompressedFlags.push(preFlag);
        rawUniqueTotalBytes += val.byteLength;
        entryToUnique[i] = idx;
        if (bucket) bucket.push(idx);
        else buckets.set(hashKey, [idx]);
      }
    }
  } else {
    for (let i = 0; i < entryCount; i += 1) {
      const entry = normalized[i]!;
      sortedKeys[i] = entry.key;
      if (sortedHilberts !== null) sortedHilberts[i] = entry.hilbert!;
      const preFlag = entry.precompressed && payloadCompression !== "none" ? 1 : 0;
      uniqueValues.push(entry.value);
      uniquePrecompressedFlags.push(preFlag);
      rawUniqueTotalBytes += entry.value.byteLength;
      entryToUnique[i] = i;
    }
  }

  // Release normalized entry wrapper array now that keys, hilberts, and uniqueValues are populated.
  normalized.length = 0;

  const uniqueCount = uniqueValues.length;
  const actuallyDeduplicated = deduplicate && uniqueCount < entryCount;

  // Attempt Mode 0 (WHOLE) if no precompressed Mode-1 blobs are present and size could fit.
  const canTryMode0 = wholePackMaxBytes > 0 && !(hasPrecompressed && payloadCompression !== "none");
  const rawMode0Estimate = rawUniqueTotalBytes + entryCount * 10;
  if (
    canTryMode0 &&
    rawMode0Estimate <= Math.max(wholePackMaxBytes * 16, 4 * 1024 * 1024)
  ) {
    const wholeEntries: WholeBodyEntry[] = sortedKeys.map((key, i) => ({
      key,
      value: uniqueValues[entryToUnique[i]!]!,
    }));
    const uniqueSolid = uniqueValues as Uint8Array[];
    const rawWhole = encodeWholeBody(
      wholeEntries,
      uniqueSolid,
      actuallyDeduplicated ? Array.from(entryToUnique) : null,
    );
    const wholeCompressed = await compressBytes(rawWhole, internalCompression, codecs);
    const rootDirOffset = HEADER_BYTES + metadataBytes.byteLength;
    const totalArchiveBytes = rootDirOffset + wholeCompressed.byteLength;

    if (totalArchiveBytes <= wholePackMaxBytes) {
      const flags = actuallyDeduplicated ? FLAG_DEDUPLICATED : 0;
      const headerBytes = encodeHeader({
        mode: MODE_WHOLE,
        flags,
        internalCompressionId,
        payloadCompressionId: 0,
        keyKind,
        entryCount,
        uniquePayloadCount: uniqueCount,
        metadataOffset,
        metadataLength: metadataBytes.byteLength,
        rootDirOffset,
        rootDirLength: wholeCompressed.byteLength,
        leafDirsOffset: 0,
        leafDirsLength: 0,
        dataOffset: 0,
        dataLength: 0,
        totalArchiveBytes,
        rootDirCrc32: crc32(wholeCompressed),
        metadataCrc32,
      });
      return {
        header: decodeHeader(headerBytes),
        headerBytes,
        metadataBytes,
        rootDirBytes: wholeCompressed,
        leafDirsBytes: EMPTY_BYTES,
        dataBlobs: [],
        totalArchiveBytes,
      };
    }
  }

  // Mode 1 (INDEXED): determine physical placement order of unique payloads.
  const uniqueOrder = Array.from({ length: uniqueCount }, (_, idx) => idx);
  if (sortedHilberts !== null) {
    const minHilbert = new Float64Array(uniqueCount);
    minHilbert.fill(Infinity);
    const firstKey = new Array<bigint>(uniqueCount);
    for (let i = 0; i < entryCount; i += 1) {
      const u = entryToUnique[i]!;
      const h = sortedHilberts[i]!;
      if (h < minHilbert[u]!) {
        minHilbert[u] = h;
      }
      if (firstKey[u] === undefined) {
        firstKey[u] = sortedKeys[i]!;
      }
    }
    uniqueOrder.sort((a, b) => {
      const diff = minHilbert[a]! - minHilbert[b]!;
      if (diff !== 0) return diff;
      return firstKey[a]! < firstKey[b]! ? -1 : firstKey[a]! > firstKey[b]! ? 1 : 0;
    });
  }

  // Compress unique payloads in bounded batches (passing through precompressed blobs directly)
  // and release raw references as each batch completes.
  const compressedBlobs = new Array<Uint8Array>(uniqueOrder.length);
  const uniquePhysicalOffset = new Float64Array(uniqueCount);
  const uniquePhysicalLength = new Uint32Array(uniqueCount);

  for (let start = 0; start < uniqueOrder.length; start += COMPRESS_BATCH_SIZE) {
    const end = Math.min(uniqueOrder.length, start + COMPRESS_BATCH_SIZE);
    const batch = uniqueOrder.slice(start, end);
    const compressed = await Promise.all(
      batch.map((uIdx) => {
        const raw = uniqueValues[uIdx]!;
        uniqueValues[uIdx] = undefined;
        if (uniquePrecompressedFlags[uIdx] === 1 || payloadCompression === "none") {
          return Promise.resolve(raw);
        }
        return compressBytes(raw, payloadCompression, codecs);
      }),
    );
    for (let j = 0; j < compressed.length; j += 1) {
      compressedBlobs[start + j] = compressed[j]!;
    }
  }

  let dataLength = 0;
  for (let pos = 0; pos < uniqueOrder.length; pos += 1) {
    const uIdx = uniqueOrder[pos]!;
    const blob = compressedBlobs[pos]!;
    uniquePhysicalOffset[uIdx] = dataLength;
    uniquePhysicalLength[uIdx] = blob.byteLength;
    dataLength += blob.byteLength;
  }

  const prefix = await buildIndexedArchivePrefix({
    sortedKeys,
    entryToUnique,
    uniquePhysicalOffset,
    uniquePhysicalLength,
    dataLength,
    uniqueCount,
    allHaveCoords,
    actuallyDeduplicated,
    internalCompression,
    internalCompressionId,
    payloadCompressionId,
    keyKind,
    rootDirBudgetBytes,
    leafTargetEntries,
    codecs,
    metadata,
  });

  return {
    ...prefix,
    dataBlobs: compressedBlobs,
  };
}

/**
 * Encode an iterable or async iterable of `(key, value, coord?, precompressed?)` entries into a
 * spec-compliant `HPK1` v1 binary archive in a single contiguous output allocation.
 *
 * - Automatically selects **Mode 0 (WHOLE)** when total archive bytes `<= wholePackMaxBytes` (1-GET reads),
 *   or **Mode 1 (INDEXED)** with optional 2D Hilbert physical clustering, content deduplication,
 *   precompressed payload passthrough, run-length directory coalescing, and automatic 1-level vs 2-level
 *   Root/Leaf directory splitting.
 */
export async function encodePack(
  entries: Iterable<PackEntryInput> | AsyncIterable<PackEntryInput>,
  options?: EncodeOptions,
): Promise<Uint8Array> {
  const sections = await encodePackSections(entries, options);
  const out = new Uint8Array(sections.totalArchiveBytes);
  let pos = 0;

  const append = (chunk: Uint8Array): void => {
    if (chunk.byteLength === 0) return;
    out.set(chunk, pos);
    pos += chunk.byteLength;
  };

  append(sections.headerBytes);
  append(sections.metadataBytes);
  append(sections.rootDirBytes);
  append(sections.leafDirsBytes);
  for (const blob of sections.dataBlobs) {
    append(blob);
  }
  return out;
}
