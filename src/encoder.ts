import { compressBytes, compressionNameToId } from "./compression.js";
import { crc32 } from "./crc32.js";
import { encodeDirectory, encodeWholeBody, type WholeBodyEntry } from "./directory.js";
import { HexPackError } from "./errors.js";
import { encodeHeader, resolveKeyKindId } from "./header.js";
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
  type DirectoryEntry,
  type EncodeOptions,
  type PackEntryInput,
} from "./types.js";

const TEXT_ENCODER = new TextEncoder();
const COMPRESS_BATCH_SIZE = 32;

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
}

/**
 * Encode an iterable of `(key, value, coord?)` entries into a spec-compliant `HPK1` v1 binary archive.
 *
 * - Automatically selects **Mode 0 (WHOLE)** when total archive bytes `<= wholePackMaxBytes` (1-GET reads),
 *   or **Mode 1 (INDEXED)** with optional 2D Hilbert physical clustering, content deduplication,
 *   run-length directory coalescing, and automatic 1-level vs 2-level Root/Leaf directory splitting.
 */
export async function encodePack(
  entries: Iterable<PackEntryInput>,
  options?: EncodeOptions,
): Promise<Uint8Array> {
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

  // Normalize & sort entries strictly ascending by canonical uint64 key.
  const normalized: NormalizedEntry[] = [];
  let allHaveCoords = true;
  for (const item of entries) {
    const key = parseKey(item.key);
    if (!(item.value instanceof Uint8Array)) {
      throw new HexPackError("INVALID_ARGUMENT", "Entry value must be a Uint8Array");
    }
    let hilbert: number | null = null;
    if (item.coord !== undefined) {
      hilbert = latLngToHilbert(item.coord[0], item.coord[1], hilbertOrder);
    } else {
      allHaveCoords = false;
    }
    normalized.push({ key, value: item.value, hilbert });
  }

  if (normalized.length === 0) {
    allHaveCoords = false;
  }

  normalized.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  for (let i = 1; i < normalized.length; i += 1) {
    if (normalized[i]!.key === normalized[i - 1]!.key) {
      throw new HexPackError(
        "INVALID_ARGUMENT",
        `Duplicate key in pack input: 0x${normalized[i]!.key.toString(16)}`,
      );
    }
  }

  // Optional Metadata section (compressed with internalCompression).
  let metadataBytes: Uint8Array = new Uint8Array(0);
  if (options?.metadata !== undefined) {
    let rawMeta: Uint8Array;
    if (options.metadata instanceof Uint8Array) {
      rawMeta = options.metadata;
    } else {
      const json = JSON.stringify(options.metadata);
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

  // Empty archive is always encoded as Mode 0.
  if (normalized.length === 0) {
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
    return concatSegments([headerBytes, metadataBytes, wholeCompressed]);
  }

  // Content deduplication (exact byte equality after fast dual-FNV bucket lookup).
  const uniqueValues: Uint8Array[] = [];
  const entryToUnique = new Array<number>(normalized.length);
  let rawUniqueTotalBytes = 0;

  if (deduplicate) {
    const buckets = new Map<string, number[]>();
    for (let i = 0; i < normalized.length; i += 1) {
      const val = normalized[i]!.value;
      const hashKey = payloadHashKey(val);
      const bucket = buckets.get(hashKey);
      let foundIdx = -1;
      if (bucket) {
        for (const candidateIdx of bucket) {
          if (bytesEqual(uniqueValues[candidateIdx]!, val)) {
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
        rawUniqueTotalBytes += val.byteLength;
        entryToUnique[i] = idx;
        if (bucket) bucket.push(idx);
        else buckets.set(hashKey, [idx]);
      }
    }
  } else {
    for (let i = 0; i < normalized.length; i += 1) {
      const val = normalized[i]!.value;
      uniqueValues.push(val);
      rawUniqueTotalBytes += val.byteLength;
      entryToUnique[i] = i;
    }
  }

  const actuallyDeduplicated = deduplicate && uniqueValues.length < normalized.length;

  // Attempt Mode 0 (WHOLE) if total size could plausibly fit within wholePackMaxBytes.
  const rawMode0Estimate = rawUniqueTotalBytes + normalized.length * 10;
  if (
    wholePackMaxBytes > 0 &&
    rawMode0Estimate <= Math.max(wholePackMaxBytes * 16, 4 * 1024 * 1024)
  ) {
    const wholeEntries: WholeBodyEntry[] = normalized.map((e) => ({
      key: e.key,
      value: e.value,
    }));
    const rawWhole = encodeWholeBody(
      wholeEntries,
      uniqueValues,
      actuallyDeduplicated ? entryToUnique : null,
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
        entryCount: normalized.length,
        uniquePayloadCount: uniqueValues.length,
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
      return concatSegments([headerBytes, metadataBytes, wholeCompressed]);
    }
  }

  // Mode 1 (INDEXED): determine physical placement order of unique payloads.
  const uniqueOrder = Array.from({ length: uniqueValues.length }, (_, idx) => idx);
  if (allHaveCoords) {
    const minHilbert = new Float64Array(uniqueValues.length);
    minHilbert.fill(Infinity);
    const firstKey = new Array<bigint>(uniqueValues.length);
    for (let i = 0; i < normalized.length; i += 1) {
      const u = entryToUnique[i]!;
      const h = normalized[i]!.hilbert!;
      if (h < minHilbert[u]!) {
        minHilbert[u] = h;
      }
      if (firstKey[u] === undefined) {
        firstKey[u] = normalized[i]!.key;
      }
    }
    uniqueOrder.sort((a, b) => {
      const diff = minHilbert[a]! - minHilbert[b]!;
      if (diff !== 0) return diff;
      return firstKey[a]! < firstKey[b]! ? -1 : firstKey[a]! > firstKey[b]! ? 1 : 0;
    });
  }

  // Compress unique payloads in bounded batches and assign physical offsets in Data Section.
  const compressedBlobs = new Array<Uint8Array>(uniqueOrder.length);
  const uniquePhysicalOffset = new Float64Array(uniqueValues.length);
  const uniquePhysicalLength = new Uint32Array(uniqueValues.length);

  for (let start = 0; start < uniqueOrder.length; start += COMPRESS_BATCH_SIZE) {
    const end = Math.min(uniqueOrder.length, start + COMPRESS_BATCH_SIZE);
    const batch = uniqueOrder.slice(start, end);
    const compressed = await Promise.all(
      batch.map((uIdx) => compressBytes(uniqueValues[uIdx]!, payloadCompression, codecs)),
    );
    for (let j = 0; j < compressed.length; j += 1) {
      compressedBlobs[start + j] = compressed[j]!;
    }
  }

  let dataCursor = 0;
  for (let pos = 0; pos < uniqueOrder.length; pos += 1) {
    const uIdx = uniqueOrder[pos]!;
    const blob = compressedBlobs[pos]!;
    uniquePhysicalOffset[uIdx] = dataCursor;
    uniquePhysicalLength[uIdx] = blob.byteLength;
    dataCursor += blob.byteLength;
  }
  const dataBytes = concatSegments(compressedBlobs);

  // Build key-sorted Mode 1 directory entries with consecutive-key RLE coalescing.
  const dirEntries: Array<{ key: bigint; offset: number; length: number; runLength: number }> = [];
  for (let i = 0; i < normalized.length; i += 1) {
    const key = normalized[i]!.key;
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
  let leafDirsBytes: Uint8Array = new Uint8Array(0);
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

  const rootDirOffset = HEADER_BYTES + metadataBytes.byteLength;
  const leafDirsOffset = hasLeafDirs ? rootDirOffset + rootDirBytes.byteLength : 0;
  const dataOffset =
    dataBytes.byteLength > 0
      ? rootDirOffset + rootDirBytes.byteLength + leafDirsBytes.byteLength
      : 0;
  const totalArchiveBytes =
    rootDirOffset + rootDirBytes.byteLength + leafDirsBytes.byteLength + dataBytes.byteLength;

  const headerBytes = encodeHeader({
    mode: MODE_INDEXED,
    flags,
    internalCompressionId,
    payloadCompressionId,
    keyKind,
    entryCount: normalized.length,
    uniquePayloadCount: uniqueValues.length,
    metadataOffset,
    metadataLength: metadataBytes.byteLength,
    rootDirOffset,
    rootDirLength: rootDirBytes.byteLength,
    leafDirsOffset,
    leafDirsLength: leafDirsBytes.byteLength,
    dataOffset,
    dataLength: dataBytes.byteLength,
    totalArchiveBytes,
    rootDirCrc32: crc32(rootDirBytes),
    metadataCrc32,
  });

  return concatSegments([headerBytes, metadataBytes, rootDirBytes, leafDirsBytes, dataBytes]);
}
