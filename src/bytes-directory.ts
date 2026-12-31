import { HexPackError, InvalidPackError } from "./errors.js";
import { ByteReader, ByteWriter } from "./varint.js";

const TEXT_ENCODER = new TextEncoder();
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

export type BytesKeyInput = Uint8Array | string;

export function normalizeBytesKey(key: BytesKeyInput): Uint8Array {
  if (key instanceof Uint8Array) return key;
  if (typeof key === "string") return TEXT_ENCODER.encode(key);
  throw new HexPackError("INVALID_ARGUMENT", "Byte key must be a Uint8Array or UTF-8 string");
}

/** Lexicographical unsigned byte comparison (`< 0`, `0`, `> 0`). */
export function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const len = Math.min(a.byteLength, b.byteLength);
  for (let i = 0; i < len; i += 1) {
    const diff = a[i]! - b[i]!;
    if (diff !== 0) return diff;
  }
  return a.byteLength - b.byteLength;
}

/** Returns `true` when `key` starts with `prefix`. */
export function bytesHasPrefix(key: Uint8Array, prefix: Uint8Array): boolean {
  if (key.byteLength < prefix.byteLength) return false;
  for (let i = 0; i < prefix.byteLength; i += 1) {
    if (key[i] !== prefix[i]) return false;
  }
  return true;
}

/**
 * Compute the exclusive upper bound for a byte prefix scan (`prefix` incremented by 1 at its last
 * non-0xFF byte), or `null` when all bytes are `0xFF` (unbounded upper end).
 */
export function prefixUpperBound(prefix: Uint8Array): Uint8Array | null {
  for (let i = prefix.byteLength - 1; i >= 0; i -= 1) {
    if (prefix[i]! < 0xff) {
      const out = new Uint8Array(i + 1);
      out.set(prefix.subarray(0, i));
      out[i] = prefix[i]! + 1;
      return out;
    }
  }
  return null;
}

function sharedPrefixLength(a: Uint8Array, b: Uint8Array): number {
  const len = Math.min(a.byteLength, b.byteLength);
  let i = 0;
  while (i < len && a[i] === b[i]) i += 1;
  return i;
}

export interface BytesDirectoryEntry {
  readonly key: Uint8Array;
  readonly offset: number;
  readonly length: number;
  /** `true` when this Root Directory entry points to a Leaf Directory block. */
  readonly isLeafPointer: boolean;
  /** `true` when this entry marks a deleted key (delta tombstone). */
  readonly tombstone: boolean;
  /** Zero-based item index inside the solid block when `FLAG_SOLID_BLOCKS` is active (`0` otherwise). */
  readonly itemIndex?: number | undefined;
}

export interface BytesDirectoryEncodeOptions {
  /** Include a compact tombstone bitset (`ceil(n/8)` bytes) when `true`. */
  readonly hasTombstones: boolean;
  /** Encode solid-block `(blockOffset, blockLength, itemIndex)` pointers when `true`. */
  readonly hasSolidBlocks?: boolean | undefined;
  /** Periodic full-key restart interval (default `16`). */
  readonly restartInterval?: number | undefined;
}

export interface BytesDirectoryDecodeOptions {
  readonly allowLeafPointers: boolean;
  readonly hasTombstones: boolean;
  readonly hasSolidBlocks?: boolean | undefined;
  readonly leafDirsLength: number;
  readonly dataLength: number;
  readonly payloadCompressionId: number;
}

const DEFAULT_RESTART_INTERVAL = 16;

/**
 * Encode a prefix-compressed SSTable-style byte-key directory block (Root or Leaf)
 * with periodic restart points and optional tombstone bitset.
 *
 * Entries MUST be strictly ascending in unsigned byte lexicographical order.
 */
export function encodeBytesDirectory(
  entries: readonly BytesDirectoryEntry[],
  options: BytesDirectoryEncodeOptions,
): Uint8Array {
  const n = entries.length;
  const restartInterval = Math.max(1, options.restartInterval ?? DEFAULT_RESTART_INTERVAL);
  const w = new ByteWriter(Math.max(32, n * 16));
  w.varint(n);
  if (n === 0) return w.finish();

  w.varint(restartInterval);

  // Column 1: Entry type/tombstone/solid-block bitset(s)
  // 1-byte mode mask: bit0 = hasLeafPointersInBlock, bit1 = hasTombstonesInBlock, bit2 = hasSolidBlocksInBlock.
  let anyLeaf = false;
  let anyTombstone = false;
  for (let i = 0; i < n; i += 1) {
    if (entries[i]!.isLeafPointer) anyLeaf = true;
    if (entries[i]!.tombstone) anyTombstone = true;
  }
  if (anyTombstone && !options.hasTombstones) {
    throw new InvalidPackError("Tombstone entry encountered while hasTombstones=false");
  }
  const hasSolid = Boolean(options.hasSolidBlocks) && !anyLeaf;
  if (options.hasSolidBlocks && anyLeaf) {
    throw new InvalidPackError("Leaf-pointer byte directory cannot set hasSolidBlocks");
  }
  const blockFlags = (anyLeaf ? 1 : 0) | (anyTombstone ? 2 : 0) | (hasSolid ? 4 : 0);
  w.u8(blockFlags);

  const bitsetBytes = Math.ceil(n / 8);
  if (anyLeaf) {
    const leafBits = new Uint8Array(bitsetBytes);
    for (let i = 0; i < n; i += 1) {
      if (entries[i]!.isLeafPointer) leafBits[i >>> 3]! |= 1 << (i & 7);
    }
    w.bytes(leafBits);
  }
  if (anyTombstone) {
    const tombBits = new Uint8Array(bitsetBytes);
    for (let i = 0; i < n; i += 1) {
      if (entries[i]!.tombstone) tombBits[i >>> 3]! |= 1 << (i & 7);
    }
    w.bytes(tombBits);
  }

  // Column 2: Prefix-compressed keys (full key at every `i % restartInterval === 0`)
  let prevKey: Uint8Array = new Uint8Array(0);
  for (let i = 0; i < n; i += 1) {
    const curKey = entries[i]!.key;
    if (i > 0 && compareBytes(curKey, prevKey) <= 0) {
      throw new InvalidPackError("Byte directory keys must be strictly ascending");
    }
    const shared = i % restartInterval === 0 ? 0 : sharedPrefixLength(prevKey, curKey);
    const suffixLen = curKey.byteLength - shared;
    w.varint(shared);
    w.varint(suffixLen);
    if (suffixLen > 0) {
      w.bytes(curKey.subarray(shared));
    }
    prevKey = curKey;
  }

  // Column 3: lengths (0 for tombstones)
  for (let i = 0; i < n; i += 1) {
    const e = entries[i]!;
    w.varint(e.tombstone ? 0 : e.length);
  }

  // Column 4: offsets
  // Standard mode: 0 = contiguous after previous non-leaf non-tombstone entry; else offset + 1.
  // Solid-block mode: 0 = same block as previous live entry; 1 = contiguous next block; else offset + 2.
  if (hasSolid) {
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
    // Column 5 (solid-block mode only): itemIndex within the solid block (0 for tombstones)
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
      if (!e.isLeafPointer && prevDataEnd !== null && e.offset === prevDataEnd) {
        w.varintBigInt(0n);
      } else {
        w.varintBigInt(BigInt(e.offset) + 1n);
      }
      prevDataEnd = e.isLeafPointer ? null : e.offset + e.length;
    }
  }

  return w.finish();
}

/**
 * Decode and strictly validate a prefix-compressed byte-key directory block.
 */
export function decodeBytesDirectory(
  bytes: Uint8Array,
  options: BytesDirectoryDecodeOptions,
): BytesDirectoryEntry[] {
  const r = new ByteReader(bytes);
  const count = r.varint();
  if (count === 0) {
    if (!r.done()) {
      throw new InvalidPackError(`Empty byte directory has ${r.remaining} trailing bytes`);
    }
    return [];
  }

  const restartInterval = r.varint();
  if (restartInterval === 0) {
    throw new InvalidPackError("Byte directory restartInterval must be >= 1");
  }
  const blockFlags = r.u8();
  if ((blockFlags & ~7) !== 0) {
    throw new InvalidPackError(`Unknown byte directory blockFlags: 0x${blockFlags.toString(16)}`);
  }
  const anyLeaf = (blockFlags & 1) !== 0;
  const anyTombstone = (blockFlags & 2) !== 0;
  const anySolid = (blockFlags & 4) !== 0;
  if (anyLeaf && !options.allowLeafPointers) {
    throw new InvalidPackError("Leaf byte directory cannot contain nested leaf pointers");
  }
  if (anyTombstone && !options.hasTombstones) {
    throw new InvalidPackError("Byte directory contains tombstones without HAS_TOMBSTONES flag");
  }
  if (anySolid && !options.hasSolidBlocks) {
    throw new InvalidPackError("Byte directory sets solid-block flag without FLAG_SOLID_BLOCKS");
  }
  if (anySolid && anyLeaf) {
    throw new InvalidPackError("Byte directory cannot combine leaf pointers with solid blocks");
  }
  if (!anySolid && options.hasSolidBlocks && !anyLeaf) {
    throw new InvalidPackError("Solid-block byte directory is missing solid-block block flag");
  }

  // Every entry needs at least 4 bytes (shared, suffixLen, length, offset) + 1 byte itemIndex when solid.
  const bitsetBytes = Math.ceil(count / 8);
  const perEntryMin = anySolid ? 5 : 4;
  const minRequired = (anyLeaf ? bitsetBytes : 0) + (anyTombstone ? bitsetBytes : 0) + count * perEntryMin;
  if (minRequired > r.remaining) {
    throw new InvalidPackError(
      `Byte directory entry count (${count}) exceeds buffer capacity (${r.remaining} bytes)`,
    );
  }

  const leafBits = anyLeaf ? r.slice(bitsetBytes) : null;
  const tombBits = anyTombstone ? r.slice(bitsetBytes) : null;

  const isLeaf = (i: number): boolean =>
    leafBits !== null && (leafBits[i >>> 3]! & (1 << (i & 7))) !== 0;
  const isTomb = (i: number): boolean =>
    tombBits !== null && (tombBits[i >>> 3]! & (1 << (i & 7))) !== 0;

  // Guard against quadratic prefix-expansion RAM bombs from crafted restartInterval / shared counts.
  const maxDecodedKeyBytes = Math.max(4 * 1024 * 1024, bytes.byteLength * 32);
  let totalDecodedKeyBytes = 0;
  const keys = new Array<Uint8Array>(count);
  let prevKey: Uint8Array = new Uint8Array(0);
  for (let i = 0; i < count; i += 1) {
    const shared = r.varint();
    const suffixLen = r.varint();
    if (shared > prevKey.byteLength) {
      throw new InvalidPackError(
        `Byte directory key ${i} shared prefix (${shared}) exceeds previous key length (${prevKey.byteLength})`,
      );
    }
    if (i % restartInterval === 0 && shared !== 0) {
      throw new InvalidPackError(`Byte directory restart point ${i} must have shared=0`);
    }
    if (suffixLen > r.remaining) {
      throw new InvalidPackError(`Byte directory key ${i} suffix truncated`);
    }
    totalDecodedKeyBytes += shared + suffixLen;
    if (totalDecodedKeyBytes > maxDecodedKeyBytes) {
      throw new InvalidPackError(
        `Decoded byte directory keys exceed expansion limit (${totalDecodedKeyBytes} > ${maxDecodedKeyBytes} bytes)`,
      );
    }
    const suffix = r.slice(suffixLen);
    const full = new Uint8Array(shared + suffixLen);
    if (shared > 0) full.set(prevKey.subarray(0, shared), 0);
    if (suffixLen > 0) full.set(suffix, shared);
    if (i > 0 && compareBytes(full, prevKey) <= 0) {
      throw new InvalidPackError("Decoded byte directory keys are not strictly ascending");
    }
    keys[i] = full;
    prevKey = full;
  }

  const lengths = new Array<number>(count);
  for (let i = 0; i < count; i += 1) {
    const len = r.varint();
    const leaf = isLeaf(i);
    const tomb = isTomb(i);
    if (leaf && tomb) {
      throw new InvalidPackError(`Byte directory entry ${i} cannot be both leaf pointer and tombstone`);
    }
    if (leaf && len === 0) {
      throw new InvalidPackError(`Leaf pointer ${i} cannot have zero length`);
    }
    if (tomb && len !== 0) {
      throw new InvalidPackError(`Tombstone entry ${i} must have zero length`);
    }
    if (!leaf && !tomb && len === 0 && (options.payloadCompressionId !== 0 || anySolid)) {
      throw new InvalidPackError(
        anySolid ? "Solid block entry cannot have zero length" : "Compressed payload entry cannot have zero length",
      );
    }
    lengths[i] = len;
  }

  const offsets = new Array<number>(count);
  if (anySolid) {
    let prevBlockOffset: number | null = null;
    let prevBlockEnd: number | null = null;
    for (let i = 0; i < count; i += 1) {
      const rawOffset = r.varintBigInt();
      const tomb = isTomb(i);
      const len = lengths[i]!;
      if (tomb) {
        if (rawOffset !== 0n) {
          throw new InvalidPackError(`Tombstone entry ${i} must have offset marker 0`);
        }
        offsets[i] = 0;
        continue;
      }
      let offsetBig: bigint;
      if (rawOffset === 0n) {
        if (prevBlockOffset === null) {
          throw new InvalidPackError(`Invalid same-block offset marker (0) at entry ${i}`);
        }
        offsetBig = BigInt(prevBlockOffset);
      } else if (rawOffset === 1n) {
        if (prevBlockEnd === null) {
          throw new InvalidPackError(`Invalid contiguous-block offset marker (1) at entry ${i}`);
        }
        offsetBig = BigInt(prevBlockEnd);
      } else {
        offsetBig = rawOffset - 2n;
      }
      if (offsetBig > MAX_SAFE_BIGINT) {
        throw new InvalidPackError("Byte directory entry offset exceeds JS safe integer range");
      }
      const offset = Number(offsetBig);
      if (offset < 0 || offset + len > options.dataLength) {
        throw new InvalidPackError(
          `Byte directory solid block entry ${i} [${offset}, ${offset + len}) exceeds data length ${options.dataLength}`,
        );
      }
      offsets[i] = offset;
      prevBlockOffset = offset;
      prevBlockEnd = offset + len;
    }

    const entries = new Array<BytesDirectoryEntry>(count);
    for (let i = 0; i < count; i += 1) {
      const itemIndex = r.varint();
      const tomb = isTomb(i);
      if (tomb && itemIndex !== 0) {
        throw new InvalidPackError(`Tombstone entry ${i} must have itemIndex 0`);
      }
      entries[i] = tomb
        ? { key: keys[i]!, offset: 0, length: 0, isLeafPointer: false, tombstone: true, itemIndex: 0 }
        : { key: keys[i]!, offset: offsets[i]!, length: lengths[i]!, isLeafPointer: false, tombstone: false, itemIndex };
    }
    if (!r.done()) {
      throw new InvalidPackError(`Byte directory has ${r.remaining} unexpected trailing bytes`);
    }
    return entries;
  }

  const entries = new Array<BytesDirectoryEntry>(count);
  let prevDataEnd: number | null = null;
  for (let i = 0; i < count; i += 1) {
    const rawOffset = r.varintBigInt();
    const leaf = isLeaf(i);
    const tomb = isTomb(i);
    const len = lengths[i]!;

    if (tomb) {
      if (rawOffset !== 0n) {
        throw new InvalidPackError(`Tombstone entry ${i} must have offset marker 0`);
      }
      entries[i] = { key: keys[i]!, offset: 0, length: 0, isLeafPointer: false, tombstone: true };
      continue;
    }

    let offsetBig: bigint;
    if (rawOffset === 0n) {
      if (leaf || prevDataEnd === null) {
        throw new InvalidPackError(`Invalid contiguous offset marker (0) at entry ${i}`);
      }
      offsetBig = BigInt(prevDataEnd);
    } else {
      offsetBig = rawOffset - 1n;
    }
    if (offsetBig > MAX_SAFE_BIGINT) {
      throw new InvalidPackError("Byte directory entry offset exceeds JS safe integer range");
    }
    const offset = Number(offsetBig);
    const limit = leaf ? options.leafDirsLength : options.dataLength;
    if (offset < 0 || offset + len > limit) {
      throw new InvalidPackError(
        `Byte directory entry ${i} [${offset}, ${offset + len}) exceeds section length ${limit}`,
      );
    }
    entries[i] = { key: keys[i]!, offset, length: len, isLeafPointer: leaf, tombstone: false };
    prevDataEnd = leaf ? null : offset + len;
  }

  if (!r.done()) {
    throw new InvalidPackError(`Byte directory has ${r.remaining} unexpected trailing bytes`);
  }
  return entries;
}

/**
 * Binary search a decoded byte directory for `key`.
 * Returns either an exact match entry, a covering leaf pointer (`isLeafPointer === true`),
 * or `null` if guaranteed absent.
 */
export function lookupBytesDirectory(
  entries: readonly BytesDirectoryEntry[],
  key: Uint8Array,
): BytesDirectoryEntry | null {
  let lo = 0;
  let hi = entries.length - 1;
  let candidate = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const cmp = compareBytes(entries[mid]!.key, key);
    if (cmp === 0) {
      return entries[mid]!;
    }
    if (cmp < 0) {
      candidate = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  if (candidate < 0) return null;
  const entry = entries[candidate]!;
  return entry.isLeafPointer ? entry : null;
}

/**
 * Return all byte directory entries (data entries or leaf pointers) whose covered interval
 * overlaps `[minKey, maxKey]` (where `maxKey === null` means unbounded upper end, and `maxInclusive`
 * controls whether `maxKey` itself is included).
 */
export function findBytesDirectoryRange(
  entries: readonly BytesDirectoryEntry[],
  minKey: Uint8Array,
  maxKey: Uint8Array | null,
  includeMin = true,
  includeMax = true,
): BytesDirectoryEntry[] {
  const n = entries.length;
  if (n === 0) return [];
  if (maxKey !== null) {
    const cmpBounds = compareBytes(minKey, maxKey);
    if (cmpBounds > 0 || (cmpBounds === 0 && (!includeMin || !includeMax))) return [];
  }

  // Binary search for largest index with `entries[idx].key <= minKey`.
  let lo = 0;
  let hi = n - 1;
  let candidate = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if (compareBytes(entries[mid]!.key, minKey) <= 0) {
      candidate = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }

  const out: BytesDirectoryEntry[] = [];
  const startIdx = candidate >= 0 ? candidate : 0;

  for (let i = startIdx; i < n; i += 1) {
    const entry = entries[i]!;
    if (maxKey !== null) {
      const cmpMax = compareBytes(entry.key, maxKey);
      if (cmpMax > 0 || (cmpMax === 0 && !includeMax)) break;
    }
    if (entry.isLeafPointer) {
      // Leaf covers `[entry.key, entries[i+1].key)` (or infinity if last).
      if (i + 1 === n) {
        out.push(entry);
      } else {
        const cmpNext = compareBytes(entries[i + 1]!.key, minKey);
        if (cmpNext > 0) out.push(entry);
      }
    } else {
      const cmpMin = compareBytes(entry.key, minKey);
      if (cmpMin > 0 || (cmpMin === 0 && includeMin)) {
        out.push(entry);
      }
    }
  }
  return out;
}

export interface BytesWholeEntry {
  readonly key: Uint8Array;
  readonly value: Uint8Array | null;
  readonly tombstone: boolean;
}

/**
 * Encode Mode 0 (`WHOLE`) uncompressed body for `keyMode === "bytes"`.
 */
export function encodeBytesWholeBody(
  sortedEntries: readonly BytesWholeEntry[],
  uniqueValues: readonly Uint8Array[],
  valueIndices: readonly number[] | null,
  hasTombstones: boolean,
): Uint8Array {
  const n = sortedEntries.length;
  const w = new ByteWriter(Math.max(32, n * 16));
  w.varint(n);
  if (n === 0) return w.finish();

  if (hasTombstones) {
    const tombBits = new Uint8Array(Math.ceil(n / 8));
    for (let i = 0; i < n; i += 1) {
      if (sortedEntries[i]!.tombstone) tombBits[i >>> 3]! |= 1 << (i & 7);
    }
    w.bytes(tombBits);
  }

  // Prefix-compressed keys
  let prevKey: Uint8Array = new Uint8Array(0);
  for (let i = 0; i < n; i += 1) {
    const curKey = sortedEntries[i]!.key;
    if (i > 0 && compareBytes(curKey, prevKey) <= 0) {
      throw new InvalidPackError("Mode 0 byte keys must be strictly ascending");
    }
    const shared = i % DEFAULT_RESTART_INTERVAL === 0 ? 0 : sharedPrefixLength(prevKey, curKey);
    const suffixLen = curKey.byteLength - shared;
    w.varint(shared);
    w.varint(suffixLen);
    if (suffixLen > 0) w.bytes(curKey.subarray(shared));
    prevKey = curKey;
  }

  if (valueIndices === null) {
    for (let i = 0; i < n; i += 1) {
      const e = sortedEntries[i]!;
      w.varint(e.tombstone ? 0 : e.value!.byteLength);
    }
    for (let i = 0; i < n; i += 1) {
      const e = sortedEntries[i]!;
      if (!e.tombstone && e.value!.byteLength > 0) w.bytes(e.value!);
    }
  } else {
    for (let i = 0; i < n; i += 1) {
      w.varint(sortedEntries[i]!.tombstone ? 0 : valueIndices[i]!);
    }
    w.varint(uniqueValues.length);
    for (let i = 0; i < uniqueValues.length; i += 1) {
      w.varint(uniqueValues[i]!.byteLength);
    }
    for (let i = 0; i < uniqueValues.length; i += 1) {
      w.bytes(uniqueValues[i]!);
    }
  }

  return w.finish();
}

/**
 * Decode Mode 0 (`WHOLE`) uncompressed body for `keyMode === "bytes"`.
 * Returns entries strictly sorted in ascending lexicographical byte order.
 */
export function decodeBytesWholeBody(
  bytes: Uint8Array,
  expectedEntryCount: number,
  expectedUniqueCount: number,
  deduplicated: boolean,
  hasTombstones: boolean,
): BytesWholeEntry[] {
  const r = new ByteReader(bytes);
  const count = r.varint();
  if (count !== expectedEntryCount) {
    throw new InvalidPackError(
      `Mode 0 byte body entryCount (${count}) does not match header (${expectedEntryCount})`,
    );
  }
  if (count === 0) {
    if (!r.done()) {
      throw new InvalidPackError(`Empty Mode 0 byte body has ${r.remaining} trailing bytes`);
    }
    return [];
  }

  const bitsetBytes = hasTombstones ? Math.ceil(count / 8) : 0;
  // Each entry requires at least 3 bytes (shared, suffixLen, length/index) + optional tombstone bitset.
  if (bitsetBytes + count * 3 > r.remaining) {
    throw new InvalidPackError(
      `Mode 0 byte body entryCount (${count}) exceeds buffer capacity (${r.remaining} bytes)`,
    );
  }
  const tombBits = hasTombstones ? r.slice(bitsetBytes) : null;
  const isTomb = (i: number): boolean =>
    tombBits !== null && (tombBits[i >>> 3]! & (1 << (i & 7))) !== 0;

  const maxDecodedKeyBytes = Math.max(4 * 1024 * 1024, bytes.byteLength * 32);
  let totalDecodedKeyBytes = 0;
  const keys = new Array<Uint8Array>(count);
  let prevKey: Uint8Array = new Uint8Array(0);
  for (let i = 0; i < count; i += 1) {
    const shared = r.varint();
    const suffixLen = r.varint();
    if (shared > prevKey.byteLength || suffixLen > r.remaining) {
      throw new InvalidPackError(`Corrupt Mode 0 byte key at entry ${i}`);
    }
    totalDecodedKeyBytes += shared + suffixLen;
    if (totalDecodedKeyBytes > maxDecodedKeyBytes) {
      throw new InvalidPackError(
        `Decoded Mode 0 byte keys exceed expansion limit (${totalDecodedKeyBytes} > ${maxDecodedKeyBytes} bytes)`,
      );
    }
    const suffix = r.slice(suffixLen);
    const full = new Uint8Array(shared + suffixLen);
    if (shared > 0) full.set(prevKey.subarray(0, shared), 0);
    if (suffixLen > 0) full.set(suffix, shared);
    if (i > 0 && compareBytes(full, prevKey) <= 0) {
      throw new InvalidPackError("Mode 0 byte keys are not strictly ascending");
    }
    keys[i] = full;
    prevKey = full;
  }

  const out = new Array<BytesWholeEntry>(count);
  if (!deduplicated) {
    const lengths = new Array<number>(count);
    let totalPayload = 0;
    for (let i = 0; i < count; i += 1) {
      const len = r.varint();
      if (isTomb(i) && len !== 0) {
        throw new InvalidPackError(`Mode 0 tombstone ${i} has non-zero payload length`);
      }
      lengths[i] = len;
      totalPayload += len;
    }
    if (totalPayload !== r.remaining) {
      throw new InvalidPackError(
        `Mode 0 payload size mismatch (expected ${totalPayload}, remaining ${r.remaining})`,
      );
    }
    for (let i = 0; i < count; i += 1) {
      if (isTomb(i)) {
        out[i] = { key: keys[i]!, value: null, tombstone: true };
      } else {
        out[i] = { key: keys[i]!, value: r.slice(lengths[i]!), tombstone: false };
      }
    }
  } else {
    const indices = new Array<number>(count);
    for (let i = 0; i < count; i += 1) {
      indices[i] = r.varint();
    }
    const uniqueCount = r.varint();
    if (uniqueCount !== expectedUniqueCount) {
      throw new InvalidPackError(
        `Mode 0 uniquePayloadCount (${uniqueCount}) does not match header (${expectedUniqueCount})`,
      );
    }
    if (uniqueCount > r.remaining) {
      throw new InvalidPackError(
        `Mode 0 uniquePayloadCount (${uniqueCount}) exceeds remaining buffer (${r.remaining} bytes)`,
      );
    }
    const uniqueLengths = new Array<number>(uniqueCount);
    let totalPayload = 0;
    for (let i = 0; i < uniqueCount; i += 1) {
      const len = r.varint();
      uniqueLengths[i] = len;
      totalPayload += len;
    }
    if (totalPayload !== r.remaining) {
      throw new InvalidPackError(
        `Mode 0 unique payload size mismatch (expected ${totalPayload}, remaining ${r.remaining})`,
      );
    }
    const uniqueValues = new Array<Uint8Array>(uniqueCount);
    for (let i = 0; i < uniqueCount; i += 1) {
      uniqueValues[i] = r.slice(uniqueLengths[i]!);
    }
    for (let i = 0; i < count; i += 1) {
      if (isTomb(i)) {
        out[i] = { key: keys[i]!, value: null, tombstone: true };
      } else {
        const idx = indices[i]!;
        if (idx >= uniqueCount) {
          throw new InvalidPackError(`Mode 0 payload index ${idx} out of range (${uniqueCount})`);
        }
        out[i] = { key: keys[i]!, value: uniqueValues[idx]!, tombstone: false };
      }
    }
  }

  if (!r.done()) {
    throw new InvalidPackError(`Mode 0 byte body has ${r.remaining} trailing bytes`);
  }
  return out;
}
