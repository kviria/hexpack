import { InvalidPackError } from "./errors.js";
import { MAX_UINT64 } from "./keys.js";
import type { DirectoryEntry, HexPackHeader } from "./types.js";
import { ByteReader, ByteWriter } from "./varint.js";

const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

/**
 * Encode a Mode 1 directory (Root or Leaf) in columnar unsigned LEB128 format per SPEC.md §7.
 * Entries MUST already be strictly ascending by `key` with non-overlapping key runs.
 */
export function encodeDirectory(entries: readonly DirectoryEntry[]): Uint8Array {
  const n = entries.length;
  const w = new ByteWriter(Math.max(32, n * 10));
  w.varint(n);
  if (n === 0) return w.finish();

  // Column 1: key deltas (u64 varint)
  let prevKey = 0n;
  for (let i = 0; i < n; i += 1) {
    const entry = entries[i]!;
    if (i === 0) {
      w.varintBigInt(entry.key);
    } else {
      const prev = entries[i - 1]!;
      const minNext = prev.runLength > 0 ? prev.key + BigInt(prev.runLength) : prev.key + 1n;
      if (entry.key < minNext) {
        throw new InvalidPackError("Directory entries are not strictly ascending / non-overlapping");
      }
      w.varintBigInt(entry.key - prevKey);
    }
    prevKey = entry.key;
  }

  // Column 2: runLengths (0 = leaf pointer, >= 1 = data run)
  for (let i = 0; i < n; i += 1) {
    w.varint(entries[i]!.runLength);
  }

  // Column 3: lengths
  for (let i = 0; i < n; i += 1) {
    w.varint(entries[i]!.length);
  }

  // Column 4: offsets (0 = contiguous after previous data entry; else actualOffset + 1)
  for (let i = 0; i < n; i += 1) {
    const cur = entries[i]!;
    const prev = i > 0 ? entries[i - 1]! : undefined;
    if (
      prev !== undefined &&
      prev.runLength > 0 &&
      cur.runLength > 0 &&
      cur.offset === prev.offset + prev.length
    ) {
      w.varintBigInt(0n);
    } else {
      w.varintBigInt(BigInt(cur.offset) + 1n);
    }
  }

  return w.finish();
}

export interface DecodeDirectoryOptions {
  readonly allowLeafPointers: boolean;
  readonly leafDirsLength: number;
  readonly dataLength: number;
  readonly payloadCompressionId: number;
}

/**
 * Decode and strictly validate a Mode 1 directory block (Root or Leaf) per SPEC.md §7.
 */
export function decodeDirectory(
  bytes: Uint8Array,
  options: DecodeDirectoryOptions,
): DirectoryEntry[] {
  const r = new ByteReader(bytes);
  const count = r.varint();
  // Every directory entry requires at least 4 bytes (keyDelta, runLength, length, offset).
  if (count > Math.floor(r.remaining / 4)) {
    throw new InvalidPackError(
      `Directory entry count (${count}) exceeds remaining buffer capacity (${r.remaining} bytes)`,
    );
  }

  const keys = new Array<bigint>(count);
  for (let i = 0; i < count; i += 1) {
    const delta = r.varintBigInt();
    if (i === 0) {
      keys[0] = delta;
    } else {
      const next = keys[i - 1]! + delta;
      if (next > MAX_UINT64) {
        throw new InvalidPackError("Directory key delta overflows uint64");
      }
      keys[i] = next;
    }
  }

  const runLengths = new Array<number>(count);
  for (let i = 0; i < count; i += 1) {
    const rl = r.varint();
    if (rl === 0 && !options.allowLeafPointers) {
      throw new InvalidPackError("Leaf directory cannot contain nested leaf pointers (runLength=0)");
    }
    runLengths[i] = rl;
  }

  // Enforce strict monotonicity & non-overlapping key runs.
  for (let i = 1; i < count; i += 1) {
    const prevKey = keys[i - 1]!;
    const prevRun = runLengths[i - 1]!;
    const curKey = keys[i]!;
    const minNext = prevRun > 0 ? prevKey + BigInt(prevRun) : prevKey + 1n;
    if (curKey < minNext) {
      throw new InvalidPackError("Directory keys are not strictly ascending or overlap");
    }
  }
  if (count > 0) {
    const lastKey = keys[count - 1]!;
    const lastRun = runLengths[count - 1]!;
    if (lastRun > 0 && lastKey + BigInt(lastRun) - 1n > MAX_UINT64) {
      throw new InvalidPackError("Directory entry runLength overflows uint64");
    }
  }

  const lengths = new Array<number>(count);
  for (let i = 0; i < count; i += 1) {
    const len = r.varint();
    const rl = runLengths[i]!;
    if (rl === 0 && len === 0) {
      throw new InvalidPackError("Leaf directory pointer cannot have zero length");
    }
    if (rl > 0 && len === 0 && options.payloadCompressionId !== 0) {
      throw new InvalidPackError("Compressed data payload cannot have zero length");
    }
    lengths[i] = len;
  }

  const entries = new Array<DirectoryEntry>(count);
  for (let i = 0; i < count; i += 1) {
    const rawOffset = r.varintBigInt();
    const rl = runLengths[i]!;
    const len = lengths[i]!;
    let offsetBig: bigint;

    if (rawOffset === 0n) {
      if (i === 0 || runLengths[i - 1]! === 0 || rl === 0) {
        throw new InvalidPackError("Invalid contiguous offset marker (0) in directory");
      }
      const prev = entries[i - 1]!;
      offsetBig = BigInt(prev.offset) + BigInt(prev.length);
    } else {
      offsetBig = rawOffset - 1n;
    }

    if (offsetBig > MAX_SAFE_BIGINT) {
      throw new InvalidPackError("Directory entry offset exceeds JS safe integer range");
    }
    const offset = Number(offsetBig);
    const limit = rl === 0 ? options.leafDirsLength : options.dataLength;
    if (offset < 0 || offset + len > limit) {
      throw new InvalidPackError(
        `Directory entry ${i} [${offset}, ${offset + len}) exceeds section length ${limit}`,
      );
    }

    entries[i] = {
      key: keys[i]!,
      offset,
      length: len,
      runLength: rl,
    };
  }

  if (!r.done()) {
    throw new InvalidPackError(`Directory has ${r.remaining} unexpected trailing bytes`);
  }

  return entries;
}

/**
 * Binary search a decoded directory for `key`.
 * Returns either:
 * - A matching data entry (`runLength >= 1` and `key < entry.key + BigInt(entry.runLength)`),
 * - A leaf directory pointer (`runLength === 0`, covering keys `>= entry.key` up to next entry),
 * - Or `null` if `key` is guaranteed absent.
 */
export function lookupDirectory(
  entries: readonly DirectoryEntry[],
  key: bigint,
): DirectoryEntry | null {
  let lo = 0;
  let hi = entries.length - 1;
  let candidate = -1;

  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const midKey = entries[mid]!.key;
    if (midKey === key) {
      candidate = mid;
      break;
    }
    if (midKey < key) {
      candidate = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }

  if (candidate < 0) return null;
  const entry = entries[candidate]!;
  if (entry.runLength === 0) {
    return entry;
  }
  return key < entry.key + BigInt(entry.runLength) ? entry : null;
}

/**
 * Return all directory entries (data runs or leaf pointers) whose covered key interval overlaps
 * the inclusive `[minKey, maxKey]` range in `O(log N + K)` time.
 */
export function findDirectoryRange(
  entries: readonly DirectoryEntry[],
  minKey: bigint,
  maxKey: bigint,
): DirectoryEntry[] {
  const n = entries.length;
  if (n === 0 || minKey > maxKey) return [];

  // Binary search for the largest index `candidate` with `entries[candidate].key <= minKey`.
  let lo = 0;
  let hi = n - 1;
  let candidate = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const midKey = entries[mid]!.key;
    if (midKey <= minKey) {
      candidate = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }

  const out: DirectoryEntry[] = [];
  const startIdx = candidate >= 0 ? candidate : 0;

  for (let i = startIdx; i < n; i += 1) {
    const entry = entries[i]!;
    if (entry.key > maxKey) break;
    if (entry.runLength === 0) {
      // Leaf pointer covers keys `[entry.key, nextEntry.key - 1n]` (or up to MAX_UINT64 if last).
      if (i + 1 === n || entries[i + 1]!.key > minKey) {
        out.push(entry);
      }
    } else {
      const runEnd = entry.key + BigInt(entry.runLength) - 1n;
      if (runEnd >= minKey) {
        out.push(entry);
      }
    }
  }

  return out;
}

export interface WholeBodyEntry {
  readonly key: bigint;
  readonly value: Uint8Array;
}

/**
 * Encode Mode 0 (WHOLE) uncompressed body per SPEC.md §6.
 * `sortedEntries` MUST be sorted strictly ascending by `key`.
 */
export function encodeWholeBody(
  sortedEntries: readonly WholeBodyEntry[],
  uniqueValues: readonly Uint8Array[],
  valueIndices: readonly number[] | null,
): Uint8Array {
  const n = sortedEntries.length;
  const w = new ByteWriter(Math.max(32, n * 16));
  w.varint(n);
  if (n === 0) return w.finish();

  let prevKey = 0n;
  for (let i = 0; i < n; i += 1) {
    const key = sortedEntries[i]!.key;
    if (i === 0) {
      w.varintBigInt(key);
    } else {
      if (key <= prevKey) {
        throw new InvalidPackError("Mode 0 keys must be strictly ascending");
      }
      w.varintBigInt(key - prevKey);
    }
    prevKey = key;
  }

  if (valueIndices === null) {
    for (let i = 0; i < n; i += 1) {
      w.varint(sortedEntries[i]!.value.byteLength);
    }
    for (let i = 0; i < n; i += 1) {
      w.bytes(sortedEntries[i]!.value);
    }
  } else {
    for (let i = 0; i < n; i += 1) {
      w.varint(valueIndices[i]!);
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
 * Decode Mode 0 (WHOLE) uncompressed body into a key -> payload Map per SPEC.md §6.
 */
export function decodeWholeBody(
  bytes: Uint8Array,
  header: HexPackHeader,
): Map<bigint, Uint8Array> {
  const r = new ByteReader(bytes);
  const count = r.varint();
  if (count !== header.entryCount) {
    throw new InvalidPackError(
      `Mode 0 body entryCount (${count}) does not match header (${header.entryCount})`,
    );
  }

  const out = new Map<bigint, Uint8Array>();
  if (count === 0) {
    if (!r.done()) {
      throw new InvalidPackError(`Empty Mode 0 body has ${r.remaining} trailing bytes`);
    }
    return out;
  }

  // Every Mode 0 entry requires at least 2 bytes (keyDelta + length or payloadIndex).
  if (count > Math.floor(r.remaining / 2)) {
    throw new InvalidPackError(
      `Mode 0 entry count (${count}) exceeds remaining buffer capacity (${r.remaining} bytes)`,
    );
  }

  const keys = new Array<bigint>(count);
  for (let i = 0; i < count; i += 1) {
    const delta = r.varintBigInt();
    if (i === 0) {
      keys[0] = delta;
    } else {
      if (delta === 0n) {
        throw new InvalidPackError("Mode 0 keys must be strictly ascending");
      }
      const next = keys[i - 1]! + delta;
      if (next > MAX_UINT64) {
        throw new InvalidPackError("Mode 0 key delta overflows uint64");
      }
      keys[i] = next;
    }
  }

  if (!header.deduplicated) {
    const lengths = new Array<number>(count);
    for (let i = 0; i < count; i += 1) {
      lengths[i] = r.varint();
    }
    for (let i = 0; i < count; i += 1) {
      out.set(keys[i]!, r.slice(lengths[i]!));
    }
  } else {
    const indices = new Array<number>(count);
    for (let i = 0; i < count; i += 1) {
      indices[i] = r.varint();
    }
    const uniqueCount = r.varint();
    if (uniqueCount !== header.uniquePayloadCount) {
      throw new InvalidPackError(
        `Mode 0 uniqueCount (${uniqueCount}) does not match header (${header.uniquePayloadCount})`,
      );
    }
    if (uniqueCount > r.remaining) {
      throw new InvalidPackError(
        `Mode 0 uniqueCount (${uniqueCount}) exceeds remaining buffer capacity (${r.remaining} bytes)`,
      );
    }
    const uniqueLengths = new Array<number>(uniqueCount);
    for (let i = 0; i < uniqueCount; i += 1) {
      uniqueLengths[i] = r.varint();
    }
    const uniquePayloads = new Array<Uint8Array>(uniqueCount);
    for (let i = 0; i < uniqueCount; i += 1) {
      uniquePayloads[i] = r.slice(uniqueLengths[i]!);
    }
    for (let i = 0; i < count; i += 1) {
      const idx = indices[i]!;
      if (idx < 0 || idx >= uniqueCount) {
        throw new InvalidPackError(`Mode 0 payload index ${idx} out of bounds (${uniqueCount})`);
      }
      out.set(keys[i]!, uniquePayloads[idx]!);
    }
  }

  if (!r.done()) {
    throw new InvalidPackError(`Mode 0 body has ${r.remaining} unexpected trailing bytes`);
  }

  return out;
}
